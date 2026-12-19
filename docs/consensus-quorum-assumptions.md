# Consensus quorum: security assumptions

This is a review of the quorum that Simplex finality relies on: the weight
and fault model, the protocol boundaries the threshold is enforced at, the
rounding of the two-thirds threshold, and what weight concentration does to
both safety and liveness. The reference is the C++ node at 298be03e. Rust
must enforce the same threshold; this review changes no threshold. Findings
that would need a protocol change are listed at the end as findings to be
ruled on, not fixed here.

## 1. Threshold definition

| | C++ 298be03e | Rust |
|---|---|---|
| Quorum predicate | `tos::has_quorum(s, t)`: `s * 3 >= t * 2` in 128-bit (`tos/quorum.h`) | `rtos_block::has_quorum(s, t)`: `t != 0 && s <= t && s >= quorum_threshold(t)` (`block/src/quorum.rs`) |
| Threshold | `tos::quorum_threshold(t)` = `(2t + 2) / 3` = ceil(2t/3) | `quorum_threshold(t)` = `(2t + 2) / 3` in u128 |
| Simplex certificate and pool | `weight >= quorum_threshold(total)` (`simplex/certificate.cpp`, `simplex/pool.cpp`) | `threshold_66(total)` = `quorum_threshold(total)` (`rtos/simplex/src/utils.rs`), used by `certificate.rs`, `simplex_state.rs`, `consensus_controller.rs`, `startup_recovery.rs` |
| PQ block signature sets | `has_quorum(sig_weight, total_weight)` (`crypto/block/signature-set.cpp`) | `has_quorum(weight, total_weight)` (`tl/rtos_api/src/pq_finality.rs`, `verify_role`) |
| "More than one third" | `total / 3 + 1`, statistics only (`consensus/session-compat.h`) | `threshold_33`, diagnostics and telemetry only |

The pinned vectors in `block/tests/data/quorum-vectors.txt` and the unit test
`thresholds_and_full_width_boundaries` hold both formulas to the same values,
including full-width totals. Rust's `has_quorum` refuses two inputs that the
C++ predicate on its own would accept: a zero total and a signed weight above
the total. C++ rules out both earlier, at validator-set load (no zero
weights, so no zero total) and in the certificate walk (no duplicate or
unknown signers, so the signed weight cannot exceed the total). On every
input that reaches the predicate the two agree.

## 2. Weight and fault model

- **Weights.** Each member of the governing set has a positive `u64` weight.
  On masterchain this is the main committee of `ConfigParam34`; on a shard it
  is the subset for the shard and catchain seqno. Weights come from the
  elector as `(true_stake << 60) / best_stake`, where `true_stake` is capped
  at `max_stake_factor * min_elected_stake >> 16` (`ConfigParam17`), or they
  are written into the zero state. The quorum counts weight, never members.
- **Cap.** The total weight is at most `u64::MAX / 3`, enforced at set load
  in C++ (`mc-config.cpp`, `checked_add_validator_weight`) and on every Rust
  path that sums weights (`checked_validator_weight_sum`, used by
  `SessionDescription`, `AuthenticatedSessionRuntime`, the PQ verifiers and
  the proof checkers). A zero weight is refused. Under the cap, `3s` and `2t`
  cannot overflow.
- **Committee size.** At launch the C++ loader caps the total validator
  count and both committee sizes at 21 (`crypto/pq/pq-launch-limits.h`).
  Rust has the same ceiling (`PQ_LAUNCH_MAX_TOTAL_VALIDATORS`,
  `block/src/config_params.rs`).
- **Faults.** Byzantine members may sign anything, including conflicting
  votes. Crashed or partitioned members sign nothing. Write `t` for the
  total, `q = ceil(2t/3)` for the threshold, `b` for Byzantine weight and
  `c` for crashed weight.
- **Network.** Partial synchrony. Safety does not depend on timing; liveness
  needs a period in which honest messages arrive within the timeouts.
- **Signatures.** Votes and certificates are ML-DSA, under the session's
  signing context. A forged signature is out of the model.

### Safety

Two certificates for conflicting outcomes of one slot (two notarizations of
different blocks, two finalizations of different blocks, or a skip and a
finalization) each carry at least `q` distinct signers. Their overlap is at
least `2q - t`. An honest member never signs both sides. It notarizes one
block per slot, it finalizes only the block it notarized, and it does not
both skip and finalize a slot. These are the same pairs that the reference
pool reports as `ConflictingVotes` (`simplex/pool.cpp`, `add_vote` and
`check_invariants`). A skip and a notarization together are not a conflict.
So two conflicting certificates need the whole overlap to be Byzantine:

    safe  <=>  b < 2q - t

Since `q >= 2t/3`, we have `2q - t >= t/3`, so `b < t/3` is always enough.
When `t` is not a multiple of 3, `q > 2t/3`, and the bound is slightly looser
than `t/3`.

### Liveness

Honest, reachable members must make up a quorum on their own:

    live  <=>  t - b - c >= q,  that is,  b + c <= t - q = floor(t/3)

### Combined

With `b < t/3` and `b + c <= floor(t/3)`, both hold. This is the usual
"`f < n/3`" assumption, with weight in place of count.

## 3. Protocol boundaries

The threshold means something only when the counted weight is authenticated
and counted once. In Rust these checks come before the comparison:

| Boundary | Check before counting weight | Rust location |
|---|---|---|
| Live votes | Signature over the unsigned vote under the session context; one vote of each kind per validator per slot; a second notarization of a different block is misbehavior and not counted | `receiver.rs` (`process_vote`), `simplex_state.rs` (`SlotVotes`) |
| Wire certificates | Index in range, no duplicate index, checked weight sum, threshold, then every signature verified; the certificate is rejected as a whole on any failure | `certificate.rs` (`from_tl_authority`) |
| Recovered certificates (source history) | Same checks, against the authenticated runtime's committee only | `certificate.rs` (`from_authenticated_runtime`), `startup_recovery.rs` |
| PQ block signature sets (#13 carrier) | Structural limits; catchain seqno; validator subset hash; session id; no duplicate governing ids; each signer known, with matching algorithm and key commitment; every signature verified, including those beyond the threshold; `has_quorum` | `pq_finality.rs` (`verify_role`), `block/src/signature.rs` |
| Approval versus Final | An Approval never stands in for a Final; masterchain accepts only Final votes | `pq_finality.rs` (`verify_approval`) |
| Rotation | Certificates bind the session id and catchain seqno, and the carrier binds the subset hash, so weight from one validator set cannot count toward another | as above |
| Observers | An observer is not a member of the governing set, so its signature has no validator index or governing id to count against | `session_runtime.rs` (`LocalRole::Observer`), the membership checks above |

Per-slot sums in `simplex_state.rs` use plain `+=`. This is sound because
each validator adds its weight at most once to each sum, so a sum never
exceeds the capped total.

### Catchain validator sessions

The C++ reference no longer contains the catchain `validator-session`. In
Rust, `rtos/validator-session` remains, but production cannot reach it:
`create_catchain_session` is reached only from options that only tests can
build (`rtos/src/validator/consensus.rs`). Its cutoff is the older strict form
`total * 2 / 3 + 1`, summed with unchecked `+=`. It is outside the production
quorum, and it should not be reached with untrusted weights. See finding Q3.

## 4. Rounding of the two-thirds threshold

`q = ceil(2t/3)` is the smallest weight with `3q >= 2t` (at least two thirds,
not strictly more). It differs from the strict form `floor(2t/3) + 1` only
when `t` is a multiple of 3, where the strict form needs one more unit.

Worked values for `n` validators of equal weight 1:

| n | q (at least 2/3) | Strict form | Max Byzantine `b` for safety, `b < 2q - n` | Max faulty `b + c` for liveness, `n - q` |
|---|---|---|---|---|
| 1 | 1 | 1 | 0 | 0 |
| 2 | 2 | 2 | 1 (but no liveness with any fault) | 0 |
| 3 | 2 | 3 | 0 | 1 |
| 4 | 3 | 3 | 1 | 1 |
| 6 | 4 | 5 | 1 | 2 |
| 7 | 5 | 5 | 2 | 2 |
| 21 | 14 | 15 | 6 | 7 |

For `n = 3k`, the at-least threshold tolerates `k` crashes but only `k - 1`
Byzantine members. At exactly `b = k`, the overlap of two quorums is `k`
members, and they can all be Byzantine. The strict form puts the boundary the
other way round: at `b = k` it stays safe but stops making progress. Inside
the model (`b < t/3`) both forms are safe. The choice matters only at the
boundary, where the at-least form gives up safety to keep liveness. The C++
header comment says that the strict form "was a mathematical artifact, not a
safety improvement". That is true inside the model but not at its edge. See
finding Q1.

With weights at the scale of `2^60`, `t` is almost never a multiple of 3,
and then the safety bound `2q - t` is slightly above `t/3`. The boundary case
matters mainly for equal-weight sets written into a zero state, such as test
and local networks.

## 5. Effect of weight concentration

Let `w_max` be the largest weight held by a single operator. One operator
can run several validators, and the protocol cannot tell them apart.

- **Halting.** An operator with weight above `t - q` (just over one third)
  can stop finality on its own by withholding votes. No protocol rule
  prevents this. A single honest member can also halt the network this way
  if it crashes.
- **Equivocation.** An operator with weight at least `2q - t` (about one
  third) can make conflicting certificates. It needs a partition that splits
  the honest votes, and it pays for this with signatures that prove
  misbehavior.
- **Unilateral finality.** An operator with weight at least `q` can finalize
  any block without anyone else. At that point it effectively controls the
  chain.

The elector bounds `w_max` relative to the smallest elected stake. With
`max_stake_factor = F` (in units of 1/65536, at least 1 because a stake
request with `max_factor < 0x10000` is refused) and `n` validators, the
largest share is at most `F / (F + n - 1)`, reached when everyone else sits
at the minimum. For one validator to reach one third alone, `F >= (n - 1)/2`
is needed: `F >= 10` for `n = 21`. Coalitions need correspondingly less.
Neither C++ nor Rust checks `ConfigParam17.max_stake_factor` against the
committee size, and nothing bounds the weights of a zero-state set. See
finding Q2.

## 6. Findings to be ruled on

These are protocol or governance observations. None is a divergence between
Rust and the C++ reference, and none is changed in Rust.

- **Q1. The boundary trade-off at exactly one third.** For totals divisible by
  3, "at least 2/3" loses safety, not liveness, at `b = t/3`. This is the
  standard choice and is safe inside the stated model. The C++ comment that
  justifies it should state the boundary behavior rather than call the strict
  form an artifact. Equal-weight committees of 3 (and of 6, 9, and so on)
  tolerate fewer Byzantine members than crashes. A 3-validator network
  tolerates one crash and no Byzantine member.
- **Q2. No concentration bound in configuration.** Safety and liveness rest
  on no operator, or colluding group, holding a third of the weight. The only
  mechanism is the elector's `max_stake_factor`, which is unchecked against
  the committee size, and zero-state weights are unbounded. A governance
  limit (for example `max_stake_factor < (n - 1)/2`, or an operator-level
  limit outside the protocol) needs a ruling.
- **Q3. The legacy catchain cutoff in Rust.** `rtos/validator-session` uses
  the strict cutoff with unchecked arithmetic. Production cannot reach it and
  it has no counterpart in the C++ baseline. It should either be removed or
  kept explicitly test-only. It must not become a second production quorum.

## 7. Evidence

- `block/src/quorum.rs`: unit tests for the threshold, the full-width
  boundaries, the pinned reference vectors, and the positive and capped
  weight rules.
- `rtos/simplex/src/tests/test_certificate.rs`: certificate rejection for a
  duplicate validator, weight below the threshold and an invalid signature,
  on both the typed and the TL path.
- `tl/rtos_api/tests/pq_finality_bounded.rs` and `test_pq_session.rs`: PQ
  carrier rejection for wrong session, subset, seqno, duplicate or unknown
  signer, and insufficient weight.
