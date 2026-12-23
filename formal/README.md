# Formal verification

The protocol is proved in the reference node's repository (`formal/lean` there): with less than one
third of the weight Byzantine, two finalized candidates of one session are always on one chain, for
any committee and any schedule. Handing over to the next committee is not in that proof. This
directory ties this node to it.

- `kani/` checks the source files of three consensus rules, included by path and not copied:
  `block/src/quorum.rs`, `rtos/simplex/src/decision_rule.rs` and `rtos/simplex/src/parent_rule.rs`.
  It also checks `executor/src/settlement.rs`, which the executor does not call yet.
- `vectors/` are the tables the proved definitions print, copied unchanged from the reference
  repository. The unit tests of the signing journal and of the quorum replay every line, and the
  reference node's tests replay the same files, so both nodes answer to one rule.
- `vectors/fees.txt` is what the proved transfer rules charge for messages, gas and rent at 982
  combinations of prices, sizes and amounts. `block/src/tests/test_fee_table.rs` holds the functions
  this node charges by to every row.
- `vectors/settlement.txt` is what one send comes to at 8274 combinations around every point where
  the answer changes, and `vectors/attempts.txt` what an attempt of a send and its bookkeeping come
  to at 2688. `executor/src/tests/test_settlement.rs` replays both.
- `transfer/` holds 43 transfers and their results, copied unchanged from the reference
  repository. The results are what proved, money-conserving rules compute, and the hashes are those
  of the reference node. `executor/examples/txn_execute.rs` runs every case on this node, each step
  on its own earlier output, and must arrive at the same transactions and accounts. The field by
  field comparison of the rules and both nodes is `formal/transfer/replay.py` there.

`SOURCE` names the commit of the reference repository that `vectors/`, `rules/` and `transfer/` are copied from;
CI compares them.

## Run

    cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
    (cd formal/kani && cargo kani -Z stubbing)
    cargo test --release -p rtos_executor --example txn_execute transfers

## What is checked

| Rule | Checked for |
| --- | --- |
| The threshold is the least two thirds; `has_quorum` is the same test; two quorums overlap in more than any Byzantine third | every 64-bit weight |
| Validator weights sum exactly or are refused | every four weights |
| Two votes of a slot are refused exactly when they conflict, in either order; a slot takes one proposal | every kind and every 32-byte hash |
| A parent is taken for ready only when it is, and whenever it is; a rejection is final | every set of certificates over five slots |
| The settlement of a plain send: the cells its funds let it read, the fee and its first part, and what is debited, sent and fined | every price and amount in `in_range` |
| An attempt of a send: its size is judged before its price, all messages stay at or below the total limits, and the running amounts change once | as above, any size, and running totals below 2^126 |

The parent proof assumes what the protocol proof establishes: a slot certifies one candidate, and
a finalized slot is not skipped. `two_parents_can_be_ready` shows that a slot can have two ready
parents, so a node must not insist on the highest one.

The settlement is proved piece by piece against the definitions the reference repository proves
equal to its transfer rules (`settle_is_send`, `attempt_is_send`). Lean prints those definitions into
`rules/settlement.rs`, and each piece is compared with the printed rule; the printer itself is not
proved. The one division, `affordable`, is replaced there by any quotient of the right two numbers, and
`affordable_is_the_whole_share` proves it on its own.
The composition proof records the price schedule and fee passed to the split and admits every
first part through the full fee. The reading proof uses independent high and low words for each
trial amount. From a clean commit run `formal/check-settlement-controls.sh` to check that the
proofs reject a split capped at half and a zero debit changed to one.
The formal workflow also runs these controls. The temporary archive includes all
top-level Rust modules in executor/src so the proof crate can load its sibling
modules. Both expected assertions must fail. A compilation error fails the job.

## What is not checked

- That the executor settles a send this way: `executor/src/transaction_executor.rs` still has its
  own arithmetic, and `settlement.rs` is not used there yet.
- Gaps longer than five slots. The rule treats all slots of a gap alike, but that is an argument,
  not a proof.
- That the state machine around these rules takes only the steps of the proved protocol, and that
  the certificates it holds are genuine. Unit, conformance and network tests cover those.
- The signing journal's writes and recovery are not proved over this source. The crash model of the
  order "durable intent, sign, durable signature, release" is proved; here the signing coordinator's
  tests fail a write or cut the process at each boundary, and two of them were seen to fail with a
  release planted before the second write.
- Transactions other than the 43 transfers; signatures, the virtual machine, storage and
  networking.

### Dispatch of a single internal send

After validating the message the handler calls executor/src/plain_send.rs.
The one original SendMsg arm supplies the still unmasked mode and the
original list length. A failed trial cannot change the caller before
all conversions succeed. The legacy handler handles unsupported inputs,
exceptional packing failures and traversal errors. In formal/kani run cargo kani -Z stubbing --harness
dispatch_exactly_on_plain_sends. For arbitrary full-width inputs the
decision is equivalent to the v17 eligibility predicate. The proof checks
selected prices, mode flags, the two amounts and every limit. A cover
requires a cross-chain send with distinct amounts and both flags set.
Run cargo test --locked --release -p rtos_executor --lib settlement::tests
to replay all four endpoint combinations for the attempt table. A deliberately
out-of-range price schedule occupies the unused slot. The proof assumes
the original list shape, balances and pricing configuration have been
faithfully extracted. It does not prove that extraction or writeback.

### Isolated action comparison

Run cargo test --locked --release -p rtos_executor --lib plain_dispatch -- --test-threads=1 --nocapture.
Only test builds include dual execution and forced stops. On a copy of each canonical
fixture, the real action handler runs independently of the candidate. The
candidate starts with a validated internal message, no StateInit, no extra
currencies and an already rewritten source, destination and flags. It uses
the native cell counter and packer. Test both endpoints in either chain,
two cell prices, modes 0 through 3 and six scenarios including a retry,
a post-pack size failure and a message that is both oversized and unpaid.
Check excluded mode bits and high amounts before any trial.

The 192 SEND rows contain ordinal, effective result (1 means skipped),
remaining balance, fine, action fee excluding fine, forwarding fees,
reserve, cell and bit totals and the published message hash or a dash.
CI checks the same ordered digest as the C++ action-phase test. Compare
skipping at the handler boundary, before the caller increments the counter.
A separate outer-loop test checks a send, errors 40 and 37, an ignored
error and a state-size rollback that consumes the deferred fine. The
harness native_field_identity checks the production field projections
against arbitrary accessor results. It assumes the native accessors
and their receivers are correct. The tests exercise writeback, retries
and fallback before commit. They do not prove these for arbitrary cells.

The additional StateInit cases share a cell between code, data and body
references. They reach the fourth and fifth layouts under all four modes
and force the trial encoder to refuse every layout before fallback. The
latter is an injected condition, without claiming that every layout can
fail for a well-formed message.

### Symbolic publication at the Rust caller

Run `cd formal/action && cargo kani -j 2 -Z stubbing --output-format=terse`
with Kani 0.68.0. The isolated crate imports the production `plain_send`,
`plain_fields`, `send_adapter` and `settlement` modules by path. Unwind 7
covers the initial layout and all four retries, with unwinding assertions on.

* `abstain` checks that an excluded v17 internal send returns None before
  asking for a budget, with every modeled field unchanged. Inputs include
  signed counters, extras, prior charges, out-of-range prices and all modes.
* `publish` starts with one admitted action and an empty phase. It checks
  the selected schedule, request, limits and budget handoff, retry order
  at encoding, and the result, message, balance, reserve, fees and size
  against independent arithmetic over the observed last reading. Each
  reading can fail, refuse with 37 or 40, or propose arbitrary u128
  amounts. Packing can fail on every attempt. A total-size refusal is 47.
  A skipped refusal returns 1 with its fine. None preserves all fields.
  CI requires witnesses for fifth-attempt success, exhaustion, skip,
  total-size refusal and an excluded send with a negative counter.

The proof starts at `plain_send::apply` after validation. It models native
accessors, numeric fee totals (absent and zero coincide), 120-bit Coins,
48-bit size fields (VarUInteger 7), and a successful round trip of message fields with
the chosen layout on retry. Traversal supplies arbitrary u64 counts and
u32 depth. Root length ranges from 0 to 1023 bits. The allowance and
end_reading stubs separate this proof from the arithmetic in formal/kani.
This assumes correct external types, validation, traversal, getters and
codec behavior. It does not establish bitwise BOC identity, handling of
errors inside those dependencies, or the outer transaction's counters,
no-funds state and rollback. The native tests above exercise that boundary.
