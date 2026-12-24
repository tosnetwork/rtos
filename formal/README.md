# Formal verification

The protocol is proved in the reference node's repository (`formal/lean` there): with less than one
third of the weight Byzantine, two finalized candidates of one session are always on one chain, for
any committee and any schedule. Handing over to the next committee is not in that proof. This
directory ties this node to it.

- `kani/` checks the source files of three consensus rules, included by path and not copied:
  `block/src/quorum.rs`, `rtos/simplex/src/decision_rule.rs` and `rtos/simplex/src/parent_rule.rs`.
  It also checks `executor/src/settlement.rs`, which the executor does not call yet.
- `receive/` takes the phases that move the money of an incoming message out of
  `executor/src/transaction_executor.rs` and `executor/src/ordinary_transaction.rs`, unchanged, and
  proves that they follow `rules/receive.rs`. See "The receiving side" below.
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
- `rules/receive.rs` is what a message does to the account it reaches: rent, debt, gas, the fine of a
  failed action phase, and what goes back. `executor/src/tests/test_receive_rules.rs` draws accounts,
  messages and prices at random, runs whole ordinary transactions of messages that fail, and compares
  every balance, fee, debt and returned value with those rules, also one unit to either side of the
  points where the rent and the bounce are just paid. This node puts the old balance back after a bounce where the reference takes each amount
  off in turn; the rules prove that both are the same number. `RECEIVE_CASES` sets the size of the sample.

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
- Transactions other than the 43 transfers and the random failing messages of the receiving test. That
  test takes the gas used, the fine and the size of the returned message from the node, does not
  see how much of a value is left to buy gas after rent has eaten into it, and leaves out
  extra currencies, special accounts, and accounts frozen or deleted for debt. It is not a proof about
  the source of these phases. Nor are covered: signatures, the virtual machine, storage and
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

### The receiving side

`receive/build.rs` copies `storage_phase`, `credit_phase`, `finish_action_phase_with_fine`, the bounce
from where the price of the message is known, and the parts of `execute_with_params` that order them,
keep the old balance and put it back. A delimiter that is missing or not unique fails the build. The
proofs run this text for every balance, value, accrued rent, debt, gas charge and fine of 120 bits, as
long as balance and value together, and rent and debt together, stay within 120 bits, for every price
of the bounce of 64 bits and every first part up to it. There is one proof for each way a message can
fail (there is nothing to run, the contract fails, its action phase fails and returns the message or
keeps it), each with and without the bounce flag. They hold the rent collected and owed, the credit,
the funds and the value the contract sees, the final balance, all fees and the returned message to
the printed rules. That these conserve money is a theorem of the reference repository.

`fees.rs` proves the prices: `calc_fwd_fee`, with `compute_fwd_fees` under it, for all 64-bit prices, 32-bit sizes and fees below 2^64,
`mine_fee_checked` for every 64-bit fee, and `compute_gas_price` for prices and
amounts of gas of 32 bits and a flat price below 2^63, which the node adds as a signed number.

`rent.rs` proves the amount of the rent: `accrued_storage_fee`, with `compute_storage_fees` under it,
against `rules/rent.rs`, which charges every second at the price in force and rounds the sum once. One
proof takes up to five prices, all times and every price, cell and bit count below 2^63, and leaves the
products alone: it proves of which numbers each is made, that each price gets its own seconds, that
whatever the products come to below 2^121 is added up and rounded once, and that a history whose starts
do not rise is refused. That an account which never paid and a special one owe nothing is said in the
proof itself, not in the printed rules.
The other proof computes the products for one price below 2^40, with at most one bit set in cells and
bits, up to 2^47, and in seconds, up to 2^30. That they come to the rule for all numbers is an argument
and not a proof: both sides are the same sum of products, and the wide number does not
overflow. That number is a model in both. `calc_storage_fees`, which passes the counts on and
turns the result into an amount, is read and not proved.

    (cd formal/receive && cargo kani -j 4)
    bash formal/check-receive-controls.sh "$(mktemp -d)"

The second command plants sixteen errors, one at a time, in a copy of the source. Each has to fail its proof.

What is a model and not the source: the amount type, the account, the transaction and the phase
records in `receive/src/receive.rs`; the compute phase, which charges any fee the balance covers; and
the action phase up to where it books its fine. The amount type has to refuse what the one in
`block/src/types.rs` refuses. Not covered: a message whose contract succeeds, extra currencies,
special accounts, external messages, accounts frozen or deleted for their debt, protocol versions other than 17,
that the value is put back to what it was before the actions when one of them fails, and the size and
body of the returned message, so also that `bounce_phase` asks for the price of that size.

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
  both before reading and at encoding, and the result, message, balance, reserve, fees and size
  against independent arithmetic over the observed last reading. Each
  reading can fail, refuse with 37 or 40, or propose arbitrary u128
  amounts. Packing can fail on every attempt. A total-size refusal is 47.
  A skipped refusal returns 1 with its fine. None preserves all fields.
  CI requires witnesses for fifth-attempt success, exhaustion, skip,
  total-size refusal and an excluded send with a negative counter.
  Three additional witnesses exercise the caller contract. They require
  a sent message with positive debit and fee and a reserve above the
  initial balance, a hard 37 with a fine and a skipped 40 with a fine.
  The reserve witness uses an arbitrary reader proposal. It makes no
  claim about reachability under the real fee calculation.

The symbolic storage reader records the init and body separately even
when both have the same reference count. Each new attempt must start
a fresh traversal with the allowed budget. It must append each present
part once, init first, using the correct root flag for the layout. The
reader checks the original field values and flags before choosing its
outcome. This includes refusals and fallback before encoding. The count
inputs must preserve the symbolic cell count, bit count and Merkle depth
for this traversal. Before a retry, the previous read must have requested
packing and the encoder must have run exactly once without producing a
root. A refusal or fallback ends the loop. Two additional witnesses require a mixed retry
refusing before packing and a successful fifth attempt with both parts.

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

### Single-action preprocessing

In formal/action run `cargo kani -Z stubbing --harness preprocessing`.
The same production loop used by action_tail now starts at allocation of
the parsed action list. A separate harness checks the structural gate,
including the inbound external prefix, trailing data, and the remaining
budget for visiting extra-currency values. It compares the handler call,
status, counters, bounce decision, spend, rollback and publication with
an independent case split.

For rejected actions, versions 7, 8 and 17 include every mode, a missing
tag or mode, unreadable message reference and non-send tags. Ignoring
errors takes precedence over bounce only for a readable send header at
version 8 or later. The loop uses the production Mask implementation
extracted for the entry proof. A skipped action still goes through the state-limit
check. A preprocessing failure sets code 34 without a result index for
the first action. Accepted inputs here are ordinary v17 internal sends
with modes 0–3 and a zero-debit handler result. The other caller harness
varies the debit, fees and refusal. Both use a single action.

Seven witnesses exercise a successful send with extra-currency validation,
the version boundary with both mode bits, a state-limit rollback after
a skip, rejection of the inbound external prefix, and missing tag and
mode. Schema skipping, header and cell reads, and the outcome and cost
of a dictionary walk are modeled inputs. The proof checks how these
results are used. It does not prove the parser or connect the low-level
decoder to the caller.

### Isolated send through action-phase completion

In formal/action, `cargo kani -Z stubbing --harness action_tail` checks
the v17 single internal send with modes 0–3 and no extra currencies.
The build script extracts the production loop from preprocessing
through the SendMsg arm, including the call to outmsg_action_handler.
It resumes at the balance delta and retains the rest of action completion
and finish_action_phase_with_fine. Missing or ambiguous delimiters fail
the build. The model supplies a well-formed singleton list, a successful decoder and
initial fields for a fresh phase. It omits unrelated action arms.

The handler contract uses the extracted production signature. It checks
one call with the decoded mode and message, both balances, fee, owner,
special flag, action index and initial counters. For a validated and
admitted send it runs the actual finish and answer on a symbolic send
or refusal (37, 40 or 47), then writes the projected effects through
the caller's references. Distinct message tokens detect stale publication.
Net, remaining forwarding fee and size are immaterial to these fields
and fixed to zero here. The debit and any refusal fine must fit the
balance. A reserved fine can exceed it and must be capped on rollback.
Balances, charges and fines are below 2^120. The incoming remainder
and the state-limit decision vary independently.

Checks cover the skip and created counters, no-funds flag, result argument,
code, bounce, final balance, charged fees, incoming remainder and whether
the trial account and message are committed. The created counter tracks
attempted publication even when a state-limit rollback discards the
message. With insufficient inbound funds, subtracting a fine on success
leaves the remainder unchanged. On failure the finalizer clears it.
CI requires witnesses for a paid send, a rolled-back send with a short
inbound remainder, a skipped refusal with a short remainder, a 37 followed
by a state-limit failure, and a 47 without a state-limit failure.

The proof models coin operations, fee accessors, two message tokens and
one trial account token. It assumes successful transaction fee addition,
no library mutation, code change, deletion or reserved currency, and a
successful state-limit query returning a symbolic boolean. It does not
cover storage roots, logs, allocation failure, action decoding, entry
validation, message serialization or transaction execution after the
action phase. Source extraction remains trusted. This harness does
not inline validation or plain_send::apply.

### Checking the caller contract against publication

Run `cargo kani -Z stubbing --harness publish` in formal/action. For
every handled result, the publication proof constructs the corresponding
send or refusal from its final reader observation and packing outcome.
It checks the input bounds assumed by action_tail, then calls the same
handler contract as action_tail. It compares the returned debit or
error, account balance, deferred reserve, fine, collected fee and
skip count with the values produced by plain_send::apply. It also
checks the contract's publication token, unchanged incoming balance,
zero created count and absence of deletion before caller processing.
A fallback must have no projected outcome.

The token records a publication decision. Message fields, forwarding
fees and size are checked separately in publish. The caller model
discards the net value, remaining fee, bit count and cell count.
The proof assumes the same modeled accessors, packer and reader as
publish. It does not connect the decoder, native message bytes or
legacy fallback implementation to the caller.

### Send action decoding

Run `cargo kani -Z stubbing --harness decoder::send_decode` in
`formal/action`. The build extracts the complete production `decode_action`
and the send tag. The harness selects a symbolic version, action tag,
mode, envelope kind, two 4-bit lengths, two data words and a budget of
available payload bytes. Each length permits 0 through 15 bytes. Both
loops have unwind bound 17 with unwinding assertions enabled.

Versions below 8 and other tags must use the standard decoder. The
external arm passes its original message to construction. For internal
sends, the reference masks the low bytes of the flags word and checks
the minimum value for that length. Before version 12 flags become
zero. Starting at version 12 a redundant leading zero selects the
unsupported sentinel 4. Canonical flags survive. The forwarding fee
is cleared, the prefix and suffix tokens survive, and the mode travels
unchanged on success and on a short payload error.

Eight witnesses cover delegation, external construction, truncation
of the second field, the version 11 and 12 boundary, two maximum lengths,
two zero lengths and a mode 2 send with flags 3. The field reader assumes
the tag, mode, message reference, address and currency reads and length
nibbles are available. Its byte budget models truncation within the two
payloads. The builder records field order and tokens. The standard decoder,
cell operations, serialization and parsing of other fields remain trusted.
The caller proof still takes a decoded token as input. These checks do not
establish a byte-level decoder or a composed proof through the caller.

### Internal send validation up to dispatch

Run `cargo kani -Z stubbing --harness validation_entry` in formal/action.
The build script extracts the production handler from its signature through
the return from plain_send::apply. It also takes the source-address check,
mask operations, flags, validation budget and result codes from their
definitions. The proof uses v17 internal messages and all 256 mode bytes.

An independent decision table checks the first rejection, its code and
whether the ignore-error flag applies. The handoff observation checks the
original mode, the extra-currency flag captured before normalization, the
rewritten addresses, cleared forwarding fee, IHR and bounce flags, and
the balance, configuration, special-account flag and fine. An arbitrary
reply must be returned unchanged. Only an absent reply reaches the old
handler. The stub observes the call without changing balances or messages.
The separate publication harness covers the implementation of apply.

Address payloads are equality classes. Native accessors, library validity,
destination rewriting and dictionary validation, counting and normalization
are modeled by their results. These results can vary independently. The six
coverage checks are witnesses in this model. They cover a hard rejection
despite mode bit 2, a skipped error, a hard dictionary error, mode bit 16
at fallback, disappearance of extras at fallback and a successful reply.
This proof starts inside the handler. It excludes action decoding, external
messages and the implementation of the fallback path.

From a clean checkout run `bash formal/check-entry-controls.sh`. The workflow
requires six decoder edits, seven validation edits, six preprocessing
edits, six caller edits, five traversal edits and three edits to
the handler contract to fail at specific assertions. Traversal edits
retry after a refusal, exchange the two root flags one at a time, replace cells with bits or
zero the observed depth. Decoder edits change
the version boundary, leading-byte test, shift width, forwarding fee or
mode on the success and error paths. Preprocessing edits change the inbound prefix, trailing data,
visit budget, version gate, bounce decision and required mode bits. Caller edits drop mode bit 2,
exchange the balances, invert the
special flag, publish the old message, count a skip twice or lose the
deferred fine. Contract edits lose the rollback reserve, drop the
collected fee or retain the old message token. The restored proofs must
recover eight decoder, six validation, seven preprocessing, five caller
and nine publication witnesses.
