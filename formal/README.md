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
- `rules/returned.rs` is what a message that goes back is made of, and `rules/kept.rs` what a transaction leaves
  of the account. See "The receiving side" below.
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

### The money of a block, messages between shards, and how a state is written

Three small crates take text of the validator and of the cells, unchanged, and hold it to rules that the reference
repository proves things of: `rules/block.rs`, `rules/queue.rs` and `rules/encoding.rs`. Their `build.rs` names every
function; one that is missing or not unique fails the build. In each directory run `cargo kani`.

- `block/`: what each kind of message counts, what part of a fee is burned, and that a block of the masterchain or
  of a shard is accepted exactly if its declared flow is the one of the rules and holds no entry of nothing. The
  reading of the cells is a flag, and the sum that a dictionary keeps is any sum: that it is the sum of its entries is not
  proved, only that a block of the masterchain is refused if the check of this for the fees from the shards fails. That the burned part is the one of the rule is
  proved for fees below 1024 and a denominator below 64; for all fees of 64 bits only that there is one, without overflow.
  Inputs of any value are the reward for the block, what is to be minted, what an account destroyed and the two burned parts.
  The transaction fees, the old debt to the validators and what is to be minted are taken without an entry of nothing; the node
  checked the first two before.
  Amounts are below 2^116, and messages are of version 12 and later. The two records of discarded messages, which the node
  refuses, are not run, and that a value holds no entry of nothing is asked by a model of that test. Two values are the
  same if they have the same amounts; the node compares the cells of the other currencies.
- `queue/`: which addresses a shard has, what the records of processed messages count and cover, how records are left
  out and updated, what becomes of a record when a shard is split or two are merged, what is asked of each message in the
  queue of a neighbour, and that the walk over the queues accepts a block exactly if it brought each message that the merger
  gives out and that newly counts, and no other. For up to three records and three messages. The merger is a model: that it
  gives out every message of each neighbour that is not disabled, that it does so in order, and that no two messages have one time and one hash
  is taken over. When the last known block of a shard ended is any time, one for the shard of one place and one for all others:
  how the node looks it up is not covered. Which records of a block count as imports is the text of the node, for the two kinds that do. The lists of records are
  proved over any relation of covering in which a record covers itself and all that is covered by one that it covers;
  that the rule for one record is such a relation is a theorem of the reference repository.
- `written/`: the label of an edge of a dictionary up to 1023 bits, the three kinds of amounts in
  a state (of other currencies those of up to fifteen bytes), the data of a cell filled up to whole
  bytes, and the text that a cell is hashed as if it holds no pruned one. The order of the fields of a state is not in it.

From a clean commit `formal/check-state-controls.sh` with an empty directory plants fifty-nine errors one at a time; each must fail
the named proof on the named assertion.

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
keeps it, its state is above the limits after its actions) and one for success, each with and without the
bounce flag. The end of `action_phase`, from where no action is left, is the text of the node too. They hold the rent collected and owed, the credit,
the funds and the value the contract sees, the final balance, all fees and the returned message to
the printed rules, and also whether the account is frozen or deleted for its debt, for every limit
of its chain, with a contract or without one. The account and the message have any amounts of other currencies, which come to less than 2^120 together: what came
goes back whole with a bounce, or stays, and no fee is taken in them. How they are added, taken off and compared with nothing is the
text of the node (`types.rs`); under it a dictionary is a model of two entries, one for a currency, whichever it is, and one for the rest. The account
and the message are assumed to come without an entry that holds nothing: the node refuses both before the transaction
(`check_account_extra_currencies`, `extra_currencies_are_canonical`). An entry can hold nothing in the model, and the proofs show that none such is left after a failure. What the actions of a success leave of them is an input without
such entries: that the node drops them after a send is not proved here. The text that takes them off runs, but a bounce puts the old balance back over
its result, so that nothing here checks it, and `is_zero` never meets an entry of nothing. That these conserve money is a theorem of the reference repository.

The account may also not be there. It then holds nothing and accrues no rent, but can owe what one that was deleted before in
the block left behind, and is deleted again if that is above the limit. Otherwise a message from inside makes it, without a state, with what is left of
the value and the debt and as paid now, or at no time if it is special; a message from outside does not. In the node such a message from outside makes no
transaction at all, since nothing runs without a balance; the proofs allow more than that. That a new account takes the debt over is a model here, as is what it says of its debt and its payments; `kept.rs` has the text of the node for both.

Ten more proofs take an external message and a special account. The account pays for an external message before its rent; one
that it cannot pay for, that it does not accept or that finds nothing to run makes no transaction. There is no
credit and nothing goes back. A special account pays neither for the message nor new rent, is neither frozen nor
deleted for its debt, and a debt that it cannot pay stays as it was. The limits on a state are not applied to it, so a state above them is a success there. Assumed: an external message has no value, and the gas of a special account is any amount, although the node charges it none. Not covered: the count of the message and its limits, that the compute
phase refuses a message that is not accepted, and the value that is burned at one address.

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

`returned.rs` proves what is in the message that goes back, against `rules/returned.rs`. All of `bounce_phase` is the
text of the node, and so are `add_messages`, the parts of `Message` that set its time and write it, and the writing
of the header and of the new body. There is one proof for each form of the body (none, the mark and the start of
what came, its root, or all of it, and the second flag alone, which changes nothing) and for a contract that did
not run, that failed, and whose actions failed. They hold every field of the header and the body in order, which
cells are counted for the price, whether the body stays in the root of the message, and that a message that is not
sent leaves the balance and the fees alone. What is left of the value may be less than what came, as after a fine. They are for every body, amounts below 2^119, prices below 2^63 and
versions 12 to 17. A builder is a model that keeps what is written to it and must not be given more than a
cell holds; the addresses have 267 bits, the cells below the body are not looked into, the sizes that are
counted are not derived, and extra currencies are one bit and one cell, so that their amounts come back
is not covered. Which address the sender is rewritten to, which chain sets the price, the number of the reason
why a contract did not run, and whether 256 bits of the body come back are inputs. The flags are the four that an
inbound message may have, and `add_messages` has the one message to add. Whether a cell is an ordinary one is not looked at.

`kept.rs` proves what is left of the account, against `rules/kept.rs`. The end of `execute_with_params` of an ordinary
transaction, from where the phases are over, is the text of the node, and so are `settle_end_status`, `normalize_account_state_options`, the
methods of `Account` that this uses, and the code that writes an account. There is one proof for each thing the phases can
leave: a deleted account, one without a state, one that froze just now or before, and an active one. They
hold the status that is told, every field that is written and its order, the state that a frozen hash is made of, and the
debt, which stays with an account that was deleted for the rest of the block, for amounts below 2^120 and versions 12 to 17. The size of the account and the
hash of its dictionary are any, and only an active account is taken to have such a hash. Cells are models as above, an address is 267 bits, and extra currencies are one bit
and one cell. A debt is never zero, which the proofs of the storage phase show of what that phase leaves. Assumed: the address is
not rewritten. The time at which it pays is an input, given to the account by the node's own method and to the end of the transaction; that the node gives both the same is not covered.
`add_messages` is a model here. Not covered: that the phases leave one of the five, the end of a tick or tock transaction, which is a text of its own,
and `finalize_storage_stat` and the count that a new account takes over from a deleted one.
At version 12 an account frozen to its address is left without a state for the next transaction of the block, where the reference node leaves it frozen; what is written is the same.

    (cd formal/receive && cargo kani -j 4)
    bash formal/check-receive-controls.sh "$(mktemp -d)"

The second command plants ninety-three errors, one at a time, in a copy of the source. Each has to fail its proof.

What is a model and not the source: the amount type, the account, the transaction and the phase
records in `receive/src/receive.rs`; the compute phase, which charges any fee the balance covers; and
the action phase up to where it books its fine. The amount type has to refuse what the one in
`block/src/types.rs` refuses. Assumed of a success: its actions took from the balance what they sent and paid, and only a send of
all that there is asks for a deletion. Whether a state is above its limits is an input. Not covered: what each action does, the index of an action that is told with a failure, how the limits are read from the configuration, which options `normalize_account_state_options` leaves out before a freeze (only that it runs first), what the compute phase does with the flag of a changed account (only that a flag of that name is given to it), which code and data are set (only that the new ones are, or are not when the state is too large), the list of changed cells that is kept for the update of the account, protocol versions other than 17,
that the value is put back to what it was before the actions when one of them fails, and the sizes of the cells that a returned message is paid for.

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
references. They reach the second and third layouts under all four modes
and force the trial encoder to refuse every layout before fallback. The
latter is an injected condition, without claiming that every layout can
fail for a well-formed message.

### Symbolic publication at the Rust caller

Run `cd formal/action && cargo kani -j 2 -Z stubbing --output-format=terse`
with Kani 0.68.0. The isolated crate imports the production `plain_send`,
`plain_fields`, `send_adapter` and `settlement` modules by path. Unwind 7
covers the initial layout and both retries, with unwinding assertions on. The order of
the layouts is stated as in the reference node: a state of two references or more moves
first, then the body, and nothing else.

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
  CI requires witnesses for third-attempt success, exhaustion, skip,
  total-size refusal and an excluded send with a negative counter.
  Two witnesses require a handled balance and a successful debit at
  or above 2^120 respectively. The message still uses 120-bit amounts.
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
root. A refusal or fallback ends the loop. Two additional witnesses require a retry
with the state moved refusing before packing and a successful third attempt with both parts.

The proof starts at `plain_send::apply` after validation. It models native
accessors, numeric fee totals (absent and zero coincide), 120-bit serialized Coins,
121-bit transient balances and debits,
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
results are used. The admitted send now goes through the extracted
decoder on a complete field model with zero-length fee and flags.
The structural parser remains outside this proof.

### Isolated send through action-phase completion

In formal/action, `cargo kani -Z stubbing --harness action_tail` checks
the v17 single internal send with modes 0–3 and no extra currencies.
The build script extracts the production loop from preprocessing
through the SendMsg arm, including the call to outmsg_action_handler.
It resumes at the balance delta and retains the rest of action completion
and finish_action_phase_with_fine. Missing or ambiguous delimiters fail
the build. The model supplies a well-formed singleton list, a complete
zero-length encoding of both amounts and initial fields for a fresh
phase. The extracted decoder runs before the send contract. The model
omits unrelated action arms.

The handler contract uses the extracted production signature. It checks
one call with the decoded mode and message, both balances, fee, owner,
special flag, action index and initial counters. For a validated and
admitted send it runs the actual finish and answer on a symbolic send
or refusal (37, 40 or 47), then writes the projected effects through
the caller's references. Distinct message tokens detect stale publication.
Net, remaining forwarding fee and size are immaterial to these fields
and fixed to zero here. The debit and any refusal fine must fit the
balance. A reserved fine can exceed it and must be capped on rollback.
The balance and debit are below 2^121. Charges and fines are below 2^120.
The incoming remainder and the state-limit decision vary independently.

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
cover storage roots, logs, allocation failure, general action decoding, entry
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

### Send field readers

Run `cargo kani -Z stubbing --harness wire::send_fields` in
`formal/action`. The build extracts the production bit, byte, integer
and u32 readers from block/src/cell/slice.rs, including their bounds
checks, buffer copying, bit masking and cursor updates. It also
extracts bits_to_bytes and ACTION_SEND_MSG.

Storage is a symbolic byte string of length 0 through 128. A valid
window can start at any bit and end at or before both the backing
length in bits and bit 1023 (exclusive end). Check a 32-bit action tag
followed by an 8-bit mode, a single envelope bit, a payload byte or
an unsigned field of any width representable by u8. For every returned
bit, compare with the original input bit in big-endian order. Also
check that higher bits are clear and that a zero-width read returns
zero. Reject fields wider than 64 bits or longer than the remaining
window. Check cursor movement on success and preservation on error.
A short mode leaves a successfully read tag consumed. The proof reads
a mode after every complete tag, covering the send-tag case without
assuming that all other tags enter this path in the decoder.

Eleven witnesses cover partial and exact headers, the final cell bit,
aligned and unaligned fields, empty input, short buffers and the
64-bit width boundary. The unwind bound is ten. The proof assumes the
storage view and valid window, collapses error payloads to failure and
does not parse references, addresses or the cell container. It checks
the underlying read operations separately from the decoder model below.

### Child references and send field boundaries

Run `cargo kani -Z stubbing --harness windows::send_windows` in
`formal/action`. The build extracts the production SliceData methods for
loading a cell, moving the bit cursor, draining a child, splitting off
the prefix and copying a window into a builder. The proof checks
the type, bit interval, child count and ordered child identities of
both builders. References before the cut go to the prefix. Every other
reference stays with the suffix, including duplicates. An unavailable
child prevents building precisely the window that contains it.

The initial cell holds 0 to 1023 bits and 0 to 4 references. A symbolic
cursor stands for the end of address and currency parsing. Two lengths
of 0 to 15 bytes determine the span of the flags and fee, including
both length nibbles. A single move models skipping that span. On a short
window this move fails without advancing. The decoder itself reads the
fields incrementally and can consume part of a truncated field before
reporting an error. On a separate clone, draining skips no child on
underflow and consumes exactly one slot on success or a storage error.

Twelve witnesses exercise empty and full cells, both ends of the
reference list, repeated children, unavailable storage on either side,
unaligned fields, both extreme lengths and a one-bit shortage. The
unwind bound is six. The cell accessor supplies symbolic identity bytes
and a fixed failure mask. A four-slot recorder stands in for SmallVec.
The remaining_data model records the requested bit range. Byte copying,
child contents, allocation, the cursor supplied by the parser and final
serialization remain outside this proof.

### Bit windows copied into the message builder

Run `cargo kani -Z stubbing --harness copy::send_copy` in
`formal/action`. The send decoder passes two cell-backed windows to
`as_builder` when it rewrites flags and fees. For either window the
harness checks the production `SliceData::remaining_data`, builder
constructor, `with_raw` and bit-capacity accessor. The input has
0 to 1023 bits and arbitrary contents, including the low bits outside
the window. Its backing array has the minimum occupied byte length.
Any ordered pair of bit cursors within the input is eligible.

For aligned starts, the entire result goes through the raw constructor.
For unaligned starts it handles the first partial byte. The append
contract records the number of extra bits and the value at an arbitrary
output position. It checks that the source provides enough bits and
the destination has room. It also checks that the initial builder
holds a single byte with one to seven used bits and zero padding,
and that the input spans at most 128 bytes. At most one append may occur. The observer
uses the bytes from the real constructor before the cut and the recorded
bit beyond it. Every in-range position must equal the corresponding
input bit in network order. Padding in the initial builder must be
zero even when the append length is zero. The contract supplies zero
padding after an append.

Thirteen cover properties include empty and maximal windows, a final
single bit, an aligned offset, both sides of the first byte boundary,
a zero-length append and padding. The unwind bound is four. A bounded
byte array implements the small-vector operations. Thread-local storage
holds the probe and the recorded append in a single invocation. The
append loop itself, allocation, non-cell-backed slices, the caller's
choice of cursors, the independent reference contract and final cell
serialization are outside this proof.

### Appending at any cell bit offset

Run `cargo kani -Z stubbing --harness append::send_append` in
`formal/action`. The proof extracts the production
`BuilderData::append_raw`, the `AppendBits` trait with its default
methods and the builder implementation. It starts with 0 to 1,023
arbitrary bits and clear padding. The source contains 0 to 128
arbitrary bytes. The requested bit count ranges over all u16 values.

A call must succeed exactly when the source is long enough and the
result fits in 1,023 bits. On success the occupied bytes must hold
the original prefix followed by the requested bits in network order
and zero padding. On rejection the entire visible prefix and its
padding must be unchanged. Both paths check bit and byte lengths and
an arbitrary bit position. Unwind 130 covers up to 127 full loop
iterations. Eighteen witnesses include the empty call, exact capacity,
a source shorter than requested, overflow, byte boundaries and a
four-bit field at the end of the cell.

A fixed array models small-vector storage. The visible bytes end at
offset 128 before extension. The initially hidden tail contains the
source. On the first extension the proof checks the source pointer
and destination offset before exposing the requested bytes. A second
extension must write exactly one byte. Each extension checks capacity.
The model excludes allocation, error payloads, counts above 65,535,
other trait implementations and repeated calls on the same backing
array.

The same assertions run in `append::short_append` for 16 to 23 bits
with an unwind bound of four. The negative tests use this second
harness to exercise two loop iterations, masking, a spill and rejection.
CI also requires the full append proof.

### Writing the replacement send fields

Run `cargo kani -Z stubbing --harness rebuild::send_rebuild` in
`formal/action`. The build extracts the part of `decode_action` from
the prefix builder through the suffix append. It includes the production
fixed-width coin conversion and writer, length encoding, builder capacity
checks and reference loop. It stops before cell finalization.

Both windows independently contain 0 to 1,023 bits and 0 to 4 ordered
reference tokens. The proof rejects flag values at or above 2^120.
For every smaller value it counts powers of 256 to derive the minimal
payload length. Success requires room for the prefix, a four-bit length,
the flags in network order, four zero fee bits, the entire suffix and all
references. Compare the exact length, an arbitrary result bit and every
child in order. The check allows equal tokens across the boundary.

The slice conversion contract supplies the two builders. The raw append
contract checks source and destination capacity and tracks one output bit
across writes. It prevents reading a stale backing array after writing.
The reference recorder holds four entries. The proof assumes these
contracts and excludes allocation, actual child contents, the choice of
the input windows, error payloads, final cell construction and parsing.
The separate append proof checks one raw append at any valid builder
length under the source and padding assumptions above. The caller still
uses the contract for successive writes.

The unwind bound is 16. Fourteen witnesses cover out-of-range flags,
lack of space at each write, too many references, prefix and suffix bits,
zero and maximal encodings, the unsupported sentinel, an unaligned fee
and duplicate references.

### Ordinary send cell construction

Run `cargo kani -Z stubbing --harness image::send_image` from
`formal/action`. The proof starts at an ordinary builder containing
0 to 1,023 bits, with exactly the occupied number of bytes and arbitrary
unused bits. Up to four children have independent symbolic identity bytes
and three-bit masks. The proof does not assume that the children are
distinct.

The extracted `into_cell` and `finalize` methods invoke the real
completion-tag and raw cell encoding routines. A recorder replaces
`with_data_and_refs` at the allocation boundary and calls the extracted
`Cell::check_data` on the exact output. It checks the request for bounded
input, the default depth limit, no arena and agreement between the
reference count and the supplied slice. It checks the reader's
descriptors, payload span and bit length. The harness separately
requires the union of child masks, the original child order, the
ordinary descriptor without embedded hashes, the exact number of
payload bytes and the original length. A symbolic bit position must
hold the original bit, the completion bit or zero. An aligned payload
omits the temporary tag byte in its wire representation.

Unwind six covers the four references and the tag reader. For a
well-formed output the latter needs only the final byte. Fifteen
witnesses cover empty and full cells, partial and aligned bytes,
dirty padding, repeated children and combined masks. The two witnesses
in `image::short_image` use lengths of 8 and 15 bits for fault injection.
The proof assumes fixed-capacity byte storage and the child accessors.
It stops before allocation, depth computation, child content checks,
hash calculation and construction of the final message. It does not
cover exotic builders or arbitrary malformed input.

### Storage accounting for a shared message graph

Run `cargo kani -Z stubbing --harness storage::send_storage` and
`cargo test --offline --test storage` in `formal/action`. The extracted
`ActionMessageStorage` visits an optional initializer followed by a body.
The initializer references a leaf. The body references both the initializer
and that leaf, in either order. Each root may be counted or skipped.
The graph has three distinct opaque identities. Repeated references to
an identity always return the same cell.

A separate specification evaluates the three levels directly. After
each append, including a loader failure, it checks the status, limit,
counts, maximum completed Merkle depth and all three memoized depths.
On a first visit past the limit the counter and a zero depth have already
been recorded. The cell's bits are excluded. That traversal stops with
a successful append, so a later append can encounter the limit again.
A loader error stops the pair. The depth maximum changes only on a
completed traversal.

Kani ranges over every 64-bit cell limit, 0–1,023 bits per cell,
independent Merkle and load-failure flags, both child orders and both
root flags. It uses a three-key depth table and checked four-slot stacks.
The unwind bound of nine allows all enter and exit frames, including
a repeated leaf. Sixteen witnesses exercise errors, shared visits, both
limit crossings, skipped roots, full cells and depth three. The native
test repeats 43,008 concrete cases with standard collections. The
adapters assume stable identity and infallible access to declared edges.
The proof excludes other graph shapes, actual hashing, allocation,
cell parsing, validity of Merkle contents and the caller's choice of fees.

### Message layout and write order

Run `cargo kani -Z stubbing --harness layout::send_layout` from
`formal/action`. The proof extracts `Message::serialize_with_params`
from the production message module. It observes each tag bit, inline
append and child reference in order, the root size and the returned
body and initializer flags. Each part has a symbolic length from 0
through 1,023 bits and zero through four references. The initializer
and body can each be absent.

Two explicit flags override layout selection, including requests that
fail for lack of space. A lone flag leaves selection automatic. The
specification selects a fitting layout using the fewest references to
parts, keeping the body inline on a tie. Absent parts consume only
their selector bits. The proof checks that construction fails if the
selected size exceeds either bound, header or initializer writing fails,
or conversion of a required reference fails. It checks the exact ordered
operation trace on every success.

Nineteen witnesses include all four layouts for both selection modes,
single overrides, absent fields, exact and exceeded bounds, write and
conversion failures and a successful inline layout when conversion would
fail. Unwind five covers the independent selection loop. The builder
records part identities and enforces capacity. It assumes correct field
contents, header and initializer encoders, slice sizes, and the contracts
of inline writes and reference conversion. This check does not compose
the entire send path or prove general message parsing.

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
`with_refusals_that_decode` is the identity here: the model has no kind of source and no width
of an amount, so an external source and an amount with leading zeros are assumed away.
Transactions fixed against the reference node cover both.
The caller uses the same extracted decoder over a subset of these
inputs. The independent send_decode harness assumes that final message
construction succeeds when the fields are complete.

### Decode failure in the action loop

Run `cargo kani -Z stubbing --harness outer::decode_completion` in
formal/action. The singleton v17 action passes the structural check.
The adapter passes its tag, mode and envelope kind to the extracted
decoder. Internal sends have a zero-length flags field and zero-valued
bytes in a forwarding fee field of length 0–15. A symbolic result for
final message construction admits both success and error. This outcome
is independent of structural admission. Witnesses describe field-level
paths and do not assert that a particular serialized cell realizes them.

Before either result the field reader checks whether it received the
original external cell or the completed internal reconstruction.
The caller also checks the observed construction path and number of
fee bytes actually read against its own original inputs. This catches
adapters that change the envelope kind or discard the fee length.
The production decode error arm and the caller's normalization of -1 to
34 run together. For any mode on failure, including ignore and bounce
bits together, the handler must remain uncalled. The action is valid
but unsuccessful, reports index zero, and neither skips nor creates
a message. The modeled balances, fees and account token do not change.
A failed state-limit check replaces 34 with 50 and requests bounce.
The diagnostic string is discarded. Error tagging is checked before
the diagnostic wrapper. The success control uses modes 0–3, an internal
send and a zero-debit handler contract.

Four witnesses require an internal error at length 15 in mode 18,
an external error in mode 2, an error followed by a state-limit failure,
and successful publication at length 15. Neither the single action
nor this decoder model covers multi-action rollback, native byte parsing
or the legacy send fallback.

### Two consecutive internal sends

Run `cargo kani -Z stubbing --harness outer::pair::paired_sends` from
`formal/action`. The proof uses the same extracted v17 preprocessing,
dispatch, decoding, result handling and finalizer as the single-send
harness. The model supplies two ordered slices and checks both successful
and failed publication. Both pass structural checks and have empty
flags and fee payloads. The first mode is 0. The second is 1 or 3, so
the handler can detect a reversed call. It can fail during message
construction or be admitted, refused with 37 or skipped on refusal.

The handler contract gives the first call a successful effect and
records the projected running balance, fees, fines and deferred reserve.
The next handler must observe those values. Each effect uses the
production settlement functions. The returned tokens are distinct.
The independent final assertions require the right message order and
length, created and skipped counts, result index, code, balance, fees,
inbound remainder, account marker and bounce flag. A later failure
discards both outputs while retaining the attempted creation count.
The combined rollback charge includes earlier deferred fines and is
capped at the original balance. A failed limit check after either
success or refusal returns 50.

Amounts are unsigned 120-bit inputs. The sum of the first
debit and second debit or fine may not exceed the initial balance.
The first fee plus the second fee or immediate fine, and the total
of immediate and deferred fines before capping, must each fit in Coins
(less than 2^120). This excludes overflow of the projected accumulators.
These are projected effects, so fee and reserve values need not describe
a realizable message. The proof does not derive their prices or verify
the fallback implementation. Address parsing, construction outcomes,
cell operations and state-limit checks retain the single-send model
boundaries. The input starts at the ordered action array and excludes
list traversal, concurrency, persistent storage and longer lists.

The loop unwind bound is five. Ten cover properties include two
publications, an ignored error with insufficient inbound remainder,
a rollback strictly exceeding a positive balance before capping,
a second decode failure, a state-limit failure with
two reserves, other combinations of failures and zero or exact balances.

### Library dictionaries in StateInit

Run `cargo kani -Z stubbing --harness libraries::send_libraries` and
`cargo test --offline --test libraries` in `formal/action`. The build extracts
the production library validator, `LabelReader::skip_label` and
`SliceData::get_next_size`. The proof starts at the dictionary root.
The separate entry proof consumes an arbitrary validator result and
checks how it combines with mode, version and later errors.

Compare the traversal with a direct check of HmLabel lengths, the
remaining key width, the leaf or fork shape and the first failure.
Except for absent state or an empty dictionary, the model has one
root with up to two terminal children. A child cannot itself have
two references. Key width starts at 256. Encoded long and same lengths
use all sizes representable at each width. Short labels range from
zero to two bits under Kani. Cell lengths range from zero to 1,023
bits. The model supplies tag and length bits, cell type, reference
access, remaining data sizes and a potential load failure per node.
The public bit and the referenced library payload are opaque.
A two-slot checked stack and unwind five cover the visits and unary
length loops. CI requires 17 witnesses. This proves the three-way
result (valid, invalid or read error) within these bounds. It leaves
real cell loading, bit extraction, payload validity and larger graphs
outside the symbolic check.

The native test uses the standard vector. It checks 26,985 combinations
of root length, encoding, payload boundary and reference count. It also
tests short labels through 256 bits, an overlong label, field-width
changes and failure order. Balanced trees with 511 through 514 leaves
exercise the 1,024-cell budget and the one-cell deduction for a referenced
initializer. An unreadable record at visit 1,023, 1,024 or 1,025
distinguishes a reached loader from rejection before that load.
Fourteen edits of the validator, skip rule and length reader must break
the named native tests. Restoring the three source files must make
both tests pass.

### Extra currency value checks

Run `cargo kani -Z stubbing --harness extras::extra_values` and
`cargo test --offline --test extras` in `formal/action`. The extracted
`ExtraCurrencyCollection::values_are_valid` checks the result of a
32-bit dictionary walk. Missing roots are valid and failed walks are
invalid. A walk with n leaves needs 2n − 1 cell visits and fails when the budget is
smaller. The model of the walk takes that count over; a unit test of `block` checks it
on the walk itself, for a dictionary whose entries share cells.
Each value consumes exactly five length bits and the stated number of
whole bytes, with no remaining references. Strict encoding also requires
a nonempty amount and a nonzero first byte.

The symbolic proof uses the missing and malformed cases and one or
two arbitrary leaves. It compares both encodings against an independent
length and mask predicate over 0–1,023 bits, 0–4 references and any
visit budget. The walk and slice accessors are modeled. The first
thirteen bits suffice because the checker only skips the remaining
amount bits. The entry proof below also invokes this validator for these bounded walks.

The native test checks each length and leading byte at exact size and
one bit to either side, with and without a remaining reference. It also
checks 511–514 leaves at the visit boundary and the 1,024-visit send
limit, with invalid amounts at the first, middle and last positions.
These larger examples do not establish an unbounded traversal proof.

### Destination workchain and address normalization

Run `cargo kani -Z stubbing --harness destination::send_destination`
in `formal/action`. The production length check and destination rewrite
are compiled together with their actual error enum and masterchain id.
For standard addresses and variable addresses with a nine-bit length,
the proof compares the lookup key, first error and returned address
against a decision table. It checks the signed workchain boundary by
fallible conversion. A variable address becomes standard only for a
256-bit payload and a workchain that fits in a signed byte.

The masterchain bypasses the workchain directory and requires 256 bits.
Other destinations require a successful lookup and an accepting chain.
A basic chain admits 256 bits. For extended chains either endpoint of
an ordered interval is valid even with zero step. An interior length
must be aligned to a nonzero step relative to the lower bound. These
checks precede anycast rejection. The model allows arbitrary 16-bit
bounds and steps, including combinations a configuration parser may
never produce.

The payload is an opaque equality token. Accessors, configuration
loading, the empty default directory and the standard constructor follow
their stated contracts. The variant constructor is unreachable. This
proof does not cover payload decoding, routing or the full action loop.
The entry harness below invokes the same production rewrite.
Twenty witnesses cover lookup outcomes, rejection precedence,
both ends of the signed range and length boundaries.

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

The entry proof calls the production destination rewrite exactly once
after successful validation of the source. An earlier refusal must bypass
it. The caller translates all four destination errors to code 36 or a
skip before counting extra currencies. Every successful handoff must
carry the address selected by the independent destination specification,
including conversion from variable to standard form before fallback.

Address payloads are equality classes. The proof assumes native accessors,
library validation results and the workchain directory contract above.
For an absent root, a failed dictionary walk or one or two leaves, the
handler calls the extracted amount validator in strict mode with the
1,024-visit budget. The independent predicate determines the expected
first error. Invalid amounts must remain hard failures even under mode
bit 2. For a successful walk the environment supplies its length to the
counter. Normalization preserves each strictly positive amount. Neither
counting nor normalization is proved here. A separate symbolic choice
retains the unrestricted validation, counting and normalization outcomes,
including their individual failure paths and arbitrary counts.

Ten additional witnesses cover successful empty, one- and two-leaf
handoffs, two leaves at or above the configured count limit, a malformed
second amount, a nonminimal first amount, library and flag precedence,
and fallback after address repacking.
Fifteen address witnesses cover refusal order, both outcomes for each
error class, retention and repacking. Six more cover a hard rejection
despite mode bit 2, a skipped error, a hard dictionary error, mode bit 16
at fallback, disappearance of extras at fallback and a successful reply.
This proof starts inside the handler. It excludes action decoding, external
messages and the implementation of the fallback path.

From a clean checkout run `bash formal/check-entry-controls.sh`. The workflow
requires ten extra currency edits, thirteen destination edits, fourteen native library edits, eleven layout edits, seven native storage edits, eight cell construction edits, nine rebuild edits, eleven append edits, five copy edits, one raw-builder edit, seven window edits, six field reader edits, six decoder edits, seventeen validation
edits, six preprocessing
edits, six decode failure edits, three edits to the order of layouts, two decoder adapter edits, six caller edits,
five paired-send edits, five traversal edits and three edits to
the handler contract to fail at specific assertions. The extra currency edits change root handling, the budget handed to the walk, leaf aggregation, strict encoding or exact consumption. Destination edits change the allowed lengths,
step alignment, workchain admission, anycast rejection, signed range,
error category and payload preservation. Validation edits change encoding mode, visit allowance and hard refusal, skip or
duplicate the rewrite, drop its result or change the admission and
normalization that the caller observes. Layout edits change capacity equality, slot reservation,
flag order, tags, field publication and selector length. Storage edits alter root counting, the limit boundary, bit charging,
maximum and cached depths, child order or load failure propagation.
The original native test must pass after restoring the source. Cell edits change the level-mask union,
completion bit on aligned or partial data, descriptor, decoded metadata,
reference slice or depth limit. Rebuild edits change the flags, fee,
suffix source, length nibble, byte order, suffix width, reference index
or either exact capacity comparison. Append edits drop the initial prefix,
change the carry shift or the emitted byte, force a padding bit,
zero the spill byte, omit the partial bit count, reject exact fits,
alter the length on rejection, corrupt aligned padding or move the write
offset. Copy edits change the offset, shift direction,
tail source, tail length and short-window byte. The builder edit
retains a nonzero padding bit. Window edits
extend each prefix, reset the drain cursor, read the wrong child on
drain or copy, reverse the copied children or lose the cell type.
Reader edits change
tag endianness, byte advancement, bit value, cross-byte assembly, exact
length acceptance and integer value. Traversal edits
retry after a refusal, exchange the two root flags one at a time, replace cells with bits or
zero the observed depth. Decoder edits change
the version boundary, leading-byte test, shift width, forwarding fee or
mode on the success and error paths. Preprocessing edits change the inbound prefix, trailing data,
visit budget, version gate, bounce decision and required mode bits. Decode failure edits swap envelope paths, skip the error,
misclassify it as insufficient funds,
force or drop the bounce that was asked for, or clear the account balance. Layout order
edits move the state too early, try the wrong layout or keep a large state inside. Adapter edits force an
internal envelope or a zero fee length. Caller edits drop mode bit 2,
exchange the balances, invert the
special flag, publish the old message, count a skip twice or lose the
deferred fine. Paired-send edits truncate the list, reverse the outputs,
reset the running balance, lose the second index or drop the rollback
reserve on a state-limit failure. Contract edits lose the rollback reserve, drop the
collected fee or retain the old message token. The restored proofs must
recover twenty-two extra currency, twenty destination, nineteen layout, two short cell construction, fourteen rebuild, three short-append, thirteen copy, twelve window, eleven reader, eight decoder, thirty-one validation, seven preprocessing,
four decode
completion, five caller, ten paired-send and nine publication witnesses.
