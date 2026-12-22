# Formal verification

The protocol is proved in the reference node's repository (`formal/lean` there): with less than one
third of the weight Byzantine, two finalized candidates of one session are always on one chain, for
any committee and any schedule. Handing over to the next committee is not in that proof. This
directory ties this node to it.

- `kani/` checks the production source files of three rules, included by path and not copied:
  `block/src/quorum.rs`, `rtos/simplex/src/decision_rule.rs` and `rtos/simplex/src/parent_rule.rs`.
- `vectors/` are the tables the proved definitions print, copied unchanged from the reference
  repository. The unit tests of the signing journal and of the quorum replay every line, and the
  reference node's tests replay the same files, so both nodes answer to one rule.
- `vectors/fees.txt` is what the proved transfer rules charge for messages, gas and rent at 982
  combinations of prices, sizes and amounts. `block/src/tests/test_fee_table.rs` holds the functions
  this node charges by to every row.
- `transfer/` holds 43 transfers and their results, copied unchanged from the reference
  repository. The results are what proved, money-conserving rules compute, and the hashes are those
  of the reference node. `executor/examples/txn_execute.rs` runs every case on this node, each step
  on its own earlier output, and must arrive at the same transactions and accounts. The field by
  field comparison of the rules and both nodes is `formal/transfer/replay.py` there.

`SOURCE` names the commit of the reference repository that `vectors/` and `transfer/` are copied from;
CI compares them.

## Run

    cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
    (cd formal/kani && cargo kani)
    cargo test --release -p rtos_executor --example txn_execute transfers

## What is checked

| Rule | Checked for |
| --- | --- |
| The threshold is the least two thirds; `has_quorum` is the same test; two quorums overlap in more than any Byzantine third | every 64-bit weight |
| Validator weights sum exactly or are refused | every four weights |
| Two votes of a slot are refused exactly when they conflict, in either order; a slot takes one proposal | every kind and every 32-byte hash |
| A parent is taken for ready only when it is, and whenever it is; a rejection is final | every set of certificates over five slots |

The parent proof assumes what the protocol proof establishes: a slot certifies one candidate, and
a finalized slot is not skipped. `two_parents_can_be_ready` shows that a slot can have two ready
parents, so a node must not insist on the highest one.

## What is not checked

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
