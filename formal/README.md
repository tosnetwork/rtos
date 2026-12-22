# Formal verification

The protocol is proved in the reference node's repository (`formal/lean` there): with less than one
third of the weight Byzantine, two finalized candidates are always on one chain, for any committee
and any schedule. This directory ties this node to that proof.

- `kani/` checks the production source files of three rules, included by path and not copied:
  `block/src/quorum.rs`, `rtos/simplex/src/decision_rule.rs` and `rtos/simplex/src/parent_rule.rs`.
- `vectors/` are the tables the proved definitions print, copied unchanged from the reference
  repository. The unit tests of the signing journal and of the quorum replay every line, and the
  reference node's tests replay the same files, so both nodes answer to one rule.

## Run

    cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup
    cd formal/kani && cargo kani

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
- The signing journal's writes and recovery. The protocol proof has a crash model of the order
  "durable intent, sign, durable signature, release"; this code was compared with it by reading.
- Signatures, the virtual machine, transactions, storage and networking.
