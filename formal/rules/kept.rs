// Printed by formal/lean of the reference repository from Transfer/Kept.lean; do not edit.

/// What is written of an account. 0: nothing, 1: no state, 2: the hash of its state, 3: its state.
pub fn kept(ended: u128, empty: u128, own: u128) -> u128 {
    (if ended == 3 { 3 } else { (if ended == 2 { (2 - own) } else { (1 - empty) }) })
}

/// What the transaction tells of it, by the same numbers.
pub fn told(version: u128, ended: u128, written: u128) -> u128 {
    (if version < 13 { (if ended == 2 { 2 } else { written }) } else { written })
}
