// Printed by formal/lean of the reference repository from Transfer/Block.lean; do not edit.

/// What a message that comes adds to the fees. Kinds: 0 outside, 1 here, 2 delivered, 3 passing.
pub fn import_fee(kind: u128, left: u128, charge: u128) -> u128 {
    (if kind == 0 { 0 } else { (if kind == 3 { charge } else { left }) })
}

/// What a message that comes adds to what came in.
pub fn imported(kind: u128, value: u128, left: u128) -> u128 {
    (if kind < 2 { 0 } else { (value + left) })
}

/// What a message that goes to a queue adds to what went out.
pub fn exported(value: u128, left: u128) -> u128 {
    (value + left)
}

/// One side of the flow of a block.
pub fn inside(before: u128, imported: u128, fees_imported: u128, created: u128, minted: u128, recovered: u128) -> u128 {
    (((((before + imported) + fees_imported) + created) + minted) + recovered)
}

/// The other side.
pub fn outside(after: u128, exported: u128, collected: u128, burned: u128) -> u128 {
    (((after + exported) + collected) + burned)
}

/// The part of fees that is burned.
pub fn burnt(num: u128, denom: u128, fees: u128) -> u128 {
    ((fees * num) / denom)
}

/// The fees that a block collects.
pub fn collected(fees_imported: u128, created: u128, transactions: u128, imports: u128, burned: u128) -> u128 {
    ((((fees_imported + created) + transactions) + imports) - burned)
}
