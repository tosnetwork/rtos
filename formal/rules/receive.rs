// Printed by formal/lean of the reference repository from Transfer/Receive.lean; do not edit.

/// The rent for a time, and what was owed before.
pub fn due(bit: u128, cell: u128, cells: u128, bits: u128, seconds: u128, owed: u128) -> u128 {
    ((((((bit * bits) + (cell * cells)) * seconds) + 65535) / 65536) + owed)
}

/// The fee for gas.
pub fn gas_fee(limit: u128, flat: u128, price: u128, used: u128) -> u128 {
    (if limit < used { (flat + (((price * (used - limit)) + 65535) / 65536)) } else { flat })
}

/// The lesser of two amounts.
pub fn lesser(a: u128, b: u128) -> u128 {
    (if b < a { b } else { a })
}

/// 1: the rest of the value pays for a bounce, 0: it does not.
pub fn returns(remaining: u128, spent: u128, fee: u128) -> u128 {
    (if remaining < (spent + fee) { 0 } else { 1 })
}

/// 1: a contract that owes this is frozen, 0: it is not.
pub fn freezes(owed: u128, limit: u128) -> u128 {
    (if limit < owed { 1 } else { 0 })
}

/// 1: an account without a contract that runs is deleted, 0: it is not.
pub fn deletes(extras: u128, owed: u128, limit: u128) -> u128 {
    (if extras == 0 { (if limit < owed { 1 } else { 0 }) } else { 0 })
}

/// The forwarding fee.
pub fn forward(lump: u128, bit: u128, cell: u128, cells: u128, bits: u128) -> u128 {
    (lump + ((((bit * bits) + (cell * cells)) + 65535) / 65536))
}

/// The part of the fee that the sending transaction collects.
pub fn first(first_frac: u128, fee: u128) -> u128 {
    ((fee * first_frac) / 65536)
}

/// What remains of the whole; no more than the whole is taken.
pub fn left(whole: u128, taken: u128) -> u128 {
    (whole - taken)
}

/// What two amounts come to.
pub fn sum(a: u128, b: u128) -> u128 {
    (a + b)
}
