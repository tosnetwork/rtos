// Printed by formal/lean of the reference repository from Transfer/Receive.lean; do not edit.

/// The rent for a time, and what was owed before.
pub fn due(bit: u128, cell: u128, cells: u128, bits: u128, seconds: u128, owed: u128) -> u128 {
    ((((((bit * bits) + (cell * cells)) * seconds) + 65535) / 65536) + owed)
}

/// The fee for gas.
pub fn gas_fee(flat_limit: u128, flat_price: u128, price: u128, used: u128) -> u128 {
    (if flat_limit < used { (flat_price + (((price * (used - flat_limit)) + 65535) / 65536)) } else { flat_price })
}

/// The lesser of two amounts.
pub fn lesser(a: u128, b: u128) -> u128 {
    (if b < a { b } else { a })
}

/// 1: the rest of the value pays for a bounce, 0: it does not.
pub fn returns(remaining: u128, spent: u128, fee: u128) -> u128 {
    (if remaining < (spent + fee) { 0 } else { 1 })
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
