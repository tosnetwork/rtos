// Printed by formal/lean of the reference repository from Transfer/Rent.lean; do not edit.

/// The later of two times.
pub fn later(a: u128, b: u128) -> u128 {
    (if a < b { b } else { a })
}

/// The earlier of two times.
pub fn earlier(a: u128, b: u128) -> u128 {
    (if a < b { a } else { b })
}

/// The seconds from start to stop, if there are any.
pub fn between(start: u128, stop: u128) -> u128 {
    (if start < stop { (stop - start) } else { 0 })
}

/// What a price comes to in some seconds, in parts of 65536.
pub fn rent_for(bit: u128, cell: u128, cells: u128, bits: u128, seconds: u128) -> u128 {
    (((bit * bits) + (cell * cells)) * seconds)
}

/// The rent for all prices, rounded once.
pub fn round_up(total: u128) -> u128 {
    ((total + 65535) / 65536)
}
