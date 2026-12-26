// Printed by formal/lean of the reference repository from Transfer/Encoding.lean; do not edit.

/// How a label is written, 0: its length in ones, 1: its length as a number, 2: one bit and the length.
pub fn label(same: u128, len: u128, width: u128) -> u128 {
    (if same == 0 { (if width < len { 1 } else { 0 }) } else { (if 1 < len { (if (width + 1) < (2 * len) { 2 } else { (if width < len { 1 } else { 0 }) }) } else { (if width < len { 1 } else { 0 }) }) })
}

/// How many bytes hold a number of so many bits.
pub fn bytes(bits: u128) -> u128 {
    ((bits + 7) / 8)
}

/// The first byte that a cell is hashed with.
pub fn first(cells: u128, special: u128) -> u128 {
    (cells + (8 * special))
}

/// The second byte that a cell is hashed with.
pub fn second(bits: u128) -> u128 {
    ((2 * (bits / 8)) + (if (8 * (bits / 8)) == bits { 0 } else { 1 }))
}
