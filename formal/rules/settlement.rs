// Printed by formal/lean of the reference repository from Transfer/Printed.lean; do not edit.

/// What each cell of a message that is not sent costs.
pub fn look(cell: u128) -> u128 {
    ((cell / 65536) / 4)
}

/// What may be spent on reading.
pub fn funds(pay_fees: u128, balance: u128, value: u128) -> u128 {
    (if pay_fees == 0 { (if balance < value { balance } else { value }) } else { balance })
}

/// The cells that the funds pay for, when a cell costs anything.
pub fn share(funds: u128, look: u128) -> u128 {
    (funds / look)
}

/// The cells that the funds allow to be read.
pub fn allowed(look: u128, limit: u128, funds: u128, share: u128) -> u128 {
    (if look == 0 { limit } else { (if funds < (limit * look) { share } else { limit }) })
}

/// What the cells that were read cost.
pub fn fine(look: u128, allowed: u128, cells: u128) -> u128 {
    (look * (if cells < allowed { cells } else { allowed }))
}

/// The forwarding fee.
pub fn forward(lump: u128, bit: u128, cell: u128, cells: u128, bits: u128) -> u128 {
    (lump + ((((bit * bits) + (cell * cells)) + 65535) / 65536))
}

/// The part of the fee that the sending transaction collects.
pub fn first(first_frac: u128, fee: u128) -> u128 {
    ((fee * first_frac) / 65536)
}

/// What leaves the account.
pub fn debit(pay_fees: u128, value: u128, fee: u128) -> u128 {
    (if pay_fees == 0 { value } else { (value + fee) })
}

/// 0: sent, 1: refused unread, 2: refused unpaid.
pub fn verdict(allowed: u128, cells: u128, balance: u128, debit: u128, fee: u128) -> u128 {
    (if allowed < cells { 1 } else { (if debit < fee { 2 } else { (if balance < debit { 2 } else { 0 }) }) })
}

/// What remains of the whole; no more than the whole is taken.
pub fn left(whole: u128, taken: u128) -> u128 {
    (whole - taken)
}

/// What two amounts come to.
pub fn sum(a: u128, b: u128) -> u128 {
    (a + b)
}

/// 1: one message is above what the funds or a limit allow, 0: it is not.
pub fn too_big(allowed: u128, cells: u128, bit_limit: u128, bits: u128, depth_limit: u128, depth: u128) -> u128 {
    (if allowed < cells { 1 } else { (if bit_limit < bits { 1 } else { (if depth_limit < depth { 1 } else { 0 }) }) })
}

/// 1: with this one, all messages are above a limit, 0: they are not.
pub fn too_much(cell_limit: u128, used_cells: u128, cells: u128, bit_limit: u128, used_bits: u128, bits: u128) -> u128 {
    (if cell_limit < (used_cells + cells) { 1 } else { (if bit_limit < (used_bits + bits) { 1 } else { 0 }) })
}

/// 0: sent, 1: refused and skipped, otherwise the result of the refusal.
pub fn answer(code: u128, ignore_errors: u128) -> u128 {
    (if code == 0 { 0 } else { (if ignore_errors == 0 { code } else { 1 }) })
}
