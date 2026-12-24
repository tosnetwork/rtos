// Printed by formal/lean of the reference repository from Transfer/Returned.lean; do not edit.

/// 1: the sender asks for the new form, 0: it does not.
pub fn is_new(flags: u128) -> u128 {
    (flags - ((flags / 2) * 2))
}

/// 1: the new form has the whole body, 0: it has the root of it.
pub fn is_full(flags: u128) -> u128 {
    ((flags / 2) - (((flags / 2) / 2) * 2))
}

/// The bits of a body with a mark and the start of the one that came.
pub fn short_bits(had: u128) -> u128 {
    (32 + (if 256 < had { 256 } else { had }))
}

/// The bits of a body of the new form.
pub fn told_bits(ran: u128) -> u128 {
    (73 + (if ran == 0 { 0 } else { 64 }))
}

/// 1: the body stays in the root of the message, 0: it gets a cell of its own.
pub fn stays(head_bits: u128, head_refs: u128, bits: u128, refs: u128) -> u128 {
    (if 1023 < ((head_bits + 1) + bits) { 0 } else { (if 4 < (head_refs + refs) { 0 } else { 1 }) })
}
