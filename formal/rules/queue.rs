// Printed by formal/lean of the reference repository from Transfer/Queue.lean; do not edit.

/// 1: the address is in the shard, 0: it is not.
pub fn has(size: u128, shard: u128, address: u128) -> u128 {
    (if (address / size) == (shard / size) { 1 } else { 0 })
}

/// 1: the first shard is the second or was split into it, 0: not.
pub fn above(size: u128, shard: u128, part_size: u128, part: u128) -> u128 {
    (if size < part_size { 0 } else { (if (part / size) == (shard / size) { 1 } else { 0 }) })
}

/// 1: the first place is the second or before it, 0: it is after it.
pub fn up_to(time: u128, hash: u128, to_time: u128, to_hash: u128) -> u128 {
    (if time < to_time { 1 } else { (if time == to_time { (if to_hash < hash { 0 } else { 1 }) } else { 0 }) })
}

/// 1: a record counts the message as processed, 0: it does not.
pub fn counts(up_to: u128, has_next: u128, near: u128, has_now: u128, queued: u128, end: u128) -> u128 {
    (if up_to == 0 { 0 } else { (if has_next == 0 { 0 } else { (if queued < end { 1 } else { (if near == 0 { 0 } else { has_now }) }) }) })
}

/// 1: the first record says all that the second one says, 0: it does not.
pub fn covers(above: u128, seqno: u128, other_seqno: u128, other_up_to: u128) -> u128 {
    (if above == 0 { 0 } else { (if seqno < other_seqno { 0 } else { other_up_to }) })
}
