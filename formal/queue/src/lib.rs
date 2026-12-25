// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Which messages of its neighbours a shard has processed: the shards, the records that say so, and how a block may
//! change them. A hash is a number here, since only its order matters.
#![allow(dead_code)]
mod lists;
mod message;
mod parts;
mod records;
#[allow(unused_parens)]
#[path = "../../rules/queue.rs"]
mod rules;
mod walk;

/// Why something is refused is not told.
#[derive(Debug)]
pub(crate) struct Error;
pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

/// What is written to the log is not looked at.
pub(crate) mod log {
    macro_rules! quiet {
        ($($any:tt)*) => {};
    }
    pub(crate) use quiet as debug;
    pub(crate) use quiet as trace;
}

macro_rules! reject_query {
    ($($any:tt)*) => {
        return Err(crate::Error)
    };
}
pub(crate) use reject_query;

pub(crate) const SHARD_FULL: u64 = 1 << 63;
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct AccountIdPrefixFull {
    pub(crate) workchain_id: i32,
    pub(crate) prefix: u64,
}
#[derive(Clone, Copy)]
pub(crate) struct ShardIdent {
    pub(crate) workchain_id: i32,
    pub(crate) prefix: u64,
}
include!(concat!(env!("OUT_DIR"), "/shard.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A number of a shard has its last one at bit `free - 1`; `free` is told for each length on its own, so that the
    /// divisions of the rule are by numbers.
    fn shard(free: u32) -> u64 {
        kani::assume((1..=64).contains(&free));
        let number: u64 = kani::any();
        kani::assume(number.trailing_zeros() == free - 1);
        number
    }

    #[kani::proof]
    #[kani::unwind(66)]
    fn shards() {
        let (free, part_free): (u32, u32) = (kani::any(), kani::any());
        let (whole, part, address) = (shard(free), shard(part_free), kani::any::<u64>());
        let has = ShardIdent::contains(whole, address);
        let above = ShardIdent::is_ancestor(whole, part);
        let (chain, other): (i32, i32) = (kani::any(), kani::any());
        let full = ShardIdent { workchain_id: chain, prefix: whole }
            .contains_full_prefix(&AccountIdPrefixFull { workchain_id: other, prefix: address });
        assert_eq!(full, chain == other && has, "one test of an address and another");
        for size in 1..=64 {
            if size == free {
                let size = 1u128 << size;
                // Only whether it is larger counts of the size of the part.
                let part_size = if part_free > free { size * 2 } else { size };
                let has_by_rule = rules::has(size, whole.into(), address.into()) == 1;
                let above_by_rule = rules::above(size, whole.into(), part_size, part.into()) == 1;
                assert_eq!(has, has_by_rule, "which addresses a shard has");
                assert_eq!(above, above_by_rule, "which shard was split into which");
            }
        }
        kani::cover!(above && part_free < free && !has, "a part and an address elsewhere");
    }
}
