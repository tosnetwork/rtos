// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The records of a shard when it is split and when two are merged: what is done with one record of any list. That a
//! list is made shorter afterwards without losing anything is the proof `compacted`.
use crate::{log, ShardIdent};
use std::mem;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Entry {
    shard: u64,
    seqno: u32,
    last_msg_lt: u64,
    last_msg_hash: u64,
}
impl Entry {
    fn mc_seqno(&self) -> u32 {
        self.seqno
    }
}
#[derive(Clone, Copy)]
struct Shard(u64);
impl Shard {
    fn shard_prefix_with_tag(&self) -> u64 {
        self.0
    }
}
/// Up to two records.
#[derive(Clone, Copy, Default)]
struct Vec<T>([Option<T>; 2]);
impl<T: Copy> Vec<T> {
    fn push(&mut self, item: T) {
        let free = if self.0[0].is_none() { 0 } else { 1 };
        assert!(self.0[free].is_none());
        self.0[free] = Some(item);
    }
    fn drain(self, _: std::ops::RangeFull) -> impl Iterator<Item = T> {
        self.0.into_iter().flatten()
    }
}
impl<'a, T> IntoIterator for &'a Vec<T> {
    type Item = &'a T;
    type IntoIter = std::iter::Flatten<std::slice::Iter<'a, Option<T>>>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().flatten()
    }
}
struct Half {
    entries: Vec<Entry>,
    min_seqno: u32,
}
include!(concat!(env!("OUT_DIR"), "/parts.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;

    fn entry() -> Entry {
        let e = Entry {
            shard: kani::any(),
            seqno: kani::any(),
            last_msg_lt: kani::any(),
            last_msg_hash: kani::any(),
        };
        kani::assume(e.shard != 0);
        e
    }
    /// The part of a record for a half, if it has one.
    fn cut(e: Entry, half: u64) -> Option<Entry> {
        if ShardIdent::is_ancestor(half, e.shard) {
            Some(e)
        } else {
            ShardIdent::is_ancestor(e.shard, half).then_some(Entry { shard: half, ..e })
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn after_split() {
        let (ours, sibling): (u64, u64) = (kani::any(), kani::any());
        kani::assume(ours != 0 && sibling != 0);
        let old = entry();
        let mut half = Half { entries: Vec([Some(old), None]), min_seqno: u32::MAX };
        let mut others = Vec::default();
        half.split(Shard(ours), Shard(sibling), &mut others);
        assert_eq!(half.entries.0, [cut(old, ours), None], "the part of a record for this half");
        assert_eq!(others.0, [cut(old, sibling), None], "the part of a record for the other half");
        let least = if cut(old, ours).is_some() { old.seqno } else { u32::MAX };
        assert_eq!(half.min_seqno, least, "the first block that is needed");
        kani::cover!(half.entries.0[0].is_some() && others.0[0].is_some(), "a record for both");
        kani::cover!(half.entries.0[0] == Some(old) && old.shard != ours, "a record of a smaller shard");
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn after_merge() {
        let (one, two) = (entry(), entry());
        let mut half = Half { entries: Vec([Some(one), None]), min_seqno: one.seqno };
        half.merge(&Half { entries: Vec([Some(two), None]), min_seqno: two.seqno });
        assert_eq!(half.entries.0, [Some(one), Some(two)], "the records of both halves");
        assert_eq!(half.min_seqno, one.seqno.min(two.seqno), "the first block that is needed");
        kani::cover!(two.seqno < one.seqno, "an older record in the other half");
    }
}
