// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What one record of processed messages counts and covers, and what a shard counts by any of its records.
use crate::{log, AccountIdPrefixFull, Result, ShardIdent};

type UInt256 = u64;

/// A message in a queue.
#[derive(Clone, Copy)]
pub(crate) struct MsgEnqueueStuff {
    pub(crate) now: AccountIdPrefixFull,
    pub(crate) next: AccountIdPrefixFull,
    pub(crate) time: u64,
    pub(crate) hash: UInt256,
    pub(crate) queued: u64,
}
impl MsgEnqueueStuff {
    fn lt(&self) -> u64 {
        self.time
    }
    fn message_hash(&self) -> UInt256 {
        self.hash
    }
    fn next_prefix(&self) -> &AccountIdPrefixFull {
        &self.next
    }
    fn cur_prefix(&self) -> &AccountIdPrefixFull {
        &self.now
    }
    fn enqueued_lt(&self) -> u64 {
        self.queued
    }
}

#[derive(Clone, Copy, PartialEq)]
struct ProcessedUptoStuff {
    shard: u64,
    seqno: u32,
    last_msg_lt: u64,
    last_msg_hash: UInt256,
    /// When the last block ended that its masterchain block knows of the shard with this place, and of the others.
    place: AccountIdPrefixFull,
    end: u64,
    elsewhere: u64,
}
impl ProcessedUptoStuff {
    fn end_at(&self, place: &AccountIdPrefixFull) -> u64 {
        if *place == self.place {
            self.end
        } else {
            self.elsewhere
        }
    }
    fn compute_shard_end_lt(&self, place: &AccountIdPrefixFull) -> Result<u64> {
        Ok(self.end_at(place))
    }
}
#[derive(Clone)]
struct OutMsgQueueInfoStuff {
    owner: ShardIdent,
    entries: Vec<ProcessedUptoStuff>,
}
impl OutMsgQueueInfoStuff {
    fn shard(&self) -> &ShardIdent {
        &self.owner
    }
}
include!(concat!(env!("OUT_DIR"), "/records.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::rules;

    const MOST: usize = 3;

    fn place() -> AccountIdPrefixFull {
        AccountIdPrefixFull { workchain_id: kani::any(), prefix: kani::any() }
    }
    fn message() -> MsgEnqueueStuff {
        let (now, next) = (place(), place());
        MsgEnqueueStuff { now, next, time: kani::any(), hash: kani::any(), queued: kani::any() }
    }
    fn record() -> ProcessedUptoStuff {
        let (shard, seqno) = (kani::any(), kani::any());
        let (last_msg_lt, last_msg_hash) = (kani::any(), kani::any());
        let (place, end, elsewhere) = (place(), kani::any(), kani::any());
        ProcessedUptoStuff { shard, seqno, last_msg_lt, last_msg_hash, place, end, elsewhere }
    }
    fn records(count: usize) -> OutMsgQueueInfoStuff {
        let owner = ShardIdent { workchain_id: kani::any(), prefix: kani::any() };
        let mut entries = Vec::with_capacity(MOST);
        for _ in 0..count {
            entries.push(record());
        }
        OutMsgQueueInfoStuff { owner, entries }
    }
    fn count() -> usize {
        let count = kani::any();
        kani::assume(count <= MOST);
        count
    }

    fn up_to(time: u64, hash: u64, to: &ProcessedUptoStuff) -> u128 {
        rules::up_to(time.into(), hash.into(), to.last_msg_lt.into(), to.last_msg_hash.into())
    }
    fn covers(r: &ProcessedUptoStuff, s: &ProcessedUptoStuff) -> bool {
        let above = ShardIdent::is_ancestor(r.shard, s.shard).into();
        let up_to = up_to(s.last_msg_lt, s.last_msg_hash, r);
        rules::covers(above, r.seqno.into(), s.seqno.into(), up_to) == 1
    }
    fn counts(r: &ProcessedUptoStuff, m: &MsgEnqueueStuff) -> bool {
        let next = ShardIdent::contains(r.shard, m.next.prefix).into();
        let now = ShardIdent::contains(r.shard, m.now.prefix).into();
        let near = (m.now.workchain_id == m.next.workchain_id).into();
        let end = r.end_at(&m.now);
        rules::counts(up_to(m.time, m.hash, r), next, near, now, m.queued.into(), end.into()) == 1
    }

    #[kani::proof]
    fn one_record() {
        let (r, s, m) = (record(), record(), message());
        let did = r.already_processed(&m).unwrap();
        assert_eq!(did, counts(&r, &m), "what a record counts");
        assert_eq!(r.contains(&s), covers(&r, &s), "what a record covers");
        kani::cover!(did && r.contains(&s) && s.last_msg_lt == r.last_msg_lt, "the last message");
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn some_record() {
        let (l, m) = (records(count()), message());
        let any = l.entries.iter().any(|r| counts(r, &m));
        let ours = l.owner.contains_full_prefix(&m.next);
        assert_eq!(l.already_processed(&m).unwrap(), ours && any, "what a shard has processed");
        kani::cover!(any && ours && !counts(&l.entries[0], &m), "by a later record");
    }
}
