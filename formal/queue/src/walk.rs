// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The walk over the queues of the neighbours, up to the place that a block claims.
use crate::{log, reject_query, rules, Error, Result, ShardIdent};
use std::sync::atomic::{AtomicU32, Ordering};

macro_rules! error {
    ($($any:tt)*) => {
        crate::Error
    };
}

const MOST: usize = 3;
/// The shard of the block, a part of its workchain.
const OURS: (i32, u64) = (0, 1 << 62);
type UInt256 = u64;

/// A message, whether the records count it before and after the block, and whether the block brought it.
#[derive(Clone, Copy)]
struct Message {
    time: u64,
    hash: UInt256,
    before: bool,
    after: bool,
    brought: bool,
}
impl Message {
    fn lt(&self) -> u64 {
        self.time
    }
}
struct Key {
    hash: UInt256,
}
struct Claim((u64, UInt256));
struct Place<'a>(&'a (u64, UInt256));
impl Claim {
    fn get(&self, of: &u8) -> Option<Place<'_>> {
        assert!(*of == 2);
        Some(Place(&self.0))
    }
}
impl Place<'_> {
    fn val(&self) -> &(u64, UInt256) {
        self.0
    }
}
struct BlockResult {
    lt_hash: Claim,
}
/// The record of a message that came: the two kinds that are imports, and any other.
enum InMsg {
    Final(Fee),
    Transit(Fee),
    Other,
}
struct Fee {
    fwd_fee: u64,
    transit_fee: u64,
}
struct ValidateBase {
    total_imported_msgs: AtomicU32,
    result: BlockResult,
    shard: ShardIdent,
}
impl ValidateBase {
    fn shard(&self) -> &ShardIdent {
        &self.shard
    }
}
struct MsgQueueManager {
    queue: [Message; MOST],
    waiting: usize,
}
impl MsgQueueManager {
    fn merge_out_queue_iter(
        &self,
        of: &ShardIdent,
    ) -> Result<impl Iterator<Item = Result<(Key, Message, u32)>> + '_> {
        assert!((of.workchain_id, of.prefix) == OURS, "whose queues are read");
        Ok(self.queue.iter().take(self.waiting).map(|m| Ok((Key { hash: m.hash }, *m, 0))))
    }
}
#[derive(Clone, Copy, PartialEq)]
enum MsgProcessedStatus {
    NotProcessed,
    ProcessedInThisBlock,
    ProcessedInPreviousBlock,
}
fn reached(time: u64, hash: u64, claim: &(u64, u64)) -> bool {
    claim.0 != 0 && rules::up_to(time.into(), hash.into(), claim.0.into(), claim.1.into()) == 1
}
struct ValidateQuery;
impl ValidateQuery {
    /// What `message` proves of one message.
    fn check_neighbor_outbound_message_processed(
        base: &ValidateBase,
        _: &MsgQueueManager,
        m: Message,
        _: &Key,
        _: &u32,
    ) -> Result<MsgProcessedStatus> {
        let reached = reached(m.time, m.hash, &base.result.lt_hash.0);
        if m.before {
            if m.after && !m.brought { Ok(MsgProcessedStatus::ProcessedInPreviousBlock) } else { Err(Error) }
        } else if m.after {
            if m.brought && reached { Ok(MsgProcessedStatus::ProcessedInThisBlock) } else { Err(Error) }
        } else if !m.brought && !reached {
            Ok(MsgProcessedStatus::NotProcessed)
        } else {
            Err(Error)
        }
    }
}
include!(concat!(env!("OUT_DIR"), "/walk.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(5)]
    fn walk() {
        let waiting: usize = kani::any();
        kani::assume(waiting <= MOST);
        // Records of messages that are in none of the queues.
        let strangers: u32 = kani::any();
        kani::assume(strangers <= 2);
        let claim: (u64, u64) = (kani::any(), kani::any());
        let mut queue = [Message { time: 0, hash: 0, before: false, after: false, brought: false }; MOST];
        let mut right = strangers == 0;
        let base = ValidateBase {
            total_imported_msgs: AtomicU32::new(0),
            result: BlockResult { lt_hash: Claim(claim) },
            shard: ShardIdent { workchain_id: OURS.0, prefix: OURS.1 },
        };
        let import = |is_one: bool| {
            let fee = Fee { fwd_fee: 0, transit_fee: 0 };
            let record = match (is_one, kani::any::<bool>()) {
                (true, true) => InMsg::Final(fee),
                (true, false) => InMsg::Transit(fee),
                _ => InMsg::Other,
            };
            ValidateQuery::count(&base, &record);
        };
        for i in 0..2 {
            import(i < strangers);
        }
        for i in 0..MOST {
            let mut m = Message {
                time: kani::any(),
                hash: kani::any(),
                before: kani::any(),
                after: false,
                brought: kani::any(),
            };
            kani::assume(m.time > 0);
            if i > 0 {
                // The queues are read in order, and no two messages have one place.
                let last = queue[i - 1];
                kani::assume(
                    rules::up_to(m.time.into(), m.hash.into(), last.time.into(), last.hash.into()) == 0,
                );
            }
            // The records count what they did before, and nothing new after the claimed place. A message up to that
            // place may still not count, if it was queued too late.
            let reached = reached(m.time, m.hash, &claim);
            m.after = m.before || (reached && kani::any());
            queue[i] = m;
            if i < waiting {
                right &= m.brought == (m.after && !m.before) && (m.after || !reached);
            }
            import(i < waiting && m.brought);
        }
        let taken = ValidateQuery::check_in_queue(&base, &MsgQueueManager { queue, waiting }).is_ok();
        kani::cover!(taken && waiting == MOST && queue[1].brought && !queue[2].after, "a message is still to come");
        assert!(!taken || right, "a block that is accepted brought each message that counts, and no other");
        assert!(taken || !right, "a block that did is not refused");
    }
}
