// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What is asked of one message in a queue of a neighbour.
use crate::{log, reject_query, AccountIdPrefixFull, Result, ShardIdent};

macro_rules! CHECK {
    ($e:expr) => {
        if !$e {
            return Err(crate::Error);
        }
    };
}

type UInt256 = u64;
#[derive(Clone, Copy, PartialEq)]
struct OutMsgQueueKey {
    to: AccountIdPrefixFull,
    hash: UInt256,
}
#[derive(Clone, Copy)]
struct Timed(Option<u64>);
impl Timed {
    fn emitted_lt_opt(&self) -> Option<u64> {
        self.0
    }
    fn created_lt(&self) -> Option<u64> {
        self.0
    }
}
#[derive(Clone, Copy)]
struct MsgEnqueueStuff {
    now: AccountIdPrefixFull,
    next: AccountIdPrefixFull,
    time: u64,
    hash: UInt256,
    envelope: UInt256,
    /// The time in the envelope, if it has one, and that in the message.
    emitted: Timed,
    created: Timed,
}
impl MsgEnqueueStuff {
    fn out_msg_key(&self) -> OutMsgQueueKey {
        OutMsgQueueKey { to: self.next, hash: self.hash }
    }
    fn envelope(&self) -> &Timed {
        &self.emitted
    }
    fn message(&self) -> &Timed {
        &self.created
    }
    fn envelope_hash(&self) -> UInt256 {
        self.envelope
    }
    fn lt(&self) -> u64 {
        self.time
    }
    fn next_prefix(&self) -> &AccountIdPrefixFull {
        &self.next
    }
    fn cur_prefix(&self) -> &AccountIdPrefixFull {
        &self.now
    }
}

/// The hash of the envelope that a record names.
#[derive(Clone, Copy)]
struct Envelope {
    msg_env_hash: UInt256,
}
impl Envelope {
    fn envelope_message_hash(&self) -> UInt256 {
        self.msg_env_hash
    }
    fn in_envelope_message_hash(&self) -> UInt256 {
        self.msg_env_hash
    }
    fn out_message_cell(&self) -> &Self {
        self
    }
    fn repr_hash(&self) -> &UInt256 {
        &self.msg_env_hash
    }
}
#[derive(Clone, Copy)]
enum InMsg {
    External,
    Immediate(Envelope),
    Final(Envelope),
    Transit(Envelope),
}
#[derive(Clone, Copy)]
enum OutMsg {
    New(Envelope),
    DequeueImmediate(Envelope),
    Dequeue(Envelope),
    DequeueShort(Envelope),
}
struct Descr<T> {
    hash: UInt256,
    record: Option<T>,
}
impl<T: Clone> Descr<T> {
    fn get(&self, hash: &UInt256) -> Result<Option<T>> {
        assert!(*hash == self.hash);
        Ok(self.record.clone())
    }
}

/// The place up to which a block says that it processed the messages.
struct Claim(Option<(u64, UInt256)>);
struct Place<'a>(&'a (u64, UInt256));
impl Claim {
    fn get(&self, of: &u8) -> Option<Place<'_>> {
        assert!(*of == 2);
        self.0.as_ref().map(Place)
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
struct ValidateBase {
    shard: ShardIdent,
    in_msg_descr: Descr<InMsg>,
    out_msg_descr: Descr<OutMsg>,
    result: BlockResult,
}
impl ValidateBase {
    fn shard(&self) -> &ShardIdent {
        &self.shard
    }
}
/// Whether the records of a state count the message; `records` proves what makes them do so.
struct Records(bool);
impl Records {
    fn already_processed(&self, _: &MsgEnqueueStuff) -> Result<bool> {
        Ok(self.0)
    }
}
struct MsgQueueManager {
    before: Records,
    after: Records,
}
impl MsgQueueManager {
    fn prev(&self) -> &Records {
        &self.before
    }
    fn next(&self) -> &Records {
        &self.after
    }
}
struct BlockIdExt;
#[derive(Clone, Copy, PartialEq, Debug)]
enum MsgProcessedStatus {
    NotProcessed,
    ProcessedInThisBlock,
    ProcessedInPreviousBlock,
}
struct ValidateQuery;
include!(concat!(env!("OUT_DIR"), "/message.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::rules;

    #[kani::proof]
    fn one_message() {
        let address = || AccountIdPrefixFull { workchain_id: kani::any(), prefix: kani::any() };
        let m = MsgEnqueueStuff {
            now: address(),
            next: address(),
            time: kani::any(),
            hash: kani::any(),
            envelope: kani::any(),
            emitted: Timed(kani::any()),
            created: Timed(kani::any()),
        };
        let key = OutMsgQueueKey { to: address(), hash: kani::any() };
        let (in_kind, out_kind): (u8, u8) = (kani::any(), kani::any());
        let (came, went) = (Envelope { msg_env_hash: kani::any() }, Envelope { msg_env_hash: kani::any() });
        let in_msg = match in_kind {
            0 => None,
            1 => Some(InMsg::External),
            2 => Some(InMsg::Immediate(came)),
            3 => Some(InMsg::Final(came)),
            _ => Some(InMsg::Transit(came)),
        };
        let out_msg = match out_kind {
            0 => None,
            1 => Some(OutMsg::New(went)),
            2 => Some(OutMsg::DequeueImmediate(went)),
            3 => Some(OutMsg::Dequeue(went)),
            _ => Some(OutMsg::DequeueShort(went)),
        };
        let shard = ShardIdent { workchain_id: kani::any(), prefix: kani::any() };
        let (before, after): (bool, bool) = (kani::any(), kani::any());
        let (to_time, to_hash): (u64, u64) = (kani::any(), kani::any());
        let base = ValidateBase {
            shard,
            in_msg_descr: Descr { hash: key.hash, record: in_msg },
            out_msg_descr: Descr { hash: key.hash, record: out_msg },
            result: BlockResult { lt_hash: Claim(Some((to_time, to_hash))) },
        };
        let manager = MsgQueueManager { before: Records(before), after: Records(after) };
        let status =
            ValidateQuery::check_neighbor_outbound_message_processed(&base, &manager, m, &key, &BlockIdExt);

        let keyed = key.to == m.next && key.hash == m.hash;
        let timed = m.emitted.0.or(m.created.0) == Some(m.time);
        let ours = shard.contains_full_prefix(&m.next);
        let from_us = shard.contains_full_prefix(&m.now);
        let brought = in_kind >= 3;
        let taken_out = out_kind >= 3 && went.msg_env_hash == m.envelope;
        let claimed =
            to_time != 0 && rules::up_to(m.time.into(), m.hash.into(), to_time.into(), to_hash.into()) == 1;
        let right = if before {
            after && in_kind == 0 && (!from_us || taken_out)
        } else if after {
            claimed && brought && came.msg_env_hash == m.envelope
        } else {
            !brought && !claimed
        };
        assert_eq!(status.is_ok(), keyed && timed && ours && right, "which messages of a queue pass");
        kani::cover!(matches!(status, Ok(MsgProcessedStatus::ProcessedInThisBlock)), "one that this block brought");
        if let Ok(status) = status {
            assert_eq!(status == MsgProcessedStatus::NotProcessed, !after, "what is still to come");
            assert_eq!(status == MsgProcessedStatus::ProcessedInThisBlock, after && !before, "what this block brought");
        }
    }
}
