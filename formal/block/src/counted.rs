// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What one message adds to the sums of a block, by the way it came or goes, and what part of fees is burned.
use crate::{Coins, Error, Result};

/// The other currencies of a message, by a number: they are handed on whole.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct CurrencyCollection {
    coins: Coins,
    other: u32,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct ImportFees {
    fees_collected: Coins,
    value_imported: CurrencyCollection,
}
struct Header {
    value: CurrencyCollection,
    extra_flags: Coins,
}
#[derive(Clone, Copy)]
struct Letter {
    value: Coins,
    other: u32,
    left: Coins,
    extra_flags: Coins,
    /// What the record of it names as the fee.
    fee: Coins,
    /// Whether its cells can be read, and whether it goes from one account to another.
    whole: bool,
    internal: bool,
}
struct Message(Option<Header>);
impl Message {
    fn int_header(&self) -> Option<&Header> {
        self.0.as_ref()
    }
}
struct MsgEnvelope(Letter);
impl MsgEnvelope {
    fn read_message(&self) -> Result<Message> {
        let letter = &self.0;
        Ok(Message(letter.internal.then_some(Header {
            value: CurrencyCollection { coins: letter.value, other: letter.other },
            extra_flags: letter.extra_flags,
        })))
    }
    fn fwd_fee_remaining(&self) -> &Coins {
        &self.0.left
    }
}
/// The envelope in which a message came and the one in which it goes. A record that has one of them gives another
/// one in place of the other here, and no result may depend on that.
struct Record(Letter, Letter);
fn envelope(letter: Letter) -> Result<MsgEnvelope> {
    if letter.whole {
        Ok(MsgEnvelope(letter))
    } else {
        Err(Error)
    }
}
impl Record {
    fn read_envelope_message(&self) -> Result<MsgEnvelope> {
        envelope(self.0)
    }
    fn read_in_message(&self) -> Result<MsgEnvelope> {
        envelope(self.0)
    }
    fn read_in_envelope_message(&self) -> Result<MsgEnvelope> {
        envelope(self.0)
    }
    fn read_out_message(&self) -> Result<MsgEnvelope> {
        envelope(self.1)
    }
    fn fwd_fee(&self) -> &Coins {
        &self.0.fee
    }
    fn transit_fee(&self) -> &Coins {
        &self.0.fee
    }
}
pub(super) enum InMsg {
    None,
    External(Record),
    IHR(Record),
    Immediate(Record),
    Final(Record),
    Transit(Record),
    DiscardedFinal(Record),
    DiscardedTransit(Record),
    DeferredFinal(Record),
    DeferredTransit(Record),
}
pub(super) enum OutMsg {
    None,
    External(Record),
    Immediate(Record),
    New(Record),
    Transit(Record),
    DequeueImmediate(Record),
    Dequeue(Record),
    DequeueShort(Record),
    TransitRequeued(Record),
    NewDefer(Record),
    DeferredTransit(Record),
}
struct BurningConfig {
    fee_burn_num: u32,
    fee_burn_denom: u32,
}
include!(concat!(env!("OUT_DIR"), "/counted.rs"));
include!(concat!(env!("OUT_DIR"), "/burnt.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::{amount, rules};

    fn letter() -> Letter {
        Letter {
            value: amount(),
            other: kani::any(),
            left: amount(),
            extra_flags: amount(),
            fee: amount(),
            whole: kani::any(),
            internal: kani::any(),
        }
    }
    /// Since version 12 a message has no fee for direct delivery.
    fn version() -> u32 {
        let version = kani::any();
        kani::assume(version >= 12);
        version
    }

    #[kani::proof]
    fn a_message_that_came() {
        let (m, goes) = (letter(), letter());
        let kind: u8 = kani::any();
        kani::assume(kind < 7);
        // 0 from outside, 1 sent in this block, 2 delivered from a queue, 3 passing through.
        let (record, way) = match kind {
            0 => (InMsg::External(Record(m, goes)), 0),
            1 => (InMsg::Immediate(Record(m, goes)), 1),
            2 => (InMsg::Final(Record(m, goes)), 2),
            3 => (InMsg::DeferredFinal(Record(m, goes)), 2),
            4 => (InMsg::Transit(Record(m, goes)), 3),
            5 => (InMsg::DeferredTransit(Record(m, goes)), 3),
            _ => (InMsg::IHR(Record(m, goes)), 4),
        };
        let counted = import_fees(&record, version()).ok().flatten();
        // One that was held back and goes on pays nothing for it. One that is delivered pays all that is left.
        let charge = if kind == 4 { m.fee.0 } else { 0 };
        // The record of a message of this block names the fee itself; that it is what the envelope has left is
        // checked elsewhere.
        let left = if way == 1 { m.fee.0 } else { m.left.0 };
        let allowed = match way {
            0 | 1 => true,
            2 => m.whole && m.internal && m.fee == m.left,
            3 => m.whole && m.internal && charge <= left,
            _ => false,
        };
        assert!(counted.is_some() == allowed, "which records are counted");
        if let Some(counted) = counted {
            kani::cover!(way == 2);
            kani::cover!(way == 3 && charge > 0);
            assert!(
                counted.fees_collected.0 == rules::import_fee(way, left, charge),
                "the fees of a message that came"
            );
            assert!(
                counted.value_imported.coins.0 == rules::imported(way, m.value.0, left),
                "what came with a message"
            );
            assert!(
                counted.value_imported.other == if way >= 2 { m.other } else { 0 },
                "the other currencies that came"
            );
        }
    }

    #[kani::proof]
    fn a_message_that_went() {
        let (came, m) = (letter(), letter());
        let kind: u8 = kani::any();
        kani::assume(kind < 10);
        let record = match kind {
            0 => OutMsg::New(Record(came, m)),
            1 => OutMsg::Transit(Record(came, m)),
            2 => OutMsg::TransitRequeued(Record(came, m)),
            3 => OutMsg::NewDefer(Record(came, m)),
            4 => OutMsg::DeferredTransit(Record(came, m)),
            5 => OutMsg::External(Record(came, m)),
            6 => OutMsg::Immediate(Record(came, m)),
            7 => OutMsg::DequeueImmediate(Record(came, m)),
            8 => OutMsg::Dequeue(Record(came, m)),
            _ => OutMsg::DequeueShort(Record(came, m)),
        };
        let queued = kind < 5;
        let counted = export_value(&record, version()).ok().flatten();
        assert!(
            counted.is_some() == (!queued || (m.whole && m.internal)),
            "which records are counted"
        );
        if let Some(counted) = counted {
            kani::cover!(queued);
            let went = if queued { rules::exported(m.value.0, m.left.0) } else { 0 };
            assert!(counted.coins.0 == went, "what went with a message");
            assert!(
                counted.other == if queued { m.other } else { 0 },
                "the other currencies that went"
            );
        }
    }

    fn burning() -> BurningConfig {
        let config = BurningConfig { fee_burn_num: kani::any(), fee_burn_denom: kani::any() };
        kani::assume(config.fee_burn_denom > 0 && config.fee_burn_num <= config.fee_burn_denom);
        config
    }

    /// For all fees of 64 bits and every part, a part is given: nothing overflows.
    #[kani::proof]
    fn a_part_is_burned() {
        let fees: u64 = kani::any();
        let part = burning().calculate_burned_fees(fees.into());
        assert!(part.is_ok(), "a part of any fees");
        kani::cover!(fees > u64::MAX / 2, "large fees");
    }

    /// That it is the part of the rule is proved for the small numbers only: the verifier does not end for two
    /// divisions of wide ones.
    #[kani::proof]
    fn what_is_burned() {
        let config = burning();
        let fees: u16 = kani::any();
        kani::assume(fees < 1 << 10 && config.fee_burn_denom < 1 << 6);
        let part = config.calculate_burned_fees(fees.into()).unwrap();
        kani::cover!(part.0 > 0 && part.0 < fees.into());
        let rule =
            rules::burnt(config.fee_burn_num.into(), config.fee_burn_denom.into(), fees.into());
        assert!(part.0 == rule, "what is burned");
    }
}
