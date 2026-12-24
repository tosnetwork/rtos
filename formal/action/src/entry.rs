// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Internal v17 validation through the first call to plain_send::apply.
#![allow(unused_mut, unused_variables)]
use kani::any;

macro_rules! trace_only {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use trace_only as debug;
    pub(super) use trace_only as warn;
}

use super::destination::{self, IncorrectCheckRewrite, Lookup, MsgAddressInt};
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct Coins(u128);
impl Coins {
    fn zero() -> Self {
        Self(0)
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq, kani::Arbitrary)]
struct VarUInteger16(u128);
impl VarUInteger16 {
    fn inner(&self) -> u128 {
        self.0
    }
}

enum ExtraCurrencyEncoding {
    Strict,
}
#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct Extras {
    nonempty: bool,
    valid: bool,
    count: Result<usize, ()>,
    normalized: Result<bool, ()>,
}
impl Extras {
    fn is_empty(&self) -> bool {
        !self.nonempty
    }
    fn values_are_valid(&self, _: ExtraCurrencyEncoding, budget: usize) -> bool {
        assert!(budget == 1024);
        self.valid
    }
    fn count(&self, limit: usize) -> Result<usize, ()> {
        self.count.map(|n| n.min(limit))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct CurrencyCollection {
    coins: Coins,
    other: Extras,
}
impl CurrencyCollection {
    fn remove_zero_currencies(&mut self) -> Result<(), ()> {
        self.other.nonempty = self.other.normalized?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct Message {
    value: CurrencyCollection,
    src: Option<MsgAddressInt>,
    dst: MsgAddressInt,
    libraries: Result<bool, ()>,
    extra_flags: VarUInteger16,
    fwd_fee: Coins,
    ihr_disabled: bool,
    bounced: bool,
}
impl Message {
    fn int_header(&self) -> Option<&Self> {
        Some(self)
    }
    fn int_header_mut(&mut self) -> Option<&mut Self> {
        Some(self)
    }
    fn is_inbound_external(&self) -> bool {
        false
    }
    fn ext_out_header(&self) -> Option<()> {
        None
    }
    fn src(&self) -> Option<MsgAddressInt> {
        self.src
    }
    fn set_src_address(&mut self, src: MsgAddressInt) {
        self.src = Some(src);
    }
}
fn validate_send_message_libraries(msg: &Message) -> Result<bool, ()> {
    msg.libraries
}

struct BlockchainConfig {
    max_msg_extra_currencies: u32,
    original_dst: MsgAddressInt,
    lookup: Lookup,
    checked: Cell<bool>,
}
impl BlockchainConfig {
    fn block_version(&self) -> u32 {
        17
    }
    fn size_limits_config(&self) -> &Self {
        self
    }
}
fn check_rewrite_dest_addr(
    dst: &MsgAddressInt,
    cfg: &BlockchainConfig,
) -> Result<MsgAddressInt, IncorrectCheckRewrite> {
    assert!(*dst == cfg.original_dst);
    assert!(!cfg.checked.replace(true));
    destination::rewrite(dst, cfg.lookup)
}

type Outcome = Result<CurrencyCollection, i32>;
struct TrActionPhase {
    response: Option<Outcome>,
    observed: Option<(u8, bool, Message, CurrencyCollection, (u32, Lookup), bool, Coins)>,
    fallback: bool,
}
mod plain_send {
    use super::*;
    // Observe the call, with no assumptions about admission or its result.
    pub(super) fn apply(
        phase: &mut TrActionPhase,
        mode: u8,
        msg: &mut Message,
        balance: &mut CurrencyCollection,
        cfg: &BlockchainConfig,
        special: bool,
        fine: &mut Coins,
        had_extra: bool,
    ) -> Option<Outcome> {
        assert!(phase.observed.is_none());
        phase.observed = Some((
            mode,
            had_extra,
            *msg,
            *balance,
            (cfg.max_msg_extra_currencies, cfg.lookup),
            special,
            *fine,
        ));
        phase.response
    }
}
include!(concat!(env!("OUT_DIR"), "/entry.rs"));

#[kani::proof]
fn validation_entry() {
    let mode: u8 = any();
    let raw: Message = any();
    let owner: MsgAddressInt = any();
    let lookup = any();
    let max_msg_extra_currencies = any();
    let cfg = BlockchainConfig {
        original_dst: raw.dst,
        lookup,
        max_msg_extra_currencies,
        checked: Cell::new(false),
    };
    let destination = destination::specification(raw.dst, lookup);
    let special = any();
    let initial: CurrencyCollection = any();
    let reserve: Coins = any();
    let response: Option<Outcome> = any();
    let mut phase = TrActionPhase { response, observed: None, fallback: false };
    let mut msg = raw;
    let mut balance = initial;
    let mut fine = reserve;
    let result = outmsg_action_handler(
        &mut phase,
        mode,
        &mut msg,
        &mut balance,
        &mut any(),
        &any(),
        &cfg,
        special,
        &owner,
        &any(),
        &mut any(),
        &mut fine,
    );
    assert!(balance == initial && fine == reserve);

    let skip = |code| if mode & 2 != 0 { 1 } else { code };
    let extra = raw.value.other;
    let early = if mode & 0x0c != 0 || mode & 0xc0 == 0xc0 {
        Some(skip(-1))
    } else if raw.libraries != Ok(true) {
        Some(skip(34))
    } else if !extra.valid {
        Some(-1)
    } else if raw.extra_flags.0 > 3 {
        Some(skip(45))
    } else if raw.src.is_some()
        && !(matches!(raw.src, Some(MsgAddressInt::AddrStd(_))) && raw.src == Some(owner))
    {
        Some(skip(35))
    } else {
        None
    };
    assert!(cfg.checked.get() == early.is_none());
    let error = if early.is_some() {
        early
    } else if destination.is_err() {
        Some(skip(36))
    } else {
        match extra.count {
            Err(()) => Some(44),
            Ok(n) if n > cfg.max_msg_extra_currencies as usize => Some(skip(44)),
            Ok(_) if extra.normalized.is_err() => Some(44),
            _ => None,
        }
    };

    kani::cover!(mode & 2 != 0 && error == Some(-1));
    kani::cover!(error == Some(1));
    kani::cover!(mode & 2 != 0 && error == Some(44));
    kani::cover!(error.is_none() && mode == 16 && response.is_none());
    kani::cover!(
        error.is_none() && extra.nonempty && extra.normalized == Ok(false) && response.is_none()
    );
    kani::cover!(
        error.is_none()
            && mode == 0
            && !extra.nonempty
            && extra.normalized == Ok(false)
            && matches!(response, Some(Ok(_)))
    );
    use IncorrectCheckRewrite::{Anycast, HandWriteCheck, Other, WrongWorkchain};
    use MsgAddressInt::{AddrStd, AddrVar};
    let checked = cfg.checked.get();
    let skipped = error == Some(1);
    let hard = error == Some(36);
    kani::cover!(
        !checked && destination.is_err() && error == Some(35),
        "source before destination"
    );
    kani::cover!(!checked && destination.is_ok() && error == Some(45), "flags before destination");
    kani::cover!(checked && destination == Err(Anycast) && hard, "anycast rejection");
    kani::cover!(checked && destination == Err(Anycast) && skipped, "ignored anycast");
    kani::cover!(checked && destination == Err(HandWriteCheck) && hard, "length rejection");
    kani::cover!(checked && destination == Err(HandWriteCheck) && skipped, "ignored length");
    kani::cover!(checked && destination == Err(WrongWorkchain) && hard, "unknown workchain");
    kani::cover!(checked && destination == Err(WrongWorkchain) && skipped, "ignored unknown chain");
    kani::cover!(checked && destination == Err(Other) && hard, "admission rejection");
    kani::cover!(checked && destination == Err(Other) && skipped, "ignored admission error");
    kani::cover!(
        checked && destination.is_err() && extra.count.is_err() && hard,
        "address before count"
    );
    let repacked = matches!((raw.dst, &destination), (AddrVar(_), Ok(AddrStd(_))));
    kani::cover!(error.is_none() && repacked && response.is_none(), "repacked before fallback");
    kani::cover!(
        error.is_none() && repacked && matches!(response, Some(Ok(_))),
        "repacked before success"
    );
    kani::cover!(error.is_none() && matches!(destination, Ok(AddrVar(_))), "variable retained");
    kani::cover!(error.is_none() && matches!(raw.dst, AddrStd(_)), "standard retained");
    if let Some(code) = error {
        assert!(phase.observed.is_none() && !phase.fallback && result == Err(code));
        return;
    }
    let mut expected = raw;
    expected.src = Some(owner);
    expected.dst = destination.unwrap();
    expected.fwd_fee = Coins(0);
    expected.ihr_disabled = true;
    expected.bounced = false;
    expected.value.other.nonempty = extra.normalized.unwrap();
    let handoff = Some((
        mode,
        extra.nonempty,
        expected,
        initial,
        (max_msg_extra_currencies, lookup),
        special,
        reserve,
    ));
    assert!(phase.observed == handoff);
    assert!(phase.fallback == response.is_none());
    assert!(result == response.unwrap_or(Err(0)));
}
