// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Workchain admission, length checks and address normalization at the send entry.
use kani::any;
use std::cell::Cell;

macro_rules! ignore_log {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use ignore_log as debug;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Width(u16);
impl Width {
    fn as_u16(self) -> u16 {
        self.0
    }
    fn as_u32(self) -> u32 {
        self.0.into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Variable {
    anycast: Option<()>,
    addr_len: Width,
    workchain_id: i32,
    address: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Standard {
    anycast: Option<()>,
    workchain_id: i8,
    address: u8,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MsgAddressInt {
    AddrVar(Variable),
    AddrStd(Standard),
}
impl MsgAddressInt {
    fn with_standart(anycast: Option<()>, workchain_id: i8, address: u8) -> Result<Self, ()> {
        Ok(Self::AddrStd(Standard { anycast, workchain_id, address }))
    }
    fn with_variant(_: Option<()>, _: i32, _: u8) -> Result<Self, ()> {
        unreachable!("repack is only requested for a standard address")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
struct Bounds {
    low: u16,
    high: u16,
    step: u16,
}
impl Bounds {
    fn min_addr_len(self) -> u16 {
        self.low
    }
    fn max_addr_len(self) -> u16 {
        self.high
    }
    fn addr_len_step(self) -> u16 {
        self.step
    }
}
#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
enum WorkchainFormat {
    Basic(()),
    Extended(Bounds),
}
#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
pub(super) struct Chain {
    format: WorkchainFormat,
    accept_msgs: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
pub(super) enum Lookup {
    NoConfig,
    LoadError,
    Missing,
    Found(Chain),
}
struct BlockchainConfig {
    lookup: Lookup,
    requested: Cell<bool>,
    key: Cell<Option<i32>>,
}
#[derive(Default)]
struct Chains<'a>(Option<&'a BlockchainConfig>);
impl BlockchainConfig {
    fn raw_config(&self) -> &Self {
        self
    }
    fn workchains(&self) -> Result<Chains<'_>, ()> {
        assert!(!self.requested.replace(true));
        match self.lookup {
            Lookup::NoConfig => Err(()),
            _ => Ok(Chains(Some(self))),
        }
    }
}
impl Chains<'_> {
    fn get(&self, key: &i32) -> Result<Option<Chain>, ()> {
        let Some(cfg) = self.0 else {
            return Ok(None);
        };
        assert!(cfg.key.replace(Some(*key)).is_none());
        match cfg.lookup {
            Lookup::Found(chain) => Ok(Some(chain)),
            Lookup::Missing => Ok(None),
            Lookup::LoadError => Err(()),
            Lookup::NoConfig => unreachable!(),
        }
    }
}

include!(concat!(env!("OUT_DIR"), "/destination.rs"));

impl kani::Arbitrary for MsgAddressInt {
    fn any() -> Self {
        use MsgAddressInt::*;
        let address = any();
        let anycast = any();
        if any() {
            AddrStd(Standard { anycast, workchain_id: any(), address })
        } else {
            AddrVar(Variable {
                anycast,
                addr_len: Width(any::<u16>() & 511),
                workchain_id: any(),
                address,
            })
        }
    }
}
impl MsgAddressInt {
    fn dimensions(&self) -> (i32, u16) {
        match self {
            Self::AddrStd(a) => (i32::from(a.workchain_id), 256),
            Self::AddrVar(a) => (a.workchain_id, a.addr_len.0),
        }
    }
}

pub(super) fn rewrite(
    dst: &MsgAddressInt,
    lookup: Lookup,
) -> Result<MsgAddressInt, IncorrectCheckRewrite> {
    let (id, _) = dst.dimensions();
    let config = BlockchainConfig { lookup, requested: Cell::new(false), key: Cell::new(None) };
    let actual = check_rewrite_dest_addr(dst, &config);
    assert_eq!(config.requested.get(), id != -1);
    let expect_lookup = id != -1 && !matches!(lookup, Lookup::NoConfig);
    assert_eq!(config.key.get(), expect_lookup.then_some(id));

    actual
}

pub(super) fn specification(
    dst: MsgAddressInt,
    lookup: Lookup,
) -> Result<MsgAddressInt, IncorrectCheckRewrite> {
    use IncorrectCheckRewrite::*;
    use MsgAddressInt::*;
    use WorkchainFormat::*;
    let (id, len) = dst.dimensions();
    let (anycast, address) = match dst {
        AddrStd(a) => (a.anycast, a.address),
        AddrVar(a) => (a.anycast, a.address),
    };
    let refusal = match (id, lookup) {
        (-1, _) => (len != 256).then_some(Other),
        (_, Lookup::Found(Chain { accept_msgs: false, .. })) => Some(Other),
        (_, Lookup::Found(Chain { format: Basic(_), .. })) => {
            (len != 256).then_some(HandWriteCheck)
        }
        (_, Lookup::Found(Chain { format: Extended(b), .. })) => {
            let inside = b.low < len && len < b.high;
            let endpoint = b.low <= b.high && (len == b.low || len == b.high);
            let aligned = inside && b.step > 0 && (len - b.low) % b.step == 0;
            (!(endpoint || aligned)).then_some(HandWriteCheck)
        }
        _ => Some(WrongWorkchain),
    };
    if let Some(reason) = refusal {
        Err(reason)
    } else if anycast.is_some() {
        Err(Anycast)
    } else if let (256, Ok(workchain_id)) = (len, i8::try_from(id)) {
        Ok(AddrStd(Standard { anycast: None, workchain_id, address }))
    } else {
        Ok(dst)
    }
}
#[kani::proof]
fn send_destination() {
    use IncorrectCheckRewrite::*;
    use MsgAddressInt::*;
    use WorkchainFormat::*;
    let dst: MsgAddressInt = any();
    let (id, len) = dst.dimensions();
    let anycast = match dst {
        AddrStd(a) => a.anycast,
        AddrVar(a) => a.anycast,
    };
    let lookup = any();
    let actual = rewrite(&dst, lookup);
    let expected = specification(dst, lookup);
    assert!(actual == expected);

    let success = actual.is_ok();
    let var = matches!(dst, AddrVar(_));
    kani::cover!(success && id == -1 && var, "masterchain repack");
    kani::cover!(actual == Err(Other) && id == -1 && anycast.is_some(), "masterchain length first");
    kani::cover!(actual == Err(Anycast) && id == -1, "masterchain anycast");
    kani::cover!(
        actual == Err(WrongWorkchain) && matches!(lookup, Lookup::NoConfig),
        "no directory"
    );
    kani::cover!(actual == Err(WrongWorkchain) && matches!(lookup, Lookup::Missing), "absent key");
    kani::cover!(
        actual == Err(WrongWorkchain) && matches!(lookup, Lookup::LoadError),
        "read failure"
    );
    kani::cover!(actual == Err(Other) && id != -1 && anycast.is_some(), "closed before anycast");
    kani::cover!(actual == Err(HandWriteCheck) && anycast.is_some(), "width before anycast");
    kani::cover!(actual == Err(Anycast) && id != -1, "accepted chain rejects anycast");
    kani::cover!(success && var && id == -128 && len == 256, "lowest standard id");
    kani::cover!(success && var && id == 127 && len == 256, "highest standard id");
    kani::cover!(success && var && id == -129 && len == 256, "below standard range");
    kani::cover!(success && var && id == 128 && len == 256, "above standard range");
    kani::cover!(success && !var && id != -1, "standard retained");
    kani::cover!(success && len == 511, "maximal variable width");
    if let (true, Lookup::Found(Chain { format: Extended(b), accept_msgs: true })) =
        (id != -1, lookup)
    {
        kani::cover!(success && b.low < b.high && len == b.low && b.step == 0, "lower endpoint");
        kani::cover!(success && b.low < b.high && len == b.high && b.step == 0, "upper endpoint");
        kani::cover!(success && b.low < len && len < b.high && b.step > 1, "aligned interior");
        kani::cover!(
            actual == Err(HandWriteCheck) && b.low < len && len < b.high && b.step == 0,
            "no interior step"
        );
        kani::cover!(
            actual == Err(HandWriteCheck) && b.low < len && len < b.high && b.step > 1,
            "off step"
        );
    }
}
