// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Execute decode_action itself over symbolic field readers and a recording builder.
use kani::any;
use std::cell::Cell;

// Observe operations in the reader, before either constructor outcome.
// The caller compares these with its original input, independently of
// the tag, envelope and length passed through the adapter.
thread_local! {
    static CONSTRUCTED: Cell<Option<u8>> = const { Cell::new(None) };
    static FEE_BYTES: Cell<u8> = const { Cell::new(0) };
}

pub(super) fn take_observations() -> (Option<u8>, u8) {
    (CONSTRUCTED.take(), FEE_BYTES.take())
}

type Result<T> = std::result::Result<T, BlockError>;
#[derive(Debug, PartialEq)]
pub(super) enum BlockError {
    Short,
    Tagged(u8),
}
macro_rules! fail {
    (BlockError::OutActionError($err:ident, $mode:expr)) => {{
        assert!($err == BlockError::Short);
        return Err(BlockError::Tagged($mode));
    }};
}

#[derive(Debug, PartialEq, Clone)]
struct Message {
    prefix: u8,
    flags: u128,
    fee: u128,
    suffix: u8,
    reject_cell: bool,
    expected_pos: u8,
}
impl Message {
    fn construct_from_cell(cell: SliceData) -> Result<Self> {
        // External sends consume the original cell. Internal sends must
        // finish reconstruction even when final construction will fail.
        assert!(cell.pos == cell.msg.expected_pos);
        assert!(CONSTRUCTED.replace(Some(cell.pos)).is_none());
        if cell.msg.reject_cell {
            return Err(BlockError::Short);
        }
        Ok(cell.msg)
    }
}
#[derive(Debug, PartialEq)]
enum OutAction {
    Standard,
    Send(u8, Message),
}
impl OutAction {
    fn new_send(mode: u8, msg: Message) -> Self {
        Self::Send(mode, msg)
    }
    fn construct_from(slice: &mut SliceData) -> Result<Self> {
        assert!(slice.pos == 0);
        Ok(Self::Standard)
    }
}

#[derive(Clone)]
struct SliceData {
    tag: u32,
    mode: u8,
    external: bool,
    msg: Message,
    flags_len: u8,
    fee_len: u8,
    available: u8,
    // 0..2 action header, 3..7 envelope, 8 and 9 field lengths,
    // 10 suffix, 11 isolated prefix. The builder then records steps 12..14.
    pos: u8,
    left: u8,
}

impl SliceData {
    fn advance(&mut self, expected: u8) {
        assert!(self.pos == expected);
        self.pos += 1;
    }
    fn get_next_u32(&mut self) -> Result<u32> {
        self.advance(0);
        Ok(self.tag)
    }
    fn get_next_byte(&mut self) -> Result<u8> {
        if self.pos == 1 {
            self.advance(1);
            return Ok(self.mode);
        }
        assert!(self.pos == 9 || self.pos == 10);
        assert!(self.left > 0);
        if self.available == 0 {
            return Err(BlockError::Short);
        }
        if self.pos == 10 {
            FEE_BYTES.set(FEE_BYTES.get() + 1);
        }
        self.available -= 1;
        self.left -= 1;
        let word = if self.pos == 9 { self.msg.flags } else { self.msg.fee };
        Ok((word >> (8 * self.left)) as u8)
    }
    fn checked_drain_reference(&mut self) -> Result<Self> {
        self.advance(2);
        Ok(self.clone())
    }
    fn load_cell(cell: Self) -> Result<Self> {
        assert!(cell.pos == 3);
        Ok(cell)
    }
    fn get_next_bit(&mut self) -> Result<bool> {
        self.advance(3);
        Ok(self.external)
    }
    fn get_next_int(&mut self, bits: u8) -> Result<u64> {
        if bits == 3 {
            self.advance(4);
            return Ok(0);
        }
        assert!(bits == 4 && self.left == 0);
        if self.pos == 8 {
            self.advance(8);
            self.left = self.flags_len;
        } else {
            self.advance(9);
            self.left = self.fee_len;
        }
        Ok(self.left.into())
    }
    fn shrink_by_remainder(&mut self, rest: &Self) {
        assert!(self.pos == 3 && rest.pos == 8);
        // A prefix alone cannot stand in for the original suffix.
        self.msg.suffix = !self.msg.suffix;
        self.pos = 11;
    }
    fn as_builder(&self) -> Result<Builder> {
        assert!(self.pos == 11 || (self.pos == 10 && self.left == 0));
        Ok(Builder(self.pos, self.msg.clone()))
    }
}

mod rtos_block {
    include!(concat!(env!("OUT_DIR"), "/send_tag.rs"));
    pub struct MsgAddressIntOrNone;
    impl MsgAddressIntOrNone {
        pub fn skip(slice: &mut super::SliceData) -> super::Result<()> {
            slice.advance(5);
            Ok(())
        }
    }
}
struct MsgAddressInt;
impl MsgAddressInt {
    fn skip(slice: &mut SliceData) -> Result<()> {
        slice.advance(6);
        Ok(())
    }
}
struct CurrencyCollection;
impl CurrencyCollection {
    fn construct_from(slice: &mut SliceData) -> Result<Self> {
        slice.advance(7);
        Ok(Self)
    }
}

struct Builder(u8, Message);
impl Builder {
    fn append_builder(&mut self, tail: &Self) -> Result<()> {
        assert!(self.0 == 13 && tail.0 == 10);
        self.1.suffix = tail.1.suffix;
        self.0 = 14;
        Ok(())
    }
    fn into_cell(self) -> Result<SliceData> {
        assert!(self.0 == 14);
        Ok(SliceData {
            msg: self.1,
            pos: 14,
            tag: 0,
            mode: 0,
            external: false,
            flags_len: 0,
            fee_len: 0,
            available: 0,
            left: 0,
        })
    }
}
struct VarUInteger16(u128);
impl VarUInteger16 {
    fn try_from(flags: u128) -> Result<Self> {
        assert!(flags < 1 << 120);
        Ok(Self(flags))
    }
    fn write_to(self, b: &mut Builder) -> Result<()> {
        assert!(b.0 == 11);
        b.1.flags = self.0;
        b.0 = 12;
        Ok(())
    }
}
struct Coins(u128);
impl Coins {
    fn zero() -> Self {
        Self(0)
    }
    fn write_to(self, b: &mut Builder) -> Result<()> {
        assert!(b.0 == 12);
        b.1.fee = self.0;
        b.0 = 13;
        Ok(())
    }
}

/// Assumed: the source is not an external address and the coins are of no more bytes than
/// they need, so the cell stays as it is. What a send gives otherwise is compared with the
/// reference node by whole transactions.
fn with_refusals_that_decode(cell: SliceData) -> Result<SliceData> {
    Ok(cell)
}
include!(concat!(env!("OUT_DIR"), "/decoder.rs"));

// Execute the same extracted decoder on the caller's symbolic send.
// A complete zero-flags envelope can still fail final message construction
// in this model. The structural check and the cell reader are separate inputs.
pub(super) fn for_caller(
    tag: u32,
    mode: u8,
    version: i32,
    external: bool,
    fee_len: u8,
    reject_cell: bool,
) -> Result<(u8, u8)> {
    assert!(fee_len <= 15);
    let mut slice = SliceData {
        tag,
        mode,
        external,
        msg: Message {
            prefix: 41,
            flags: 0,
            fee: 0,
            suffix: 42,
            reject_cell,
            expected_pos: if external { 3 } else { 14 },
        },
        flags_len: 0,
        fee_len,
        available: fee_len,
        pos: 0,
        left: 0,
    };
    match decode_action(&mut slice, version) {
        Ok(OutAction::Send(sent, msg)) => {
            assert!(msg.suffix == 42 && msg.flags == 0 && msg.fee == 0);
            Ok((sent, msg.prefix))
        }
        Ok(OutAction::Standard) => panic!("unexpected fallback for an admitted send"),
        Err(error) => Err(error),
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn send_decode() {
    let version: i32 = any();
    let mode = any();
    let flags_len: u8 = any();
    let fee_len: u8 = any();
    kani::assume(flags_len <= 15 && fee_len <= 15);
    let available: u8 = any();
    let external = any();
    let tag = if any() { 0x0ec3c86d } else { any() };
    let msg = Message {
        prefix: any(),
        suffix: any(),
        reject_cell: false,
        expected_pos: if external { 3 } else { 14 },
        flags: any(),
        fee: any(),
    };
    let mut slice = SliceData {
        tag,
        mode,
        external,
        msg: msg.clone(),
        flags_len,
        fee_len,
        available,
        pos: 0,
        left: 0,
    };
    let actual = decode_action(&mut slice, version);
    if version < 8 || tag != 0x0ec3c86d {
        assert!(actual == Ok(OutAction::Standard));
        kani::cover!(version == 7 && tag == 0x0ec3c86d);
        return;
    }
    assert!(slice.pos == 0);
    if external {
        assert!(actual == Ok(OutAction::Send(mode, msg)));
        kani::cover!(version == 17);
        return;
    }
    if available < flags_len + fee_len {
        assert!(actual == Err(BlockError::Tagged(mode)));
        kani::cover!(flags_len <= available && mode == 2);
        return;
    }
    // Select the low bytes independently of the production accumulation loop.
    let flags = msg.flags & ((1u128 << (8 * flags_len)) - 1);
    let leading_zero = flags_len != 0 && flags < (1u128 << (8 * (flags_len - 1)));
    let expected = if version < 12 {
        0
    } else if leading_zero {
        4
    } else {
        flags
    };
    let Ok(OutAction::Send(sent, out)) = actual else { panic!("internal send missing") };
    assert!(sent == mode);
    assert!(out.prefix == msg.prefix && out.suffix == msg.suffix);
    assert!(out.flags == expected);
    assert!(out.fee == 0);
    kani::cover!(version == 11 && flags > 0);
    kani::cover!(version == 12 && leading_zero);
    kani::cover!(version == 17 && flags_len == 15 && fee_len == 15 && flags >= 1 << 119);
    kani::cover!(version == 17 && flags_len == 0 && fee_len == 0);
    kani::cover!(version == 17 && flags == 3 && !leading_zero && mode == 2);
}
