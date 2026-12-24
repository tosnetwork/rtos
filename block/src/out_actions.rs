/*
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    error::BlockError,
    fail,
    messages::{Message, StateInit},
    types::{CurrencyCollection, ExtraCurrencyCollection},
    BuilderData, Cell, CellType, Deserializable, IBitstring, Result, Serializable, SliceData,
    UInt256,
};
use std::collections::LinkedList;

pub const ACTION_SEND_MSG: u32 = 0x0ec3c86d;
pub const ACTION_SET_CODE: u32 = 0xad4de08e;
pub const ACTION_RESERVE: u32 = 0x36e6b809;
pub const ACTION_CHANGE_LIB: u32 = 0x26fa1dd4;
pub const ACTION_CREATE_ACCOUNT: u32 = 0x4a435241;

#[cfg(test)]
#[path = "tests/test_out_actions.rs"]
mod tests;

/*
out_list_empty$_ = OutList 0;
out_list$_ {n:#} prev:^(OutList n) action:OutAction = OutList (n+1);
action_reserve#ad4de08e = OutAction;
action_send_msg#0ec3c86d out_msg:^Message = OutAction;
action_set_code#ad4de08e new_code:^Cell = OutAction;
*/

///
/// List of output actions
///
pub type OutActions = LinkedList<OutAction>;

/// The actions of a list, first to last. A list of more than `limit` is not read
/// further than one action above it, so that what lies deeper has no say.
pub fn unpack_out_action_slices(
    actions_cell: Cell,
    limit: usize,
) -> std::result::Result<Vec<SliceData>, (u32, crate::Error)> {
    let mut cell = actions_cell;
    let mut slices_rev = Vec::new();
    let mut n: u32 = 0;
    loop {
        if cell.cell_type() != crate::CellType::Ordinary {
            return Err((n, crate::error!("special cell in action list: {:?}", cell.cell_type())));
        }
        let mut slice = SliceData::load_cell(cell).map_err(|err| (n, err))?;
        if slice.is_empty_cell() {
            break;
        }
        let prev_cell = slice.checked_drain_reference().map_err(|err| (n, err))?;
        slices_rev.push(slice);
        cell = prev_cell;
        n += 1;
        if slices_rev.len() > limit {
            break;
        }
    }
    slices_rev.reverse();
    Ok(slices_rev)
}

/// The contents of a cell that a form refers to: only an ordinary cell has any.
fn load_ordinary(cell: Cell) -> Result<SliceData> {
    if cell.cell_type() != CellType::Ordinary {
        fail!("special cell in an action: {:?}", cell.cell_type())
    }
    SliceData::load_cell(cell)
}

/// anycast_info$_ depth:(#<= 30) { depth >= 1 } rewrite_pfx:(bits depth) = Anycast;
fn skip_maybe_anycast(slice: &mut SliceData) -> Result<()> {
    if slice.get_next_bit()? {
        let depth = slice.get_next_int(5)? as usize;
        if !(1..=30).contains(&depth) {
            fail!("anycast depth {depth}")
        }
        slice.move_by(depth)?;
    }
    Ok(())
}

/// The kinds of address that `skip_address` lets pass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressKind {
    Internal,
    External,
    Any,
}

fn skip_address(slice: &mut SliceData, kind: AddressKind) -> Result<()> {
    let tag = slice.get_next_int(2)?;
    let allowed = match kind {
        AddressKind::Internal => tag >= 2,
        AddressKind::External => tag < 2,
        AddressKind::Any => true,
    };
    if !allowed {
        fail!("address of the wrong kind")
    }
    match tag {
        // addr_none$00
        0 => {}
        // addr_extern$01 len:(## 9) external_address:(bits len)
        1 => {
            let len = slice.get_next_int(9)? as usize;
            slice.move_by(len)?;
        }
        // addr_std$10 anycast:(Maybe Anycast) workchain_id:int8 address:bits256
        2 => {
            skip_maybe_anycast(slice)?;
            slice.move_by(8 + 256)?;
        }
        // addr_var$11 anycast:(Maybe Anycast) addr_len:(## 9) workchain_id:int32
        //   address:(bits addr_len)
        _ => {
            skip_maybe_anycast(slice)?;
            let len = slice.get_next_int(9)? as usize;
            slice.move_by(32 + len)?;
        }
    }
    Ok(())
}

/// Any address, which is what a message to send may name as its source.
pub fn skip_source_address(slice: &mut SliceData) -> Result<()> {
    skip_address(slice, AddressKind::Any)
}

/// var_uint$_ {n:#} len:(#< n) value:(uint (len * 8)) = VarUInteger n;
/// With n = 16. The length does not have to be minimal.
fn skip_var_uint_16(slice: &mut SliceData) -> Result<()> {
    let len = slice.get_next_int(4)? as usize;
    slice.move_by(len * 8)
}

/// A state in a cell of its own takes the whole cell.
fn check_state_cell(cell: Cell) -> Result<()> {
    let mut state = load_ordinary(cell)?;
    StateInit::skip(&mut state)?;
    if !state.is_empty_cell() {
        fail!("trailing data after a state in a cell of its own")
    }
    Ok(())
}

/// Checks the form of a message to send, but not the extra currencies in it, and tells
/// how many cells that takes. The codecs of `Message` are more lenient, and refuse an
/// external source, which here is well formed and refused only when the action runs.
///
/// int_msg_info$0 ihr_disabled:Bool bounce:Bool bounced:Bool src:MsgAddress
///   dest:MsgAddressInt value:CurrencyCollection extra_flags:(VarUInteger 16)
///   fwd_fee:Tomis created_lt:uint64 created_at:uint32 = CommonMsgInfoRelaxed;
/// ext_out_msg_info$11 src:MsgAddress dest:MsgAddressExt
///   created_lt:uint64 created_at:uint32 = CommonMsgInfoRelaxed;
/// message$_ {X:Type} info:CommonMsgInfoRelaxed init:(Maybe (Either StateInit ^StateInit))
///   body:(Either X ^X) = MessageRelaxed X;
pub fn check_message_to_send(cell: Cell) -> Result<usize> {
    let mut cells = 1;
    let mut slice = load_ordinary(cell)?;
    if !slice.get_next_bit()? {
        slice.move_by(3)?;
        skip_source_address(&mut slice)?;
        skip_address(&mut slice, AddressKind::Internal)?;
        skip_var_uint_16(&mut slice)?;
        ExtraCurrencyCollection::skip(&mut slice)?;
        skip_var_uint_16(&mut slice)?;
        skip_var_uint_16(&mut slice)?;
    } else if slice.get_next_bit()? {
        skip_source_address(&mut slice)?;
        skip_address(&mut slice, AddressKind::External)?;
    } else {
        fail!("inbound external message to send")
    }
    slice.move_by(64 + 32)?;
    if slice.get_next_bit()? {
        if slice.get_next_bit()? {
            check_state_cell(slice.checked_drain_reference()?)?;
            cells += 1;
        } else {
            StateInit::skip(&mut slice)?;
        }
    }
    // What follows in the cell is the body, unless that is in a cell of its own.
    if slice.get_next_bit()? {
        load_ordinary(slice.checked_drain_reference()?)?;
        cells += 1;
        if !slice.is_empty_cell() {
            fail!("trailing data after a message with its body in a cell of its own")
        }
    }
    Ok(cells)
}

///
/// Implementation of Serializable for OutActions
///
impl Serializable for OutActions {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        let mut builder = BuilderData::new();

        for action in self.iter() {
            let mut next_builder = BuilderData::new();

            next_builder.checked_append_reference(builder.into_cell()?)?;
            action.write_to(&mut next_builder)?;

            builder = next_builder;
        }

        cell.append_builder(&builder)?;
        Ok(())
    }
}

///
/// Implementation of Deserializable for OutActions
///
impl Deserializable for OutActions {
    fn read_from(&mut self, cell: &mut SliceData) -> Result<()> {
        let root = cell.clone().into_cell()?;
        let action_slices = unpack_out_action_slices(root, usize::MAX)
            .map_err(|(pos, err)| crate::error!("action list invalid at position {pos}: {err}"))?;
        for mut action_slice in action_slices {
            self.push_back(OutAction::construct_from(&mut action_slice)?);
        }
        Ok(())
    }
}

///
/// Enum OutAction
///
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum OutAction {
    ///
    /// Action for send message
    ///
    SendMsg { mode: u8, out_msg: Message },

    ///
    /// Action for set new code of smart-contract
    ///
    SetCode { new_code: Cell },

    ///
    /// Action for reserving some account balance.
    /// It is roughly equivalent to creating an output
    /// message carrying x nanocoins to oneself, so that
    /// the subsequent output actions would not be able
    /// to spend more money than the remainder.
    ///
    ReserveCurrency { mode: u8, value: CurrencyCollection },

    ///
    /// Action for change library.
    ///
    ChangeLibrary { mode: u8, code: Option<Cell>, hash: Option<UInt256> },

    #[default]
    None,
}

/// Flags of SendMsg action
pub const SENDMSG_ORDINARY: u8 = 0;
pub const SENDMSG_PAY_FEE_SEPARATELY: u8 = 1;
pub const SENDMSG_IGNORE_ERROR: u8 = 2;
pub const SENDMSG_BOUNCE_IF_FAIL: u8 = 16;
pub const SENDMSG_DELETE_IF_EMPTY: u8 = 32;
pub const SENDMSG_REMAINING_MSG_BALANCE: u8 = 64;
pub const SENDMSG_ALL_BALANCE: u8 = 128;
//mask for cheking valid flags
pub const SENDMSG_VALID_FLAGS: u8 = SENDMSG_ORDINARY
    | SENDMSG_PAY_FEE_SEPARATELY
    | SENDMSG_IGNORE_ERROR
    | SENDMSG_BOUNCE_IF_FAIL
    | SENDMSG_DELETE_IF_EMPTY
    | SENDMSG_REMAINING_MSG_BALANCE
    | SENDMSG_ALL_BALANCE;

/// variants of reserve action
pub const RESERVE_EXACTLY: u8 = 0;
pub const RESERVE_ALL_BUT: u8 = 1;
pub const RESERVE_IGNORE_ERROR: u8 = 2;
pub const RESERVE_PLUS_ORIG: u8 = 4;
pub const RESERVE_REVERSE: u8 = 8;
pub const RESERVE_BOUNCE_IF_FAIL: u8 = 16;
pub const RESERVE_VALID_MODES: u8 = RESERVE_EXACTLY
    | RESERVE_ALL_BUT
    | RESERVE_IGNORE_ERROR
    | RESERVE_PLUS_ORIG
    | RESERVE_REVERSE
    | RESERVE_BOUNCE_IF_FAIL;

pub const CHANGE_LIB_MODE: u8 = 0;
pub const SET_LIB_CODE_MODE: u8 = 1;
pub const CHANGE_SET_LIB_MASK: u8 = 1;

pub const SET_LIB_CODE_REMOVE: u8 = 0;
pub const SET_LIB_CODE_ADD_PRIVATE: u8 = 1;
pub const SET_LIB_CODE_ADD_PUBLIC: u8 = 2;
pub const SET_LIB_CODE_ADD_PRIVATE_OR_PUBLIC_MASK: u8 = 3;
pub const CHANGE_SET_LIB_BOUNCE_IF_FAIL: u8 = 16;
pub const CHANGE_SET_LIB_VALID_MODES: u8 =
    CHANGE_SET_LIB_BOUNCE_IF_FAIL | SET_LIB_CODE_ADD_PRIVATE_OR_PUBLIC_MASK;

///
/// Implementation of Output Actions
///
impl OutAction {
    ///
    /// Create new instance OutAction::ActionSend
    ///
    pub fn new_send(mode: u8, out_msg: Message) -> Self {
        OutAction::SendMsg { mode, out_msg }
    }

    ///
    /// Create new instance OutAction::ActionCode
    ///
    pub fn new_set(new_code: Cell) -> Self {
        OutAction::SetCode { new_code }
    }

    ///
    /// Create new instance OutAction::ReserveCurrency
    ///
    pub fn new_reserve(mode: u8, value: CurrencyCollection) -> Self {
        OutAction::ReserveCurrency { mode, value }
    }

    ///
    /// Create new instance OutAction::ChangeLibrary
    ///
    pub fn new_change_library(mode: u8, code: Option<Cell>, hash: Option<UInt256>) -> Self {
        OutAction::ChangeLibrary { mode, code, hash }
    }
}

impl Serializable for OutAction {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        match self {
            OutAction::SendMsg { mode, out_msg } => {
                ACTION_SEND_MSG.write_to(cell)?; // tag
                mode.write_to(cell)?;
                cell.checked_append_reference(out_msg.serialize()?)?;
            }
            OutAction::SetCode { new_code } => {
                ACTION_SET_CODE.write_to(cell)?; //tag
                cell.checked_append_reference(new_code.clone())?;
            }
            OutAction::ReserveCurrency { mode, value } => {
                ACTION_RESERVE.write_to(cell)?; // tag
                mode.write_to(cell)?;
                value.write_to(cell)?;
            }
            OutAction::ChangeLibrary { mode, code, hash } => {
                ACTION_CHANGE_LIB.write_to(cell)?; // tag
                mode.write_to(cell)?;
                if let Some(value) = hash {
                    value.write_to(cell)?;
                }
                if let Some(value) = code {
                    cell.checked_append_reference(value.clone())?;
                }
            }
            OutAction::None => fail!(BlockError::InvalidOperation("self is None".to_string())),
        }
        Ok(())
    }
}

impl Deserializable for OutAction {
    /// An action to create an account is well formed, see `skip`, but only workchains
    /// of a custom engine carry it out and there are none here: it is not constructed.
    fn construct_from(slice: &mut SliceData) -> Result<Self> {
        let tag = slice.get_next_u32()?;
        let action = match tag {
            ACTION_SEND_MSG => {
                let mode = slice.get_next_byte()?;
                match Message::construct_from_reference(slice) {
                    Ok(out_msg) => OutAction::new_send(mode, out_msg),
                    Err(err) => fail!(BlockError::OutActionError(err, mode)),
                }
            }
            ACTION_SET_CODE => OutAction::new_set(slice.checked_drain_reference()?),
            ACTION_RESERVE => {
                let mode = slice.get_next_byte()?;
                match Deserializable::construct_from(slice) {
                    Ok(value) => OutAction::new_reserve(mode, value),
                    Err(err) => fail!(BlockError::OutActionError(err, mode)),
                }
            }
            ACTION_CHANGE_LIB => {
                let mode = slice.get_next_byte()?;
                if mode & CHANGE_SET_LIB_MASK == CHANGE_LIB_MODE {
                    match UInt256::construct_from(slice) {
                        Ok(hash) => OutAction::new_change_library(mode, None, Some(hash)),
                        Err(err) => fail!(BlockError::OutActionError(err, mode)),
                    }
                } else {
                    match slice.checked_drain_reference() {
                        Ok(code) => OutAction::new_change_library(mode, Some(code), None),
                        Err(err) => fail!(BlockError::OutActionError(err, mode)),
                    }
                }
            }
            tag => fail!(BlockError::InvalidConstructorTag { t: tag, s: "OutAction".to_string() }),
        };
        Ok(action)
    }
    fn skip(slice: &mut SliceData) -> Result<()> {
        let tag = slice.get_next_u32()?;
        match tag {
            ACTION_SEND_MSG => {
                let mode = slice.get_next_byte()?;
                let out_msg_cell = slice.checked_drain_reference()?;
                if let Err(err) = check_message_to_send(out_msg_cell) {
                    fail!(BlockError::OutActionError(err, mode))
                }
            }
            ACTION_SET_CODE => {
                slice.checked_drain_reference()?;
            }
            ACTION_RESERVE => {
                let mode = slice.get_next_byte()?;
                if let Err(err) = CurrencyCollection::skip(slice) {
                    fail!(BlockError::OutActionError(err, mode))
                }
            }
            ACTION_CHANGE_LIB => {
                let mode = slice.get_next_byte()?;
                if mode & CHANGE_SET_LIB_MASK == CHANGE_LIB_MODE {
                    if let Err(err) = slice.move_by(256) {
                        fail!(BlockError::OutActionError(err, mode))
                    }
                } else if let Err(err) = slice.checked_drain_reference() {
                    fail!(BlockError::OutActionError(err, mode))
                }
            }
            // mode:(## 8) dest_addr:bits256 state_init:^StateInit value:Tomis body:(Maybe ^Cell)
            ACTION_CREATE_ACCOUNT => {
                slice.move_by(8 + 256)?;
                check_state_cell(slice.checked_drain_reference()?)?;
                skip_var_uint_16(slice)?;
                if slice.get_next_bit()? {
                    slice.checked_drain_reference()?;
                }
            }
            tag => fail!(BlockError::InvalidConstructorTag { t: tag, s: "OutAction".to_string() }),
        }
        Ok(())
    }
}
