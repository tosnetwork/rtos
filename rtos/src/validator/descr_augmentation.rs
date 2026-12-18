// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Augmentation checks of a candidate's InMsgDescr and OutMsgDescr.
//!
//! Every leaf must carry exactly the augmentation its record evaluates to,
//! every fork exactly the sum of its children, and the dictionary root the
//! extra of its root node. Values are compared as encoded, so a stored
//! augmentation that decodes to the right amount with another encoding is
//! also invalid. A record the reference cannot evaluate (an IHR import, a
//! final delivery whose declared fee differs from the envelope's remaining
//! forwarding fee, a transit fee above it, a non-internal message) makes the
//! whole dictionary invalid.
use rtos_block::{
    Augmentable, Cell, Coins, CurrencyCollection, Deserializable, ImportFees, InMsg, LabelReader,
    Message, MsgEnvelope, OutMsg, Result, Serializable, SliceData,
};

/// The global version from which the legacy IHR fee no longer adds to the
/// imported or exported value.
const IHR_FEE_RETIRED_VERSION: u32 = 12;

/// A dictionary's leaf evaluator. `None` means the record has no valid
/// augmentation.
type Eval<'a, Y> = &'a dyn Fn(&mut SliceData) -> Result<Option<Y>>;

/// Message value plus the legacy IHR fee (zero from version 12) and the
/// remaining forwarding fee; `None` for a non-internal message or overflow.
fn carried_value(
    msg: &Message,
    remaining: &Coins,
    global_version: u32,
) -> Option<CurrencyCollection> {
    let header = msg.int_header()?;
    let mut value = header.value.clone();
    if global_version < IHR_FEE_RETIRED_VERSION && !value.coins.add_checked(&header.extra_flags) {
        return None;
    }
    value.coins.add_checked(remaining).then_some(value)
}

fn import_through(
    env: &MsgEnvelope,
    fees_collected: Coins,
    global_version: u32,
) -> Result<Option<ImportFees>> {
    let msg = env.read_message()?;
    Ok(carried_value(&msg, env.fwd_fee_remaining(), global_version)
        .map(|value_imported| ImportFees { fees_collected, value_imported }))
}

/// A discarded message: its forwarding fee is both collected and imported.
fn discarded(fwd_fee: Coins) -> ImportFees {
    let value_imported = CurrencyCollection { coins: fwd_fee, ..Default::default() };
    ImportFees { fees_collected: fwd_fee, value_imported }
}

/// The import fees the reference evaluates for one InMsgDescr record.
pub(super) fn import_fees(msg: &InMsg, global_version: u32) -> Result<Option<ImportFees>> {
    Ok(match msg {
        InMsg::External(_) => Some(ImportFees::default()),
        InMsg::IHR(_) | InMsg::None => None,
        InMsg::Immediate(x) => Some(ImportFees {
            fees_collected: *x.fwd_fee(),
            value_imported: CurrencyCollection::default(),
        }),
        InMsg::Final(x) => {
            let env = x.read_envelope_message()?;
            if env.fwd_fee_remaining() != x.fwd_fee() {
                return Ok(None);
            }
            import_through(&env, *env.fwd_fee_remaining(), global_version)?
        }
        InMsg::DeferredFinal(x) => {
            let env = x.read_envelope_message()?;
            if env.fwd_fee_remaining() != x.fwd_fee() {
                return Ok(None);
            }
            import_through(&env, *env.fwd_fee_remaining(), global_version)?
        }
        InMsg::Transit(x) => {
            let env = x.read_in_message()?;
            if x.transit_fee() > env.fwd_fee_remaining() {
                return Ok(None);
            }
            import_through(&env, *x.transit_fee(), global_version)?
        }
        InMsg::DeferredTransit(x) => {
            import_through(&x.read_in_envelope_message()?, Coins::default(), global_version)?
        }
        InMsg::DiscardedFinal(x) => Some(discarded(*x.fwd_fee())),
        InMsg::DiscardedTransit(x) => Some(discarded(*x.fwd_fee())),
    })
}

/// The exported value the reference evaluates for one OutMsgDescr record.
pub(super) fn export_value(
    msg: &OutMsg,
    global_version: u32,
) -> Result<Option<CurrencyCollection>> {
    let env = match msg {
        OutMsg::None => return Ok(None),
        OutMsg::External(_)
        | OutMsg::Immediate(_)
        | OutMsg::DequeueImmediate(_)
        | OutMsg::Dequeue(_)
        | OutMsg::DequeueShort(_) => return Ok(Some(CurrencyCollection::default())),
        OutMsg::New(x) => x.read_out_message()?,
        OutMsg::Transit(x) => x.read_out_message()?,
        OutMsg::TransitRequeued(x) => x.read_out_message()?,
        OutMsg::NewDefer(x) => x.read_out_message()?,
        OutMsg::DeferredTransit(x) => x.read_out_message()?,
    };
    let msg = env.read_message()?;
    Ok(carried_value(&msg, env.fwd_fee_remaining(), global_version))
}

/// The encoded augmentation at the front of `slice`, which is advanced past it.
fn take_extra<Y: Deserializable>(slice: &mut SliceData) -> Result<Cell> {
    let mut extra = slice.clone();
    Y::construct_from(slice)?;
    extra.shrink_by_remainder(slice);
    extra.into_cell()
}

fn encoded(value: &impl Serializable) -> Result<Cell> {
    value.serialize()
}

/// Checks the subtree at `cell` with `bits` key bits left; returns its encoded
/// extra when every node is consistent.
fn check_node<Y: Augmentable>(cell: &Cell, bits: usize, eval: Eval<Y>) -> Result<Option<Cell>> {
    let mut slice = SliceData::load_cell_ref(cell)?;
    // Reads the whole label, its bits included, leaving the node body.
    let label = LabelReader::read_label(&mut slice, bits)?.remaining_bits();
    let Some(rest) = bits.checked_sub(label) else {
        return Ok(None);
    };
    if rest == 0 {
        let extra = take_extra::<Y>(&mut slice)?;
        let Some(expected) = eval(&mut slice)? else {
            return Ok(None);
        };
        return Ok((encoded(&expected)? == extra).then_some(extra));
    }
    let child_bits = rest - 1;
    let left = slice.checked_drain_reference()?;
    let right = slice.checked_drain_reference()?;
    let Some(left) = check_node(&left, child_bits, eval)? else {
        return Ok(None);
    };
    let Some(right) = check_node(&right, child_bits, eval)? else {
        return Ok(None);
    };
    let extra = take_extra::<Y>(&mut slice)?;
    let mut sum = Y::construct_from_cell(left)?;
    if !sum.calc(&Y::construct_from_cell(right)?)? {
        return Ok(None);
    }
    Ok((encoded(&sum)? == extra).then_some(extra))
}

/// Checks an augmented dictionary with optional root (`HashmapAugE`) whose
/// keys have `bits` bits.
pub(super) fn check_dictionary<Y: Augmentable>(
    dictionary: &Cell,
    bits: usize,
    eval: Eval<Y>,
) -> Result<bool> {
    let mut slice = SliceData::load_cell_ref(dictionary)?;
    if slice.get_next_bit()? {
        let root = slice.checked_drain_reference()?;
        let Some(root_extra) = check_node(&root, bits, eval)? else {
            return Ok(false);
        };
        Ok(take_extra::<Y>(&mut slice)? == root_extra)
    } else {
        Ok(take_extra::<Y>(&mut slice)? == encoded(&Y::default())?)
    }
}

/// Whether `descr`, an encoded InMsgDescr, passes the augmentation checks.
pub(super) fn in_msg_descr_is_valid(descr: &Cell, global_version: u32) -> bool {
    let eval = |slice: &mut SliceData| import_fees(&InMsg::construct_from(slice)?, global_version);
    check_dictionary::<ImportFees>(descr, 256, &eval).unwrap_or(false)
}

/// Whether `descr`, an encoded OutMsgDescr, passes the augmentation checks.
pub(super) fn out_msg_descr_is_valid(descr: &Cell, global_version: u32) -> bool {
    let eval =
        |slice: &mut SliceData| export_value(&OutMsg::construct_from(slice)?, global_version);
    check_dictionary::<CurrencyCollection>(descr, 256, &eval).unwrap_or(false)
}
