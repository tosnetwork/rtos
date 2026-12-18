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
//!
//! A fork's sum is computed as the reference computes it: amounts are added,
//! and extra-currency dictionaries are merged so that an empty side keeps
//! the other side's cell and only nodes the merge touches are re-encoded.
//! Every dictionary cell, extra-currency dictionaries included, must be read
//! to its end, and the walk is bounded by the reference's visit budget.
use rtos_block::{
    error, hm_label, Augmentable, BuilderData, Cell, Coins, CurrencyCollection, Deserializable,
    ExtraCurrencyCollection, IBitstring, ImportFees, InMsg, LabelReader, Message, MsgEnvelope,
    OutMsg, Result, Serializable, SliceData, UInt256, VarUInteger32,
};
use std::collections::HashMap;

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

/// The reference's budget of cell visits for one schema or augmentation pass.
const VISIT_BUDGET: usize = 10_000_000;

/// State of one descriptor check: cell visits charged against the budget,
/// node results already computed for a cell at a given key depth, and the
/// work spent merging extra-currency dictionaries.
///
/// A visit is charged every time a cell is reached, including a cell shared
/// by several parents, as the reference's pass counts it. A subtree already
/// checked is not walked again: its result is reused and its whole visit
/// count is charged at once, so a dictionary that shares subtrees to
/// describe more entries than the budget allows is refused after a walk over
/// its distinct cells only.
#[derive(Default)]
pub(super) struct Walk {
    visits: usize,
    merge_steps: usize,
    extras: HashMap<(UInt256, usize), (usize, bool)>,
    nodes: HashMap<(UInt256, usize), (usize, Option<Cell>)>,
}

impl Walk {
    fn charge(&mut self, visits: usize) -> Result<()> {
        self.visits = self.visits.saturating_add(visits);
        if self.visits > VISIT_BUDGET {
            return Err(malformed());
        }
        Ok(())
    }

    /// One node a merge rebuilds. A merge only follows entries whose cells
    /// were already charged as visits, so this bound is never the first to
    /// be reached; it keeps the merge bounded on its own.
    fn merge_step(&mut self) -> Result<()> {
        self.merge_steps = self.merge_steps.saturating_add(1);
        if self.merge_steps > VISIT_BUDGET {
            return Err(malformed());
        }
        Ok(())
    }
}

/// An augmentation the reference can add and validate natively.
pub(super) trait NativeExtra: Augmentable {
    /// The sum the reference computes for a fork: amounts added, extra
    /// currencies combined node by node. `None` when it cannot be stored.
    fn native_sum(&self, other: &Self, walk: &mut Walk) -> Result<Option<Self>>;
    /// Walks every extra-currency dictionary cell. `Err` when a cell does not
    /// have the dictionary's shape, is not read to its end, or the visit
    /// budget runs out; `Ok(false)` when an amount is not a minimally encoded
    /// positive amount.
    fn check_extras(&self, walk: &mut Walk) -> Result<bool>;
    /// Advances `slice` past an encoding of this type's shape, any amount
    /// encoding included; false when the shape is not there.
    fn skip_shape(slice: &mut SliceData) -> bool;
}

/// Skips a `VarUInteger 16`: a 4-bit byte count and that many bytes.
fn skip_amount(slice: &mut SliceData) -> bool {
    slice.get_next_int(4).is_ok_and(|len| slice.move_by(len as usize * 8).is_ok())
}

/// Skips a `CurrencyCollection`: an amount and an optional dictionary
/// reference.
fn skip_currencies(slice: &mut SliceData) -> bool {
    skip_amount(slice)
        && match slice.get_next_bit() {
            Ok(true) => slice.checked_drain_reference().is_ok(),
            Ok(false) => true,
            Err(_) => false,
        }
}

impl NativeExtra for CurrencyCollection {
    fn native_sum(&self, other: &Self, walk: &mut Walk) -> Result<Option<Self>> {
        let mut coins = self.coins;
        if !coins.add_checked(&other.coins) {
            return Ok(None);
        }
        let Some(root) = combine_extra(self.other.root(), other.other.root(), walk)? else {
            return Ok(None);
        };
        Ok(Some(CurrencyCollection { coins, other: ExtraCurrencyCollection::with_hashmap(root) }))
    }
    fn check_extras(&self, walk: &mut Walk) -> Result<bool> {
        match self.other.root() {
            Some(root) => check_extra_node(root, CURRENCY_KEY_BITS, walk),
            None => Ok(true),
        }
    }
    fn skip_shape(slice: &mut SliceData) -> bool {
        skip_currencies(slice)
    }
}

impl NativeExtra for ImportFees {
    fn native_sum(&self, other: &Self, walk: &mut Walk) -> Result<Option<Self>> {
        let mut fees_collected = self.fees_collected;
        if !fees_collected.add_checked(&other.fees_collected) {
            return Ok(None);
        }
        let Some(value_imported) = self.value_imported.native_sum(&other.value_imported, walk)?
        else {
            return Ok(None);
        };
        Ok(Some(ImportFees { fees_collected, value_imported }))
    }
    fn check_extras(&self, walk: &mut Walk) -> Result<bool> {
        self.value_imported.check_extras(walk)
    }
    fn skip_shape(slice: &mut SliceData) -> bool {
        skip_amount(slice) && skip_currencies(slice)
    }
}

/// Key length of an extra-currency dictionary.
const CURRENCY_KEY_BITS: usize = 32;

/// Bits of the byte count of a `VarUInteger 32`.
const CURRENCY_AMOUNT_LEN_BITS: usize = 5;

/// Checks the extra-currency subtree at `cell` with `bits` key bits left.
/// Every cell must be an ordinary cell read to its end; each amount is a
/// `VarUInteger 32`, and `Ok(false)` reports one that is not a minimally
/// encoded positive amount.
fn check_extra_node(cell: &Cell, bits: usize, walk: &mut Walk) -> Result<bool> {
    let key = (cell.repr_hash().clone(), bits);
    if let Some((visits, strict)) = walk.extras.get(&key).copied() {
        walk.charge(visits)?;
        return Ok(strict);
    }
    let before = walk.visits;
    walk.charge(1)?;
    let mut slice = SliceData::load_cell_ref(cell)?;
    let label = LabelReader::read_label(&mut slice, bits)?.remaining_bits();
    let rest = bits.checked_sub(label).ok_or_else(malformed)?;
    let strict = if rest == 0 {
        let len = slice.get_next_int(CURRENCY_AMOUNT_LEN_BITS)? as usize;
        let first = if len > 0 { slice.get_next_int(8)? } else { 0 };
        slice.move_by(len.saturating_sub(1).saturating_mul(8))?;
        ensure_read(&slice)?;
        len > 0 && first != 0
    } else {
        let left = slice.checked_drain_reference()?;
        let right = slice.checked_drain_reference()?;
        ensure_read(&slice)?;
        let left = check_extra_node(&left, rest - 1, walk)?;
        let right = check_extra_node(&right, rest - 1, walk)?;
        left && right
    };
    walk.extras.insert(key, (walk.visits.saturating_sub(before), strict));
    Ok(strict)
}

/// A dictionary node: a cell, or an edge of one whose leading label bits
/// were consumed by a merge.
enum Node {
    Cell(Cell),
    Edge(Vec<bool>, SliceData),
}

/// The label bits and the rest of `node`, a subtree with `bits` key bits.
fn open_node(node: Node, bits: usize) -> Result<(Vec<bool>, SliceData)> {
    match node {
        Node::Edge(label, body) => Ok((label, body)),
        Node::Cell(cell) => {
            let mut body = SliceData::load_cell(cell)?;
            let label = LabelReader::read_label(&mut body, bits)?;
            let bits = (0..label.remaining_bits())
                .map(|i| label.get_bit(i))
                .collect::<Result<Vec<_>>>()?;
            Ok((bits, body))
        }
    }
}

/// A label for an edge of `label` in a subtree of `max` key bits, encoded
/// the way the reference chooses among the label forms.
fn label_builder(label: &[bool], max: usize) -> Result<BuilderData> {
    let mut key = BuilderData::new();
    for bit in label {
        key.append_bit_bool(*bit)?;
    }
    hm_label(&SliceData::load_builder(key)?, max)
}

fn edge_cell(label: &[bool], max: usize, body: &SliceData) -> Result<Cell> {
    let mut builder = label_builder(label, max)?;
    builder.checked_append_references_and_data(body)?;
    builder.into_cell()
}

fn fork_cell(label: &[bool], max: usize, left: Cell, right: Cell) -> Result<Cell> {
    let mut builder = label_builder(label, max)?;
    builder.checked_append_reference(left)?;
    builder.checked_append_reference(right)?;
    builder.into_cell()
}

/// The sum of two positive extra-currency amounts at the front of `a` and
/// `b`, minimally encoded; `None` when it does not fit.
fn add_amounts(a: &mut SliceData, b: &mut SliceData) -> Result<Option<BuilderData>> {
    let mut sum = VarUInteger32::construct_from(a)?;
    *sum.value_mut() += VarUInteger32::construct_from(b)?.value();
    let mut builder = BuilderData::new();
    Ok(sum.write_to(&mut builder).is_ok().then_some(builder))
}

/// Merges two subtrees of `bits` key bits as the reference's dictionary
/// combination does: an empty side yields the other subtree's cell as it is,
/// equal keys add their amounts, and every node the merge rebuilds gets a
/// freshly encoded label. `Ok(None)` when an amount overflows. Recursion
/// depth is bounded by the key length: every level consumes a key bit.
fn combine_nodes(a: Node, b: Node, bits: usize, walk: &mut Walk) -> Result<Option<Cell>> {
    walk.merge_step()?;
    let (label_a, body_a) = open_node(a, bits)?;
    let (label_b, body_b) = open_node(b, bits)?;
    let common = label_a.iter().zip(&label_b).take_while(|(x, y)| x == y).count();
    let rest = |len: usize| bits.checked_sub(len).and_then(|r| r.checked_sub(1));
    if common < label_a.len() && common < label_b.len() {
        // Disjoint keys: both edges are shortened under a new fork.
        let child_bits = rest(common).ok_or_else(malformed)?;
        let a = edge_cell(&label_a[common + 1..], child_bits, &body_a)?;
        let b = edge_cell(&label_b[common + 1..], child_bits, &body_b)?;
        let (left, right) = if label_a[common] { (b, a) } else { (a, b) };
        return Ok(Some(fork_cell(&label_a[..common], bits, left, right)?));
    }
    if common == label_a.len() && common == label_b.len() {
        if common == bits {
            let Some(sum) = add_amounts(&mut body_a.clone(), &mut body_b.clone())? else {
                return Ok(None);
            };
            let mut builder = label_builder(&label_a, bits)?;
            builder.append_builder(&sum)?;
            return Ok(Some(builder.into_cell()?));
        }
        let child_bits = rest(common).ok_or_else(malformed)?;
        let mut children = Vec::with_capacity(2);
        for index in 0..2 {
            let a = Node::Cell(body_a.reference(index)?);
            let b = Node::Cell(body_b.reference(index)?);
            let Some(child) = combine_nodes(a, b, child_bits, walk)? else {
                return Ok(None);
            };
            children.push(child);
        }
        let right = children.pop().ok_or_else(malformed)?;
        let left = children.pop().ok_or_else(malformed)?;
        return Ok(Some(fork_cell(&label_a, bits, left, right)?));
    }
    // One label is a proper prefix of the other: that side is a fork, and
    // the longer edge merges into the child its next bit selects.
    let (fork_label, fork_body, long_label, long_body) = if common == label_a.len() {
        (label_a, body_a, label_b, body_b)
    } else {
        (label_b, body_b, label_a, body_a)
    };
    let child_bits = rest(common).ok_or_else(malformed)?;
    let selected = usize::from(long_label[common]);
    let edge = Node::Edge(long_label[common + 1..].to_vec(), long_body);
    let mut left = fork_body.reference(0)?;
    let mut right = fork_body.reference(1)?;
    let target = if selected == 0 { &mut left } else { &mut right };
    let Some(merged) = combine_nodes(Node::Cell(target.clone()), edge, child_bits, walk)? else {
        return Ok(None);
    };
    *target = merged;
    Ok(Some(fork_cell(&fork_label, bits, left, right)?))
}

/// The reference's sum of two extra-currency dictionaries: an empty side
/// keeps the other's root cell. `Ok(None)` when an amount overflows.
fn combine_extra(
    a: Option<&Cell>,
    b: Option<&Cell>,
    walk: &mut Walk,
) -> Result<Option<Option<Cell>>> {
    match (a, b) {
        (None, other) | (other, None) => Ok(Some(other.cloned())),
        (Some(a), Some(b)) => Ok(combine_nodes(
            Node::Cell(a.clone()),
            Node::Cell(b.clone()),
            CURRENCY_KEY_BITS,
            walk,
        )?
        .map(Some)),
    }
}

/// The outcome of checking a descriptor dictionary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DescrCheck {
    Valid,
    /// A cell does not have the dictionary's shape, is not read to its end,
    /// or the visit budget runs out: the reference's schema pass over the
    /// whole block refuses it.
    Malformed,
    /// The shape is right, but an augmentation is not the one the records
    /// and children evaluate to.
    Inconsistent,
}

/// A structural defect; the reference's schema pass refuses the block.
fn malformed() -> anyhow::Error {
    error!("descriptor dictionary cell does not have the expected shape")
}

/// The encoded augmentation at the front of `slice`, which is advanced past
/// it. `Err` for a structural defect, in the augmentation or in any cell of
/// its extra-currency dictionary; `Ok(None)` when it has the shape but is not
/// a valid augmentation.
fn take_extra<Y: NativeExtra>(slice: &mut SliceData, walk: &mut Walk) -> Result<Option<Cell>> {
    let mut extra = slice.clone();
    if !Y::skip_shape(slice) {
        return Err(malformed());
    }
    extra.shrink_by_remainder(slice);
    let mut strict = extra.clone();
    let Ok(value) = Y::construct_from(&mut strict) else {
        return Ok(None);
    };
    let extras_valid = value.check_extras(walk)?;
    if !fully_read(&strict) || !extras_valid {
        return Ok(None);
    }
    Ok(Some(extra.into_cell()?))
}

fn fully_read(slice: &SliceData) -> bool {
    slice.remaining_bits() == 0 && slice.remaining_references() == 0
}

fn ensure_read(slice: &SliceData) -> Result<()> {
    if fully_read(slice) {
        Ok(())
    } else {
        Err(malformed())
    }
}

/// Checks the subtree at `cell` with `bits` key bits left and returns its
/// encoded extra. `Err` for a structural defect or an exhausted budget,
/// `Ok(None)` for an inconsistent augmentation. Recursion depth is bounded
/// by the key length.
fn check_node<Y: NativeExtra>(
    cell: &Cell,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> Result<Option<Cell>> {
    let key = (cell.repr_hash().clone(), bits);
    if let Some((visits, extra)) = walk.nodes.get(&key).cloned() {
        walk.charge(visits)?;
        return Ok(extra);
    }
    let before = walk.visits;
    let extra = check_new_node(cell, bits, eval, walk)?;
    walk.nodes.insert(key, (walk.visits.saturating_sub(before), extra.clone()));
    Ok(extra)
}

fn check_new_node<Y: NativeExtra>(
    cell: &Cell,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> Result<Option<Cell>> {
    walk.charge(1)?;
    let mut slice = SliceData::load_cell_ref(cell)?;
    // Reads the whole label, its bits included, leaving the node body.
    let label = LabelReader::read_label(&mut slice, bits)?.remaining_bits();
    let rest = bits.checked_sub(label).ok_or_else(malformed)?;
    if rest == 0 {
        let extra = take_extra::<Y>(&mut slice, walk)?;
        let expected = eval(&mut slice)?;
        ensure_read(&slice)?;
        let (Some(extra), Some(expected)) = (extra, expected) else {
            return Ok(None);
        };
        return Ok((encoded(&expected)? == extra).then_some(extra));
    }
    let child_bits = rest - 1;
    let left = slice.checked_drain_reference()?;
    let right = slice.checked_drain_reference()?;
    let extra = take_extra::<Y>(&mut slice, walk)?;
    ensure_read(&slice)?;
    // Every node is read before any augmentation verdict, as the schema pass
    // runs over the whole block first.
    let left = check_node(&left, child_bits, eval, walk)?;
    let right = check_node(&right, child_bits, eval, walk)?;
    let (Some(extra), Some(left), Some(right)) = (extra, left, right) else {
        return Ok(None);
    };
    let left = Y::construct_from_cell(left)?;
    let Some(sum) = left.native_sum(&Y::construct_from_cell(right)?, walk)? else {
        return Ok(None);
    };
    Ok((encoded(&sum)? == extra).then_some(extra))
}

fn encoded(value: &impl Serializable) -> Result<Cell> {
    value.serialize()
}

/// Checks an augmented dictionary with optional root (`HashmapAugE`) whose
/// keys have `bits` bits. The dictionary cell must hold nothing else.
pub(super) fn check_dictionary<Y: NativeExtra>(
    dictionary: &Cell,
    bits: usize,
    eval: Eval<Y>,
) -> DescrCheck {
    let mut walk = Walk::default();
    let checked = (|| -> Result<bool> {
        let mut slice = SliceData::load_cell_ref(dictionary)?;
        let root = if slice.get_next_bit()? {
            let root = slice.checked_drain_reference()?;
            let extra = take_extra::<Y>(&mut slice, &mut walk)?;
            ensure_read(&slice)?;
            let root = check_node(&root, bits, eval, &mut walk)?;
            let (Some(extra), Some(root)) = (extra, root) else {
                return Ok(false);
            };
            return Ok(extra == root);
        } else {
            encoded(&Y::default())?
        };
        let extra = take_extra::<Y>(&mut slice, &mut walk)?;
        ensure_read(&slice)?;
        Ok(extra.is_some_and(|extra| extra == root))
    })();
    match checked {
        Ok(true) => DescrCheck::Valid,
        Ok(false) => DescrCheck::Inconsistent,
        Err(_) => DescrCheck::Malformed,
    }
}

/// Checks `descr`, an encoded InMsgDescr.
pub(super) fn check_in_msg_descr(descr: &Cell, global_version: u32) -> DescrCheck {
    let eval = |slice: &mut SliceData| import_fees(&InMsg::construct_from(slice)?, global_version);
    check_dictionary::<ImportFees>(descr, 256, &eval)
}

/// Checks `descr`, an encoded OutMsgDescr.
pub(super) fn check_out_msg_descr(descr: &Cell, global_version: u32) -> DescrCheck {
    let eval =
        |slice: &mut SliceData| export_value(&OutMsg::construct_from(slice)?, global_version);
    check_dictionary::<CurrencyCollection>(descr, 256, &eval)
}

#[cfg(test)]
#[path = "tests/test_descr_augmentation.rs"]
mod tests;
