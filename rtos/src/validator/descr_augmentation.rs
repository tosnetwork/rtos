// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Augmentation checks of a candidate's InMsgDescr, OutMsgDescr,
//! ShardAccountBlocks and ShardFees.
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
    config_param_schema::{tlb_type_pass, TlbProfile, TlbType},
    error, hm_label, Augmentable, BuilderData, Cell, CellType, Coins, CurrencyCollection,
    Deserializable, ExtraCurrencyCollection, IBitstring, ImportFees, InMsg, LabelReader, Message,
    MsgEnvelope, OutMsg, Result, Serializable, ShardFeeCreated, SliceData, UInt256, VarUInteger32,
};
use std::collections::HashMap;

/// The global version from which the legacy IHR fee no longer adds to the
/// imported or exported value.
const IHR_FEE_RETIRED_VERSION: u32 = 12;

/// A dictionary's leaf evaluator. `None` means the record has no valid
/// augmentation. An evaluator that validates the record itself charges the
/// cells it follows to the walk.
type Eval<'a, Y> = &'a dyn Fn(&mut SliceData, &mut Walk) -> Result<Option<Y>>;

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

/// The visit budget ran out. It is told apart from a structural defect only
/// inside a record walk, which stops at a defect but not at the budget.
#[derive(Debug)]
struct Exhausted;

impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("descriptor visit budget exhausted")
    }
}

impl std::error::Error for Exhausted {}

fn exhausted(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Exhausted>().is_some()
}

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
pub(super) struct Walk {
    budget: usize,
    visits: usize,
    merge_steps: usize,
    extras: HashMap<(UInt256, usize), (usize, bool)>,
    nodes: HashMap<(UInt256, usize, Scope), (usize, Option<Cell>)>,
    records: HashMap<(UInt256, RecordRef), usize>,
    follow_records: Option<Records>,
    /// The dictionary whose nodes are being checked; a node result holds
    /// only for the dictionary type it was computed under.
    scope: Scope,
}

/// The dictionary type a node is checked as.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Scope {
    /// The descriptor or ShardAccountBlocks dictionary being checked.
    Outer,
    /// The transactions dictionary of one AccountBlock.
    AccountTransactions,
}

impl Default for Walk {
    fn default() -> Self {
        Self::with_budget(VISIT_BUDGET)
    }
}

impl Walk {
    fn with_budget(budget: usize) -> Self {
        Self {
            budget,
            visits: 0,
            merge_steps: 0,
            extras: HashMap::new(),
            nodes: HashMap::new(),
            records: HashMap::new(),
            follow_records: None,
            scope: Scope::Outer,
        }
    }

    fn charge(&mut self, visits: usize) -> Result<()> {
        self.visits = self.visits.saturating_add(visits);
        if self.visits > self.budget {
            return Err(anyhow::Error::new(Exhausted));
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

impl NativeExtra for ShardFeeCreated {
    fn native_sum(&self, other: &Self, walk: &mut Walk) -> Result<Option<Self>> {
        let Some(fees) = self.fees.native_sum(&other.fees, walk)? else {
            return Ok(None);
        };
        let Some(create) = self.create.native_sum(&other.create, walk)? else {
            return Ok(None);
        };
        Ok(Some(ShardFeeCreated { fees, create }))
    }
    fn check_extras(&self, walk: &mut Walk) -> Result<bool> {
        let fees = self.fees.check_extras(walk)?;
        let create = self.create.check_extras(walk)?;
        Ok(fees && create)
    }
    fn skip_shape(slice: &mut SliceData) -> bool {
        skip_currencies(slice) && skip_currencies(slice)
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

/// A cell a descriptor record references, by the type the reference's
/// handwritten validation reads it as.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RecordRef {
    Message,
    Envelope,
    Transaction,
    HashUpdate,
    InMsg,
}

/// The record walker of a descriptor: walks one record as the reference's
/// handwritten validation does, charging every cell it follows.
pub(super) type Records = fn(&mut SliceData, &mut Walk) -> Result<()>;

/// A descriptor record the reference's handwritten validation refuses.
#[derive(Debug)]
struct RecordInvalid;

impl std::fmt::Display for RecordInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("descriptor record failed the handwritten validity tests")
    }
}

impl std::error::Error for RecordInvalid {}

fn record_invalid(error: &anyhow::Error) -> bool {
    error.downcast_ref::<RecordInvalid>().is_some()
}

/// Validates the record at the front of `slice` with the reference's
/// handwritten rules, in its order: every `^X` reference costs one visit
/// plus the visits of `X`, and an extra-currency dictionary costs a visit
/// per cell. A plain `^Cell` costs nothing. A cell already walked under the
/// same type is charged its stored count without a second walk.
///
/// An exhausted budget is reported as such; any other failure refuses the
/// record, as the reference's pass stops at it.
fn charge_record(records: Records, slice: &SliceData, walk: &mut Walk) -> Result<()> {
    match records(&mut slice.clone(), walk) {
        Err(error) if exhausted(&error) => Err(error),
        Err(_) => Err(anyhow::Error::new(RecordInvalid)),
        Ok(()) => Ok(()),
    }
}

/// Follows a reference to `kind`: one visit for the cell, then its fields,
/// which must fill it exactly. A message, an envelope or a transaction is
/// validated by the handwritten profile of the schema walker, whose visit
/// count is the reference's.
fn follow(slice: &mut SliceData, kind: RecordRef, walk: &mut Walk) -> Result<()> {
    let cell = slice.checked_drain_reference()?;
    let typed = match kind {
        RecordRef::Message => Some(TlbType::Message),
        RecordRef::Envelope => Some(TlbType::MsgEnvelope),
        RecordRef::Transaction => Some(TlbType::Transaction),
        RecordRef::HashUpdate | RecordRef::InMsg => None,
    };
    if let Some(typed) = typed {
        return validate_typed(&cell, kind, typed, walk);
    }
    let key = (cell.repr_hash().clone(), kind);
    if let Some(visits) = walk.records.get(&key).copied() {
        return walk.charge(visits);
    }
    let before = walk.visits;
    walk.charge(1)?;
    if cell.cell_type() != CellType::Ordinary {
        return Err(malformed());
    }
    let mut body = SliceData::load_cell_ref(&cell)?;
    if kind == RecordRef::HashUpdate {
        if body.get_next_int(8)? != HASH_UPDATE_TAG {
            return Err(malformed());
        }
        body.move_by(512)?;
    } else {
        in_msg_record(&mut body, walk)?;
    }
    ensure_read(&body)?;
    walk.records.insert(key, walk.visits.saturating_sub(before));
    Ok(())
}

/// Runs the handwritten validator of `typed` over `cell` within the
/// remaining budget and charges its visits. A result is reused for a cell
/// already validated as `kind`.
fn validate_typed(cell: &Cell, kind: RecordRef, typed: TlbType, walk: &mut Walk) -> Result<()> {
    let key = (cell.repr_hash().clone(), kind);
    if let Some(visits) = walk.records.get(&key).copied() {
        return walk.charge(visits);
    }
    let remaining = walk.budget.saturating_sub(walk.visits);
    let pass = tlb_type_pass(
        typed,
        TlbProfile::Handwritten,
        cell.clone(),
        u32::try_from(remaining).unwrap_or(u32::MAX),
    );
    let visits = usize::try_from(pass.visits).map_err(|_| malformed())?;
    walk.charge(visits)?;
    if !pass.accepted {
        return Err(malformed());
    }
    walk.records.insert(key, visits);
    Ok(())
}

/// Tag of a `HASH_UPDATE` cell.
const HASH_UPDATE_TAG: u64 = 0x72;

/// Skips a `Tomis` amount of a record, a `VarUInteger 16`. The handwritten
/// validator refuses an amount whose first byte is zero.
fn skip_amount_field(slice: &mut SliceData) -> Result<()> {
    let len = slice.get_next_int(4)? as usize;
    if len > 0 && slice.get_next_int(8)? == 0 {
        return Err(malformed());
    }
    slice.move_by(len.saturating_sub(1).saturating_mul(8))
}

/// Walks an `InMsg` record, inline in an InMsgDescr leaf or referenced as a
/// reimport by an OutMsgDescr record.
fn in_msg_record(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    use RecordRef::{Envelope, Message, Transaction};
    match slice.get_next_int(3)? {
        // msg_import_ext$000 msg transaction
        0 => {
            follow(slice, Message, walk)?;
            follow(slice, Transaction, walk)
        }
        // msg_import_ihr$010 msg transaction ihr_fee proof_created:^Cell
        2 => {
            follow(slice, Message, walk)?;
            follow(slice, Transaction, walk)?;
            skip_amount_field(slice)?;
            slice.checked_drain_reference().map(drop)
        }
        // msg_import_imm$011 and msg_import_fin$100: in_msg transaction fwd_fee
        3 | 4 => {
            follow(slice, Envelope, walk)?;
            follow(slice, Transaction, walk)?;
            skip_amount_field(slice)
        }
        // msg_import_tr$101 in_msg out_msg transit_fee
        5 => {
            follow(slice, Envelope, walk)?;
            follow(slice, Envelope, walk)?;
            skip_amount_field(slice)
        }
        // msg_discard_fin$110 in_msg transaction_id fwd_fee
        6 => {
            follow(slice, Envelope, walk)?;
            slice.move_by(64)?;
            skip_amount_field(slice)
        }
        // msg_discard_tr$111 in_msg transaction_id fwd_fee proof_delivered
        7 => {
            follow(slice, Envelope, walk)?;
            slice.move_by(64)?;
            skip_amount_field(slice)?;
            slice.checked_drain_reference().map(drop)
        }
        _ => match slice.get_next_int(2)? {
            // msg_import_deferred_fin$00100 in_msg transaction fwd_fee
            0 => {
                follow(slice, Envelope, walk)?;
                follow(slice, Transaction, walk)?;
                skip_amount_field(slice)
            }
            // msg_import_deferred_tr$00101 in_msg out_msg
            1 => {
                follow(slice, Envelope, walk)?;
                follow(slice, Envelope, walk)
            }
            _ => Err(malformed()),
        },
    }
}

/// Walks an `OutMsg` record.
fn out_msg_record(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    use RecordRef::{Envelope, InMsg, Message, Transaction};
    match slice.get_next_int(3)? {
        // msg_export_ext$000 msg transaction
        0 => {
            follow(slice, Message, walk)?;
            follow(slice, Transaction, walk)
        }
        // msg_export_new$001 out_msg transaction
        1 => {
            follow(slice, Envelope, walk)?;
            follow(slice, Transaction, walk)
        }
        // msg_export_imm$010 out_msg transaction reimport
        2 => {
            follow(slice, Envelope, walk)?;
            follow(slice, Transaction, walk)?;
            follow(slice, InMsg, walk)
        }
        // msg_export_tr$011, msg_export_deq_imm$100, msg_export_tr_req$111:
        // out_msg and the imported or reimported record
        3 | 4 | 7 => {
            follow(slice, Envelope, walk)?;
            follow(slice, InMsg, walk)
        }
        5 => match slice.get_next_int(2)? {
            // msg_export_new_defer$10100 out_msg transaction
            0 => {
                follow(slice, Envelope, walk)?;
                follow(slice, Transaction, walk)
            }
            // msg_export_deferred_tr$10101 out_msg imported
            1 => {
                follow(slice, Envelope, walk)?;
                follow(slice, InMsg, walk)
            }
            _ => Err(malformed()),
        },
        _ => {
            if slice.get_next_bit()? {
                // msg_export_deq_short$1101 holds no reference
                slice.move_by(256 + 32 + 64 + 64)
            } else {
                // msg_export_deq$1100 out_msg import_block_lt:uint63
                follow(slice, Envelope, walk)?;
                slice.move_by(63)
            }
        }
    }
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
    let key = (cell.repr_hash().clone(), bits, walk.scope);
    if let Some((visits, extra)) = walk.nodes.get(&key).cloned() {
        walk.charge(visits)?;
        return Ok(extra);
    }
    let before = walk.visits;
    let extra = check_new_node(cell, bits, eval, walk)?;
    walk.nodes.insert(key, (walk.visits.saturating_sub(before), extra.clone()));
    Ok(extra)
}

/// A node cell: one visit, an ordinary cell holding the node and nothing
/// else.
fn check_new_node<Y: NativeExtra>(
    cell: &Cell,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> Result<Option<Cell>> {
    walk.charge(1)?;
    if cell.cell_type() != CellType::Ordinary {
        return Err(malformed());
    }
    let mut slice = SliceData::load_cell_ref(cell)?;
    let extra = check_node_body(&mut slice, bits, eval, walk)?;
    ensure_read(&slice)?;
    Ok(extra)
}

/// Checks the node at the front of `slice`, label included, and advances
/// `slice` past it. A node is a cell of its own except for the root of an
/// inline dictionary, which other fields may follow.
fn check_node_body<Y: NativeExtra>(
    slice: &mut SliceData,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> Result<Option<Cell>> {
    // Reads the whole label, its bits included, leaving the node body.
    let label = LabelReader::read_label(slice, bits)?.remaining_bits();
    let rest = bits.checked_sub(label).ok_or_else(malformed)?;
    if rest == 0 {
        let extra = take_extra::<Y>(slice, walk)?;
        if let Some(records) = walk.follow_records {
            charge_record(records, slice, walk)?;
        }
        let expected = eval(slice, walk)?;
        let (Some(extra), Some(expected)) = (extra, expected) else {
            return Ok(None);
        };
        return Ok((encoded(&expected)? == extra).then_some(extra));
    }
    let child_bits = rest - 1;
    let left = slice.checked_drain_reference()?;
    let right = slice.checked_drain_reference()?;
    // Both children are walked before the fork's own extra, in the
    // reference's order. Every node is read before any augmentation verdict,
    // as the schema pass runs over the whole block first.
    let left = check_node(&left, child_bits, eval, walk)?;
    let right = check_node(&right, child_bits, eval, walk)?;
    let extra = take_extra::<Y>(slice, walk)?;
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
/// keys have `bits` bits. The dictionary cell must hold nothing else. Leaf
/// records are not walked.
#[cfg(test)]
pub(super) fn check_dictionary<Y: NativeExtra>(
    dictionary: &Cell,
    bits: usize,
    eval: &dyn Fn(&mut SliceData) -> Result<Option<Y>>,
) -> DescrCheck {
    check_descr(dictionary, bits, &|slice, _| eval(slice), &mut Walk::default())
}

/// Checks the dictionary `dictionary` with `walk`, which carries the budget
/// and the record walker.
fn check_descr<Y: NativeExtra>(
    dictionary: &Cell,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> DescrCheck {
    verdict((|| {
        let mut slice = SliceData::load_cell_ref(dictionary)?;
        let valid = check_optional_root(&mut slice, bits, eval, walk)?;
        ensure_read(&slice)?;
        Ok(valid)
    })())
}

/// Checks the `HashmapAugE` at the front of `slice` and advances `slice` past
/// it.
fn check_optional_root<Y: NativeExtra>(
    slice: &mut SliceData,
    bits: usize,
    eval: Eval<Y>,
    walk: &mut Walk,
) -> Result<bool> {
    let root = if slice.get_next_bit()? {
        // The root node is walked before the dictionary's total, in the
        // reference's order.
        let root = slice.checked_drain_reference()?;
        check_node(&root, bits, eval, walk)?
    } else {
        Some(encoded(&Y::default())?)
    };
    let extra = take_extra::<Y>(slice, walk)?;
    Ok(extra.is_some() && extra == root)
}

fn verdict(checked: Result<bool>) -> DescrCheck {
    match checked {
        Ok(true) => DescrCheck::Valid,
        Ok(false) => DescrCheck::Inconsistent,
        Err(error) if record_invalid(&error) => DescrCheck::Inconsistent,
        Err(_) => DescrCheck::Malformed,
    }
}

/// Checks `descr`, an encoded InMsgDescr, within `walk`'s budget.
fn check_in_msg_descr_with(descr: &Cell, global_version: u32, walk: &mut Walk) -> DescrCheck {
    let eval = |slice: &mut SliceData, _: &mut Walk| {
        import_fees(&InMsg::construct_from(slice)?, global_version)
    };
    walk.follow_records = Some(in_msg_record);
    check_descr::<ImportFees>(descr, 256, &eval, walk)
}

/// Checks `descr`, an encoded OutMsgDescr, within `walk`'s budget.
fn check_out_msg_descr_with(descr: &Cell, global_version: u32, walk: &mut Walk) -> DescrCheck {
    let eval = |slice: &mut SliceData, _: &mut Walk| {
        export_value(&OutMsg::construct_from(slice)?, global_version)
    };
    walk.follow_records = Some(out_msg_record);
    check_descr::<CurrencyCollection>(descr, 256, &eval, walk)
}

/// Key length of ShardAccountBlocks.
const ACCOUNT_BLOCKS_KEY_BITS: usize = 256;

/// Key length of an AccountBlock's transactions dictionary.
const ACCOUNT_TRANSACTIONS_KEY_BITS: usize = 64;

/// Tag of an `AccountBlock`, `acc_trans#5`.
const ACCOUNT_BLOCK_TAG: u64 = 5;

/// Tag of a `Transaction`, `transaction$0111`.
const TRANSACTION_TAG: u64 = 7;

/// Bits of a transaction from its tag to its `total_fees`: account, lt,
/// previous hash and lt, now, outmsg_cnt and two statuses.
const TRANSACTION_HEAD_BITS: usize = 256 + 64 + 256 + 64 + 32 + 15 + 2 + 2;

/// The leaf of an AccountBlock's transactions dictionary, `^Transaction`:
/// the transaction is validated, then evaluates to its `total_fees`.
fn transaction_fees(slice: &mut SliceData, walk: &mut Walk) -> Result<Option<CurrencyCollection>> {
    let cell = slice.checked_drain_reference()?;
    validate_typed(&cell, RecordRef::Transaction, TlbType::Transaction, walk)?;
    let mut transaction = SliceData::load_cell(cell)?;
    if transaction.get_next_int(4)? != TRANSACTION_TAG {
        return Err(malformed());
    }
    transaction.move_by(TRANSACTION_HEAD_BITS)?;
    transaction.checked_drain_reference()?;
    Ok(CurrencyCollection::construct_from(&mut transaction).ok())
}

/// The leaf of ShardAccountBlocks, an inline `AccountBlock`: its tag and
/// address, its transactions dictionary (`HashmapAug 64 ^Transaction
/// CurrencyCollection`, root inline) checked node by node within the same
/// budget, and its state update. It evaluates to the total of its
/// transactions dictionary.
fn account_block_fees(
    slice: &mut SliceData,
    walk: &mut Walk,
) -> Result<Option<CurrencyCollection>> {
    if slice.get_next_int(4)? != ACCOUNT_BLOCK_TAG {
        return Err(malformed());
    }
    slice.move_by(256)?;
    let outer = std::mem::replace(&mut walk.scope, Scope::AccountTransactions);
    let total = check_node_body::<CurrencyCollection>(
        slice,
        ACCOUNT_TRANSACTIONS_KEY_BITS,
        &transaction_fees,
        walk,
    );
    walk.scope = outer;
    let total = total?;
    follow(slice, RecordRef::HashUpdate, walk)?;
    total.map(CurrencyCollection::construct_from_cell).transpose()
}

/// Checks `blocks`, an encoded ShardAccountBlocks, within `walk`'s budget.
/// The reference validates it through its reference, so the dictionary cell
/// is a visit of its own and must be an ordinary cell.
fn check_account_blocks_with(blocks: &Cell, walk: &mut Walk) -> DescrCheck {
    if walk.charge(1).is_err() || blocks.cell_type() != CellType::Ordinary {
        return DescrCheck::Malformed;
    }
    walk.follow_records = None;
    check_descr::<CurrencyCollection>(blocks, ACCOUNT_BLOCKS_KEY_BITS, &account_block_fees, walk)
}

/// Checks `blocks`, an encoded ShardAccountBlocks: every AccountBlock leaf
/// must carry the total of its transactions, every transaction leaf the
/// transaction's total fees, and every fork, at both levels, the sum of its
/// children. It has its own budget of visits.
pub(super) fn check_account_blocks(blocks: &Cell) -> DescrCheck {
    check_account_blocks_with(blocks, &mut Walk::default())
}

/// Key length of ShardFees: a workchain and a shard prefix.
const SHARD_FEES_KEY_BITS: usize = 32 + 64;

/// Bits of a `McBlockExtra` before its shard configuration: the tag and the
/// key block flag.
const MC_BLOCK_EXTRA_HEAD_BITS: usize = 16 + 1;

/// Checks the ShardFees of `extra`, an encoded `McBlockExtra`: a leaf carries
/// its record itself, every fork the sum of its children. The records alone do
/// not bind the total, from which the block takes its imported fees.
pub(super) fn check_shard_fees(extra: &Cell) -> DescrCheck {
    let eval =
        |slice: &mut SliceData, _: &mut Walk| ShardFeeCreated::construct_from(slice).map(Some);
    verdict((|| {
        let mut slice = SliceData::load_cell_ref(extra)?;
        slice.move_by(MC_BLOCK_EXTRA_HEAD_BITS)?;
        if slice.get_next_bit()? {
            slice.checked_drain_reference()?;
        }
        check_optional_root(&mut slice, SHARD_FEES_KEY_BITS, &eval, &mut Walk::default())
    })())
}

/// The verdict and visits of the ShardAccountBlocks pass within `budget`.
#[cfg(test)]
pub(super) fn account_blocks_pass(blocks: &Cell, budget: usize) -> (DescrCheck, usize) {
    let mut walk = Walk::with_budget(budget);
    let check = check_account_blocks_with(blocks, &mut walk);
    (check, walk.visits)
}

/// The verdict and visits of the InMsgDescr pass (`inbound`) or the
/// OutMsgDescr pass over `descr` within `budget`.
#[cfg(test)]
pub(super) fn descr_pass(
    descr: &Cell,
    inbound: bool,
    global_version: u32,
    budget: usize,
) -> (DescrCheck, usize) {
    let mut walk = Walk::with_budget(budget);
    let check = if inbound {
        check_in_msg_descr_with(descr, global_version, &mut walk)
    } else {
        check_out_msg_descr_with(descr, global_version, &mut walk)
    };
    (check, walk.visits)
}

/// Checks `descr`, an encoded InMsgDescr. Each descriptor has its own budget,
/// as the reference validates each with its own.
pub(super) fn check_in_msg_descr(descr: &Cell, global_version: u32) -> DescrCheck {
    check_in_msg_descr_with(descr, global_version, &mut Walk::default())
}

/// Checks `descr`, an encoded OutMsgDescr.
pub(super) fn check_out_msg_descr(descr: &Cell, global_version: u32) -> DescrCheck {
    check_out_msg_descr_with(descr, global_version, &mut Walk::default())
}

#[cfg(test)]
#[path = "tests/test_descr_augmentation.rs"]
pub(crate) mod tests;
