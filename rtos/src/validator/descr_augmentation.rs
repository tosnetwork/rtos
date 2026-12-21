// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Augmentation checks of a candidate's InMsgDescr, OutMsgDescr and
//! ShardAccountBlocks.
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
    MsgEnvelope, OutMsg, Result, Serializable, SliceData, UInt256, VarUInteger32,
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
    TransactionAux,
    TransactionDescr,
    StateInit,
    HashUpdate,
    ComputeDetails,
    ActionPhase,
    InMsg,
    /// A node of a transaction's outbound message dictionary with this many
    /// key bits left.
    OutMsgs(usize),
}

/// The record walker of a descriptor: charges every cell the reference's
/// handwritten validation of one record follows.
pub(super) type Records = fn(&mut SliceData, &mut Walk) -> Result<()>;

/// Charges the cells the record at the front of `slice` references, in the
/// order the reference validates them: every `^X` reference costs one visit
/// plus the visits of `X`, and an extra-currency dictionary costs a visit
/// per cell. A plain `^Cell` costs nothing. A cell already walked under the
/// same type is charged its stored count without a second walk.
///
/// The walk stops at the first field it cannot follow, as the reference's
/// pass does; such a record already fails that pass, so only an exhausted
/// budget is reported.
fn charge_record(records: Records, slice: &SliceData, walk: &mut Walk) -> Result<()> {
    match records(&mut slice.clone(), walk) {
        Err(error) if exhausted(&error) => Err(error),
        _ => Ok(()),
    }
}

/// Follows a reference to `kind`: one visit for the cell, then its fields,
/// which must fill it exactly.
fn follow(slice: &mut SliceData, kind: RecordRef, walk: &mut Walk) -> Result<()> {
    let cell = slice.checked_drain_reference()?;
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
    match kind {
        RecordRef::Message => message(&mut body, walk)?,
        RecordRef::Envelope => envelope(&mut body, walk)?,
        RecordRef::Transaction => transaction(&mut body, walk)?,
        RecordRef::TransactionAux => {
            if body.get_next_bit()? {
                follow(&mut body, RecordRef::Message, walk)?;
            }
            if body.get_next_bit()? {
                follow(&mut body, RecordRef::OutMsgs(OUT_MSGS_KEY_BITS), walk)?;
            }
        }
        RecordRef::TransactionDescr => transaction_descr(&mut body, walk)?,
        RecordRef::StateInit => state_init(&mut body)?,
        RecordRef::HashUpdate => {
            if body.get_next_int(8)? != HASH_UPDATE_TAG {
                return Err(malformed());
            }
            body.move_by(512)?;
        }
        RecordRef::ComputeDetails => {
            skip_var_uint(&mut body, 3)?; // gas_used:(VarUInteger 7)
            skip_var_uint(&mut body, 3)?; // gas_limit:(VarUInteger 7)
            if body.get_next_bit()? {
                skip_var_uint(&mut body, 2)?; // gas_credit:(VarUInteger 3)
            }
            body.move_by(8 + 32)?; // mode, exit_code
            skip_maybe(&mut body, 32)?; // exit_arg
            body.move_by(32 + 256 + 256)?; // vm_steps and state hashes
        }
        RecordRef::ActionPhase => {
            body.move_by(3)?; // success, valid, no_funds
            skip_status_change(&mut body)?;
            skip_maybe_amount(&mut body)?; // total_fwd_fees
            skip_maybe_amount(&mut body)?; // total_action_fees
            body.move_by(32)?; // result_code
            skip_maybe(&mut body, 32)?; // result_arg
            body.move_by(16 * 4 + 256)?; // action counters and list hash
            skip_storage_used(&mut body)?;
        }
        RecordRef::InMsg => in_msg_record(&mut body, walk)?,
        RecordRef::OutMsgs(bits) => {
            let label = LabelReader::read_label(&mut body, bits)?.remaining_bits();
            match bits.checked_sub(label).ok_or_else(malformed)? {
                0 => follow(&mut body, RecordRef::Message, walk)?,
                rest => {
                    follow(&mut body, RecordRef::OutMsgs(rest - 1), walk)?;
                    follow(&mut body, RecordRef::OutMsgs(rest - 1), walk)?;
                }
            }
        }
    }
    ensure_read(&body)?;
    walk.records.insert(key, walk.visits.saturating_sub(before));
    Ok(())
}

/// Key length of a transaction's outbound message dictionary.
const OUT_MSGS_KEY_BITS: usize = 15;

/// Tag of a `HASH_UPDATE` cell.
const HASH_UPDATE_TAG: u64 = 0x72;

/// Skips a `VarUInteger n` whose byte count takes `len_bits` bits.
fn skip_var_uint(slice: &mut SliceData, len_bits: usize) -> Result<()> {
    let len = slice.get_next_int(len_bits)? as usize;
    slice.move_by(len.checked_mul(8).ok_or_else(malformed)?)
}

fn skip_amount_field(slice: &mut SliceData) -> Result<()> {
    skip_var_uint(slice, 4)
}

fn skip_maybe_amount(slice: &mut SliceData) -> Result<()> {
    if slice.get_next_bit()? {
        skip_amount_field(slice)?;
    }
    Ok(())
}

/// Skips a `Maybe` of a fixed-width field.
fn skip_maybe(slice: &mut SliceData, bits: usize) -> Result<()> {
    if slice.get_next_bit()? {
        slice.move_by(bits)?;
    }
    Ok(())
}

fn skip_storage_used(slice: &mut SliceData) -> Result<()> {
    skip_var_uint(slice, 3)?; // cells:(VarUInteger 7)
    skip_var_uint(slice, 3) // bits:(VarUInteger 7)
}

/// Skips an `AccStatusChange`: `0` unchanged, `10` frozen, `11` deleted.
fn skip_status_change(slice: &mut SliceData) -> Result<()> {
    if slice.get_next_bit()? {
        slice.move_by(1)?;
    }
    Ok(())
}

/// Skips an internal address, `addr_std` or `addr_var`, with its optional
/// anycast.
fn skip_address_int(slice: &mut SliceData) -> Result<()> {
    if !slice.get_next_bit()? {
        return Err(malformed());
    }
    let var = slice.get_next_bit()?;
    if slice.get_next_bit()? {
        let depth = slice.get_next_int(5)? as usize;
        slice.move_by(depth)?;
    }
    if var {
        let len = slice.get_next_int(9)? as usize;
        slice.move_by(32usize.checked_add(len).ok_or_else(malformed)?)
    } else {
        slice.move_by(8 + 256)
    }
}

/// Skips an external address: `addr_none` or `addr_extern`.
fn skip_address_ext(slice: &mut SliceData) -> Result<()> {
    if slice.get_next_bit()? {
        return Err(malformed());
    }
    if slice.get_next_bit()? {
        let len = slice.get_next_int(9)? as usize;
        slice.move_by(len)?;
    }
    Ok(())
}

/// Skips an `IntermediateAddress`.
fn skip_intermediate_address(slice: &mut SliceData) -> Result<()> {
    if !slice.get_next_bit()? {
        return slice.move_by(7);
    }
    if slice.get_next_bit()? {
        slice.move_by(32 + 64)
    } else {
        slice.move_by(8 + 64)
    }
}

/// A `CurrencyCollection`: its extra-currency dictionary costs a visit per
/// cell. Amount strictness is the handwritten checks' concern, not the
/// budget's.
fn currencies(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    skip_amount_field(slice)?;
    if slice.get_next_bit()? {
        let root = slice.checked_drain_reference()?;
        check_extra_node(&root, CURRENCY_KEY_BITS, walk)?;
    }
    Ok(())
}

/// Skips the fields of a `StateInit`; its code, data and library are plain
/// cells and cost nothing.
fn state_init(slice: &mut SliceData) -> Result<()> {
    skip_maybe(slice, 5)?; // fixed_prefix_length
    skip_maybe(slice, 2)?; // special:TickTock
    for _ in 0..3 {
        if slice.get_next_bit()? {
            slice.checked_drain_reference()?;
        }
    }
    Ok(())
}

fn message(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    if !slice.get_next_bit()? {
        // int_msg_info$0 ihr_disabled bounce bounced
        slice.move_by(3)?;
        skip_address_int(slice)?;
        skip_address_int(slice)?;
        currencies(slice, walk)?;
        skip_amount_field(slice)?; // extra_flags
        skip_amount_field(slice)?; // fwd_fee
        slice.move_by(64 + 32)?;
    } else if !slice.get_next_bit()? {
        // ext_in_msg_info$10
        skip_address_ext(slice)?;
        skip_address_int(slice)?;
        skip_amount_field(slice)?;
    } else {
        // ext_out_msg_info$11
        skip_address_int(slice)?;
        skip_address_ext(slice)?;
        slice.move_by(64 + 32)?;
    }
    if slice.get_next_bit()? {
        if slice.get_next_bit()? {
            follow(slice, RecordRef::StateInit, walk)?;
        } else {
            state_init(slice)?;
        }
    }
    if slice.get_next_bit()? {
        slice.checked_drain_reference()?;
    } else {
        // An inline body is anything that is left.
        while slice.remaining_references() > 0 {
            slice.checked_drain_reference()?;
        }
        slice.move_by(slice.remaining_bits())?;
    }
    Ok(())
}

fn envelope(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    let v2 = match slice.get_next_int(4)? {
        4 => false,
        5 => true,
        _ => return Err(malformed()),
    };
    skip_intermediate_address(slice)?; // cur_addr
    skip_intermediate_address(slice)?; // next_addr
    skip_amount_field(slice)?; // fwd_fee_remaining
    follow(slice, RecordRef::Message, walk)?;
    if v2 {
        skip_maybe(slice, 64)?; // emitted_lt
        if slice.get_next_bit()? {
            // msg_metadata#0 depth:uint32 initiator_addr initiator_lt:uint64
            slice.move_by(4 + 32)?;
            skip_address_int(slice)?;
            slice.move_by(64)?;
        }
    }
    Ok(())
}

fn transaction(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    if slice.get_next_int(4)? != 7 {
        return Err(malformed());
    }
    // account, lt, previous hash and lt, now, outmsg_cnt, two statuses
    slice.move_by(256 + 64 + 256 + 64 + 32 + 15 + 2 + 2)?;
    follow(slice, RecordRef::TransactionAux, walk)?;
    currencies(slice, walk)?; // total_fees
    follow(slice, RecordRef::HashUpdate, walk)?;
    follow(slice, RecordRef::TransactionDescr, walk)
}

fn storage_phase(slice: &mut SliceData) -> Result<()> {
    skip_amount_field(slice)?; // storage_fees_collected
    skip_maybe_amount(slice)?; // storage_fees_due
    skip_status_change(slice)
}

fn maybe_storage_phase(slice: &mut SliceData) -> Result<()> {
    if slice.get_next_bit()? {
        storage_phase(slice)?;
    }
    Ok(())
}

fn maybe_credit_phase(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    if slice.get_next_bit()? {
        skip_maybe_amount(slice)?; // due_fees_collected
        currencies(slice, walk)?; // credit
    }
    Ok(())
}

fn compute_phase(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    if slice.get_next_bit()? {
        // tr_phase_compute_vm$1 success msg_state_used account_activated
        slice.move_by(3)?;
        skip_amount_field(slice)?; // gas_fees
        return follow(slice, RecordRef::ComputeDetails, walk);
    }
    // cskip_no_state$00, cskip_bad_state$01, cskip_no_gas$10,
    // cskip_suspended$110
    if slice.get_next_int(2)? == 3 && slice.get_next_bit()? {
        return Err(malformed());
    }
    Ok(())
}

fn maybe_action_phase(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    if slice.get_next_bit()? {
        follow(slice, RecordRef::ActionPhase, walk)?;
    }
    Ok(())
}

fn maybe_bounce_phase(slice: &mut SliceData) -> Result<()> {
    if !slice.get_next_bit()? {
        return Ok(());
    }
    if slice.get_next_bit()? {
        // tr_phase_bounce_ok$1 msg_size msg_fees fwd_fees
        skip_storage_used(slice)?;
        skip_amount_field(slice)?;
        return skip_amount_field(slice);
    }
    if slice.get_next_bit()? {
        // tr_phase_bounce_nofunds$01 msg_size req_fwd_fees
        skip_storage_used(slice)?;
        skip_amount_field(slice)?;
    }
    // tr_phase_bounce_negfunds$00
    Ok(())
}

/// Bits of a `SplitMergeInfo`.
const SPLIT_MERGE_INFO_BITS: usize = 6 + 6 + 256 + 256;

fn transaction_descr(slice: &mut SliceData, walk: &mut Walk) -> Result<()> {
    match slice.get_next_int(4)? {
        0 => {
            slice.move_by(1)?; // credit_first
            maybe_storage_phase(slice)?;
            maybe_credit_phase(slice, walk)?;
            compute_phase(slice, walk)?;
            maybe_action_phase(slice, walk)?;
            slice.move_by(1)?; // aborted
            maybe_bounce_phase(slice)?;
            slice.move_by(1) // destroyed
        }
        1 => storage_phase(slice),
        2 | 3 => {
            storage_phase(slice)?;
            compute_phase(slice, walk)?;
            maybe_action_phase(slice, walk)?;
            slice.move_by(2) // aborted, destroyed
        }
        4 => {
            slice.move_by(SPLIT_MERGE_INFO_BITS)?;
            maybe_storage_phase(slice)?;
            compute_phase(slice, walk)?;
            maybe_action_phase(slice, walk)?;
            slice.move_by(2)
        }
        5 => {
            slice.move_by(SPLIT_MERGE_INFO_BITS)?;
            follow(slice, RecordRef::Transaction, walk)?;
            slice.move_by(1) // installed
        }
        6 => {
            slice.move_by(SPLIT_MERGE_INFO_BITS)?;
            storage_phase(slice)?;
            slice.move_by(1) // aborted
        }
        7 => {
            slice.move_by(SPLIT_MERGE_INFO_BITS)?;
            follow(slice, RecordRef::Transaction, walk)?;
            maybe_storage_phase(slice)?;
            maybe_credit_phase(slice, walk)?;
            if slice.get_next_bit()? {
                compute_phase(slice, walk)?;
            }
            maybe_action_phase(slice, walk)?;
            slice.move_by(2)
        }
        _ => Err(malformed()),
    }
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
    let checked = (|| -> Result<bool> {
        let mut slice = SliceData::load_cell_ref(dictionary)?;
        let root = if slice.get_next_bit()? {
            // The root node is walked before the dictionary's total, in the
            // reference's order.
            let root = slice.checked_drain_reference()?;
            let root = check_node(&root, bits, eval, walk)?;
            let extra = take_extra::<Y>(&mut slice, walk)?;
            ensure_read(&slice)?;
            let (Some(extra), Some(root)) = (extra, root) else {
                return Ok(false);
            };
            return Ok(extra == root);
        } else {
            encoded(&Y::default())?
        };
        let extra = take_extra::<Y>(&mut slice, walk)?;
        ensure_read(&slice)?;
        Ok(extra.is_some_and(|extra| extra == root))
    })();
    match checked {
        Ok(true) => DescrCheck::Valid,
        Ok(false) => DescrCheck::Inconsistent,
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

/// Validates the transaction `cell` with the reference's handwritten
/// `Transaction` validator within the walk's remaining budget: one visit for
/// the cell and one for every cell it follows. A transaction already
/// validated in this walk is charged its count again without a second walk.
fn validate_transaction(cell: &Cell, walk: &mut Walk) -> Result<()> {
    let key = (cell.repr_hash().clone(), RecordRef::Transaction);
    if let Some(visits) = walk.records.get(&key).copied() {
        return walk.charge(visits);
    }
    let remaining = walk.budget.saturating_sub(walk.visits);
    let pass = tlb_type_pass(
        TlbType::Transaction,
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

/// The leaf of an AccountBlock's transactions dictionary, `^Transaction`:
/// the transaction is validated, then evaluates to its `total_fees`.
fn transaction_fees(slice: &mut SliceData, walk: &mut Walk) -> Result<Option<CurrencyCollection>> {
    let cell = slice.checked_drain_reference()?;
    validate_transaction(&cell, walk)?;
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

/// The verdict and visits of the ShardAccountBlocks pass within `budget`.
#[cfg(test)]
pub(super) fn account_blocks_pass(blocks: &Cell, budget: usize) -> (DescrCheck, usize) {
    let mut walk = Walk::with_budget(budget);
    let check = check_account_blocks_with(blocks, &mut walk);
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
