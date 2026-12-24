// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What is in a message that goes back. All of the bounce, the time it gets, and
//! the code that writes it are the production source. Cells are models: a builder
//! keeps what was written to it, in order, and refuses what a cell cannot hold.
use crate::returned_rules as rules;
use kani::any;

type Result<T, E = ()> = std::result::Result<T, E>;

macro_rules! debug {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use debug;
}
macro_rules! error {
    ($($t:tt)*) => {
        ()
    };
}
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}

const MAX_DATA_BITS: usize = 1023;
const MAX_REFERENCES_COUNT: usize = 4;
const PIECES: usize = 16;

/// What was written: its kind and its value. An enumeration of enumerations is more than the
/// verifier can compile. The body of the message that came is not taken apart.
#[derive(Clone, Copy, PartialEq, Default)]
struct Piece(u8, u128);
#[allow(non_snake_case)]
impl Piece {
    fn Number(value: u64) -> Self {
        Self(1, value.into())
    }
    fn Address(address: Address) -> Self {
        Self(2, address as u128)
    }
    fn Amount(value: u128) -> Self {
        Self(3, value)
    }
    fn Extras(there: bool) -> Self {
        Self(4, there.into())
    }
    /// The body that came, with the cells below it or without.
    fn Body(whole: bool) -> Self {
        Self(5, whole.into())
    }
    /// The contents of a cell of ours, at its place in the arena.
    fn Built(at: u8) -> Self {
        Self(6, at.into())
    }
    fn Ref(cell: Cell) -> Self {
        Self(7, cell.0.into())
    }
}

/// The cells that were begun, in order. A builder is the number of its cell: the node
/// takes each one once, and copies of their contents are more than the verifier can hold.
/// It follows an array of up to 64 elements one by one.
const CELLS: usize = 4;
static mut BEGUN: usize = 0;
static mut KIND: [u8; PIECES * CELLS] = [0; PIECES * CELLS];
static mut VALUE: [u128; PIECES * CELLS] = [0; PIECES * CELLS];
static mut WIDTH: [[u16; PIECES]; CELLS] = [[0; PIECES]; CELLS];
static mut COUNT: [usize; CELLS] = [0; CELLS];
static mut BITS: [usize; CELLS] = [0; CELLS];
static mut REFS: [usize; CELLS] = [0; CELLS];
/// The first two cells given; none here has more that are looked at.
static mut GIVEN: [[Cell; 2]; CELLS] = [[Cell::EMPTY; 2]; CELLS];

struct BuilderData(usize);
impl Default for BuilderData {
    fn default() -> Self {
        unsafe {
            BEGUN += 1;
            Self(BEGUN - 1)
        }
    }
}

fn made(cell: Cell) -> BuilderData {
    assert!(cell.0 >= Cell::FIRST, "a cell of ours");
    BuilderData(usize::from(cell.0 - Cell::FIRST))
}

#[derive(Clone, Copy, PartialEq)]
struct Cell(u8);
#[allow(non_snake_case)]
impl Cell {
    const EMPTY: Self = Self(0);
    /// The dictionary of the extra currencies.
    const EXTRAS: Self = Self(1);
    const FIRST: u8 = 4;
    /// The body that came, in a cell of its own.
    fn Body(whole: bool) -> Self {
        Self(2 + u8::from(whole))
    }
    fn Made(at: u8) -> Self {
        Self(Self::FIRST + at)
    }
}
impl Default for Cell {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl BuilderData {
    /// The node decides where a body goes before it writes it, so nothing is ever refused.
    fn put(&mut self, piece: Piece, bits: usize, refs: usize) -> Result<&mut Self> {
        let at = self.0;
        unsafe {
            assert!(BITS[at] + bits <= MAX_DATA_BITS && REFS[at] + refs <= MAX_REFERENCES_COUNT);
            KIND[at * PIECES + COUNT[at]] = piece.0;
            VALUE[at * PIECES + COUNT[at]] = piece.1;
            WIDTH[at][COUNT[at]] = bits as u16;
            COUNT[at] += 1;
            BITS[at] += bits;
            REFS[at] += refs;
        }
        Ok(self)
    }
    fn append_bit_bool(&mut self, bit: bool) -> Result<&mut Self> {
        self.put(Piece::Number(bit.into()), 1, 0)
    }
    fn append_bit_zero(&mut self) -> Result<&mut Self> {
        self.append_bit_bool(false)
    }
    fn append_bit_one(&mut self) -> Result<&mut Self> {
        self.append_bit_bool(true)
    }
    fn checked_append_reference(&mut self, cell: Cell) -> Result<&mut Self> {
        unsafe {
            if REFS[self.0] < 2 {
                GIVEN[self.0][REFS[self.0]] = cell;
            }
        }
        self.put(Piece::Ref(cell), 0, 1)
    }
    fn append_bytestring(&mut self, slice: &SliceData) -> Result<&mut Self> {
        assert!(!slice.ours);
        self.put(Piece::Body(false), slice.bits, 0)
    }
    fn checked_append_references_and_data(&mut self, slice: &SliceData) -> Result<&mut Self> {
        self.put(slice.piece(), slice.bits, slice.refs)
    }
    fn append_builder(&mut self, _: &BuilderData) -> Result<&mut Self> {
        panic!("a message is written to a cell of its own")
    }
    fn is_empty(&self) -> bool {
        self.bits_used() == 0 && self.references_used() == 0
    }
    fn length_in_bits(&self) -> usize {
        self.bits_used()
    }
    fn bits_used(&self) -> usize {
        unsafe { BITS[self.0] }
    }
    fn references_used(&self) -> usize {
        unsafe { REFS[self.0] }
    }
    fn references(&self) -> &'static [Cell] {
        assert!(self.references_used() <= 2);
        #[allow(static_mut_refs)]
        unsafe {
            &GIVEN[self.0][..REFS[self.0]]
        }
    }
    fn into_cell(self) -> Result<Cell> {
        Ok(Cell::Made(self.0 as u8))
    }
}

/// The body that came, or one of ours.
#[derive(Clone)]
struct SliceData {
    ours: bool,
    /// The place in the arena of one of ours, or whether the cells below come with it.
    which: u8,
    bits: usize,
    refs: usize,
}
impl SliceData {
    fn load_builder(builder: BuilderData) -> Result<Self> {
        let (bits, refs) = (builder.bits_used(), builder.references_used());
        let which = builder.into_cell()?.0 - Cell::FIRST;
        Ok(Self { ours: true, which, bits, refs })
    }
    fn piece(&self) -> Piece {
        if self.ours {
            Piece::Built(self.which)
        } else {
            Piece::Body(self.which == 1)
        }
    }
    fn remaining_bits(&self) -> usize {
        self.bits
    }
    fn remainig(&self) -> (usize, usize) {
        (self.bits, self.refs)
    }
    fn get_slice(&self, offset: usize, bits: usize) -> Result<Self> {
        assert!(!self.ours && offset == 0);
        if bits > self.bits {
            return Err(());
        }
        Ok(Self { ours: false, which: 0, bits, refs: 0 })
    }
    /// A range that ends after the data leaves it as it is.
    fn shrink_data(&mut self, range: std::ops::Range<usize>) {
        assert!(range.start == 0);
        if range.end <= self.bits {
            self.bits = range.end
        }
    }
    fn into_cell(self) -> Result<Cell> {
        Ok(if self.ours { Cell::Made(self.which) } else { Cell::Body(self.which == 1) })
    }
}

trait Serializable {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()>;
    fn write_to_new_cell(&self) -> Result<BuilderData> {
        let mut cell = BuilderData::default();
        self.write_to(&mut cell)?;
        Ok(cell)
    }
}
macro_rules! numbers {
    ($($t:ty as $u:ty),*) => {$(
        impl Serializable for $t {
            fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
                cell.put(Piece::Number((*self as $u).into()), <$t>::BITS as usize, 0)?;
                Ok(())
            }
        }
    )*};
}
numbers!(u8 as u8, u32 as u32, i32 as u32, u64 as u64);
struct ChildCell<T>(Cell, std::marker::PhantomData<T>);
impl<T: Serializable> ChildCell<T> {
    fn with_struct(value: &T) -> Result<Self> {
        Ok(Self(value.write_to_new_cell()?.into_cell()?, std::marker::PhantomData))
    }
    fn cell(&self) -> Cell {
        self.0
    }
}

/// Four bits of length and the bytes that the amount needs, up to fifteen.
fn width(amount: u128) -> usize {
    4 + 8 * (128 - amount.leading_zeros() as usize).div_ceil(8)
}
fn write_amount(amount: u128, cell: &mut BuilderData) -> Result<()> {
    assert!(amount < 1 << 120);
    cell.put(Piece::Amount(amount), width(amount), 0)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Coins(u128);
impl Coins {
    /// As in the node, a difference below zero is refused and leaves the amount.
    fn sub(&mut self, other: &Self) -> Result<bool> {
        let enough = self.0 >= other.0;
        if enough {
            self.0 -= other.0
        }
        Ok(enough)
    }
}
impl std::ops::Add for Coins {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }
}
impl std::ops::Sub for Coins {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        Self(self.0 - other.0)
    }
}
impl Serializable for Coins {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        write_amount(self.0, cell)
    }
}
#[derive(Clone, Copy)]
struct VarUInteger16(u64);
impl VarUInteger16 {
    fn from(value: u64) -> Self {
        Self(value)
    }
    fn inner(&self) -> u128 {
        self.0.into()
    }
}
impl Serializable for VarUInteger16 {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        write_amount(self.0.into(), cell)
    }
}
trait Mask {
    fn bit(&self, bits: Self) -> bool;
}
impl Mask for u8 {
    fn bit(&self, bits: u8) -> bool {
        self & bits == bits
    }
}

#[derive(Clone, Copy, Default)]
struct Extras(bool);
impl Extras {
    fn root(&self) -> Option<&Cell> {
        self.0.then_some(&Cell::EXTRAS)
    }
}
#[derive(Clone, Copy, Default)]
struct CurrencyCollection {
    coins: Coins,
    other: Extras,
}
impl CurrencyCollection {
    fn sub(&mut self, other: &Self) -> Result<bool> {
        self.coins.sub(&other.coins)
    }
}
impl Serializable for CurrencyCollection {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        self.coins.write_to(cell)?;
        cell.put(Piece::Extras(self.other.0), 1, self.other.0.into())?;
        Ok(())
    }
}

/// Every address has 267 bits.
#[derive(Clone, Copy, PartialEq)]
enum Address {
    Sender,
    /// The sender in the form that the node sends to.
    Rewritten,
    /// What the message says it goes to, and what the account is.
    Written,
    Mine,
}
type MsgAddressInt = Address;
impl Serializable for Address {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(Piece::Address(*self), 267, 0)?;
        Ok(())
    }
}
fn check_rewrite_dest_addr(address: &Address, config: &Config) -> Result<Address> {
    assert!(*address == Address::Sender);
    config.address_ok.then_some(Address::Rewritten).ok_or(())
}

#[derive(Clone)]
struct InternalMessageHeader {
    ihr_disabled: bool,
    bounce: bool,
    bounced: bool,
    src: Address,
    dst: Address,
    value: CurrencyCollection,
    extra_flags: VarUInteger16,
    fwd_fee: Coins,
    created_lt: u64,
    created_at: u32,
}
impl InternalMessageHeader {
    fn src(&self) -> Result<&Address> {
        Ok(&self.src)
    }
    fn set_src(&mut self, address: Address) {
        self.src = address
    }
}
#[repr(u8)]
enum CommonMsgInfo {
    IntMsgInfo(InternalMessageHeader),
    ExtOutMsgInfo(InternalMessageHeader),
    ExtInMsgInfo,
}
impl Serializable for CommonMsgInfo {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        let Self::IntMsgInfo(header) = self else { panic!() };
        header.write_to(cell)
    }
}
struct StateInit;
impl Serializable for StateInit {
    fn write_to(&self, _: &mut BuilderData) -> Result<()> {
        panic!("a returned message has no state")
    }
}
struct Message {
    header: CommonMsgInfo,
    body: Option<SliceData>,
    body_to_ref: Option<bool>,
    init_to_ref: Option<bool>,
    master: bool,
}
impl Message {
    fn with_int_header(header: InternalMessageHeader) -> Self {
        Self {
            header: CommonMsgInfo::IntMsgInfo(header),
            body: None,
            body_to_ref: None,
            init_to_ref: None,
            master: any(),
        }
    }
    fn int_header(&self) -> Option<&InternalMessageHeader> {
        let CommonMsgInfo::IntMsgInfo(header) = &self.header else { return None };
        Some(header)
    }
    fn int_header_mut(&mut self) -> Option<&mut InternalMessageHeader> {
        let CommonMsgInfo::IntMsgInfo(header) = &mut self.header else { return None };
        Some(header)
    }
    fn body(&self) -> Option<&SliceData> {
        self.body.as_ref()
    }
    fn set_body(&mut self, body: SliceData) {
        self.body = Some(body)
    }
    fn state_init(&self) -> Option<&StateInit> {
        None
    }
    /// Whether it comes from or goes to the masterchain.
    fn is_masterchain(&self) -> bool {
        self.master
    }
}

/// The price before it is known to fit an amount, which here it always does.
struct Fee(Coins);
impl TryFrom<Fee> for Coins {
    type Error = ();
    fn try_from(fee: Fee) -> Result<Self> {
        Ok(fee.0)
    }
}
enum GlobalCapabilities {
    CapBounceMsgBody,
}
#[derive(Clone)]
struct Config {
    version: u32,
    returns_bodies: bool,
    address_ok: bool,
    master: bool,
    price: Coins,
    first: Coins,
}
impl Config {
    fn block_version(&self) -> u32 {
        self.version
    }
    fn has_capability(&self, _: GlobalCapabilities) -> bool {
        self.returns_bodies
    }
    fn get_fwd_prices(&self, master: bool) -> &Self {
        assert!(master == self.master);
        self
    }
    fn calc_fwd_fee(&self, bits: u64, cells: u64) -> Fee {
        assert!(bits == ALL_BITS && cells == ALL_CELLS);
        Fee(self.price)
    }
    fn mine_fee_checked(&self, fee: &Coins) -> Result<Coins> {
        assert!(*fee == self.price);
        Ok(self.first)
    }
}

/// The sizes are any; what is counted is held.
const ALL_BITS: u64 = 1001;
const ALL_CELLS: u64 = 1002;
#[derive(Clone, Copy, Default)]
struct StorageUsageCalc {
    counted: [Cell; 3],
    count: usize,
}
impl StorageUsageCalc {
    fn with_limits(cells: u64, bits: u64) -> Self {
        assert!(cells == 0 && bits == 0);
        Self::default()
    }
    fn append_cell(&mut self, cell: &Cell, root: bool, _: &mut u64) -> Result<u32> {
        assert!(root);
        self.counted[self.count] = *cell;
        self.count += 1;
        Ok(any())
    }
    fn storage_used(&self) -> Result<Self> {
        Ok(*self)
    }
    fn bits(&self) -> u64 {
        ALL_BITS
    }
    fn cells(&self) -> u64 {
        ALL_CELLS
    }
}

struct Gas(u64);
impl Gas {
    fn inner(&self) -> u64 {
        self.0
    }
}
struct TrComputePhaseVm {
    gas_used: Gas,
    vm_steps: u32,
    exit_code: i32,
    gas_fees: Coins,
}
struct TrComputePhaseSkipped {
    /// The number of the reason.
    reason: u8,
}
#[repr(u8)]
enum TrComputePhase {
    Skipped(TrComputePhaseSkipped),
    Vm(TrComputePhaseVm),
}
impl TrComputePhase {
    fn gas_fees(&self) -> Coins {
        match self {
            Self::Vm(phase) => phase.gas_fees,
            Self::Skipped(_) => Coins(0),
        }
    }
}
struct TrActionPhase {
    result_code: i32,
}
#[repr(u8)]
enum TrBouncePhase {
    Nofunds(StorageUsageCalc, Coins),
    Ok(StorageUsageCalc, Coins, Coins),
}
impl TrBouncePhase {
    fn no_funds(size: StorageUsageCalc, fee: Coins) -> Self {
        Self::Nofunds(size, fee)
    }
    fn ok(size: StorageUsageCalc, mine: Coins, rest: Coins) -> Self {
        Self::Ok(size, mine, rest)
    }
}
#[derive(Default)]
struct Transaction {
    now: u32,
    fees: Coins,
    sent: Option<BuilderData>,
}
impl Transaction {
    fn now(&self) -> u32 {
        self.now
    }
    fn add_fee_coins(&mut self, fee: &Coins) -> Result<bool> {
        self.fees.0 += fee.0;
        Ok(true)
    }
    fn add_out_message(&mut self, message: &Message) -> Result<()> {
        assert!(self.sent.is_none());
        self.sent = Some(message.write_to_new_cell()?);
        Ok(())
    }
}
/// The list of messages, which has one.
struct Vec<T>(T);
impl<T> IntoIterator for Vec<T> {
    type Item = T;
    type IntoIter = std::iter::Once<T>;
    fn into_iter(self) -> Self::IntoIter {
        std::iter::once(self.0)
    }
}
struct Node {
    config: Config,
}
impl Node {
    fn config(&self) -> &Config {
        &self.config
    }
}

include!(concat!(env!("OUT_DIR"), "/returned.rs"));

/// How far the message got: it did not run, it ran and failed, or its actions were tried.
#[derive(Clone, Copy, PartialEq)]
enum Got {
    NotRun,
    Ran,
    Acted,
}

/// The message as it is written: every piece in order, and where the body is.
struct Reader {
    cell: BuilderData,
    at: usize,
}
impl Reader {
    fn next(&mut self, piece: Piece, bits: usize) -> bool {
        let (cell, at) = (self.cell.0, self.at);
        self.at += 1;
        unsafe {
            at < COUNT[cell]
                && KIND[cell * PIECES + at] == piece.0
                && VALUE[cell * PIECES + at] == piece.1
                && WIDTH[cell][at] == bits as u16
        }
    }
    fn ends(&self) -> bool {
        self.at == unsafe { COUNT[self.cell.0] }
    }
}
/// Cells are numbered as they are begun: what is below the body, the body, the message.
fn read(cell: BuilderData) -> Reader {
    Reader { cell, at: 0 }
}

fn goes_back(returns_bodies: bool, flags: u64, got: Got) {
    let amount = || {
        let amount: u128 = any();
        kani::assume(amount < 1 << 119);
        amount
    };
    let (value, more, gas) = (amount(), amount(), amount());
    // The reference compares a price as a signed number.
    let (price, first): (u64, u64) = (any(), any());
    kani::assume(price < 1 << 63 && first <= price);
    let (price, first) = (Coins(price.into()), Coins(first.into()));
    let extras: bool = any();
    let version: u32 = any();
    kani::assume((12..=17).contains(&version));
    let address_ok = any();
    let node = Node {
        config: Config { version, returns_bodies, address_ok, master: any(), price, first },
    };
    // A message without a body is one with an empty body.
    let (had_bits, had_refs): (usize, usize) = (any(), any());
    kani::assume(had_bits <= MAX_DATA_BITS && had_refs <= MAX_REFERENCES_COUNT);
    let has_body: bool = any();
    kani::assume(has_body || had_bits + had_refs == 0);
    let bounce: bool = any();
    let came = InternalMessageHeader {
        ihr_disabled: any(),
        bounce,
        bounced: any(),
        src: Address::Sender,
        dst: Address::Written,
        value: CurrencyCollection { coins: Coins(value), other: Extras(extras) },
        extra_flags: VarUInteger16(flags),
        fwd_fee: Coins(amount()),
        created_lt: any(),
        created_at: any(),
    };
    let (came_lt, came_at) = (came.created_lt, came.created_at);
    let mut message = Message::with_int_header(came);
    message.master = node.config.master;
    message.body =
        has_body.then_some(SliceData { ours: false, which: 1, bits: had_bits, refs: had_refs });
    let ran = got != Got::NotRun;
    let gas = if ran { gas } else { 0 };
    let (gas_used, vm_steps, exit_code, result_code): (u64, u32, i32, i32) =
        (any(), any(), any(), any());
    let reason: u8 = any();
    let compute = if ran {
        let gas_used = Gas(gas_used);
        TrComputePhase::Vm(TrComputePhaseVm { gas_used, vm_steps, exit_code, gas_fees: Coins(gas) })
    } else {
        TrComputePhase::Skipped(TrComputePhaseSkipped { reason })
    };
    let action = (got == Got::Acted).then_some(TrActionPhase { result_code });
    // A fine or a burn can have taken from the value before it goes back.
    let came_value = value;
    let value = amount();
    kani::assume(value <= came_value);
    let left = CurrencyCollection { coins: Coins(value), other: Extras(extras) };
    let above: bool = any();
    let mut balance = CurrencyCollection { coins: Coins(value + more), other: left.other };
    let mut tr = Transaction { now: any(), ..Default::default() };
    let lt: u64 = any();
    kani::assume(lt < u64::MAX - 1);

    let done = node.bounce_phase(
        left,
        above,
        &mut balance,
        &compute,
        action.as_ref(),
        &message,
        &mut tr,
        &Address::Mine,
    );
    assert!(done.is_ok() == (bounce && address_ok), "a bounce that is asked for is tried");
    let Ok((phase, sent)) = done else {
        assert!(balance.coins.0 == value + more && tr.fees.0 == 0);
        return;
    };
    let goes = !above && value >= price.0 + gas;
    // What is paid for: the cells below the body, and the extra currencies by the old rules.
    let is_new = rules::is_new(flags.into()) == 1;
    let size = match phase {
        TrBouncePhase::Nofunds(size, fee) => {
            assert!(!goes && fee == price, "it is not sent for want of funds");
            size
        }
        TrBouncePhase::Ok(size, mine, rest) => {
            assert!(goes && mine == first && rest.0 == price.0 - first.0, "it is sent");
            size
        }
    };
    let counts_extras = usize::from(extras && version < 13);
    assert!(
        size.count == counts_extras + if is_new { 2 } else { 0 },
        "the cells below are paid for"
    );
    assert!(counts_extras == 0 || size.counted[0] == Cell::EXTRAS);
    let Some(sent) = sent else {
        assert!(!goes && balance.coins.0 == value + more && tr.fees.0 == 0);
        return;
    };
    assert!(goes);
    assert!(balance.coins.0 == more && tr.fees == first);
    let end = node.add_messages(&mut tr, Vec(sent), lt);
    assert!(end == Ok(lt + 2));

    // The header: who and what, and the time of this transaction.
    let message = tr.sent.unwrap();
    let mut head = read(message);
    // Amounts and sizes are added in the order of the node, which the solver sees through.
    let back = value - price.0 - gas;
    let rest = price.0 - first.0;
    assert!(head.next(Piece::Number(0), 1) && head.next(Piece::Number(1), 1), "the kind");
    assert!(head.next(Piece::Number(0), 1) && head.next(Piece::Number(1), 1), "it bounced");
    assert!(head.next(Piece::Address(Address::Mine), 267), "it is from the account");
    assert!(head.next(Piece::Address(Address::Rewritten), 267), "it goes to the sender");
    assert!(head.next(Piece::Amount(back), width(back)), "the value");
    assert!(head.next(Piece::Extras(extras), 1), "the extra currencies");
    assert!(head.next(Piece::Amount(flags.into()), width(flags.into())), "the flags");
    assert!(head.next(Piece::Amount(rest), width(rest)), "the fee that goes with it");
    assert!(head.next(Piece::Number(lt + 1), 64), "the logical time");
    assert!(head.next(Piece::Number(tr.now.into()), 32), "the time");
    assert!(head.next(Piece::Number(0), 1), "no state");

    // Where the body is.
    let head_bits: usize =
        4 + 267 + 267 + width(back) + 1 + width(flags.into()) + width(rest) + 64 + 32 + 1;
    let bits = if is_new {
        rules::told_bits(ran.into())
    } else if returns_bodies {
        rules::short_bits(had_bits as u128)
    } else {
        0
    };
    let refs = if is_new { 2 } else { 0 };
    let stays = rules::stays(head_bits as u128, extras.into(), bits, refs) == 1;
    assert!(head.next(Piece::Number((!stays).into()), 1), "where the body is");
    let is_short = !is_new && returns_bodies;
    assert!(stays || is_short, "only the short form may leave the root");
    kani::cover!(!is_short || !stays, "the body has a cell of its own if it may");
    kani::cover!(stays && extras && has_body, "the body stays in the root");
    if !is_new && !returns_bodies {
        assert!(stays && head.ends());
        return;
    }
    let at = u8::from(is_new);
    let body = Cell::Made(at);
    if stays {
        assert!(head.next(Piece::Built(at), bits as usize) && head.ends(), "the body in the root");
    } else {
        assert!(head.next(Piece::Ref(body), 0) && head.ends(), "the body below the root");
    }

    // What is in it.
    let body = made(body);
    assert!(
        body.bits_used() as u128 == bits && body.references_used() as u128 == refs,
        "the size of the body"
    );
    let mut told = read(body);
    if !is_new {
        assert!(told.next(Piece::Number(0xffff_ffff), 32), "the old mark");
        // Without a body nothing follows the mark.
        let start = has_body && told.next(Piece::Body(false), bits as usize - 32);
        assert!(start == has_body && told.ends(), "the start of the body");
        return;
    }
    let is_full = rules::is_full(flags.into()) == 1;
    let original = if has_body { Cell::Body(is_full) } else { Cell::EMPTY };
    assert!(told.next(Piece::Number(0xffff_fffe), 32), "the new mark");
    assert!(told.next(Piece::Ref(original), 0), "the body that came");
    assert!(told.next(Piece::Ref(Cell::Made(0)), 0), "what came with it");
    assert!(size.counted[counts_extras] == original);
    assert!(size.counted[counts_extras + 1] == Cell::Made(0));
    let mut info = read(made(Cell::Made(0)));
    assert!(
        info.next(Piece::Amount(came_value), width(came_value))
            && info.next(Piece::Extras(extras), 1)
    );
    assert!(info.next(Piece::Number(came_lt), 64), "the logical time that came");
    assert!(info.next(Piece::Number(came_at.into()), 32) && info.ends(), "the time that came");
    let (phase, code) = match got {
        Got::NotRun => (0, -(reason as i32)),
        Got::Ran => (1, exit_code),
        Got::Acted => (2, result_code),
    };
    assert!(told.next(Piece::Number(phase), 8), "how far it got");
    assert!(told.next(Piece::Number((code as u32).into()), 32), "the code");
    assert!(told.next(Piece::Number(ran.into()), 1), "whether it ran");
    if ran {
        assert!(told.next(Piece::Number((gas_used as u32).into()), 32), "the gas");
        assert!(told.next(Piece::Number(vm_steps.into()), 32), "the steps");
    }
    assert!(told.ends());
}

macro_rules! proofs {
    ($($name:ident: $returns:expr, $flags:expr, $got:expr;)*) => {$(
        #[kani::proof]
        #[kani::solver(cadical)]
        #[kani::unwind(3)]
        fn $name() {
            goes_back($returns, $flags, $got)
        }
    )*};
}
proofs! {
    nothing_and_it_did_not_run: false, 0, Got::NotRun;
    nothing_and_it_failed: false, 0, Got::Ran;
    nothing_and_its_actions_failed: false, 0, Got::Acted;
    the_start_and_it_did_not_run: true, 0, Got::NotRun;
    the_start_and_it_failed: true, 0, Got::Ran;
    the_start_and_its_actions_failed: true, 0, Got::Acted;
    the_second_flag_alone_changes_nothing: any(), 2, Got::NotRun;
    the_second_flag_alone_and_it_failed: any(), 2, Got::Ran;
    the_second_flag_alone_and_its_actions_failed: any(), 2, Got::Acted;
    the_root_and_it_did_not_run: any(), 1, Got::NotRun;
    the_root_and_it_failed: any(), 1, Got::Ran;
    the_root_and_its_actions_failed: any(), 1, Got::Acted;
    the_whole_and_it_did_not_run: any(), 3, Got::NotRun;
    the_whole_and_it_failed: any(), 3, Got::Ran;
    the_whole_and_its_actions_failed: any(), 3, Got::Acted;
}
