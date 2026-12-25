// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What a transaction leaves of the account: the end of the transaction, the changes of the
//! account and the code that writes it are the production source. Cells are models: a builder
//! keeps what was written to it, in order, and refuses what a cell cannot hold.
use crate::kept_rules as rules;
use kani::any;

type Result<T, E = ()> = std::result::Result<T, E>;

macro_rules! debug {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use debug;
}

/// What a piece is.
const NUMBER: u8 = 1;
const AMOUNT: u8 = 2;
const EXTRAS: u8 = 3;
const SIZE: u8 = 4;
const HASH: u8 = 5;
const ADDRESS: u8 = 6;
const REF: u8 = 7;

/// Two cells are begun at most: the state that is frozen or a new account, and the account.
/// The verifier follows an array of up to 64 elements one by one.
const PIECES: usize = 30;
const CELLS: usize = 2;
static mut BEGUN: usize = 0;
static mut KIND: [u8; PIECES * CELLS] = [0; PIECES * CELLS];
static mut VALUE: [u128; PIECES * CELLS] = [0; PIECES * CELLS];
static mut WIDTH: [u16; PIECES * CELLS] = [0; PIECES * CELLS];
static mut COUNT: [usize; CELLS] = [0; CELLS];
static mut BITS: [usize; CELLS] = [0; CELLS];
static mut REFS: [usize; CELLS] = [0; CELLS];

struct BuilderData(usize);
impl Default for BuilderData {
    fn default() -> Self {
        unsafe {
            BEGUN += 1;
            assert!(BEGUN <= CELLS);
            Self(BEGUN - 1)
        }
    }
}
impl BuilderData {
    fn put(&mut self, kind: u8, value: u128, bits: usize, refs: usize) -> Result<&mut Self> {
        let cell = self.0;
        unsafe {
            assert!(BITS[cell] + bits <= 1023 && REFS[cell] + refs <= 4 && COUNT[cell] < PIECES);
            let at = cell * PIECES + COUNT[cell];
            KIND[at] = kind;
            VALUE[at] = value;
            WIDTH[at] = bits as u16;
            COUNT[cell] += 1;
            BITS[cell] += bits;
            REFS[cell] += refs;
        }
        Ok(self)
    }
    fn append_bits(&mut self, value: usize, bits: usize) -> Result<&mut Self> {
        self.put(NUMBER, value as u128 & ((1 << bits) - 1), bits, 0)
    }
    fn append_bit_bool(&mut self, bit: bool) -> Result<&mut Self> {
        self.append_bits(bit.into(), 1)
    }
    fn append_bit_zero(&mut self) -> Result<&mut Self> {
        self.append_bit_bool(false)
    }
    fn append_bit_one(&mut self) -> Result<&mut Self> {
        self.append_bit_bool(true)
    }
    fn append_u32(&mut self, value: u32) -> Result<&mut Self> {
        self.put(NUMBER, value.into(), 32, 0)
    }
    fn length_in_bits(&self) -> usize {
        unsafe { BITS[self.0] }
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
impl Serializable for u64 {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(NUMBER, (*self).into(), 64, 0)?;
        Ok(())
    }
}

/// A length of `head` bits and the bytes that the number needs.
fn width(number: u128, head: usize) -> usize {
    head + 8 * (128 - number.leading_zeros() as usize).div_ceil(8)
}
#[derive(Clone, Copy, PartialEq, Default)]
struct Coins(u128);
impl Serializable for Coins {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        assert!(self.0 < 1 << 120);
        cell.put(AMOUNT, self.0, width(self.0, 4), 0)?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Default)]
struct CurrencyCollection {
    coins: Coins,
    extras: bool,
}
impl CurrencyCollection {
    fn is_zero(&self) -> Result<bool> {
        Ok(self.coins.0 == 0 && !self.extras)
    }
}
impl Serializable for CurrencyCollection {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        self.coins.write_to(cell)?;
        cell.put(EXTRAS, self.extras.into(), 1, self.extras.into())?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Default)]
struct Size(u64);
impl Serializable for Size {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        assert!(self.0 < 1 << 48);
        cell.put(SIZE, self.0.into(), width(self.0.into(), 3), 0)?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Default)]
struct UInt256(u64);
impl UInt256 {
    fn as_slice(&self) -> &Self {
        self
    }
}
impl Serializable for UInt256 {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(HASH, self.0.into(), 256, 0)?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq)]
struct Cell(u8);
impl Serializable for Cell {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(REF, self.0.into(), 0, 1)?;
        Ok(())
    }
}
/// A dictionary: one bit, and a cell if there is anything in it.
#[derive(Clone, Copy, PartialEq)]
struct Libraries(bool);
impl Serializable for Libraries {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(REF, self.0.into(), 1, self.0.into())?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq)]
struct Number5(u32);
impl Number5 {
    fn as_u32(&self) -> u32 {
        self.0
    }
}
impl Serializable for Number5 {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.append_bits(self.0 as usize, 5)?;
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq)]
struct TickTock {
    tick: bool,
    tock: bool,
}
#[derive(Clone, Copy, PartialEq)]
struct StateInit {
    fixed_prefix_length: Option<Number5>,
    special: Option<TickTock>,
    code: Option<Cell>,
    data: Option<Cell>,
    library: Libraries,
}
/// The hash of the one state that is frozen.
static mut MADE: UInt256 = UInt256(0);
impl StateInit {
    fn fixed_prefix_length(&self) -> Option<&Number5> {
        self.fixed_prefix_length.as_ref()
    }
    fn hash(&self) -> Result<UInt256> {
        assert!(self.write_to_new_cell()?.0 == 0);
        Ok(unsafe { MADE })
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum AccountStatus {
    AccStateNonexist,
    AccStateUninit,
    AccStateFrozen,
    AccStateActive,
}
#[repr(u8)]
enum AccountState {
    AccountUninit,
    AccountActive { state_init: StateInit },
    AccountFrozen { state_init_hash: UInt256 },
}
struct AccountStorage {
    last_trans_lt: u64,
    balance: CurrencyCollection,
    state: AccountState,
}
impl AccountStorage {
    fn state(&self) -> &AccountState {
        &self.state
    }
}
#[derive(Default)]
struct StorageUsed {
    cells: Size,
    bits: Size,
}
impl StorageUsed {
    fn with_values_checked(cells: u64, bits: u64) -> Result<Self> {
        Ok(Self { cells: Size(cells), bits: Size(bits) })
    }
}
#[derive(Default)]
struct StorageExtraInfo {
    dict_hash: Option<UInt256>,
}
struct StorageInfo {
    used: StorageUsed,
    storage_extra: StorageExtraInfo,
    last_paid: u32,
    due_payment: Option<Coins>,
}
/// What is counted of a state is not looked at here.
struct AccountStorageStat;
impl AccountStorageStat {
    fn new(_: &AccountStorage, _: &StorageUsed) -> Self {
        Self
    }
    fn inherited(self) -> Self {
        self
    }
}
/// Of 267 bits, and not rewritten.
#[derive(Clone, Copy, PartialEq)]
struct MsgAddressInt(u8);
impl MsgAddressInt {
    fn rewrite_pfx(&self) -> Option<()> {
        None
    }
}
impl Serializable for MsgAddressInt {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.put(ADDRESS, self.0.into(), 267, 0)?;
        Ok(())
    }
}
/// The address as it is compared with a hash.
struct SliceData(UInt256);
impl SliceData {
    fn contains_bytes(&self, bytes: &UInt256) -> bool {
        self.0 == *bytes
    }
}
struct AccountStuff {
    addr: MsgAddressInt,
    storage_info: StorageInfo,
    storage: AccountStorage,
    storage_stat: AccountStorageStat,
}
struct Account {
    stuff: Option<AccountStuff>,
    former: Option<Box<AccountStorageStat>>,
    debt: Option<Coins>,
}

struct Transaction {
    end: AccountStatus,
}
impl Transaction {
    fn set_end_status(&mut self, status: AccountStatus) {
        self.end = status
    }
}
#[repr(u8)]
enum TrComputePhase {
    Vm(()),
    Skipped(()),
}
struct Description {
    compute_ph: TrComputePhase,
}
struct Config(i32);
impl Config {
    fn block_version(&self) -> i32 {
        self.0
    }
}
struct Node {
    config: Config,
}
impl Node {
    /// The time after the last message.
    fn add_messages(&self, _: &mut Transaction, messages: Vec<()>, lt: u64) -> Result<u64> {
        Ok(lt + 1 + messages.len() as u64)
    }
}
include!(concat!(env!("OUT_DIR"), "/kept.rs"));

fn holds(cell: usize, at: usize, kind: u8, value: u128, bits: usize) -> bool {
    let i = cell * PIECES + at;
    unsafe {
        at < COUNT[cell] && KIND[i] == kind && VALUE[i] == value && usize::from(WIDTH[i]) == bits
    }
}

/// The pieces of a state from `at`: an option that says nothing is left out. Returns their end.
fn holds_state(cell: usize, mut at: usize, state: &StateInit) -> usize {
    let prefix = state.fixed_prefix_length.map_or(0, |n| n.0);
    assert!(holds(cell, at, NUMBER, (prefix != 0).into(), 1), "whether it has a prefix");
    at += 1;
    if prefix != 0 {
        assert!(holds(cell, at, NUMBER, prefix.into(), 5), "the prefix");
        at += 1;
    }
    let (tick, tock) = state.special.as_ref().map_or((false, false), |s| (s.tick, s.tock));
    assert!(holds(cell, at, NUMBER, (tick || tock).into(), 1), "whether it is special");
    at += 1;
    if tick || tock {
        assert!(holds(cell, at, NUMBER, tick.into(), 1), "the tick");
        assert!(holds(cell, at + 1, NUMBER, tock.into(), 1), "the tock");
        at += 2;
    }
    for (part, name) in [(state.code, 11), (state.data, 12)] {
        assert!(holds(cell, at, NUMBER, part.is_some().into(), 1), "whether it has the cell");
        at += 1;
        if part.is_some() {
            assert!(holds(cell, at, REF, name, 0), "the cell");
            at += 1;
        }
    }
    assert!(holds(cell, at, REF, state.library.0.into(), 1), "the libraries");
    at + 1
}

/// What the phases left. A frozen account was so before the transaction or froze in it.
#[derive(Clone, Copy, PartialEq)]
enum Ended {
    Deleted,
    Uninit,
    Froze,
    WasFrozen,
    Active,
}

fn amount() -> Coins {
    let amount: u128 = any();
    kani::assume(amount < 1 << 120);
    Coins(amount)
}

fn leaves(ended: Ended) {
    let address = UInt256(any());
    let before = UInt256(any());
    unsafe { MADE = UInt256(any()) };
    let state = StateInit {
        fixed_prefix_length: any::<bool>().then(|| Number5(any::<u32>() % 32)),
        special: any::<bool>().then(|| TickTock { tick: any(), tock: any() }),
        code: any::<bool>().then_some(Cell(11)),
        data: any::<bool>().then_some(Cell(12)),
        library: Libraries(any()),
    };
    let debt = any::<bool>().then(amount);
    kani::assume(debt != Some(Coins(0)));
    let (paid_before, last_paid): (u32, u32) = (any(), any());
    let mut account = Account::with_stuff(AccountStuff {
        addr: MsgAddressInt(1),
        storage_info: StorageInfo {
            used: StorageUsed::default(),
            storage_extra: StorageExtraInfo::default(),
            last_paid: paid_before,
            due_payment: None,
        },
        storage: AccountStorage {
            last_trans_lt: any(),
            balance: CurrencyCollection { coins: amount(), extras: any() },
            state: match ended {
                Ended::Froze | Ended::Active => AccountState::AccountActive { state_init: state },
                Ended::WasFrozen => AccountState::AccountFrozen { state_init_hash: before },
                Ended::Deleted | Ended::Uninit => AccountState::AccountUninit,
            },
        },
        storage_stat: AccountStorageStat,
    });
    // As the storage phase does it, which may find an account that is deleted already.
    let gone_before = ended == Ended::Deleted && any();
    if !gone_before {
        account.set_due_payment(debt);
    }
    match ended {
        Ended::Deleted => account.delete(),
        Ended::Froze => {
            normalize_account_state_options(&mut account);
            account.try_freeze().unwrap();
        }
        _ => {}
    }
    if gone_before {
        account.set_due_payment(debt);
    }
    // `receive.rs` models what these say of an account that is there and of one that is not.
    let gone = ended == Ended::Deleted;
    let there = account.storage_info().is_some();
    assert!(account.is_none() == gone && there == !gone, "whether it is there");
    assert!(account.last_paid() == if gone { 0 } else { paid_before }, "when it paid before");
    assert!(account.due_payment() == debt.as_ref(), "the debt that is read");
    account.set_last_paid(last_paid);
    assert!(account.last_paid() == if gone { 0 } else { last_paid }, "that it paid");

    let node = Node { config: Config(any()) };
    let version = node.config.0;
    kani::assume((12..=17).contains(&version));
    let balance = CurrencyCollection { coins: amount(), extras: any() };
    let description = Description {
        compute_ph: if any() { TrComputePhase::Vm(()) } else { TrComputePhase::Skipped(()) },
    };
    let lt: u64 = any();
    kani::assume(lt < 1 << 63);
    let messages = if any() { vec![()] } else { vec![] };
    let end_lt = lt + 1 + messages.len() as u64;
    let tr = Transaction { end: AccountStatus::AccStateNonexist };
    let tr = node
        .end(
            &mut account,
            balance,
            MsgAddressInt(2),
            SliceData(address),
            last_paid,
            &description,
            messages,
            lt,
            tr,
        )
        .unwrap();

    let standing = match ended {
        Ended::Deleted => 0,
        Ended::Uninit => 1,
        Ended::Froze | Ended::WasFrozen => 2,
        Ended::Active => 3,
    };
    let hash = if ended == Ended::Froze { unsafe { MADE } } else { before };
    let empty = balance.is_zero().unwrap();
    let left = rules::kept(standing, empty.into(), (hash == address).into());
    let status = |code| match code {
        0 => AccountStatus::AccStateNonexist,
        1 => AccountStatus::AccStateUninit,
        2 => AccountStatus::AccStateFrozen,
        _ => AccountStatus::AccStateActive,
    };
    assert!(tr.end == status(rules::told(version as u128, standing, left)), "what is told");
    assert!(account.status() == status(left), "what is left");
    let owed = account.stuff.as_ref().map_or(account.debt, |s| s.storage_info.due_payment);
    assert!(owed == debt, "the debt stays");

    // What is counted of it. Only a state with cells below it can have a dictionary.
    let (cells, bits): (u64, u64) = (any(), any());
    kani::assume(cells < 1 << 48 && bits < 1 << 48);
    let dictionary = (left == 3 && any()).then(|| UInt256(any()));
    if let Some(stuff) = account.stuff.as_mut() {
        stuff.storage_info.used = StorageUsed { cells: Size(cells), bits: Size(bits) };
        stuff.storage_info.storage_extra.dict_hash = dictionary;
    }
    let cell = account.write_to_new_cell().unwrap().0;
    let count = unsafe { COUNT[cell] };
    kani::cover!(count > 1 && debt.is_some());
    kani::cover!(balance.extras && version == 17);
    if ended == Ended::Froze {
        assert!(cell == 1 && holds_state(0, 0, &state) == unsafe { COUNT[0] }, "the frozen state");
    }
    if left == 0 {
        assert!(count == 1 && holds(cell, 0, NUMBER, 0, 1), "nothing");
        return;
    }
    assert!(holds(cell, 0, NUMBER, 1, 1), "there is an account");
    assert!(holds(cell, 1, ADDRESS, 2, 267), "its address");
    assert!(holds(cell, 2, SIZE, cells.into(), width(cells.into(), 3)), "its cells");
    assert!(holds(cell, 3, SIZE, bits.into(), width(bits.into(), 3)), "its bits");
    assert!(holds(cell, 4, NUMBER, dictionary.is_some().into(), 3), "whether it has a dictionary");
    let mut at = 5;
    if let Some(hash) = dictionary {
        assert!(holds(cell, at, HASH, hash.0.into(), 256), "the hash of the dictionary");
        at += 1;
    }
    assert!(holds(cell, at, NUMBER, last_paid.into(), 32), "when it paid");
    assert!(holds(cell, at + 1, NUMBER, debt.is_some().into(), 1), "whether it owes");
    at += 2;
    if let Some(debt) = debt {
        assert!(holds(cell, at, AMOUNT, debt.0, width(debt.0, 4)), "what it owes");
        at += 1;
    }
    assert!(holds(cell, at, NUMBER, end_lt.into(), 64), "the time of its last transaction");
    let value = balance.coins.0;
    assert!(holds(cell, at + 1, AMOUNT, value, width(value, 4)), "its balance");
    assert!(holds(cell, at + 2, EXTRAS, balance.extras.into(), 1), "its extra currencies");
    at += 3;
    if left == 3 {
        assert!(holds(cell, at, NUMBER, 1, 1), "it is active");
        at = holds_state(cell, at + 1, &state);
    } else {
        assert!(holds(cell, at, NUMBER, left - 1, 2), "it has no state");
        at += 1;
        if left == 2 {
            assert!(holds(cell, at, HASH, hash.0.into(), 256), "the hash of its state");
            at += 1;
        }
    }
    assert!(count == at, "nothing else");
}

macro_rules! leaves {
    ($($name:ident $ended:ident),*) => {$(
        #[kani::proof]
        #[kani::unwind(4)]
        fn $name() {
            leaves(Ended::$ended)
        }
    )*};
}
leaves!(
    a_deleted_account Deleted,
    an_account_without_a_state Uninit,
    an_account_that_froze Froze,
    an_account_that_was_frozen WasFrozen,
    an_active_account Active
);
