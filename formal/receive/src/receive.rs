// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The production phases around a compute phase that charges any amount, for
//! every balance, value, debt, rent, fine and price of the bounce.
use crate::rules;
use kani::any;

type Result<T, E = ()> = std::result::Result<T, E>;

macro_rules! debug {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use debug;
}
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}

/// The production source makes its list of messages with this macro.
macro_rules! vec {
    () => {
        Messages::default()
    };
}

const VERSION: i32 = 17;

/// Amounts of 120 bits. As in the node an addition beyond them is refused, and
/// a subtraction below zero as well; both leave the amount as it was.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Coins(u128);
impl Coins {
    fn as_u128(&self) -> u128 {
        self.0
    }
    fn clear(&mut self) {
        self.0 = 0
    }
    fn is_zero(&self) -> bool {
        self.0 == 0
    }
    fn add(&mut self, other: &Self) -> Result<bool> {
        let sum = self.0 + other.0;
        let fits = sum < 1 << 120;
        if fits {
            self.0 = sum
        }
        Ok(fits)
    }
    fn sub(&mut self, other: &Self) -> Result<bool> {
        Ok(self.sub_checked(other))
    }
    fn sub_checked(&mut self, other: &Self) -> bool {
        let enough = self.0 >= other.0;
        if enough {
            self.0 -= other.0
        }
        enough
    }
}
impl PartialEq<u64> for Coins {
    fn eq(&self, other: &u64) -> bool {
        self.0 == u128::from(*other)
    }
}
impl PartialOrd<u64> for Coins {
    fn partial_cmp(&self, other: &u64) -> Option<std::cmp::Ordering> {
        self.0.partial_cmp(&u128::from(*other))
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

/// Some extra currencies, or none.
#[derive(Clone, Default)]
struct Extras(bool);
impl Extras {
    fn is_empty(&self) -> bool {
        !self.0
    }
}
#[derive(Clone, Default)]
struct CurrencyCollection {
    coins: Coins,
    other: Extras,
}
impl CurrencyCollection {
    fn from(coins: Coins) -> Self {
        Self { coins, other: Extras(false) }
    }
    fn add(&mut self, other: &Self) -> Result<bool> {
        self.other.0 |= other.other.0;
        self.coins.add(&other.coins)
    }
    fn sub(&mut self, other: &Self) -> Result<bool> {
        self.coins.sub(&other.coins)
    }
    fn add_with_transient_coins(&mut self, other: &Self) -> Result<bool> {
        let sum = self.coins.0.checked_add(other.coins.0);
        Ok(sum.map(|sum| self.coins.0 = sum).is_some())
    }
}

impl CurrencyCollection {
    fn is_zero(&self) -> Result<bool> {
        Ok(self.coins.is_zero() && self.other.is_empty())
    }
}
impl std::ops::AddAssign for Coins {
    fn add_assign(&mut self, other: Self) {
        self.0 += other.0
    }
}

#[derive(PartialEq, Debug)]
enum AccountStatus {
    AccStateActive,
    /// Uninitialized or frozen. The storage phase takes one that is not there as such, without rent.
    Other,
}
/// Whether it has a contract that runs, and what was done to it.
#[derive(Clone, Default)]
struct Account {
    active: bool,
    due: Option<Coins>,
    normalized: bool,
    frozen: bool,
    deleted: bool,
    /// It lost its state and kept its balance.
    emptied: bool,
    /// It has the data that the contract left.
    written: bool,
    /// It has the code that an action set.
    coded: bool,
}
impl Account {
    fn last_paid(&self) -> u32 {
        0
    }
    fn storage_info(&self) -> Option<&()> {
        Some(&())
    }
    fn due_payment(&self) -> Option<&Coins> {
        self.due.as_ref()
    }
    fn set_due_payment(&mut self, due: Option<Coins>) {
        self.due = due
    }
    fn is_active(&self) -> bool {
        self.active
    }
    fn status(&self) -> AccountStatus {
        if self.active {
            AccountStatus::AccStateActive
        } else {
            AccountStatus::Other
        }
    }
    /// Changes an active account only, and freezes it to the state that it has
    /// then: what is omitted from that state has to be gone before.
    fn try_freeze(&mut self) -> Result<()> {
        assert!(self.normalized && !self.frozen);
        self.frozen = self.active;
        self.active = false;
        Ok(())
    }
    fn delete(&mut self) {
        self.deleted = true;
        self.active = false;
    }
    fn is_none(&self) -> bool {
        self.deleted
    }
    fn uninit_account(&mut self) {
        self.emptied = true;
        self.active = false;
    }
    fn set_code(&mut self, _: ()) {
        self.coded = true
    }
    fn set_data(&mut self, _: ()) {
        self.written = true
    }
    fn storage_roots(&self) {}
}
fn normalize_account_state_options(account: &mut Account) {
    account.normalized = true
}
const RESULT_CODE_EXCEEDED_LIMITS: i32 = 50;
/// Whether a state is within its limits is chosen by the proof.
fn check_changed_state_limits(
    fits: &bool,
    changed: &mut Account,
    _: &Account,
    version: i32,
) -> Result<bool> {
    assert!(changed.written && version == VERSION);
    Ok(*fits)
}

#[derive(Default)]
struct Transaction {
    total_fees: CurrencyCollection,
}
impl Transaction {
    fn now(&self) -> u32 {
        1
    }
    fn add_fee_coins(&mut self, fee: &Coins) -> Result<bool> {
        self.total_fees.coins.add(fee)
    }
    fn total_fees(&self) -> &CurrencyCollection {
        &self.total_fees
    }
    fn total_fees_mut(&mut self) -> &mut CurrencyCollection {
        &mut self.total_fees
    }
    fn set_account_updates(&mut self, _: ()) {}
}

#[derive(PartialEq, Default)]
enum AccStatusChange {
    #[default]
    Unchanged,
    Frozen,
    Deleted,
}
struct TrStoragePhase {
    storage_fees_collected: Coins,
    storage_fees_due: Option<Coins>,
    status_change: AccStatusChange,
}
impl TrStoragePhase {
    fn with_params(collected: Coins, due: Option<Coins>, status: AccStatusChange) -> Self {
        Self { storage_fees_collected: collected, storage_fees_due: due, status_change: status }
    }
}
struct TrCreditPhase {
    credit: CurrencyCollection,
}
impl TrCreditPhase {
    fn new(credit: CurrencyCollection) -> Self {
        Self { credit }
    }
}
struct TrComputePhaseVm {
    success: bool,
    gas_fees: Coins,
}
struct TrComputePhaseSkipped {
    reason: (),
}
enum TrComputePhase {
    Skipped(TrComputePhaseSkipped),
    Vm(TrComputePhaseVm),
}
impl Default for TrComputePhase {
    fn default() -> Self {
        Self::Skipped(TrComputePhaseSkipped { reason: () })
    }
}
impl TrComputePhase {
    fn gas_fees(&self) -> Coins {
        match self {
            Self::Vm(phase) => phase.gas_fees,
            Self::Skipped(_) => Coins(0),
        }
    }
}
#[derive(Default)]
struct TrActionPhase {
    success: bool,
    valid: bool,
    result_code: i32,
    result_arg: Option<i32>,
    status_change: AccStatusChange,
    action_fine: Coins,
    fees: Coins,
}
impl TrActionPhase {
    fn del_action_fees(&mut self) {
        self.fees = Coins(0)
    }
    fn add_action_fine(&mut self) {
        self.fees = self.fees + self.action_fine
    }
    fn total_action_fees(&self) -> Coins {
        self.fees
    }
}
struct ActionPhaseResult {
    phase: TrActionPhase,
    messages: Messages,
    bounce: bool,
}
impl ActionPhaseResult {
    fn new(phase: TrActionPhase, messages: Messages, bounce: bool) -> Self {
        Self { phase, messages, bounce }
    }
}
enum TrBouncePhase {
    Nofunds(Coins),
    /// What is collected and what goes with the message.
    Ok((Coins, Coins)),
}
impl TrBouncePhase {
    fn no_funds(_: (), fee: Coins) -> Self {
        Self::Nofunds(fee)
    }
    fn ok(_: (), mine: Coins, rest: Coins) -> Self {
        Self::Ok((mine, rest))
    }
}
#[derive(Default)]
struct Message {
    value: CurrencyCollection,
    fwd_fee: Coins,
}
impl Message {
    fn int_header_mut(&mut self) -> Option<&mut Self> {
        Some(self)
    }
}
/// The last message and how many there were.
#[derive(Default)]
struct Messages {
    last: Message,
    count: u8,
}
impl Messages {
    fn push(&mut self, message: Message) {
        self.last = message;
        self.count += 1;
    }
}
#[derive(Default)]
struct Description {
    credit_first: bool,
    aborted: bool,
    destroyed: bool,
    storage_ph: Option<TrStoragePhase>,
    credit_ph: Option<TrCreditPhase>,
    compute_ph: TrComputePhase,
    action: Option<TrActionPhase>,
    bounce: Option<TrBouncePhase>,
}

struct Limits {
    freeze_due_limit: u64,
    delete_due_limit: u64,
}
#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Skipped,
    Failed,
    /// The contract ran, its action phase failed: is the message to go back?
    Fined(bool),
    /// Every action succeeded, and the state is above its limits then.
    Outgrown,
    Succeeded,
}
struct Config {
    accrued: Coins,
    masterchain: bool,
    /// Of the other chains, and of the masterchain.
    limits: [Limits; 2],
    bounce_price: Coins,
    bounce_first: Coins,
    outcome: Outcome,
    gas: Coins,
    fine: Coins,
    fine_on_fail: Coins,
    /// Of actions that succeeded: the fees without the fines, what is left and what is reserved.
    collected: Coins,
    remaining: Coins,
    reserved: Coins,
    delete_req: bool,
    extras_left: bool,
    new_code: bool,
    out_msgs: u8,
}
impl Config {
    fn block_version(&self) -> i32 {
        VERSION
    }
    fn calc_storage_fees(&self, _: &(), masterchain: bool, _: u32) -> Result<Coins> {
        assert!(masterchain == self.masterchain);
        Ok(self.accrued)
    }
    fn get_gas_config(&self, masterchain: bool) -> &Limits {
        &self.limits[usize::from(masterchain)]
    }
    /// `fees.rs` has the proof of the price and of its first part.
    fn mine_fee_checked(&self, fee: &Coins) -> Result<Coins> {
        assert!(*fee == self.bounce_price);
        Ok(self.bounce_first)
    }
}
struct Node {
    config: Config,
}
impl Node {
    fn config(&self) -> &Config {
        &self.config
    }
    /// The compute phase takes its fee from the balance and refuses to run
    /// for more than there is.
    fn compute(&self, balance: &mut CurrencyCollection) -> TrComputePhase {
        if self.config.outcome == Outcome::Skipped {
            return TrComputePhase::Skipped(TrComputePhaseSkipped { reason: () });
        }
        let gas_fees = self.config.gas;
        kani::assume(balance.coins.sub_checked(&gas_fees));
        TrComputePhase::Vm(TrComputePhaseVm {
            success: self.config.outcome != Outcome::Failed,
            gas_fees,
        })
    }
    /// Any action phase from where the node books it: one that fails with any fine, or one with no
    /// action left. The actions may have taken what they liked from the value.
    #[allow(clippy::too_many_arguments)]
    fn action_phase(
        &self,
        tr: &mut Transaction,
        account: &mut Account,
        _: &CurrencyCollection,
        acc_balance: &mut CurrencyCollection,
        msg_balance: &mut CurrencyCollection,
        _: &Coins,
        _: (),
        _: Option<()>,
        _: &(),
        _: bool,
        had_state: bool,
    ) -> Result<ActionPhaseResult> {
        if matches!(self.config.outcome, Outcome::Outgrown | Outcome::Succeeded) {
            let before = msg_balance.clone();
            msg_balance.coins = Coins(any());
            return self.end_of_action_phase(
                tr,
                account,
                acc_balance,
                msg_balance,
                before,
                Some(()),
                had_state,
            );
        }
        let phase = TrActionPhase {
            action_fine: self.config.fine,
            fees: Coins(any()),
            ..Default::default()
        };
        let bounce = self.config.outcome == Outcome::Fined(true);
        finish_action_phase_with_fine(tr, phase, Some(msg_balance), acc_balance, bounce, VERSION)
    }
}
struct End {
    balance: Coins,
    extras: bool,
    /// What the compute phase is told of the account.
    changed: bool,
    /// What the transaction says of it.
    destroyed: bool,
    funded: Coins,
    left_of_value: Coins,
    fees: Coins,
    storage: TrStoragePhase,
    credit: Coins,
    bounce: Option<TrBouncePhase>,
    action: Option<TrActionPhase>,
    sent: Messages,
}
include!(concat!(env!("OUT_DIR"), "/node.rs"));

fn coins() -> Coins {
    let value: u128 = any();
    kani::assume(value < 1 << 120);
    Coins(value)
}

/// One message, sent with or without a wish to have it back.
fn follows_the_rules(outcome: Outcome, bounce: bool) {
    let (balance, value) = (coins(), coins());
    // More money than an amount can hold does not exist.
    kani::assume(balance.0 + value.0 < 1 << 120);
    let accrued = coins();
    let due = any::<bool>().then(coins);
    let owed_before = due.map_or(0, |due| due.0);
    kani::assume(accrued.0 + owed_before < 1 << 120);
    let price = Coins(any::<u64>().into());
    let first = coins();
    kani::assume(first <= price);
    let node = Node {
        config: Config {
            accrued,
            masterchain: any(),
            limits: [
                Limits { freeze_due_limit: any(), delete_due_limit: any() },
                Limits { freeze_due_limit: any(), delete_due_limit: any() },
            ],
            bounce_price: price,
            bounce_first: first,
            outcome,
            gas: coins(),
            fine: coins(),
            fine_on_fail: coins(),
            collected: coins(),
            remaining: coins(),
            reserved: coins(),
            delete_req: any(),
            extras_left: any(),
            new_code: any(),
            out_msgs: any(),
        },
    };
    let (active, extras) = (any(), any());
    let mut account = Account { active, due, ..Default::default() };

    // The rules, in the order of `Transfer.Printed.receiving`.
    let rent = accrued.0 + owed_before;
    let has = if bounce { balance.0 } else { rules::sum(balance.0, value.0) };
    let paid = rules::lesser(rent, has);
    let owed = rules::left(rent, paid);
    let limits = &node.config.limits[usize::from(node.config.masterchain)];
    let freezes = active && rules::freezes(owed, limits.freeze_due_limit.into()) == 1;
    let deletes =
        !active && rules::deletes(u128::from(extras), owed, limits.delete_due_limit.into()) == 1;
    let funds = match bounce {
        true => rules::sum(rules::left(has, paid), value.0),
        false => rules::left(has, paid),
    };

    // What the actions of a message that succeeded send away, and what they pay.
    let done = outcome == Outcome::Succeeded;
    let (away, action_fees) = (coins().0, node.config.collected.0 + node.config.fine.0);
    let taken = rules::sum(away, action_fees);
    let kept = node.config.remaining.0 + node.config.reserved.0;
    // The books of the actions: what is not taken is still there. An account asks to be deleted
    // only by a send that takes all of it.
    kani::assume(!done || node.config.gas.0 + taken + kept == funds);
    kani::assume(!done || !node.config.delete_req || kept == 0);
    let gone = done && node.config.delete_req;

    let end = node.receive(bounce, balance, extras, value, &mut account).unwrap();

    let gas = if outcome == Outcome::Skipped { 0 } else { node.config.gas.0 };
    let fine = match outcome {
        Outcome::Fined(_) => rules::lesser(node.config.fine.0, rules::left(funds, gas)),
        Outcome::Outgrown => {
            let fine = node.config.fine.0 + node.config.fine_on_fail.0;
            rules::lesser(fine, rules::left(funds, gas))
        }
        _ => 0,
    };
    let spent = rules::sum(gas, fine);
    let returned = !matches!(outcome, Outcome::Fined(false) | Outcome::Succeeded);
    let goes_back = bounce && returned && rules::returns(value.0, spent, price.0) == 1;

    assert!(end.storage.storage_fees_collected.0 == paid);
    assert!(end.storage.storage_fees_due.map_or(0, |due| due.0) == owed);
    assert!((end.storage.status_change == AccStatusChange::Frozen) == freezes);
    assert!((end.storage.status_change == AccStatusChange::Deleted) == deletes);
    // Extra currencies are left behind by a send of all that there is.
    let empty = deletes || !node.config.extras_left;
    assert!(account.frozen == freezes && account.deleted == (deletes || (gone && empty)));
    assert!(account.emptied == (gone && !empty));
    assert!(account.active == (active && !freezes && !gone));
    assert!(account.written == done);
    assert!(account.coded == (done && node.config.new_code));
    // What the transaction tells of the actions.
    match end.action {
        None => assert!(matches!(outcome, Outcome::Skipped | Outcome::Failed)),
        Some(phase) => {
            assert!(phase.success == done);
            assert!(!(done || outcome == Outcome::Outgrown) || phase.valid);
            let fined = if done { node.config.fine.0 } else { fine };
            assert!(phase.action_fine.0 == fined);
            assert!(phase.fees.0 == if done { action_fees } else { fine });
            assert!(!done || (phase.result_code == 0 && phase.result_arg.is_none()));
            assert!(outcome != Outcome::Outgrown || phase.result_code == 50);
        }
    }
    assert!(end.changed == (freezes || deletes));
    assert!(end.destroyed == (deletes || gone));
    assert!(end.extras == if done { node.config.extras_left } else { extras });
    assert!(account.due.map_or(0, |due| due.0) == owed);
    assert!(end.credit == value);
    assert!(end.funded.0 == funds);
    assert!(end.left_of_value.0 == if bounce { value.0 } else { rules::lesser(value.0, funds) });

    let mut balance_after = rules::left(funds, spent);
    let mut fees = paid + spent;
    if goes_back {
        let back = rules::left(value.0, spent);
        // The theorem `bounced_restores`: what is left when the message is
        // gone is what was there before it came, less the rent.
        balance_after = rules::left(balance.0, paid);
        fees += first.0;
        assert!(end.sent.count == 1);
        assert!(end.sent.last.value.coins.0 == rules::left(back, price.0));
        assert!(end.sent.last.fwd_fee.0 == rules::left(price.0, first.0));
        let Some(TrBouncePhase::Ok((mine, rest))) = end.bounce else { panic!() };
        assert!(mine == first && rest.0 == price.0 - first.0);
    } else {
        if done {
            balance_after = rules::left(balance_after, taken);
            fees += action_fees;
        }
        let sent = if done { node.config.out_msgs } else { 0 };
        assert!(end.sent.count == sent);
        match end.bounce {
            None => assert!(!(bounce && returned)),
            Some(TrBouncePhase::Nofunds(fee)) => assert!(bounce && returned && fee == price),
            Some(TrBouncePhase::Ok(..)) => panic!(),
        }
    }
    assert!(end.balance.0 == balance_after);
    assert!(end.fees.0 == fees);
    let interesting = match (bounce, outcome) {
        (false, _) => value.0 > funds,
        (true, Outcome::Fined(true)) => price.0 == 0 && gas == 0 && fine > value.0,
        (true, Outcome::Fined(false)) => fine > 0,
        (true, Outcome::Succeeded) => away > 0 && action_fees > 0 && node.config.reserved.0 > 0,
        (true, _) => goes_back && owed > 0,
    };
    kani::cover!(interesting, "the hard case is among them");
    kani::cover!(freezes && value.0 > 0, "a contract is frozen");
    kani::cover!(deletes && value.0 > 0, "an account is deleted");
}

macro_rules! proofs {
    ($($name:ident: $outcome:expr, $bounce:expr;)*) => {
        $(
            #[kani::proof]
            #[kani::solver(cadical)]
            fn $name() {
                follows_the_rules($outcome, $bounce)
            }
        )*
    };
}
proofs! {
    no_contract_and_a_bounce: Outcome::Skipped, true;
    no_contract_and_no_bounce: Outcome::Skipped, false;
    a_failure_and_a_bounce: Outcome::Failed, true;
    a_failure_and_no_bounce: Outcome::Failed, false;
    a_fine_and_a_bounce: Outcome::Fined(true), true;
    a_fine_and_no_bounce: Outcome::Fined(true), false;
    a_fine_that_keeps_a_message_to_bounce: Outcome::Fined(false), true;
    a_fine_that_keeps_the_message: Outcome::Fined(false), false;
    a_state_too_large_and_a_bounce: Outcome::Outgrown, true;
    a_state_too_large_and_no_bounce: Outcome::Outgrown, false;
    a_success_that_could_bounce: Outcome::Succeeded, true;
    a_success_that_could_not: Outcome::Succeeded, false;
}
