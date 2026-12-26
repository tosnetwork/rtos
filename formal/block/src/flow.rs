// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The declared flow of a block against the sums over it, for every flow and every sums.
use crate::{Coins, Error, Result};

macro_rules! reject_query {
    ($($arg:tt)*) => {
        return Err(Error)
    };
}
macro_rules! fail {
    ($($arg:tt)*) => {
        return Err(Error)
    };
}
macro_rules! error {
    ($($arg:tt)*) => {
        Error
    };
}
mod log {
    macro_rules! debug {
        ($($arg:tt)*) => {};
    }
    pub(crate) use debug;
}

pub(super) trait AddSub {
    fn sub(&mut self, other: &Self) -> Result<bool>;
    fn add(&mut self, other: &Self) -> Result<bool>;
}
/// An amount of another currency. Unlike coins it goes below nothing when more is taken than there is, and says that
/// this went well, so that the text of the node has to compare first.
#[derive(Clone, Copy, Debug, Default, PartialEq, PartialOrd)]
pub(super) struct Amount(i128);
impl Amount {
    fn is_zero(&self) -> bool {
        self.0 == 0
    }
}
impl AddSub for Amount {
    fn add(&mut self, other: &Self) -> Result<bool> {
        self.0 += other.0;
        Ok(true)
    }
    fn sub(&mut self, other: &Self) -> Result<bool> {
        self.0 -= other.0;
        Ok(true)
    }
}
/// The other currencies by their number: one, whichever it is, and one for all the rest. An entry can hold
/// nothing, as in the dictionary of the node. What is done to them is the text of the node.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Extras([Option<Amount>; 2]);
impl Extras {
    fn is_empty(&self) -> bool {
        self.0 == [None, None]
    }
    fn get(&self, key: &u32) -> Result<Option<Amount>> {
        Ok(self.0[*key as usize])
    }
    /// The dictionary holds an amount without its sign.
    fn set(&mut self, key: &u32, amount: &Amount) -> Result<()> {
        self.0[*key as usize] = Some(Amount(amount.0.abs()));
        Ok(())
    }
    fn iterate_with_keys(&self, mut p: impl FnMut(u32, Amount) -> Result<bool>) -> Result<bool> {
        for key in 0..2 {
            if let Some(amount) = self.0[key as usize] {
                if !p(key, amount)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn iterate(&self, mut p: impl FnMut(Amount) -> Result<bool>) -> Result<bool> {
        self.iterate_with_keys(|_, amount| p(amount))
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct CurrencyCollection {
    coins: Coins,
    other: Extras,
}
impl CurrencyCollection {
    fn from_coins(coins: Coins) -> Self {
        Self { coins, other: Extras::default() }
    }
}
/// As the reference takes one: no entry holds nothing.
fn currency_is_valid(value: &CurrencyCollection) -> bool {
    value.other.0.iter().flatten().all(|amount| amount.0 > 0)
}

pub(super) struct ValueFlow {
    from_prev_blk: CurrencyCollection,
    to_next_blk: CurrencyCollection,
    imported: CurrencyCollection,
    exported: CurrencyCollection,
    fees_collected: CurrencyCollection,
    fees_imported: CurrencyCollection,
    recovered: CurrencyCollection,
    created: CurrencyCollection,
    minted: CurrencyCollection,
    burned: CurrencyCollection,
}
struct Shard {
    master: bool,
}
impl Shard {
    fn is_masterchain(&self) -> bool {
        self.master
    }
}
/// What stands at the root of a dictionary. Whether its entries add up to it is not covered here, only that the
/// node asks this of the fees from the shards.
struct Sum(CurrencyCollection);
impl Sum {
    fn full_balance(&self) -> &CurrencyCollection {
        &self.0
    }
    fn full_exported(&self) -> &CurrencyCollection {
        &self.0
    }
    fn full_transaction_fees(&self) -> &CurrencyCollection {
        &self.0
    }
}
struct ImportFees {
    fees_collected: Coins,
    value_imported: CurrencyCollection,
}
struct Came(ImportFees);
impl Came {
    fn full_import_fees(&self) -> &ImportFees {
        &self.0
    }
}
struct ShardFees {
    fees: CurrencyCollection,
    create: CurrencyCollection,
}
impl ShardFees {
    fn root_extra(&self) -> &Self {
        self
    }
}
/// Whether the entries of the fees from the shards add up to their total, if the block has them.
struct BlockExtra(Option<bool>);
impl BlockExtra {
    fn custom_cell(&self) -> Option<bool> {
        self.0
    }
}
#[derive(PartialEq)]
enum DescrCheck {
    Valid,
    Inconsistent,
}
fn check_shard_fees(adds_up: &bool) -> DescrCheck {
    if *adds_up {
        DescrCheck::Valid
    } else {
        DescrCheck::Inconsistent
    }
}
struct McExtra(ShardFees);
impl McExtra {
    fn fees(&self) -> &ShardFees {
        &self.0
    }
}
/// The parts of the fees that are burned: of the block's own fees, and of what shards hand on. That the text
/// computes the rule is a proof of its own; here each is any amount that the fees have.
#[derive(Clone, Copy)]
struct BurningConfig {
    own: (u128, Coins),
    of_shards: (u128, Coins),
}
impl BurningConfig {
    fn calculate_burned_fees(&self, of: u128) -> Result<Coins> {
        assert!(of == self.own.0 || of == self.of_shards.0, "what the burned part is of");
        Ok(if of == self.own.0 { self.own.1 } else { self.of_shards.1 })
    }
}
/// The mark of the kind has one byte: the verifier cannot take the sixteen that it would be given beside an amount.
#[repr(u8)]
enum ConfigParamEnum {
    ConfigParam5(BurningConfig),
    Other,
}
struct ConfigParams(Option<BurningConfig>);
impl ConfigParams {
    fn config(&self, index: u32) -> Result<Option<ConfigParamEnum>> {
        assert!(index == 5);
        Ok(self.0.map(ConfigParamEnum::ConfigParam5))
    }
}
struct Shared(Coins);
impl Shared {
    fn lock(&self) -> Result<&Coins, ()> {
        Ok(&self.0)
    }
}
struct Seen {
    blackhole_burned: Shared,
}
pub(super) struct ValidateBase {
    shard: Shard,
    value_flow_unpacked: bool,
    value_flow: ValueFlow,
    recover_create_msg: Option<()>,
    mint_msg: Option<()>,
    creation_reward: Coins,
    prev_state_accounts: Sum,
    next_state_accounts: Sum,
    in_msg_descr: Came,
    out_msg_descr: Sum,
    account_blocks: Sum,
    prev_validator_fees: CurrencyCollection,
    mc_extra: McExtra,
    extra: BlockExtra,
    config_params: ConfigParams,
    result: Seen,
    /// What the configuration asks to be minted, if that can be read.
    to_mint: Option<CurrencyCollection>,
}
impl ValidateBase {
    fn shard(&self) -> &Shard {
        &self.shard
    }
}
pub(super) struct NextState {
    balance: CurrencyCollection,
    owes: CurrencyCollection,
}
impl NextState {
    fn total_balance(&self) -> &CurrencyCollection {
        &self.balance
    }
    fn total_validator_fees(&self) -> &CurrencyCollection {
        &self.owes
    }
}
pub(super) struct ValidateQuery;
impl ValidateQuery {
    fn compute_minted_amount(base: &ValidateBase) -> Result<CurrencyCollection> {
        base.to_mint.clone().ok_or(Error)
    }
}
include!(concat!(env!("OUT_DIR"), "/flow.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::{amount, rules};

    fn other() -> Amount {
        Amount(amount().0 as i128)
    }
    /// As the cells may have it, also with entries of nothing.
    fn read() -> CurrencyCollection {
        let entry = || kani::any::<bool>().then(other);
        CurrencyCollection { coins: amount(), other: Extras([entry(), entry()]) }
    }
    /// Without an entry of nothing: the sums of the block, which the node checked before.
    fn money() -> CurrencyCollection {
        let entry = || {
            let amount = other();
            (amount.0 > 0).then_some(amount)
        };
        CurrencyCollection { coins: amount(), other: Extras([entry(), entry()]) }
    }
    fn coins(amount: u128) -> CurrencyCollection {
        CurrencyCollection::from_coins(Coins(amount))
    }
    /// The amount of each currency.
    fn each(c: &CurrencyCollection) -> [u128; 3] {
        let other = |i: usize| u128::try_from(c.other.0[i].unwrap_or_default().0);
        [c.coins.0, other(0).unwrap_or(u128::MAX), other(1).unwrap_or(u128::MAX)]
    }
    fn nothing(c: &CurrencyCollection) -> bool {
        each(c) == [0; 3]
    }
    fn balanced(f: &ValueFlow) -> bool {
        let [before, after, came, left, collected] =
            [&f.from_prev_blk, &f.to_next_blk, &f.imported, &f.exported, &f.fees_collected]
                .map(each);
        let [fees, recovered, created, minted, burned] =
            [&f.fees_imported, &f.recovered, &f.created, &f.minted, &f.burned].map(each);
        (0..3).all(|i| {
            rules::inside(before[i], came[i], fees[i], created[i], minted[i], recovered[i])
                == rules::outside(after[i], left[i], collected[i], burned[i])
        })
    }

    fn flow(master: bool) {
        let shards = ShardFees { fees: read(), create: read() };
        // What the shards made is a part of the fees that they hand on, or the block is refused.
        let (paid_in, made) = (each(&shards.fees), each(&shards.create));
        let part_of = (0..3).all(|i| made[i] <= paid_in[i]);
        let paid = money();
        let import_fees = amount();
        let own = (paid.coins.0 + import_fees.0, amount());
        let of_shards = (paid_in[0].saturating_sub(made[0]), amount());
        kani::assume(own.1 .0 <= own.0 && of_shards.1 .0 <= of_shards.0);
        // The same fees have the same part burned.
        kani::assume(own.0 != of_shards.0 || own.1 == of_shards.1);
        let burning = kani::any::<bool>().then_some(BurningConfig { own, of_shards });
        let destroyed = if master { amount() } else { Coins(0) };
        let base = ValidateBase {
            shard: Shard { master },
            value_flow_unpacked: kani::any(),
            value_flow: ValueFlow {
                from_prev_blk: read(),
                to_next_blk: read(),
                imported: read(),
                exported: read(),
                fees_collected: read(),
                fees_imported: read(),
                recovered: read(),
                created: read(),
                minted: read(),
                burned: read(),
            },
            recover_create_msg: kani::any(),
            mint_msg: kani::any(),
            creation_reward: amount(),
            prev_state_accounts: Sum(read()),
            next_state_accounts: Sum(read()),
            in_msg_descr: Came(ImportFees { fees_collected: import_fees, value_imported: read() }),
            out_msg_descr: Sum(read()),
            account_blocks: Sum(paid),
            prev_validator_fees: money(),
            mc_extra: McExtra(shards),
            extra: BlockExtra(kani::any()),
            config_params: ConfigParams(burning),
            result: Seen { blackhole_burned: Shared(destroyed) },
            to_mint: kani::any::<bool>().then(money),
        };
        let next = NextState { balance: read(), owes: read() };

        // The node asks for the burned part and the fees before the rest. No question changes what another one sees.
        let taken = ValidateQuery::precheck_value_flow(&base)
            .and_then(|()| if master { ValidateQuery::shard_fees(&base) } else { Ok(()) })
            .and_then(|()| ValidateQuery::new_state(&base, &next))
            .and_then(|()| ValidateQuery::check_burned_value_flow(&base))
            .and_then(|()| ValidateQuery::check_value_flow_fees(&base))
            .is_ok();

        // What the rules ask of the declared flow.
        let f = &base.value_flow;
        let burned = match burning {
            Some(b) if master => b.own.1 .0 + b.of_shards.1 .0,
            _ => 0,
        };
        let paid = each(&base.account_blocks.0);
        let fees = each(&f.fees_imported);
        // A flow that declares less than the shards hand on is wrong anyhow; the rule is not asked of it.
        let enough = burned <= fees[0] + base.creation_reward.0 + paid[0] + import_fees.0;
        let collected = [
            rules::collected(
                fees[0],
                base.creation_reward.0,
                paid[0],
                import_fees.0,
                if enough { burned } else { 0 },
            ),
            fees[1] + paid[1],
            fees[2] + paid[2],
        ];
        let sums = f.from_prev_blk == base.prev_state_accounts.0
            && f.to_next_blk == base.next_state_accounts.0
            && f.imported == base.in_msg_descr.0.value_imported
            && f.exported == base.out_msg_descr.0;
        let special = base.recover_create_msg.is_some() != nothing(&f.recovered)
            && base.mint_msg.is_some() != nothing(&f.minted);
        let chain = if master {
            base.to_mint.as_ref() == Some(&f.minted)
                && f.fees_imported == base.mc_extra.0.fees
                && base.extra.0 == Some(true)
        } else {
            nothing(&f.minted) && nothing(&f.recovered) && nothing(&f.fees_imported)
        };
        let [owes, owed, recovered, gets] =
            [&next.owes, &base.prev_validator_fees, &f.recovered, &f.fees_collected].map(each);
        let carried = next.balance == f.to_next_blk
            && (0..3).all(|i| owes[i] + recovered[i] == owed[i] + gets[i]);
        let strict = [
            &f.from_prev_blk,
            &f.to_next_blk,
            &f.imported,
            &f.exported,
            &f.fees_collected,
            &f.fees_imported,
            &f.recovered,
            &f.created,
            &f.minted,
            &f.burned,
            &next.balance,
            &next.owes,
        ]
        .into_iter()
        .all(currency_is_valid)
            && (!master
                || part_of
                    && currency_is_valid(&base.mc_extra.0.fees)
                    && currency_is_valid(&base.mc_extra.0.create));
        let right = strict
            && balanced(f)
            && sums
            && f.created == coins(base.creation_reward.0)
            && special
            && chain
            && each(&f.fees_collected) == collected
            && f.burned == coins(burned + destroyed.0)
            && carried;
        kani::cover!(taken);
        assert!(!taken || right, "a block that is accepted has the flow of the rules");
        assert!(
            taken || !right || !base.value_flow_unpacked,
            "a block with the flow of the rules is not refused"
        );
    }

    #[kani::proof]
    #[kani::unwind(50)]
    fn masterchain() {
        flow(true)
    }
    #[kani::proof]
    #[kani::unwind(50)]
    fn shard() {
        flow(false)
    }
}
