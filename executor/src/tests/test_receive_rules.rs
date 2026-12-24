// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The receiving side of a transfer against the rules printed by its proved
//! definitions in the reference repository (`formal/rules/receive.rs`): rent,
//! credit, gas, fine and bounce of a message that fails.
//!
//! Random accounts, prices and messages go through whole ordinary transactions.
//! The gas used, whether the contract ran to its end, the fine and the size of
//! the bounce are read from the transaction; every amount that follows from them must be the one of the
//! rules. Each case is then repeated with the value and with the balance set to
//! where the outcome changes, and one unit beside it.
use super::*;
use crate::{ExecuteParams, OrdinaryTransactionExecutor, TransactionExecutor};
use rand::{rngs::StdRng, Rng, SeedableRng};
use rtos_block::{
    AccStatusChange, Account, BuilderData, Cell, Deserializable, IBitstring, MsgAddressInt,
    Serializable, StoragePrices, TrBouncePhase, TrComputePhase, TransactionDescr, VarUInteger7,
};
use std::collections::BTreeMap;

#[allow(dead_code, unused_parens)]
#[path = "../../../formal/rules/receive.rs"]
mod rules;

const NOW: u32 = 2_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Failure {
    NoState,
    Throws,
    ThrowsAccepted,
    NoGasLeft,
    RefusedSend,
    RefusedSendKept,
}

#[derive(Clone, Debug)]
struct Case {
    mc: bool,
    from_mc: bool,
    bounce: bool,
    failure: Failure,
    flags: u128,
    body_cells: u32,
    sent_cells: u32,
    balance: u128,
    owed: u128,
    value: u128,
    cells: u64,
    bits: u64,
    seconds: u32,
    rent: StoragePrices,
    prices: [MsgForwardPrices; 2],
    gas: [GasLimitsPrices; 2],
}

/// Every width is as likely as another.
fn amount(random: &mut StdRng, bits: u32) -> u128 {
    match random.gen_range(0..=bits) {
        0 => 0,
        width => random.gen::<u128>() >> (128 - width),
    }
}

fn draw_gas(random: &mut StdRng, free: bool) -> GasLimitsPrices {
    let mut price = |bits| if free { 0 } else { amount(random, bits) as u64 };
    let (gas_price, flat_gas_price) = (price(44), price(30));
    let gas_limit = random.gen_range(1000..6000);
    let mut gas = GasLimitsPrices {
        gas_price,
        gas_limit,
        special_gas_limit: gas_limit,
        flat_gas_limit: random.gen_range(0..200),
        flat_gas_price,
        // Accounts frozen or deleted for debt are outside the rules: no debt
        // here reaches this limit.
        freeze_due_limit: 1 << 63,
        delete_due_limit: 1 << 63,
        ..GasLimitsPrices::default()
    };
    gas.max_gas_threshold = gas.calc_max_gas_threshold(gas_limit);
    gas
}

fn draw(random: &mut StdRng) -> Case {
    use Failure::*;
    let failures = [NoState, Throws, ThrowsAccepted, NoGasLeft, RefusedSend, RefusedSendKept];
    let mut price = |bits| amount(random, bits) as u64;
    let rent = StoragePrices {
        utime_since: 1,
        bit_price_ps: price(16),
        cell_price_ps: price(22),
        mc_bit_price_ps: price(16),
        mc_cell_price_ps: price(22),
    };
    let mut prices = || MsgForwardPrices {
        lump_price: price(40),
        bit_price: price(36),
        cell_price: price(40),
        ihr_price_factor: 0,
        first_frac: price(16) as u16,
        next_frac: 0,
    };
    let mut prices = [prices(), prices()];
    // Sometimes only the fine costs something, so it alone decides whether
    // there is a bounce.
    let free = random.gen_ratio(1, 16);
    if free {
        prices.iter_mut().for_each(|prices| prices.lump_price = 0);
    }
    let gas = [(); 2].map(|_| draw_gas(random, free));
    Case {
        mc: random.gen(),
        from_mc: random.gen(),
        bounce: random.gen_ratio(3, 4),
        failure: failures[random.gen_range(0..failures.len())],
        flags: random.gen_range(0..4),
        body_cells: random.gen_range(0..4),
        sent_cells: random.gen_range(0..5),
        balance: amount(random, 118),
        owed: if random.gen() { amount(random, 62) } else { 0 },
        value: amount(random, 118),
        cells: amount(random, 18) as u64,
        bits: amount(random, 28) as u64,
        seconds: if random.gen_ratio(7, 8) { random.gen_range(0..1_000_000_000) } else { 0 },
        rent,
        prices,
        gas,
    }
}

fn coins(value: u128) -> Coins {
    Coins::try_from(value).unwrap()
}

fn address(mc: bool, fill: u8) -> MsgAddressInt {
    MsgAddressInt::with_standart(None, if mc { -1 } else { 0 }, [fill; 32].into()).unwrap()
}

/// Different cells, so that each of them is counted.
fn chain(cells: u32) -> Option<Cell> {
    let mut last = None;
    for number in 0..cells {
        let mut b = BuilderData::new();
        b.append_u32(number).unwrap();
        if let Some(cell) = last {
            b.checked_append_reference(cell).unwrap();
        }
        last = Some(b.into_cell().unwrap());
    }
    last
}

/// An internal message without a state. Its last fields are the body.
#[allow(clippy::too_many_arguments)]
fn internal(
    bounce: bool,
    from: Option<MsgAddressInt>,
    to: MsgAddressInt,
    value: u128,
    flags: u128,
    created: (u64, u32),
    body: Option<Cell>,
) -> Cell {
    let mut b = BuilderData::new();
    b.append_bits(if bounce { 6 } else { 4 }, 4).unwrap();
    match from {
        Some(from) => from.write_to(&mut b).unwrap(),
        None => b.append_bits(0, 2).map(|_| ()).unwrap(),
    }
    to.write_to(&mut b).unwrap();
    coins(value).write_to(&mut b).unwrap();
    b.append_bit_zero().unwrap();
    coins(flags).write_to(&mut b).unwrap();
    b.append_bits(0, 4).unwrap();
    b.append_u64(created.0).unwrap().append_u32(created.1).unwrap();
    b.append_bit_zero().unwrap();
    match body {
        Some(body) => b.append_bit_one().unwrap().checked_append_reference(body).unwrap(),
        None => b.append_bit_zero().unwrap(),
    };
    b.into_cell().unwrap()
}

fn code(failure: Failure) -> Option<Cell> {
    let bytes: &[u8] = match failure {
        Failure::NoState => return None,
        // 50 THROW
        Failure::Throws => &[0xf2, 0x32],
        // ACCEPT 50 THROW
        Failure::ThrowsAccepted => &[0xf8, 0x00, 0xf2, 0x32],
        // <{ }> PUSHCONT AGAIN
        Failure::NoGasLeft => &[0x90, 0xea],
        // ACCEPT c4 PUSHCTR 16 PUSHINT SENDRAWMSG
        Failure::RefusedSend => &[0xf8, 0x00, 0xed, 0x44, 0x80, 0x10, 0xfb, 0x00],
        // ACCEPT c4 PUSHCTR 0 PUSHINT SENDRAWMSG
        Failure::RefusedSendKept => &[0xf8, 0x00, 0xed, 0x44, 0x70, 0xfb, 0x00],
    };
    Some(BuilderData::with_raw(bytes, bytes.len() * 8).unwrap().into_cell().unwrap())
}

fn account(c: &Case) -> Account {
    let mut b = BuilderData::new();
    b.append_bit_one().unwrap();
    address(c.mc, 0x77).write_to(&mut b).unwrap();
    VarUInteger7::try_from(c.cells).unwrap().write_to(&mut b).unwrap();
    VarUInteger7::try_from(c.bits).unwrap().write_to(&mut b).unwrap();
    b.append_bits(0, 3).unwrap().append_u32(NOW - c.seconds).unwrap();
    (c.owed != 0).then(|| coins(c.owed)).write_to(&mut b).unwrap();
    b.append_u64(10).unwrap();
    coins(c.balance).write_to(&mut b).unwrap();
    b.append_bit_zero().unwrap();
    match code(c.failure) {
        None => {
            b.append_bits(0, 2).unwrap();
        }
        Some(code) => {
            // The message it sends has far more than the account, so that the
            // send is refused and fined.
            let most = (1 << 120) - 1;
            let sent = internal(
                false,
                None,
                address(c.from_mc, 0x55),
                most,
                0,
                (0, 0),
                chain(c.sent_cells),
            );
            b.append_bits(0b1_00_11_0, 6).unwrap();
            b.checked_append_reference(code).unwrap();
            b.checked_append_reference(sent).unwrap();
        }
    }
    Account::construct_from_cell(b.into_cell().unwrap()).unwrap()
}

/// What the rules need to know of one run.
struct Seen {
    rent_due: u128,
    spent: u128,
    fee: u128,
    bounced: bool,
}

fn check(config: &mut BlockchainConfig, c: &Case, paths: &mut BTreeMap<String, u32>) -> Seen {
    config.storage_prices = AccStoragePrices { prices: vec![c.rent.clone()] };
    config.gas_prices_wc = c.gas[0].clone();
    config.gas_prices_mc = c.gas[1].clone();
    config.fwd_prices_wc = c.prices[0].clone();
    config.fwd_prices_mc = c.prices[1].clone();
    let mut account = account(c);
    let message = internal(
        c.bounce,
        Some(address(c.from_mc, 0x55)),
        address(c.mc, 0x77),
        c.value,
        c.flags,
        (5, NOW - 5),
        chain(c.body_cells),
    );
    let params = ExecuteParams {
        block_unixtime: NOW,
        block_lt: 100,
        last_tr_lt: 101,
        ..ExecuteParams::default()
    };
    let transaction = OrdinaryTransactionExecutor::new(config.clone())
        .execute_with_params(Some(message), &mut account, params)
        .unwrap_or_else(|err| panic!("{err}: {c:?}"));
    let TransactionDescr::Ordinary(description) = transaction.read_description().unwrap() else {
        panic!("an ordinary transaction")
    };
    assert!(description.aborted, "every message of this test fails: {c:?}");
    assert_eq!(description.credit_first, !c.bounce);

    // The rules, in the order of `Transfer.Printed.receiving`.
    let (bit, cell) = match c.mc {
        true => (c.rent.mc_bit_price_ps, c.rent.mc_cell_price_ps),
        false => (c.rent.bit_price_ps, c.rent.cell_price_ps),
    };
    let rent = rules::due(
        bit.into(),
        cell.into(),
        c.cells.into(),
        c.bits.into(),
        c.seconds.into(),
        c.owed,
    );
    let has = if c.bounce { c.balance } else { rules::sum(c.balance, c.value) };
    let paid = rules::lesser(rent, has);
    let owed = rules::left(rent, paid);
    let funds = match c.bounce {
        true => rules::sum(rules::left(has, paid), c.value),
        false => rules::left(has, paid),
    };
    let same = |what: &str, node: u128, rule: u128| {
        assert_eq!(node, rule, "{what}, the node and the rules: {c:?}")
    };
    let storage = description.storage_ph.unwrap();
    assert_eq!(storage.status_change, AccStatusChange::Unchanged);
    same("rent paid", storage.storage_fees_collected.as_u128(), paid);
    same("rent owed", storage.storage_fees_due.unwrap_or_default().as_u128(), owed);
    same("the debt kept", account.due_payment().map_or(0, Coins::as_u128), owed);
    same("the value credited", description.credit_ph.unwrap().credit.coins.as_u128(), c.value);

    let (gas, mut path) = match &description.compute_ph {
        TrComputePhase::Skipped(_) => (0, "skipped"),
        TrComputePhase::Vm(run) => {
            let used = u128::from(run.gas_used.as_u64());
            let prices = &c.gas[usize::from(c.mc)];
            let gas = rules::gas_fee(
                prices.flat_gas_limit.into(),
                prices.flat_gas_price.into(),
                prices.gas_price.into(),
                used,
            );
            same("the gas fee", run.gas_fees.as_u128(), gas);
            (gas, if run.success { "fined" } else { "failed" })
        }
    };
    // Nothing was sent, so all that the action phase collects is the fine.
    let fine = description.action.as_ref().map_or(0, |phase| phase.total_action_fees().as_u128());
    let spent = rules::sum(gas, fine);
    assert!(spent <= funds, "no more is spent than there is: {c:?}");
    let returned = path != "fined" || c.failure == Failure::RefusedSend;
    if path == "fined" {
        path = if returned { "fined, returned" } else { "fined, kept" };
    }
    let mut path = path.to_string();

    let mut balance = rules::left(funds, spent);
    let (mut fee, mut back_fee) = (0, 0);
    let bounces = c.bounce && returned;
    assert_eq!(description.bounce.is_some(), bounces, "a bounce is tried by the rules: {c:?}");
    if let Some(bounce) = &description.bounce {
        let price = &c.prices[usize::from(c.mc || c.from_mc)];
        let size = match bounce {
            TrBouncePhase::Ok(phase) => &phase.msg_size,
            TrBouncePhase::Nofunds(phase) => &phase.msg_size,
            TrBouncePhase::Negfunds => panic!("not a result of this version: {c:?}"),
        };
        fee = rules::forward(
            price.lump_price.into(),
            price.bit_price.into(),
            price.cell_price.into(),
            size.cells().into(),
            size.bits().into(),
        );
        let sent = rules::returns(c.value, spent, fee) == 1;
        path += if sent { ", bounced" } else { ", bounce unpaid" };
        assert_eq!(transaction.msg_count(), i16::from(sent), "only a paid bounce leaves: {c:?}");
        match bounce {
            TrBouncePhase::Ok(phase) => {
                assert!(sent, "the value does not pay for a bounce: {c:?}");
                back_fee = rules::first(price.first_frac.into(), fee);
                let back = rules::left(c.value, spent);
                balance = rules::left(balance, back);
                let rest = rules::left(fee, back_fee);
                same("the fee collected for the bounce", phase.msg_fees.as_u128(), back_fee);
                same("the fee that goes with the bounce", phase.fwd_fees.as_u128(), rest);
                // The proved consequence: a bounce leaves the account as it was,
                // less the rent.
                same("the balance after a bounce", balance, c.balance - paid);
                let message = transaction.get_out_msg(0).unwrap().unwrap();
                let header = message.int_header().unwrap();
                assert!(!header.bounce && header.bounced, "a bounce does not bounce");
                assert_eq!(*header.src().unwrap(), address(c.mc, 0x77), "who returns it");
                assert_eq!(header.dst, address(c.from_mc, 0x55), "the bounce goes to the sender");
                let value = header.value.coins.as_u128();
                same("the value of the bounce", value, rules::left(back, fee));
                same("the fee in the bounce", header.fwd_fee.as_u128(), rest);
            }
            _ => assert!(!sent, "the value pays for a bounce: {c:?}"),
        }
    } else {
        assert_eq!(transaction.msg_count(), 0, "nothing leaves: {c:?}");
    }
    if let Some(info) = account.storage_info() {
        assert_eq!(info.last_paid(), NOW, "the time the rent is paid to: {c:?}");
    }
    let left = account.balance().map_or(0, |balance| balance.coins.as_u128());
    same("the balance at the end", left, balance);
    let fees = paid + gas + fine + back_fee;
    same("all fees", transaction.total_fees().coins.as_u128(), fees);
    *paths.entry(path).or_default() += 1;
    if c.bounce && spent > c.value {
        *paths.entry("more spent than came".into()).or_default() += 1;
    }
    if bounces && gas + fee == 0 && fine > c.value {
        *paths.entry("free bounce, fine unpaid".into()).or_default() += 1;
    }
    if owed != 0 {
        *paths.entry("rent stays owed".into()).or_default() += 1;
    }
    Seen { rent_due: rent, spent, fee, bounced: bounces }
}

/// One unit to either side of an amount, within what a message can carry.
fn around(centre: u128) -> impl Iterator<Item = u128> {
    [centre.checked_sub(1), Some(centre), centre.checked_add(1)]
        .into_iter()
        .flatten()
        .filter(|amount| amount >> 118 == 0)
}

#[test]
fn a_failed_transfer_follows_the_rules() {
    let count = std::env::var("RECEIVE_CASES").map_or(5000, |count| count.parse().unwrap());
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/real_boc/config.boc");
    let params = ConfigParams::construct_from_file(path).unwrap();
    let capabilities = params.capabilities();
    let mut config = BlockchainConfig::with_params(capabilities, 17, params).unwrap();
    let mut random = StdRng::seed_from_u64(1);
    let mut paths = BTreeMap::new();
    for _ in 0..count {
        let c = draw(&mut random);
        let seen = check(&mut config, &c, &mut paths);
        // Rent is taken from the balance, or from the balance and the value.
        let credited = if c.bounce { 0 } else { c.value };
        for balance in around(seen.rent_due.saturating_sub(credited)) {
            check(&mut config, &Case { balance, ..c.clone() }, &mut paths);
        }
        if seen.bounced {
            for value in around(seen.spent + seen.fee).chain(around(seen.spent)) {
                check(&mut config, &Case { value, ..c.clone() }, &mut paths);
            }
        }
    }
    println!("{paths:#?}");
    for path in [
        "skipped, bounced",
        "skipped, bounce unpaid",
        "failed, bounced",
        "failed, bounce unpaid",
        "fined, kept",
        "fined, returned, bounced",
        "fined, returned, bounce unpaid",
        "more spent than came",
        "rent stays owed",
    ] {
        assert!(paths.get(path).copied().unwrap_or(0) >= count / 200, "{path}: {paths:?}");
    }
    // Only free prices lead here, so it is rare.
    assert!(paths.contains_key("free bounce, fine unpaid"), "{paths:?}");
}
