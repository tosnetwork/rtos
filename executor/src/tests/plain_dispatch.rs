// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Isolated trials of validated, canonical, internal sends. Both calls take
//! a complete copy of the same action state. Test controls are absent in release.
use super::*;
use crate::{
    send_adapter::{dispatch, Context},
    settlement::*,
};
use rtos_block::InternalMessageHeader;
mod common;

#[derive(Clone, Debug, PartialEq)]
struct State {
    phase: TrActionPhase,
    balance: CurrencyCollection,
    incoming: CurrencyCollection,
    msg: Message,
    deleted: bool,
    reserve: Coins,
}

type Outcome = std::result::Result<CurrencyCollection, i32>;

fn original(s: &mut State, mode: u8, config: &BlockchainConfig, src: &MsgAddressInt) -> Outcome {
    outmsg_action_handler(
        &mut s.phase,
        mode,
        &mut s.msg,
        &mut s.balance,
        &mut s.incoming,
        &Coins::zero(),
        config,
        false,
        src,
        &Coins::zero(),
        &mut s.deleted,
        &mut s.reserve,
    )
}

// One valid internal message without StateInit. The caller supplies the
// original mode and action count, before any flag stripping or retries.
fn candidate(s: &mut State, mode: u8, cfg: &BlockchainConfig) -> Option<(usize, Outcome)> {
    let h = s.msg.int_header()?;
    assert!(h.ihr_disabled && !h.bounced && h.fwd_fee.is_zero());
    assert!(s.msg.state_init().is_none());
    let prices = |mc| {
        let p = cfg.get_fwd_prices(mc);
        Prices {
            lump: p.lump_price,
            bit: p.bit_price,
            cell: p.cell_price,
            first_frac: p.first_frac.into(),
        }
    };
    let l = cfg.size_limits_config();
    let c = Context {
        version: cfg.block_version(),
        mode: mode.into(),
        actions: s.phase.tot_actions.try_into().ok()?,
        original_send: true,
        internal: true,
        special: false,
        fines_enabled: cfg.block_version() >= 4,
        custom_fees_disabled: cfg.block_version() >= 8,
        account_extra: !s.balance.other.is_empty(),
        message_extra: !h.value.other.is_empty(),
        from_mc: s.msg.src_workchain_id() == Some(MASTERCHAIN_ID),
        to_mc: s.msg.dst_workchain_id() == Some(MASTERCHAIN_ID),
        master: prices(true),
        base: prices(false),
        max_cells: l.max_msg_cells.into(),
        limits: Limits {
            bits: l.max_msg_bits.into(),
            depth: MAX_MSG_MERKLE_DEPTH.into(),
            all_cells: l.max_total_msg_cells.into(),
            all_bits: l.max_total_msg_bits.into(),
        },
    };
    let book = Book {
        balance: s.balance.coins.as_u128(),
        fines: s.phase.action_fine.as_u128(),
        collected: s.phase.total_action_fees().as_u128(),
        forwarding: s.phase.total_fwd_fees().as_u128(),
        reserve: s.reserve.as_u128(),
        cells: s.phase.tot_msg_size.cells().into(),
        bits: s.phase.tot_msg_size.bits().into(),
        skipped: s.phase.skipped_actions.try_into().ok()?,
    };
    let d = dispatch(&c, &book, h.value.coins.as_u128())?;
    let allowed = allowance(&d.prices, &d.request);
    let initial = s.msg.clone();
    let body = initial.body().map(|b| b.clone().into_cell().unwrap());
    let (b, i) = initial.serialization_params();
    // There is no state here: only the body can move.
    let layouts = [(b.unwrap_or(false), i.unwrap_or(false)), (true, i.unwrap_or(false))];
    for (index, (body_ref, init_ref)) in layouts.into_iter().enumerate() {
        let mut stat = ActionMessageStorage::new(allowed);
        if let Some(cell) = &body {
            assert!(cell.references_count() < 2);
            stat.append_cell(cell, body_ref).unwrap();
        }
        let seen =
            Seen { cells: stat.cells(), bits: stat.bits(), depth: stat.max_merkle_depth().into() };
        let end = match end_reading(&d.prices, &d.request, &d.limits, allowed, &seen).unwrap() {
            Reading::Refused { why, fine } => End::Refused { why, fine },
            Reading::ToPack(amounts) => {
                let mut trial = initial.clone();
                let header = trial.int_header_mut().unwrap();
                header.value.coins = Coins::try_from(amounts.net).unwrap();
                header.fwd_fee = Coins::try_from(amounts.rest).unwrap();
                let Ok((root, _, _)) = trial.serialize_with_params(Some(body_ref), Some(init_ref))
                else {
                    continue;
                };
                let end =
                    end_packing(&d.limits, &book, &amounts, root.length_in_bits() as u64).unwrap();
                if matches!(end, End::Sent(_)) {
                    s.msg = if index == 0 {
                        trial
                    } else {
                        Message::construct_from_cell(root.into_cell().unwrap()).unwrap()
                    };
                }
                end
            }
        };
        let after = finish(&book, d.ignore_errors, &end).unwrap();
        s.balance.coins = Coins::try_from(after.balance).unwrap();
        s.phase.action_fine = Coins::try_from(after.fines).unwrap();
        s.phase.add_action_fees(&Coins::try_from(after.collected).unwrap());
        s.phase.add_fwd_fees(&Coins::try_from(after.forwarding).unwrap());
        s.reserve = Coins::try_from(after.reserve).unwrap();
        s.phase
            .tot_msg_size
            .add_bits_and_cells(after.bits.try_into().unwrap(), after.cells.try_into().unwrap());
        // The outer action loop owns the skip update. Compare the
        // prediction but leave the running phase untouched here.
        assert_eq!(after.skipped, u128::from(matches!(end, End::Refused { .. }) && mode & 2 != 0));
        let outcome = match answer(&end, d.ignore_errors) {
            Answer::Sent => Ok(CurrencyCollection::from_coins(
                Coins::try_from(book.balance - after.balance).unwrap(),
            )),
            Answer::Skipped => Err(RESULT_CODE_SKIPPED),
            Answer::Failed(why) => Err(why as i32),
        };
        return Some((index, outcome));
    }
    panic!("no supported layout")
}

#[test]
fn check_isolated_sends() {
    println!("starting ordered send receipts");
    let mut cfg = common::custom_config(Some(17), None);
    let mut rows = 0;
    for from in [-1, 0] {
        for to in [-1, 0] {
            let src = MsgAddressInt::with_standart(None, from, [0; 32].into()).unwrap();
            let dst = MsgAddressInt::with_standart(None, to, [0xff; 32].into()).unwrap();
            for price in [0, 6553600000] {
                for mode in 0..4 {
                    for (value, balance, body, cells, total, layout, reason) in [
                        (100_000_000, 300_000_000, 0, 8192, 8192, 0, 0),
                        (100_000_000, 300_000_000, 580, 8192, 8192, 1, 0),
                        (100_000_000, 300_000_000, 580, 8192, 1, 1, 47),
                        (100_000_000, 1, 0, 8192, 8192, 0, 37),
                        (100_000_000, 300_000_000, 580, 0, 8192, 1, 40),
                        // Already referenced. Too large and unpaid. Size must win.
                        (100_000_000, 1, 580, 0, 8192, 0, 40),
                    ] {
                        cfg.send_fixture(cells, 1 << 21, total, price);
                        let mut header = InternalMessageHeader::with_addresses(
                            src.clone(),
                            dst.clone(),
                            CurrencyCollection::with_coins(value),
                        );
                        header.ihr_disabled = true;
                        header.created_lt = 1001;
                        header.created_at = 100;
                        let mut msg = Message::with_int_header(header);
                        if body != 0 {
                            msg.set_body(SliceData::from_raw(vec![0u8; 73], body));
                        }
                        if balance == 1 && body != 0 {
                            let (root, _, _) =
                                msg.serialize_with_params(Some(true), Some(false)).unwrap();
                            msg = Message::construct_from_cell(root.into_cell().unwrap()).unwrap();
                        }
                        let mut old = State {
                            phase: TrActionPhase { tot_actions: 1, ..Default::default() },
                            balance: CurrencyCollection::with_coins(balance),
                            incoming: CurrencyCollection::with_coins(99),
                            msg,
                            deleted: false,
                            reserve: Coins::zero(),
                        };
                        for unsupported in [16, 32, 64, 128] {
                            let mut excluded = old.clone();
                            assert!(candidate(&mut excluded, mode | unsupported, &cfg).is_none());
                            assert_eq!(old, excluded);
                        }
                        // Both source fields can transiently exceed the wire
                        // width before serialization. Never mask a high bit.
                        for (index, state) in [old.clone(), old.clone()].iter_mut().enumerate() {
                            if index == 0 {
                                state.balance.coins += 1_u128 << 121;
                            } else {
                                state.msg.int_header_mut().unwrap().value.coins += 1_u128 << 120;
                            }
                            let before = state.clone();
                            assert!(candidate(state, mode, &cfg).is_none());
                            assert_eq!(*state, before);
                            assert!(plain_send::apply(
                                &mut state.phase,
                                mode,
                                &mut state.msg,
                                &mut state.balance,
                                &cfg,
                                false,
                                &mut state.reserve,
                                false
                            )
                            .is_none());
                            assert_eq!(*state, before);
                        }
                        let mut new = old.clone();
                        let (attempt, got) = candidate(&mut new, mode, &cfg).unwrap();
                        let want = if reason != 0 && mode & 2 != 0 { 1 } else { reason };
                        assert_eq!(
                            (attempt, got.as_ref().err().copied().unwrap_or(0)),
                            (layout, want)
                        );
                        let mut routed = old.clone();
                        plain_send::LAYOUT.set(None);
                        let result = original(&mut routed, mode, &cfg, &src);
                        assert_eq!(plain_send::LAYOUT.get(), Some(layout));
                        let input = old.clone();
                        plain_send::STOP.set(Some(6));
                        let actual = original(&mut old, mode, &cfg, &src);
                        plain_send::STOP.set(None);
                        assert_eq!(result, actual);
                        if result.is_err() {
                            routed.msg = old.msg.clone();
                        }
                        assert_eq!(routed, old);
                        for stop in [0, 1, 5] {
                            if stop == 1 && layout == 0 {
                                continue;
                            }
                            let mut retry = input.clone();
                            plain_send::LAYOUT.set(None);
                            plain_send::STOP.set(Some(stop));
                            assert_eq!(original(&mut retry, mode, &cfg, &src), actual);
                            plain_send::STOP.set(None);
                            assert_eq!(plain_send::LAYOUT.get(), None);
                            assert_eq!(retry, old);
                        }
                        assert_eq!(actual, got, "{from} {to} {mode} {body} {cells} {total}");
                        assert_eq!(old.phase, new.phase);
                        assert_eq!(old.balance, new.balance);
                        assert_eq!(old.incoming, new.incoming);
                        assert_eq!(old.deleted, new.deleted);
                        assert_eq!(old.reserve, new.reserve);
                        // Only a successful send publishes a message.
                        let digest = if actual.is_ok() {
                            let cell = old.msg.serialize().unwrap();
                            assert_eq!(cell, new.msg.serialize().unwrap());
                            cell.repr_hash()
                                .as_slice()
                                .iter()
                                .map(|x| format!("{x:02x}"))
                                .collect::<String>()
                        } else {
                            "-".to_owned()
                        };
                        println!(
                            "SEND {rows} {want} {} {} {} {} {} {} {} {digest}",
                            old.balance.coins.as_u128(),
                            old.phase.action_fine.as_u128(),
                            old.phase.total_action_fees().as_u128(),
                            old.phase.total_fwd_fees().as_u128(),
                            old.reserve.as_u128(),
                            old.phase.tot_msg_size.cells(),
                            old.phase.tot_msg_size.bits()
                        );
                        rows += 1;
                    }
                }
            }
        }
    }
    assert_eq!(rows, 192);
}

#[test]
fn check_outer_loop_and_rollback() {
    use crate::OrdinaryTransactionExecutor;
    use rtos_block::OutActions;
    for (mode, value, rollback, code, skips) in [
        (0, 100_000_000, false, 0, 0),
        (0, 1, false, 40, 0),
        (0, 25000, false, 37, 0),
        (2, 1, false, 0, 1),
        (0, 100_000_000, true, RESULT_CODE_EXCEEDED_LIMITS, 0),
    ] {
        let mut cfg = common::custom_config(Some(17), None);
        cfg.send_fixture(8192, 1 << 21, 8192, 6553600000);
        if rollback {
            cfg.force_state_rollback();
        }
        let executor = OrdinaryTransactionExecutor::new(cfg);
        let run = |stop| {
            let mut acc = common::create_test_account(
                300_000_000u64,
                common::SENDER_ACCOUNT.clone(),
                Cell::default(),
                Cell::default(),
            );
            let src = acc.get_addr().unwrap().clone();
            let mut tr =
                Transaction::with_account_and_message(&acc, &common::create_test_external_msg(), 1)
                    .unwrap();
            let mut actions = OutActions::default();
            let mut msg = common::create_int_msg(
                common::SENDER_ACCOUNT.clone(),
                common::RECEIVER_ACCOUNT.clone(),
                value as u64,
                true,
                5,
            );
            msg.set_body(SliceData::from_raw(vec![0; 73], 580));
            let (root, _, _) = msg.serialize_with_params(Some(true), Some(false)).unwrap();
            msg = Message::construct_from_cell(root.into_cell().unwrap()).unwrap();
            actions.push_back(OutAction::new_send(mode, msg));
            let mut funds = CurrencyCollection::with_coins(300_000_000);
            let mut incoming = CurrencyCollection::with_coins(1_000_000);
            let data = SliceData::from_raw(vec![7], 8).into_cell().unwrap();
            plain_send::LAYOUT.set(None);
            plain_send::STOP.set(stop);
            let r = executor
                .action_phase(
                    &mut tr,
                    &mut acc,
                    &funds.clone(),
                    &mut funds,
                    &mut incoming,
                    &Coins::zero(),
                    actions.serialize().unwrap(),
                    Some(data),
                    &src,
                    false,
                    true,
                )
                .unwrap();
            plain_send::STOP.set(None);
            assert_eq!(plain_send::LAYOUT.get(), if stop.is_some() { None } else { Some(0) });
            assert_eq!(r.phase.result_code, code);
            assert_eq!(r.phase.skipped_actions, skips);
            assert_eq!(r.phase.no_funds, code == 37);
            assert_eq!(r.messages.len(), usize::from(code == 0 && skips == 0));
            if rollback {
                assert_eq!(r.phase.action_fine.as_u128(), 25000);
                assert_eq!(funds.coins.as_u128(), 300_000_000 - 25000);
                assert_eq!(incoming.coins.as_u128(), 1_000_000 - 25000);
                assert_eq!(acc.data(), Some(&Cell::default()));
            }
            (
                r.phase,
                r.messages,
                r.bounce,
                acc.serialize().unwrap(),
                tr.serialize().unwrap(),
                funds,
                incoming,
            )
        };
        assert_eq!(run(None), run(Some(6)));
    }
}

#[test]
fn state_init_and_shared_body_retries() {
    use rtos_block::BuilderData;
    let src = MsgAddressInt::with_standart(None, -1, [0; 32].into()).unwrap();
    let dst = MsgAddressInt::with_standart(None, 0, [1; 32].into()).unwrap();
    let mut cfg = common::custom_config(Some(17), None);
    cfg.send_fixture(8192, 1 << 21, 8192, 6553600000);
    for (bits, refs, expected) in [(316, 0, 1), (580, 3, 2)] {
        let mut header = InternalMessageHeader::with_addresses(
            src.clone(),
            dst.clone(),
            CurrencyCollection::with_coins(100_000_000),
        );
        header.ihr_disabled = true;
        let mut msg = Message::with_int_header(header);
        let shared = Cell::default();
        msg.set_state_init(StateInit {
            code: Some(shared.clone()),
            data: Some(shared.clone()),
            ..Default::default()
        });
        let mut body = BuilderData::new();
        body.append_raw(&[0; 73], bits).unwrap();
        for _ in 0..refs {
            body.checked_append_reference(shared.clone()).unwrap();
        }
        msg.set_body(SliceData::load_cell(body.into_cell().unwrap()).unwrap());
        let input = State {
            phase: TrActionPhase { tot_actions: 1, ..Default::default() },
            balance: CurrencyCollection::with_coins(300_000_000),
            incoming: CurrencyCollection::with_coins(99),
            msg,
            deleted: false,
            reserve: Coins::zero(),
        };
        for mode in 0..4 {
            let mut old = input.clone();
            plain_send::STOP.set(Some(6));
            let want = original(&mut old, mode, &cfg, &src).unwrap();
            plain_send::STOP.set(None);
            for stop in [None, Some(expected), Some(5), Some(7)] {
                let mut routed = input.clone();
                plain_send::STOP.set(stop);
                plain_send::LAYOUT.set(None);
                let got = original(&mut routed, mode, &cfg, &src).unwrap();
                plain_send::STOP.set(None);
                assert_eq!(
                    plain_send::LAYOUT.get(),
                    if stop.is_some() { None } else { Some(expected) }
                );
                assert_eq!(got, want);
                assert_eq!(routed, old);
                assert_eq!(routed.msg.serialize().unwrap(), old.msg.serialize().unwrap());
            }
        }
    }
}

#[test]
fn transient_send_balance() {
    let mut cfg = common::custom_config(Some(17), None);
    cfg.send_fixture(8192, 1 << 21, 8192, 0);
    let src = MsgAddressInt::with_standart(None, 0, [0; 32].into()).unwrap();
    let dst = MsgAddressInt::with_standart(None, 0, [0xff; 32].into()).unwrap();
    let fee = cfg.get_fwd_prices(false).lump_price as u128;
    assert!(fee > 0);
    let limit = 1u128 << 120;
    // Only the root is packed, so the fee is exactly the lump price. Mode 0
    // leaves a 121-bit balance. Mode 1 spends a 121-bit amount including fees.
    let mut layouts = Vec::new();
    for (mode, value, debit, remaining) in
        [(0, fee + 1, fee + 1, limit), (1, limit - fee, limit, 1)]
    {
        let mut header = InternalMessageHeader::with_addresses(
            src.clone(),
            dst.clone(),
            CurrencyCollection::from_coins(Coins::try_from(value).unwrap()),
        );
        header.ihr_disabled = true;
        header.created_lt = 1001;
        header.created_at = 100;
        let mut balance = CurrencyCollection::new();
        balance.coins += debit + remaining;
        assert!(balance.coins.serialize().is_err());
        let mut routed = State {
            phase: TrActionPhase { tot_actions: 1, ..Default::default() },
            balance,
            incoming: CurrencyCollection::with_coins(99),
            msg: Message::with_int_header(header),
            deleted: false,
            reserve: Coins::zero(),
        };
        let mut legacy = routed.clone();
        plain_send::LAYOUT.set(None);
        plain_send::STOP.set(Some(6));
        let expected = original(&mut legacy, mode, &cfg, &src).unwrap();
        plain_send::STOP.set(None);
        assert_eq!(plain_send::LAYOUT.get(), None);
        let spent = original(&mut routed, mode, &cfg, &src).unwrap();
        layouts.push(plain_send::LAYOUT.get());
        assert_eq!(spent, expected);
        assert_eq!(routed, legacy);
        assert_eq!(spent.coins.as_u128(), debit);
        assert_eq!(routed.balance.coins.as_u128(), remaining);
        assert_eq!(spent.coins.serialize().is_err(), mode == 1);
        assert_eq!(routed.balance.coins.serialize().is_err(), mode == 0);
        assert_eq!(routed.msg.serialize().unwrap(), legacy.msg.serialize().unwrap());
        assert_eq!(routed.msg.int_header().unwrap().value.coins.as_u128(), debit - fee);
    }
    assert_eq!(layouts, [Some(0), Some(0)]);
}
