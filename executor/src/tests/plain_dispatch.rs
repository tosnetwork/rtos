// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Isolated trials of validated, canonical, internal sends. Both calls take
//! a complete copy of the same action state. Only the old path runs in release.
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
    let layouts = [
        (b.unwrap_or(false), i.unwrap_or(false)),
        (false, false),
        (true, false),
        (false, true),
        (true, true),
    ];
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
                        (100_000_000, 300_000_000, 580, 8192, 8192, 2, 0),
                        (100_000_000, 300_000_000, 580, 8192, 1, 2, 47),
                        (100_000_000, 1, 0, 8192, 8192, 0, 37),
                        (100_000_000, 300_000_000, 580, 0, 8192, 2, 40),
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
                        }
                        let mut new = old.clone();
                        let (attempt, got) = candidate(&mut new, mode, &cfg).unwrap();
                        let want = if reason != 0 && mode & 2 != 0 { 1 } else { reason };
                        assert_eq!(
                            (attempt, got.as_ref().err().copied().unwrap_or(0)),
                            (layout, want)
                        );
                        let actual = original(&mut old, mode, &cfg, &src);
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
