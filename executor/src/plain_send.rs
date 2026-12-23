// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! One validated SendMsg. A failed trial leaves every caller field untouched.
use super::*;
use crate::{
    send_adapter::{dispatch, Context},
    settlement::*,
};

#[cfg(test)]
thread_local! {
    // 0..=4 stop at a layout, 5 before finish, 6 force legacy,
    // 7 simulate an encoder rejecting every proposed layout.
    pub(super) static STOP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    pub(super) static LAYOUT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

pub(super) fn apply(
    phase: &mut TrActionPhase,
    mode: u8,
    msg: &mut Message,
    balance: &mut CurrencyCollection,
    cfg: &BlockchainConfig,
    special: bool,
    reserve: &mut Coins,
    had_extra: bool,
) -> Option<std::result::Result<CurrencyCollection, i32>> {
    #[cfg(test)]
    if STOP.get() == Some(6) {
        return None;
    }
    let h = msg.int_header()?;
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
        actions: phase.tot_actions.try_into().ok()?,
        original_send: true,
        internal: true,
        special,
        fines_enabled: cfg.block_version() >= 4,
        custom_fees_disabled: cfg.block_version() >= 8,
        account_extra: !balance.other.is_empty(),
        message_extra: had_extra || !h.value.other.is_empty(),
        from_mc: msg.src_workchain_id() == Some(MASTERCHAIN_ID),
        to_mc: msg.dst_workchain_id() == Some(MASTERCHAIN_ID),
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
    let (funds, value) = plain_fields::amounts(balance, &h.value);
    let book = Book {
        balance: funds,
        fines: phase.action_fine.as_u128(),
        collected: phase.total_action_fees().as_u128(),
        forwarding: phase.total_fwd_fees().as_u128(),
        reserve: reserve.as_u128(),
        cells: phase.tot_msg_size.cells().into(),
        bits: phase.tot_msg_size.bits().into(),
        skipped: phase.skipped_actions.try_into().ok()?,
    };
    let d = dispatch(&c, &book, value)?;
    let allowed = allowance(&d.prices, &d.request);
    let initial = msg.clone();
    let body = match initial.body() {
        Some(b) => Some(b.clone().into_cell().ok()?),
        None => None,
    };
    let init = match initial.state_init() {
        Some(i) => Some(i.serialize().ok()?),
        None => None,
    };
    let (b, i) = initial.serialization_params();
    let layouts = [
        (b.unwrap_or(false), i.unwrap_or(false)),
        (false, false),
        (true, false),
        (false, true),
        (true, true),
    ];
    for (index, (body_ref, init_ref)) in layouts.into_iter().enumerate() {
        if index != 0
            && ((!body_ref && body.as_ref().is_some_and(|c| c.references_count() >= 2))
                || (!init_ref && init.as_ref().is_some_and(|c| c.references_count() >= 2)))
        {
            continue;
        }
        #[cfg(test)]
        if STOP.get() == Some(index) {
            return None;
        }
        let mut stat = ActionMessageStorage::new(allowed);
        if let Some(cell) = &init {
            stat.append_cell(cell, init_ref).ok()?;
        }
        if let Some(cell) = &body {
            stat.append_cell(cell, body_ref).ok()?;
        }
        let mut published = None;
        let seen = plain_fields::counts(&stat);
        let end = match end_reading(&d.prices, &d.request, &d.limits, allowed, &seen)? {
            Reading::Refused { why, fine } => End::Refused { why, fine },
            Reading::ToPack(amounts) => {
                let mut trial = initial.clone();
                let header = trial.int_header_mut()?;
                header.value.coins = Coins::try_from(amounts.net).ok()?;
                header.fwd_fee = Coins::try_from(amounts.rest).ok()?;
                #[cfg(test)]
                if STOP.get() == Some(7) {
                    continue;
                }
                let Ok((root, _, _)) = trial.serialize_with_params(Some(body_ref), Some(init_ref))
                else {
                    continue;
                };
                let end = end_packing(&d.limits, &book, &amounts, root.length_in_bits() as u64)?;
                if matches!(end, End::Sent(_)) {
                    published = Some(if index == 0 {
                        trial
                    } else {
                        Message::construct_from_cell(root.into_cell().ok()?).ok()?
                    });
                }
                end
            }
        };
        #[cfg(test)]
        if STOP.get() == Some(5) {
            return None;
        }
        let after = finish(&book, d.ignore_errors, &end)?;
        // Complete every checked conversion before publishing any field.
        let remaining = Coins::try_from(after.balance).ok()?;
        let fine = Coins::try_from(after.fines).ok()?;
        let action = Coins::try_from(after.collected).ok()?;
        let forwarding = Coins::try_from(after.forwarding).ok()?;
        let held = Coins::try_from(after.reserve).ok()?;
        let bits = after.bits.try_into().ok()?;
        let cells = after.cells.try_into().ok()?;
        let outcome = match answer(&end, d.ignore_errors) {
            Answer::Sent => Ok(CurrencyCollection::from_coins(
                Coins::try_from(book.balance.checked_sub(after.balance)?).ok()?,
            )),
            Answer::Skipped => Err(RESULT_CODE_SKIPPED),
            Answer::Failed(why) => Err(why as i32),
        };
        #[cfg(test)]
        LAYOUT.set(Some(index));
        balance.coins = remaining;
        phase.action_fine = fine;
        if let Some(trial) = published {
            *msg = trial;
            phase.add_action_fees(&action);
            phase.add_fwd_fees(&forwarding);
            phase.tot_msg_size.add_bits_and_cells(bits, cells);
            *reserve = held;
        }
        // The outer loop owns skipped_actions and the no-funds flag.
        return Some(outcome);
    }
    None
}
