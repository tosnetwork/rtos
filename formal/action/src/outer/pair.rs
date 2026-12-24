// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded two-send publication and rollback through the production action loop.
use super::*;
use std::cell::Cell;

struct Context {
    inputs: [SliceData; 2],
    effects: [End; 2],
    expected: Cell<Book>,
    calls: Cell<usize>,
    incoming: u128,
    second_mode: u8,
    limits_ok: bool,
    compute_fee: u128,
    owner: u8,
}
impl Context {
    fn config(&self) -> &Self {
        self
    }
    fn block_version(&self) -> i32 {
        17
    }
}
type BlockchainConfig = Context;

fn decode_action(slice: &mut SliceData, version: i32) -> Result<OutAction, BlockError> {
    let result = super::decode_action(slice, version);
    assert!(crate::decoder::take_observations() == (Some(14), 0));
    result
}

include!(concat!(env!("OUT_DIR"), "/pair.rs"));

fn sent(debit: u128, mine: u128, reserve: u128) -> End {
    End::Sent(Amounts { debit, mine, reserve, net: 0, rest: 0, cells: 0, bits: 0 })
}

#[kani::proof]
#[kani::unwind(5)]
fn paired_sends() {
    let initial = crate::coin().0;
    let incoming = crate::coin().0;
    let first = crate::coin().0;
    let second = crate::coin().0;
    kani::assume(first + second <= initial);
    let fee1 = crate::coin().0;
    let fee2 = crate::coin().0;
    let held1 = crate::coin().0;
    let held2 = crate::coin().0;
    let decode_error: bool = any();
    let refused: bool = any();
    kani::assume(!decode_error || !refused);
    let ignored: bool = any();
    let second_mode = if ignored { 3 } else { 1 };
    let limits_ok: bool = any();
    // Match checked Coins addition before settlement and before the rollback cap.
    let both = !refused && !decode_error;
    let immediate = if refused { second } else { 0 };
    let deferred = held1 + if both { held2 } else { 0 };
    kani::assume(fee1 + if both { fee2 } else { immediate } < 1 << 120);
    kani::assume(immediate + deferred < 1 << 120);
    let context = Context {
        inputs: [
            SliceData::ordinary(0),
            SliceData { reject_cell: decode_error, ..SliceData::ordinary(second_mode) },
        ],
        effects: [
            sent(first, fee1, held1),
            if refused {
                End::Refused { why: Reason::Unpaid, fine: second }
            } else {
                sent(second, fee2, held2)
            },
        ],
        expected: Cell::new(Book { balance: initial, ..Default::default() }),
        calls: Cell::new(0),
        incoming,
        second_mode,
        limits_ok,
        compute_fee: any(),
        owner: any(),
    };
    let mut tr = Transaction(0);
    let mut acc = Account(0);
    let mut cash = CurrencyCollection { coins: initial };
    let mut msg = CurrencyCollection { coins: incoming };
    let ActionPhaseResult(p, out, bounce) =
        context.complete(&mut tr, &mut cash, &mut msg, &mut acc).unwrap();
    let hard = refused && !ignored;
    let skipped = refused && ignored;
    let committed = limits_ok && !hard && !decode_error;
    let code = if !limits_ok {
        50
    } else if decode_error {
        34
    } else if hard {
        37
    } else {
        0
    };
    assert!(context.calls.get() == if decode_error { 1 } else { 2 });
    assert!(p.valid && p.success == committed && p.no_funds == hard);
    assert!(p.result_arg == if committed { None } else { Some(1) });
    assert!(p.result_code == code && bounce == !limits_ok);
    assert!(p.skipped_actions == skipped as i16 && p.msgs_created == 1 + both as i16);
    assert!(acc.0 == committed as u8);
    let rollback = (immediate + deferred).min(initial);
    assert!(p.action_fine == if committed { immediate } else { rollback });
    assert!(tr.0 == p.fees);
    if committed {
        assert!(out.len() == 1 + both as usize);
        assert!(out[0] == 42 && (!both || out[1] == 43));
        assert!(cash.coins == initial - first - second);
        assert!(p.fees == fee1 + if both { fee2 } else { second });
        assert!(msg.coins == incoming.checked_sub(immediate).unwrap_or(incoming));
    } else {
        assert!(out.is_empty());
        assert!(cash.coins == initial - rollback && p.fees == rollback);
        assert!(msg.coins == incoming.saturating_sub(rollback));
    }
    kani::cover!(committed && both && first > 0 && second > 0 && fee1 != fee2);
    kani::cover!(committed && skipped && second > incoming);
    kani::cover!(
        hard && limits_ok && initial > 0 && immediate + deferred > initial && rollback == initial
    );
    kani::cover!(decode_error && limits_ok && held1 > 0 && first != held1);
    kani::cover!(both && !limits_ok && rollback > held1 && held1 > 0);
    kani::cover!(skipped && !limits_ok && rollback > incoming);
    kani::cover!(decode_error && !limits_ok && ignored);
    kani::cover!(hard && !limits_ok && second != 0);
    kani::cover!(committed && both && initial == 0);
    kani::cover!(committed && both && first + second == initial && initial > 0);
}
