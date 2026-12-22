// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Boundary models for the production action phase tail.
use crate::settlement::{answer, finish, Amounts, Answer, Book, End, Reason};
use kani::any;
type Result<T, E = ()> = std::result::Result<T, E>;
const RESULT_CODE_UNSUPPORTED: i32 = -1;
const SENDMSG_BOUNCE_IF_FAIL: u8 = 16;
macro_rules! debug {
    ($($t:tt)*) => {};
}
mod log {
    pub(super) use debug;
}
macro_rules! fail {
    ($msg:literal, $err:ident) => {{
        let _ = $err;
        return Err(());
    }};
}

trait Amount {
    fn sub_checked(&mut self, other: &Self) -> bool;
    fn clear(&mut self);
    fn is_zero(&self) -> bool;
    fn add(&mut self, other: &Self) -> Result<()>;
}
impl Amount for u128 {
    fn sub_checked(&mut self, other: &Self) -> bool {
        if let Some(n) = self.checked_sub(*other) {
            *self = n;
            true
        } else {
            false
        }
    }
    fn clear(&mut self) {
        *self = 0
    }
    fn is_zero(&self) -> bool {
        *self == 0
    }
    fn add(&mut self, other: &Self) -> Result<()> {
        *self += *other;
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct CurrencyCollection {
    coins: u128,
}
impl CurrencyCollection {
    fn sub(&mut self, other: &Self) -> Result<bool> {
        Ok(self.coins.sub_checked(&other.coins))
    }
}
struct Account(u8);
impl Account {
    fn storage_roots(&self) {}
    fn library_mut(&mut self) -> Option<&mut ()> {
        None
    }
    fn libraries(&self) {}
    fn set_code(&mut self, _: ()) {}
    fn set_data(&mut self, _: ()) {}
}
fn check_changed_state_limits(ok: bool, _: &mut Account, _: &mut Account, _: i32) -> Result<bool> {
    Ok(ok)
}
struct Transaction(u128);
impl Transaction {
    fn set_account_updates(&mut self, _: ()) {}
    fn add_fee_coins(&mut self, x: &u128) -> Result<()> {
        self.0 += *x;
        Ok(())
    }
}
#[derive(Default)]
enum AccStatusChange {
    #[default]
    Same,
    Deleted,
}
#[derive(Default)]
struct TrActionPhase {
    valid: bool,
    success: bool,
    no_funds: bool,
    msgs_created: i16,
    skipped_actions: i16,
    result_code: i32,
    result_arg: Option<i32>,
    status_change: AccStatusChange,
    action_fine: u128,
    fees: u128,
}
impl TrActionPhase {
    fn total_action_fees(&self) -> u128 {
        self.fees
    }
    fn add_action_fine(&mut self) {
        self.fees += self.action_fine
    }
    fn del_action_fees(&mut self) {
        self.fees = 0
    }
}
struct ActionPhaseResult(TrActionPhase, Vec<u8>, bool);
impl ActionPhaseResult {
    fn new(p: TrActionPhase, m: Vec<u8>, b: bool) -> Self {
        Self(p, m, b)
    }
}
struct Context {
    limits_ok: bool,
}
impl Context {
    fn config(&self) -> &Self {
        self
    }
    fn block_version(&self) -> i32 {
        17
    }
}
include!(concat!(env!("OUT_DIR"), "/outer.rs"));

#[kani::proof]
#[kani::unwind(4)]
fn action_tail() {
    let balance: u128 = any();
    let incoming: u128 = any();
    let spent: u128 = any();
    let charge: u128 = any();
    let fine: u128 = any();
    let mode: u8 = any();
    let reason: u8 = any();
    let limits_ok: bool = any();
    kani::assume(balance < 1 << 120 && incoming < 1 << 120 && mode < 4);
    kani::assume(spent <= balance && charge < 1 << 120 && fine < 1 << 120);
    kani::assume(matches!(reason, 0 | 37 | 40 | 47));
    let sent = reason == 0;
    kani::assume(sent || fine <= balance);
    let skipped = !sent && mode >= 2;
    let fails = !sent && !skipped;
    let code = if skipped { 1 } else { reason as i32 };
    // The caller publishes the fields selected by finish, including
    // the provisional debit on a refusal. Failure uses the original balance.
    let end = if sent {
        End::Sent(Amounts {
            debit: spent,
            net: 0,
            mine: charge,
            rest: 0,
            reserve: fine,
            cells: 0,
            bits: 0,
        })
    } else {
        let why = match reason {
            37 => Reason::Unpaid,
            40 => Reason::TooBig,
            _ => Reason::TooMuch,
        };
        End::Refused { why, fine }
    };
    let book = Book {
        balance,
        fines: 0,
        collected: 0,
        forwarding: 0,
        reserve: 0,
        cells: 0,
        bits: 0,
        skipped: 0,
    };
    let next = finish(&book, mode & 2 != 0, &end).unwrap();
    let outcome = match answer(&end, mode & 2 != 0) {
        Answer::Sent => Ok(()),
        Answer::Skipped => Err(RESULT_CODE_SKIPPED),
        Answer::Failed(why) => Err(why as i32),
    };
    let mut tr = Transaction(0);
    let mut acc = Account(0);
    let mut cash = CurrencyCollection { coins: balance };
    let mut msg = CurrencyCollection { coins: incoming };
    let phase = TrActionPhase {
        result_arg: Some(0),
        action_fine: next.fines,
        fees: next.collected,
        ..Default::default()
    };
    let after = CurrencyCollection { coins: next.balance };
    let Ok(ActionPhaseResult(p, m, bounce)) = (Context { limits_ok }).complete(
        &mut tr,
        &mut cash,
        &mut msg,
        phase,
        after,
        next.reserve,
        mode,
        outcome,
        &mut acc,
    ) else {
        panic!()
    };
    let fine = fine.min(balance);
    let success = limits_ok && !fails;
    let delivered = sent && limits_ok;
    assert!(p.valid && p.success == success && p.no_funds == (code == 37));
    assert!(p.msgs_created == sent as i16 && p.skipped_actions == skipped as i16);
    assert!(p.result_arg == if success { None } else { Some(0) });
    assert!(
        p.result_code
            == if !limits_ok {
                50
            } else if fails {
                code
            } else {
                0
            }
    );
    assert!(bounce == !limits_ok && acc.0 == success as u8);
    assert!(m.len() == delivered as usize && (!delivered || m[0] == 42));
    assert!(p.action_fine == if delivered { 0 } else { fine });
    assert!(tr.0 == p.fees && p.fees == if delivered { charge } else { fine });
    assert!(cash.coins == balance - if delivered { spent } else { fine });
    let remainder = if delivered || (success && incoming < fine) {
        incoming
    } else {
        incoming.saturating_sub(fine)
    };
    assert!(msg.coins == remainder);
    kani::cover!(delivered && spent > 0);
    kani::cover!(sent && !limits_ok && fine > incoming);
    kani::cover!(skipped && limits_ok && fine > incoming);
    kani::cover!(code == 37 && !limits_ok);
    kani::cover!(code == 47 && limits_ok);
}
