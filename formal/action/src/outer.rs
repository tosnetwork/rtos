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
    ($msg:literal) => {
        return Err(())
    };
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
fn check_changed_state_limits(ok: bool, _: &mut Account, _: &Account, _: i32) -> Result<bool> {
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
// Decode only the supported arm. Distinguish the input token from the
// message updated by the handler so a stale publication cannot pass.
enum OutAction {
    SendMsg { mode: u8, out_msg: u8 },
}
include!("preprocess.in");

// The error wrapper only supplies the diagnostic operations used in the
// production error arm. The mode inside it is the actual decoder result.
struct Diagnostic;
enum BlockError {
    OutActionError(Diagnostic, u8),
}
impl BlockError {
    fn downcast_ref(&self) -> Option<&Self> {
        Some(self)
    }
}
trait Summary {
    fn to_string(&self) {}
}
impl Summary for BlockError {}
impl Summary for Diagnostic {}

fn decode_action(slice: &mut SliceData, version: i32) -> Result<OutAction, BlockError> {
    assert!(version == 17);
    assert!(slice.cursor == 0);
    let mode = slice.mode.unwrap();
    match crate::decoder::for_caller(
        slice.tag.unwrap(),
        mode,
        version,
        slice.prefix.unwrap() == 3,
        slice.fee_len,
        slice.reject_cell,
    ) {
        Ok((mode, out_msg)) => Ok(OutAction::SendMsg { mode, out_msg }),
        Err(crate::decoder::BlockError::Tagged(tag)) => {
            assert!(tag == mode);
            Err(BlockError::OutActionError(Diagnostic, tag))
        }
        Err(crate::decoder::BlockError::Short) => panic!("send decode error lost its mode"),
    }
}

struct Context {
    version: i32,
    input: SliceData,
    mode: u8,
    initial: u128,
    incoming: u128,
    compute_fee: u128,
    owner: u8,
    end: End,
    called: std::cell::Cell<bool>,
    limits_ok: bool,
}
impl Context {
    fn config(&self) -> &Self {
        self
    }
    fn block_version(&self) -> i32 {
        self.version
    }
}

// The generated caller and the handler contract use the production
// signature, including the order of same-typed parameters.
type Coins = u128;
type MsgAddressInt = u8;
type Message = u8;
type BlockchainConfig = Context;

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
    kani::assume(balance < 1 << 121 && incoming < 1 << 120 && mode < 4);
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
    let mut tr = Transaction(0);
    let mut acc = Account(0);
    let mut cash = CurrencyCollection { coins: balance };
    let mut msg = CurrencyCollection { coins: incoming };
    let context = Context {
        version: 17,
        input: SliceData::ordinary(mode),
        mode,
        initial: balance,
        incoming,
        compute_fee: any(),
        owner: any(),
        end,
        limits_ok,
        called: std::cell::Cell::new(false),
    };
    let Ok(ActionPhaseResult(p, m, bounce)) =
        context.complete(&mut tr, &mut cash, &mut msg, &mut acc)
    else {
        panic!()
    };
    assert!(context.called.get());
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

// Compare the very contract invoked by action_tail to the actual apply
// result checked in publish. No new assumptions on the reader or codec.
pub(super) fn check_projection(
    mode: u8,
    initial: u128,
    end: End,
    reply: Result<crate::CurrencyCollection, i32>,
    published: crate::TrActionPhase,
    remaining: crate::CurrencyCollection,
    held: crate::Coins,
) {
    assert!(mode < 4 && initial < 1 << 121);
    match end {
        End::Sent(a) => {
            assert!(a.debit <= initial && a.mine < 1 << 120 && a.reserve < 1 << 120);
            kani::cover!(a.debit > 0 && a.mine > 0 && a.reserve > initial);
        }
        End::Refused { why, fine } => {
            assert!(fine <= initial && fine < 1 << 120);
            kani::cover!(why == Reason::Unpaid && mode < 2 && fine > 0);
            kani::cover!(why == Reason::TooBig && mode >= 2 && fine > 0);
        }
    }
    let incoming = crate::coin().0;
    let cfg = Context {
        version: 17,
        input: SliceData::ordinary(mode),
        mode,
        initial,
        incoming,
        compute_fee: any(),
        owner: any(),
        end,
        limits_ok: any(),
        called: std::cell::Cell::new(false),
    };
    let mut phase = TrActionPhase { valid: true, result_arg: Some(0), ..Default::default() };
    let mut token = 41;
    let mut balance = CurrencyCollection { coins: initial };
    let mut remainder = CurrencyCollection { coins: incoming };
    let mut deleted = false;
    let mut reserve = 0;
    let result = outmsg_action_handler(
        &mut phase,
        mode,
        &mut token,
        &mut balance,
        &mut remainder,
        &cfg.compute_fee,
        &cfg,
        false,
        &cfg.owner,
        &0,
        &mut deleted,
        &mut reserve,
    );
    assert!(cfg.called.get() && !deleted && remainder.coins == incoming);
    assert!(result.map(|v| v.coins) == reply.map(|v| v.coins.0));
    assert!(token == if reply.is_ok() { 42 } else { 41 });
    assert!(balance.coins == remaining.coins.0);
    assert!(reserve == held.0);
    assert!(phase.action_fine == published.action_fine.0);
    assert!(phase.fees == published.action.0);
    assert!(phase.skipped_actions == published.skipped_actions && phase.msgs_created == 0);
}

// Error after structural admission. The final reader outcome is symbolic.
// Include successful decoding to detect a caller which rejects every action.
#[kani::proof]
#[kani::unwind(17)]
fn decode_completion() {
    let mode: u8 = any();
    let reject_cell: bool = any();
    let external: bool = any();
    let fee_len: u8 = any();
    kani::assume(fee_len <= 15);
    kani::assume(!external || fee_len == 0);
    kani::assume(reject_cell || (!external && mode < 4));
    let limits_ok: bool = any();
    let initial = crate::coin().0;
    let incoming = crate::coin().0;
    let context = Context {
        version: 17,
        input: SliceData {
            prefix: Some(if external { 3 } else { 0 }),
            fee_len,
            reject_cell,
            ..SliceData::ordinary(mode)
        },
        mode,
        initial,
        incoming,
        limits_ok,
        compute_fee: any(),
        owner: any(),
        called: std::cell::Cell::new(false),
        end: End::Sent(Amounts {
            debit: 0,
            net: 0,
            mine: 0,
            rest: 0,
            reserve: 0,
            cells: 0,
            bits: 0,
        }),
    };
    let mut tr = Transaction(0);
    let mut acc = Account(0);
    let mut cash = CurrencyCollection { coins: initial };
    let mut msg = CurrencyCollection { coins: incoming };
    let ActionPhaseResult(p, outputs, bounce) =
        context.complete(&mut tr, &mut cash, &mut msg, &mut acc).unwrap();
    let (constructed, bytes) = crate::decoder::take_observations();
    assert!(constructed == Some(if external { 3 } else { 14 }));
    assert!(bytes == fee_len);
    let delivered = !reject_cell && limits_ok;
    assert!(context.called.get() == !reject_cell);
    let expected = if !limits_ok {
        50
    } else if reject_cell {
        34
    } else {
        0
    };
    assert!(p.result_code == expected);
    assert!(p.valid && p.success == delivered && !p.no_funds);
    assert!(p.result_arg == if delivered { None } else { Some(0) });
    assert!(p.skipped_actions == 0 && p.msgs_created == (!reject_cell) as i16);
    // A send that cannot be decoded asks for a bounce by its mode, like any that fails.
    assert!(bounce == (!limits_ok || (reject_cell && mode & 16 != 0)));
    assert!(tr.0 == 0 && p.action_fine == 0 && p.fees == 0);
    assert!(cash.coins == initial && msg.coins == incoming && acc.0 == delivered as u8);
    assert!(outputs.len() == delivered as usize && (!delivered || outputs[0] == 42));
    kani::cover!(reject_cell && limits_ok && mode == 18 && !external && fee_len == 15);
    kani::cover!(reject_cell && limits_ok && mode == 2 && external);
    kani::cover!(reject_cell && !limits_ok && mode == 0);
    kani::cover!(delivered && fee_len == 15);
}

mod pair;
