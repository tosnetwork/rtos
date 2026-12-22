// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The rule for two decisions of one slot, for every kind and every hash.

use crate::decision_rule::*;

const NOTARIZE: u8 = 0;

/// A well-formed decision: only a skip has no hash.
fn any_decision() -> (u8, Option<[u8; 32]>) {
    let kind: u8 = kani::any();
    kani::assume(kind <= CANDIDATE);
    (kind, if kind == SKIP { None } else { Some(kani::any()) })
}

fn both(a: &(u8, Option<[u8; 32]>), b: &(u8, Option<[u8; 32]>), same: bool) -> bool {
    may_sign_both((a.0, a.1.as_ref()), (b.0, b.1.as_ref()), same)
}

/// The proved protocol's `Conflict`, restated for one slot.
fn conflict(a: &(u8, Option<[u8; 32]>), b: &(u8, Option<[u8; 32]>)) -> bool {
    match (a.0, b.0) {
        (NOTARIZE | FINALIZE, NOTARIZE | FINALIZE) => a.1 != b.1,
        (FINALIZE, SKIP) | (SKIP, FINALIZE) => true,
        _ => false,
    }
}

/// On votes the rule refuses exactly the conflicting pairs, whatever the caller
/// says about sameness.
#[kani::proof]
#[kani::unwind(34)]
fn votes_are_refused_exactly_on_conflict() {
    let (a, b) = (any_decision(), any_decision());
    kani::assume(a.0 != CANDIDATE && b.0 != CANDIDATE);
    assert_eq!(both(&a, &b, kani::any()), !conflict(&a, &b));
}

/// The order in which two decisions were made does not matter.
#[kani::proof]
#[kani::unwind(34)]
fn rule_is_symmetric() {
    let (a, b) = (any_decision(), any_decision());
    let same: bool = kani::any();
    assert_eq!(both(&a, &b, same), both(&b, &a, same));
}

/// A slot takes one proposal, and a proposal never restricts the votes.
#[kani::proof]
#[kani::unwind(34)]
fn one_proposal_beside_any_vote() {
    let (a, b) = (any_decision(), any_decision());
    kani::assume(a.0 == CANDIDATE);
    let same: bool = kani::any();
    assert_eq!(both(&a, &b, same), b.0 != CANDIDATE || same);
}

/// A recorded decision never refuses itself.
#[kani::proof]
#[kani::unwind(34)]
fn a_decision_admits_itself() {
    let a = any_decision();
    assert!(both(&a, &a, true));
}
