// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Which two decisions of one slot one validator may both sign.
//!
//! Consensus safety rests on this rule: two quorums share an honest validator,
//! and that validator must not have signed for both of two conflicting outcomes.
//! The module has no dependencies, so `formal/kani` can check it as compiled.

// 0 is notarize.
pub(crate) const FINALIZE: u8 = 1;
pub(crate) const SKIP: u8 = 2;
/// The node's own block proposal; it is journalled beside the votes.
pub(crate) const CANDIDATE: u8 = 3;

/// Whether decisions `a` and `b` of the same slot, given as kind and candidate
/// hash, may both be signed. `same` says that they are the same decision.
///
/// Votes conflict when they name two candidates, or finalize and skip the slot;
/// a skip beside a notarize is allowed. A proposal conflicts only with another
/// proposal.
pub(crate) fn may_sign_both(
    a: (u8, Option<&[u8; 32]>),
    b: (u8, Option<&[u8; 32]>),
    same: bool,
) -> bool {
    if a.0 == CANDIDATE || b.0 == CANDIDATE {
        return a.0 != b.0 || same;
    }
    if a.0 == SKIP || b.0 == SKIP {
        return a.0 != FINALIZE && b.0 != FINALIZE;
    }
    a.1 == b.1
}
