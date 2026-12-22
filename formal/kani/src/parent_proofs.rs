// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The parent rule against the proved protocol's `ParentReady`, for every set of
//! certificates over `SLOTS` consecutive slots.
//!
//! The rule reads the slots from the last finalized one to the candidate and
//! treats all of them alike, so the bound limits only the length of that gap.

use crate::parent_rule::*;

const SLOTS: usize = 5;

/// Certificates that quorums can have formed. Of a slot at most one candidate is
/// certified, and a finalized slot is not skipped: both are theorems.
#[derive(Clone, Copy)]
struct Certificates {
    notarized: [Option<u8>; SLOTS],
    finalized: [Option<u8>; SLOTS],
    skipped: [bool; SLOTS],
}

impl Certificates {
    fn any() -> Self {
        let c = Self { notarized: kani::any(), finalized: kani::any(), skipped: kani::any() };
        for s in 0..SLOTS {
            if let Some(f) = c.finalized[s] {
                kani::assume(!c.skipped[s]);
                kani::assume(c.notarized[s].is_none() || c.notarized[s] == Some(f));
            }
        }
        c
    }
    /// The same certificates and possibly more.
    fn grown(&self) -> Self {
        let c = Self::any();
        for s in 0..SLOTS {
            kani::assume(self.notarized[s].is_none() || c.notarized[s] == self.notarized[s]);
            kani::assume(self.finalized[s].is_none() || c.finalized[s] == self.finalized[s]);
            kani::assume(!self.skipped[s] || c.skipped[s]);
        }
        c
    }
    /// `ParentReady` of the proved protocol.
    fn parent_ready(&self, slot: u32, parent: Option<(u32, u8)>) -> bool {
        let first_gap = match parent {
            None => 0,
            Some((s, h)) => {
                if s >= slot
                    || self.notarized[s as usize] != Some(h) && self.finalized[s as usize] != Some(h)
                {
                    return false;
                }
                s + 1
            }
        };
        (first_gap..slot).all(|s| self.skipped[s as usize])
    }
}

impl CertifiedSlots for Certificates {
    type Hash = u8;
    fn first_non_finalized(&self) -> u32 {
        self.last_finalized().map_or(0, |(s, _)| s + 1)
    }
    fn last_finalized(&self) -> Option<(u32, u8)> {
        (0..SLOTS).rev().find_map(|s| self.finalized[s].map(|h| (s as u32, h)))
    }
    fn notarized(&self, slot: u32) -> Option<u8> {
        self.notarized[slot as usize]
    }
    fn skipped(&self, slot: u32) -> bool {
        self.skipped[slot as usize]
    }
}

fn any_candidate() -> (u32, u8, Option<(u32, u8)>) {
    let (slot, hash, parent): (u32, u8, Option<(u32, u8)>) =
        (kani::any(), kani::any(), kani::any());
    kani::assume((slot as usize) < SLOTS);
    if let Some((s, _)) = parent {
        kani::assume((s as usize) < SLOTS);
    }
    (slot, hash, parent)
}

fn status(c: &Certificates, slot: u32, hash: u8, parent: Option<(u32, u8)>) -> ParentStatus<u8> {
    parent_status(c, slot, &hash, parent.as_ref().map(|(s, h)| (*s, h)))
}

/// Soundness: what the node takes for ready is ready, as safety requires.
#[kani::proof]
#[kani::unwind(7)]
fn ready_parents_are_ready() {
    let c = Certificates::any();
    let (slot, hash, parent) = any_candidate();
    if status(&c, slot, hash, parent) == ParentStatus::Ready {
        assert!(c.parent_ready(slot, parent));
    }
}

/// Completeness: every ready parent is taken for ready, unless the candidate's
/// own slot is already decided for another candidate or finalized.
#[kani::proof]
#[kani::unwind(7)]
fn every_ready_parent_is_accepted() {
    let c = Certificates::any();
    let (slot, hash, parent) = any_candidate();
    kani::assume(c.parent_ready(slot, parent));
    kani::assume(slot >= c.first_non_finalized());
    kani::assume(c.notarized[slot as usize].is_none_or(|h| h == hash));
    assert!(status(&c, slot, hash, parent) == ParentStatus::Ready);
}

/// A rejection is final: no further certificate turns it into an acceptance.
#[kani::proof]
#[kani::unwind(7)]
fn rejection_is_final() {
    let c = Certificates::any();
    let (slot, hash, parent) = any_candidate();
    if matches!(status(&c, slot, hash, parent), ParentStatus::Reject(_)) {
        let later = c.grown();
        assert!(status(&later, slot, hash, parent) != ParentStatus::Ready);
    }
}

/// The proofs above are about states that exist: one slot can have two ready
/// parents, the case a node that knows only the highest one gets wrong.
#[kani::proof]
#[kani::unwind(7)]
fn two_parents_can_be_ready() {
    let c = Certificates::any();
    let (slot, hash, a) = any_candidate();
    let (_, _, b) = any_candidate();
    kani::cover!(
        a != b
            && status(&c, slot, hash, a) == ParentStatus::Ready
            && status(&c, slot, hash, b) == ParentStatus::Ready
    );
}
