// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! When a candidate stands on a ready parent.
//!
//! A candidate may be notarized once its parent is certified and every slot
//! between the two is skipped. A slot can have several ready parents at once: a
//! slot that is both notarized and skipped may be built on or built over, and
//! both are valid. The same rule gates validation and the vote.
//!
//! The module has no dependencies, so `formal/kani` can check it as compiled.
//! It follows the reference node's `PoolImpl::maybe_resolve_request`.

/// The certificates a node holds, by slot.
pub(crate) trait CertifiedSlots {
    type Hash: Eq;
    /// The slot after the last finalized one; 0 when none is.
    fn first_non_finalized(&self) -> u32;
    /// The last finalized candidate.
    fn last_finalized(&self) -> Option<(u32, Self::Hash)>;
    /// The candidate certified in a slot that is not below the finalized one.
    fn notarized(&self, slot: u32) -> Option<Self::Hash>;
    fn skipped(&self, slot: u32) -> bool;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParentStatus<H> {
    Ready,
    /// A certificate that may still arrive is missing.
    Wait,
    /// No certificate that can still arrive makes the parent ready.
    Reject(ParentConflict<H>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParentConflict<H> {
    /// The parent is not below the candidate.
    ParentNotBelow,
    /// The candidate's slot is finalized.
    SlotFinalized,
    /// The parent is below the last finalized candidate.
    ParentBelowFinalized,
    /// Another candidate is certified in the candidate's slot.
    SlotCertified(H),
    /// The parent is in the last finalized slot and is not what was finalized.
    NotLastFinalized(Option<(u32, H)>),
    /// Another candidate is certified in the parent's slot.
    ParentSlotCertified(H),
}

pub(crate) fn parent_status<C: CertifiedSlots>(
    certified: &C,
    slot: u32,
    hash: &C::Hash,
    parent: Option<(u32, &C::Hash)>,
) -> ParentStatus<C::Hash> {
    use ParentConflict::*;
    use ParentStatus::*;

    let after_parent = match parent {
        Some((parent_slot, _)) if parent_slot >= slot => return Reject(ParentNotBelow),
        Some((parent_slot, _)) => parent_slot + 1,
        None => 0,
    };
    let first_non_finalized = certified.first_non_finalized();
    if slot < first_non_finalized {
        return Reject(SlotFinalized);
    }
    if after_parent < first_non_finalized {
        return Reject(ParentBelowFinalized);
    }
    if let Some(other) = certified.notarized(slot).filter(|certified| certified != hash) {
        return Reject(SlotCertified(other));
    }
    // Without a parent, `after_parent` is 0 and so is `first_non_finalized`.
    if let Some((parent_slot, parent_hash)) = parent {
        if after_parent == first_non_finalized {
            let last = certified.last_finalized();
            if !matches!(&last, Some((s, h)) if *s == parent_slot && h == parent_hash) {
                return Reject(NotLastFinalized(last));
            }
        } else {
            match certified.notarized(parent_slot) {
                Some(other) if other != *parent_hash => return Reject(ParentSlotCertified(other)),
                Some(_) => {}
                None => return Wait,
            }
        }
    }
    let mut gap = after_parent;
    while gap < slot {
        if !certified.skipped(gap) {
            return Wait;
        }
        gap += 1;
    }
    Ready
}
