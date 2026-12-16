// Copyright (C) 2026 TOS Blockchain Teams
// SPDX-License-Identifier: GPL-3.0-only

use super::SyncReason;

pub(crate) const ENTRY_AGE_SECONDS: i64 = 300;
pub(crate) const POST_CATCHUP_SHARD_LAG: u32 = 200;
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryRefusal {
    MandatorySync,
    NotStale,
    NoValidatorKeys,
    GroupsExist,
    OperatorImport,
    HardforkNext,
}

pub(crate) struct EntryInputs {
    pub reason: SyncReason,
    pub age_seconds: i64,
    pub holds_validator_keys: bool,
    pub groups_empty: bool,
    pub imports_empty: bool,
    pub next_is_hardfork: bool,
}

impl EntryInputs {
    pub(crate) fn evaluate(self) -> Result<(), EntryRefusal> {
        if matches!(self.reason, SyncReason::ShardClientLag | SyncReason::NewerKeyBlock) {
            return Err(EntryRefusal::MandatorySync);
        }
        if self.reason == SyncReason::Fresh || self.age_seconds < ENTRY_AGE_SECONDS {
            return Err(EntryRefusal::NotStale);
        }
        if !self.holds_validator_keys {
            return Err(EntryRefusal::NoValidatorKeys);
        }
        if !self.groups_empty {
            return Err(EntryRefusal::GroupsExist);
        }
        if !self.imports_empty {
            return Err(EntryRefusal::OperatorImport);
        }
        if self.next_is_hardfork {
            return Err(EntryRefusal::HardforkNext);
        }
        Ok(())
    }
}

pub(crate) fn active_is_synced(reason: SyncReason) -> bool {
    reason == SyncReason::Fresh
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AfterRediscovery {
    Retry,
    NoVerifiedSuccessor,
    Abandoned,
}

#[derive(Default)]
pub(crate) struct ImportAccounting {
    pub(crate) attempts: u32,
    pub(crate) consecutive_failures: u32,
}

impl ImportAccounting {
    /// Only durable shard-client progress resets the consecutive failure budget.
    pub(crate) fn needs_rediscovery(&mut self, shard_before: u32, shard_after: u32) -> bool {
        self.attempts = self.attempts.saturating_add(1);
        if shard_after > shard_before {
            self.consecutive_failures = 0;
            false
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            true
        }
    }

    pub(crate) fn after_rediscovery(&self, verified_successor: bool) -> AfterRediscovery {
        if !verified_successor {
            AfterRediscovery::NoVerifiedSuccessor
        } else if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
            AfterRediscovery::Abandoned
        } else {
            AfterRediscovery::Retry
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AfterRediscovery, ImportAccounting};

    #[test]
    fn rediscovery_precedes_abandoning_and_durable_progress_resets_budget() {
        let mut accounting = ImportAccounting::default();
        for _ in 0..2 {
            assert!(accounting.needs_rediscovery(10, 10));
            assert_eq!(accounting.after_rediscovery(true), AfterRediscovery::Retry);
        }
        assert!(!accounting.needs_rediscovery(10, 11));
        for _ in 0..2 {
            assert!(accounting.needs_rediscovery(11, 11));
            assert_eq!(accounting.after_rediscovery(true), AfterRediscovery::Retry);
        }
        assert!(accounting.needs_rediscovery(11, 11));
        assert_eq!(accounting.after_rediscovery(false), AfterRediscovery::NoVerifiedSuccessor);
        assert_eq!(accounting.after_rediscovery(true), AfterRediscovery::Abandoned);
    }
}
