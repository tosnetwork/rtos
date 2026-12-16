// Copyright (C) 2026 TOS Blockchain Teams
// SPDX-License-Identifier: GPL-3.0-only

use std::time::Duration;
use tokio::time::Instant;

const MAX_STALLS: u32 = 3;
const STALL_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const RETRY_DELAY: Duration = Duration::from_secs(2);

pub(crate) struct ArchiveStall {
    pub(crate) attempts: u32,
    pub(crate) duration: Duration,
}

pub(crate) struct LegacyArchiveProgress {
    masterchain: u32,
    shard_client: u32,
    last_progress: Instant,
    stalls: u32,
}

impl LegacyArchiveProgress {
    pub(crate) fn new(masterchain: u32, shard_client: u32, now: Instant) -> Self {
        Self { masterchain, shard_client, last_progress: now, stalls: 0 }
    }

    /// Called only after a completed attempt on the frontier. Either cursor
    /// advancing resets the consecutive count and restarts the time floor.
    pub(crate) fn finished(
        &mut self,
        masterchain: u32,
        shard_client: u32,
        now: Instant,
    ) -> Option<ArchiveStall> {
        if masterchain > self.masterchain || shard_client > self.shard_client {
            self.masterchain = self.masterchain.max(masterchain);
            self.shard_client = self.shard_client.max(shard_client);
            self.last_progress = now;
            self.stalls = 0;
            return None;
        }
        self.stalls = self.stalls.saturating_add(1);
        let duration = now.saturating_duration_since(self.last_progress);
        (self.stalls >= MAX_STALLS && duration >= STALL_WINDOW)
            .then_some(ArchiveStall { attempts: self.stalls, duration })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_attempt_and_monotonic_time_thresholds_must_be_met() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut slow = LegacyArchiveProgress::new(200, 190, start);
        assert!(slow.finished(200, 190, at(60)).is_none());
        assert!(slow.finished(200, 190, at(61)).is_none());
        let stalled = slow.finished(200, 190, at(62)).unwrap();
        assert_eq!(stalled.attempts, 3);
        assert_eq!(stalled.duration, Duration::from_secs(62));

        let mut quick = LegacyArchiveProgress::new(200, 190, start);
        for seconds in [1, 2, 59] {
            assert!(quick.finished(200, 190, at(seconds)).is_none());
        }
        let stalled = quick.finished(200, 190, at(60)).unwrap();
        assert_eq!(stalled.attempts, 4);
        assert_eq!(stalled.duration, STALL_WINDOW);
    }

    #[test]
    fn either_durable_cursor_resets_both_thresholds() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut loop_state = LegacyArchiveProgress::new(200, 190, start);
        assert!(loop_state.finished(200, 190, at(20)).is_none());
        assert!(loop_state.finished(200, 190, at(40)).is_none());
        assert!(loop_state.finished(201, 190, at(61)).is_none());
        assert!(loop_state.finished(201, 190, at(90)).is_none());
        assert!(loop_state.finished(201, 190, at(121)).is_none());
        assert!(loop_state.finished(201, 191, at(122)).is_none());
        assert!(loop_state.finished(201, 191, at(150)).is_none());
        assert!(loop_state.finished(201, 191, at(181)).is_none());
        let stalled = loop_state.finished(201, 191, at(182)).unwrap();
        assert_eq!(stalled.attempts, 3);
        assert_eq!(stalled.duration, STALL_WINDOW);
    }
}
