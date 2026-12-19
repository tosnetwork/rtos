/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
//! Pacing of heavy requests (persistent-state and archive slices) to one peer.
//!
//! The reference full node admits heavy requests from one source only up to a
//! quarter of its heavy window: 64 per one-second window, so 16 per second per
//! source. A request over that allowance is dropped without an answer, and the
//! requester sees it only when its own 20 s deadline passes. A requester that
//! keeps one slice in flight still goes over the allowance on a fast link,
//! since a 2 MiB slice can come back in a few milliseconds. Requests are
//! therefore spaced so that no window holds more than the allowance, with a
//! margin for the jitter between the send and the arrival times.

use rtos_block::KeyId;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio::time::Instant;

/// Heavy requests one peer is sent in one PACING_WINDOW: one under the
/// reference per-source heavy allowance of 16.
pub(crate) const PACING_LIMIT: usize = 15;
/// The reference admission window of one second, with a fifth more for jitter.
pub(crate) const PACING_WINDOW: Duration = Duration::from_millis(1200);
/// Peers tracked at most; the oldest entries go first once it is reached.
const MAX_TRACKED_PEERS: usize = 1024;

pub(crate) struct HeavyRequestPacer {
    limit: usize,
    window: Duration,
    sends: Mutex<HashMap<Arc<KeyId>, VecDeque<Instant>>>,
}

impl HeavyRequestPacer {
    pub(crate) fn new(limit: usize, window: Duration) -> Self {
        Self { limit: limit.max(1), window, sends: Mutex::new(HashMap::new()) }
    }

    /// Reserves a send slot for a heavy request to `peer` and returns when it
    /// may be sent: now, unless `limit` requests are already reserved within
    /// the window, in which case one window after the oldest of them.
    pub(crate) fn reserve(&self, peer: &Arc<KeyId>, now: Instant) -> Instant {
        let mut sends = self.sends.lock().unwrap_or_else(PoisonError::into_inner);
        let window = self.window;
        sends.retain(|_, queue| {
            while queue
                .front()
                .is_some_and(|sent| sent.checked_add(window).is_none_or(|end| end <= now))
            {
                queue.pop_front();
            }
            !queue.is_empty()
        });
        if sends.len() >= MAX_TRACKED_PEERS && !sends.contains_key(peer) {
            // Every tracked peer still has a send inside the window; forget
            // the one whose newest send is the oldest.
            let oldest = sends
                .iter()
                .min_by_key(|(_, queue)| queue.back().copied())
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                sends.remove(&oldest);
            }
        }
        let queue = sends.entry(peer.clone()).or_default();
        let at = match queue.len().checked_sub(self.limit).and_then(|index| queue.get(index)) {
            Some(oldest) => oldest.checked_add(window).map_or(now, |end| end.max(now)),
            None => now,
        };
        queue.push_back(at);
        while queue.len() > self.limit {
            queue.pop_front();
        }
        at
    }

    /// Waits for a send slot for a heavy request to `peer`.
    pub(crate) async fn pace(&self, peer: &Arc<KeyId>) {
        let at = self.reserve(peer, Instant::now());
        tokio::time::sleep_until(at).await;
    }
}

/// The node-wide pacer: the reference limits a source across all its shards.
pub(crate) fn heavy_request_pacer() -> &'static HeavyRequestPacer {
    static PACER: std::sync::OnceLock<HeavyRequestPacer> = std::sync::OnceLock::new();
    PACER.get_or_init(|| HeavyRequestPacer::new(PACING_LIMIT, PACING_WINDOW))
}

#[cfg(test)]
#[path = "tests/test_heavy_request_pacer.rs"]
mod tests;
