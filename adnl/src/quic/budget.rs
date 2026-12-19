// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Inbound QUIC budgets: live connections, peer-opened streams and the bytes
//! those streams buffer, each bounded in total and per source.
//!
//! The limits are the reference node's: 8192 live inbound connections,
//! 65536 peer streams and 512 MiB of buffered stream bytes, of which one
//! source (an IPv4 address or an IPv6 /64) holds at most an eighth. A
//! connection, stream or chunk past its source's share is refused exactly
//! as one past the total. This isolates sources; it is not a Sybil-resistant
//! availability guarantee, since eight sources together still fill a budget.
use crate::preauth::preauth_source;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
};

/// Live inbound connections, half-open ones included.
pub const MAX_INBOUND_CONNECTIONS: usize = 1 << 13;
/// Peer-opened streams being read or handled.
pub const MAX_INBOUND_STREAMS: usize = 65536;
/// Stream bytes read and not yet handled.
pub const MAX_INBOUND_STREAM_BYTES: usize = 512 << 20;
/// One source holds at most this fraction of each budget.
pub const SOURCE_SHARE_DIVISOR: usize = 8;

/// A budget divided between sources.
pub struct SourceBudget {
    total: usize,
    per_source: usize,
    state: Mutex<SourceState>,
}

#[derive(Default)]
struct SourceState {
    used: usize,
    sources: HashMap<IpAddr, usize>,
}

impl SourceBudget {
    /// A budget of `total` units, of which one source holds at most an eighth
    /// (never nothing while `total` is not).
    pub fn new(total: usize) -> Arc<Self> {
        let share = total / SOURCE_SHARE_DIVISOR;
        let per_source = if share == 0 && total > 0 { 1 } else { share };
        Self::with_share(total, per_source)
    }

    pub fn with_share(total: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self { total, per_source, state: Mutex::new(SourceState::default()) })
    }

    /// Reserve `amount` units for `source`, all or nothing.
    pub fn try_reserve(self: &Arc<Self>, source: SocketAddr, amount: usize) -> Option<Reservation> {
        let key = preauth_source(source).ip();
        if !self.take(key, amount) {
            return None;
        }
        Some(Reservation { budget: self.clone(), key, amount })
    }

    fn take(&self, key: IpAddr, amount: usize) -> bool {
        let mut state = lock(&self.state);
        let Some(used) = state.used.checked_add(amount).filter(|used| *used <= self.total) else {
            return false;
        };
        let held = state.sources.get(&key).copied().unwrap_or(0);
        let Some(held) = held.checked_add(amount).filter(|held| *held <= self.per_source) else {
            return false;
        };
        state.used = used;
        state.sources.insert(key, held);
        true
    }

    fn give_back(&self, key: IpAddr, amount: usize) {
        let mut state = lock(&self.state);
        state.used = state.used.saturating_sub(amount);
        let empty = match state.sources.get_mut(&key) {
            Some(held) => {
                *held = held.saturating_sub(amount);
                *held == 0
            }
            None => false,
        };
        if empty {
            state.sources.remove(&key);
        }
    }

    /// Units in use and the sources holding them.
    pub fn usage(&self) -> (usize, usize) {
        let state = lock(&self.state);
        (state.used, state.sources.len())
    }
}

/// Units of a `SourceBudget` held by one connection, stream or payload.
pub struct Reservation {
    budget: Arc<SourceBudget>,
    key: IpAddr,
    amount: usize,
}

impl Reservation {
    /// Reserve `amount` more units for the same source, all or nothing.
    pub fn grow(&mut self, amount: usize) -> bool {
        let Some(total) = self.amount.checked_add(amount) else { return false };
        if !self.budget.take(self.key, amount) {
            return false;
        }
        self.amount = total;
        true
    }

    pub fn amount(&self) -> usize {
        self.amount
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.give_back(self.key, self.amount);
    }
}

/// The inbound budgets of one QUIC node.
pub struct InboundBudget {
    pub connections: Arc<SourceBudget>,
    pub streams: Arc<SourceBudget>,
    pub bytes: Arc<SourceBudget>,
}

impl Default for InboundBudget {
    fn default() -> Self {
        Self {
            connections: SourceBudget::new(MAX_INBOUND_CONNECTIONS),
            streams: SourceBudget::new(MAX_INBOUND_STREAMS),
            bytes: SourceBudget::new(MAX_INBOUND_STREAM_BYTES),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn sources_hold_a_share_and_return_it() {
        let budget = SourceBudget::new(16);
        let a = addr("192.0.2.1:1000");
        let a_other_port = addr("192.0.2.1:2000");
        let held: Vec<_> = (0..2).filter_map(|_| budget.try_reserve(a, 1)).collect();
        assert_eq!(held.len(), 2, "an eighth of 16");
        assert!(budget.try_reserve(a_other_port, 1).is_none(), "the port is not a new source");
        let others: Vec<_> = (0..7)
            .flat_map(|i| {
                let source = addr(&format!("192.0.2.{}:1000", i + 2));
                (0..2).filter_map(|_| budget.try_reserve(source, 1)).collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(others.len(), 14);
        assert!(budget.try_reserve(addr("192.0.2.200:1"), 1).is_none(), "the total is spent");
        assert_eq!(budget.usage(), (16, 8));
        drop(held);
        assert!(budget.try_reserve(a, 1).is_some(), "recovered");
        drop(others);
        assert_eq!(budget.usage(), (0, 0));
    }

    #[test]
    fn a_reservation_grows_within_the_share() {
        let budget = SourceBudget::new(80);
        let mut payload = budget.try_reserve(addr("[2001:db8::1]:1"), 4).expect("reserved");
        assert!(payload.grow(6));
        assert!(!payload.grow(1), "share of 10");
        assert!(!payload.grow(usize::MAX));
        assert_eq!(payload.amount(), 10);
        // Another address in the same /64 is the same source.
        assert!(budget.try_reserve(addr("[2001:db8::2]:1"), 1).is_none());
        drop(payload);
        assert_eq!(budget.usage(), (0, 0));
    }
}
