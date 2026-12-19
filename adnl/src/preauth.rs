// Copyright 2017-2020 Telegram Systems LLP
// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Admission before unauthenticated ADNL decryption, following TOS1181.
//! Tickets own concurrency credit; completing work never refunds rate debt.
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::Instant,
};

pub const MAX_PREAUTH_SOURCES: usize = 4096;

/// Charge IPv4 addresses or IPv6 /64s, independently of the source port.
/// Mapped IPv6 stays in the IPv6 family, as in td::IPAddress.
pub fn preauth_source(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(mut address) => {
            address.set_port(0);
            SocketAddr::V4(address)
        }
        SocketAddr::V6(address) => {
            let mut bytes = address.ip().octets();
            bytes[8..].fill(0);
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(bytes), 0, 0, 0))
        }
    }
}

/// Seconds on the process's monotonic clock. Explicit `_at` methods use this
/// same unit and permit deterministic clock-driven callers and tests.
pub fn monotonic_now() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ConfigError {}

/// A burst of `capacity` units, replenishing one unit every `period` seconds.
#[derive(Clone, Copy)]
pub struct RateLimiter {
    period: f64,
    emission_interval: f64,
    ready_at: f64,
}
impl RateLimiter {
    pub fn new(capacity: u32, period: f64) -> Result<Self, ConfigError> {
        if capacity == 0 || !period.is_finite() || period <= 0.0 {
            return Err(ConfigError("positive capacity and finite positive period required"));
        }
        let emission_interval = capacity.saturating_sub(1) as f64 * period;
        if !emission_interval.is_finite() {
            return Err(ConfigError("rate interval overflows"));
        }
        Ok(Self::with_interval(period, emission_interval))
    }
    /// The limiter for parameters known to be valid: a positive capacity
    /// and a finite positive period whose interval does not overflow.
    const fn with_interval(period: f64, emission_interval: f64) -> Self {
        Self { period, emission_interval, ready_at: -emission_interval }
    }
    pub fn take(&mut self) -> bool {
        self.take_at(monotonic_now())
    }
    pub fn take_at(&mut self, now: f64) -> bool {
        if !valid_time(now) {
            return false;
        }
        let minimum = now - self.emission_interval;
        if self.ready_at < minimum {
            self.ready_at = minimum;
        }
        if self.ready_at > now {
            return false;
        }
        self.ready_at += self.period;
        true
    }
    pub fn can_take(&self) -> bool {
        self.can_take_at(monotonic_now())
    }
    pub fn can_take_at(&self, now: f64) -> bool {
        valid_time(now) && self.ready_at.max(now - self.emission_interval) <= now
    }
    pub fn is_full(&self) -> bool {
        self.is_full_at(monotonic_now())
    }
    pub fn is_full_at(&self, now: f64) -> bool {
        valid_time(now) && self.ready_at < now - self.emission_interval
    }
    pub fn ready_at(&self) -> f64 {
        self.ready_at_at(monotonic_now())
    }
    pub fn ready_at_at(&self, now: f64) -> f64 {
        self.ready_at.max(now)
    }
    pub fn period(&self) -> f64 {
        self.period
    }
}

struct BudgetState {
    work: RateLimiter,
    in_flight: usize,
}
/// Per-source burst of the gate for addresses of peers a node added itself:
/// one multi-part message of 512 KiB (512 parts of 1 KiB) sent before the
/// peers' channel is ready, as nodes of this implementation do. The reference
/// gate's burst of 75 is below a single such message.
pub const TRUSTED_SOURCE_BURST: u32 = 512;
/// Seconds per token of that gate and of its decryption pool.
pub const TRUSTED_PERIOD_SEC: f64 = 1.0 / 1024.0;

/// Shared across local identities/actor threads when used as the process pool.
pub struct DecryptBudget {
    state: Mutex<BudgetState>,
    limit: usize,
}
impl DecryptBudget {
    pub fn new(burst: u32, period: f64, in_flight_limit: usize) -> Result<Arc<Self>, ConfigError> {
        Ok(Arc::new(Self {
            state: Mutex::new(BudgetState { work: RateLimiter::new(burst, period)?, in_flight: 0 }),
            limit: in_flight_limit,
        }))
    }
    pub fn process_default() -> Arc<Self> {
        static PROCESS: OnceLock<Arc<DecryptBudget>> = OnceLock::new();
        PROCESS.get_or_init(Self::process_pool).clone()
    }
    /// A fresh pool with the reference process limits: a burst of 4096
    /// decryptions, 4096 a second and 512 at once. An ADNL node owns one,
    /// shared by all its local identities, as a reference process does.
    pub fn process_pool() -> Arc<Self> {
        Self::with_valid(4096, 1.0 / 4096.0, 512)
    }
    /// A fresh pool for one local ADNL identity, unlike the shared process pool.
    pub fn local_default() -> Arc<Self> {
        Self::with_valid(256, 1.0 / 512.0, 64)
    }
    /// The pool of one local identity for datagrams from trusted addresses:
    /// a burst of 1024, 1024 a second and 512 at once.
    pub fn trusted_default() -> Arc<Self> {
        Self::with_valid(1024, TRUSTED_PERIOD_SEC, 512)
    }
    /// A pool for constant parameters: `burst` is positive and `period` a
    /// finite positive number of seconds.
    fn with_valid(burst: u32, period: f64, in_flight_limit: usize) -> Arc<Self> {
        let work = RateLimiter::with_interval(period, burst.saturating_sub(1) as f64 * period);
        Arc::new(Self {
            state: Mutex::new(BudgetState { work, in_flight: 0 }),
            limit: in_flight_limit,
        })
    }
    pub fn in_flight(&self) -> usize {
        lock(&self.state).in_flight
    }
    fn acquire_with_clock(&self, clock: &mut impl FnMut() -> f64) -> bool {
        let mut state = lock(&self.state);
        // A full concurrency pool does not spend an additional rate token.
        if state.in_flight >= self.limit || !state.work.take_at(clock()) {
            return false;
        }
        state.in_flight += 1;
        true
    }
    fn release(&self) {
        let mut state = lock(&self.state);
        // Only a ticket releases, and it holds one unit.
        state.in_flight = state.in_flight.saturating_sub(1);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    SourceLimit,
    RateLimited,
    ProcessBudget,
    LocalBudget,
    InvalidTime,
}
impl AdmissionError {
    pub fn code(self) -> &'static str {
        match self {
            Self::SourceLimit => "source_limit",
            Self::RateLimited => "rate_limited",
            Self::ProcessBudget => "process_budget",
            Self::LocalBudget => "local_budget",
            Self::InvalidTime => "invalid_time",
        }
    }
}
impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for AdmissionError {}

pub struct Source<Extra> {
    pub rate_limiter: RateLimiter,
    pub extra: Extra,
    in_flight: u64,
    idle: Option<IdleLinks>,
}
impl<Extra> Source<Extra> {
    pub fn in_flight(&self) -> u64 {
        self.in_flight
    }
}
#[derive(Clone, Copy)]
struct IdleLinks {
    previous: Option<IpAddr>,
    next: Option<IpAddr>,
}
struct GateState<Extra> {
    sources: BTreeMap<IpAddr, Source<Extra>>,
    idle_first: Option<IpAddr>,
    idle_last: Option<IpAddr>,
}
struct GateInner<Extra> {
    state: Mutex<GateState<Extra>>,
    max_sources: usize,
    /// A fresh limiter with the gate's validated burst and period.
    rate: RateLimiter,
}

/// Bounded per-source admission. An alive ticket pins its source entry even
/// if the gate handle is dropped. Idle entries are evicted least recently used.
pub struct PreauthGate<Extra: Default> {
    inner: Arc<GateInner<Extra>>,
}
impl<Extra: Default> PreauthGate<Extra> {
    pub fn new(max_sources: usize, burst: u32, period: f64) -> Result<Self, ConfigError> {
        if max_sources == 0 {
            return Err(ConfigError("positive source limit required"));
        }
        let rate = RateLimiter::new(burst, period)?;
        Ok(Self {
            inner: Arc::new(GateInner {
                state: Mutex::new(GateState {
                    sources: BTreeMap::new(),
                    idle_first: None,
                    idle_last: None,
                }),
                max_sources,
                rate,
            }),
        })
    }
    /// The reference gate of one local identity: 4096 sources, each with a
    /// burst of 75 packets and one more every 0.33 seconds.
    pub fn for_local_id() -> Self {
        Self::with_valid(MAX_PREAUTH_SOURCES, RateLimiter::with_interval(0.33, 74.0 * 0.33))
    }
    /// The gate for addresses of peers a node added itself: each source has
    /// a burst of `TRUSTED_SOURCE_BURST` packets and one more every
    /// `TRUSTED_PERIOD_SEC` seconds.
    pub fn for_trusted_sources() -> Self {
        Self::with_valid(
            MAX_PREAUTH_SOURCES,
            RateLimiter::with_interval(
                TRUSTED_PERIOD_SEC,
                TRUSTED_SOURCE_BURST.saturating_sub(1) as f64 * TRUSTED_PERIOD_SEC,
            ),
        )
    }
    fn with_valid(max_sources: usize, rate: RateLimiter) -> Self {
        Self {
            inner: Arc::new(GateInner {
                state: Mutex::new(GateState {
                    sources: BTreeMap::new(),
                    idle_first: None,
                    idle_last: None,
                }),
                max_sources: max_sources.max(1),
                rate,
            }),
        }
    }
    pub fn len(&self) -> usize {
        lock(&self.inner.state).sources.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn contains(&self, address: SocketAddr) -> bool {
        lock(&self.inner.state).sources.contains_key(&preauth_source(address).ip())
    }
    /// Read diagnostics under the gate lock; the callback must not reenter it.
    pub fn for_each(&self, mut function: impl FnMut(SocketAddr, &Source<Extra>)) {
        let state = lock(&self.inner.state);
        for (&key, source) in &state.sources {
            function(SocketAddr::new(key, 0), source);
        }
    }
    pub fn admit(
        &self,
        address: SocketAddr,
        process: Arc<DecryptBudget>,
        local: Arc<DecryptBudget>,
    ) -> Result<Ticket<Extra>, AdmissionError> {
        self.admit_with_clock(address, process, local, &mut monotonic_now)
    }
    pub fn admit_at(
        &self,
        address: SocketAddr,
        process: Arc<DecryptBudget>,
        local: Arc<DecryptBudget>,
        now: f64,
    ) -> Result<Ticket<Extra>, AdmissionError> {
        if !valid_time(now) {
            return Err(AdmissionError::InvalidTime);
        }
        self.admit_with_clock(address, process, local, &mut || now)
    }
    fn admit_with_clock(
        &self,
        address: SocketAddr,
        process: Arc<DecryptBudget>,
        local: Arc<DecryptBudget>,
        clock: &mut impl FnMut() -> f64,
    ) -> Result<Ticket<Extra>, AdmissionError> {
        let key = preauth_source(address).ip();
        let mut state = lock(&self.inner.state);
        if !state.sources.contains_key(&key) {
            if state.sources.len() >= self.inner.max_sources {
                let old = state.idle_first.ok_or(AdmissionError::SourceLimit)?;
                unlink_idle(&mut state, old);
                state.sources.remove(&old);
            }
            state.sources.insert(
                key,
                Source {
                    rate_limiter: self.inner.rate,
                    extra: Extra::default(),
                    in_flight: 0,
                    idle: None,
                },
            );
            push_idle(&mut state, key);
        } else if state.sources.get(&key).is_some_and(|source| source.in_flight == 0) {
            unlink_idle(&mut state, key);
            push_idle(&mut state, key);
        }
        let Some(source) = state.sources.get_mut(&key) else {
            return Err(AdmissionError::SourceLimit);
        };
        if !source.rate_limiter.take_at(clock()) {
            return Err(AdmissionError::RateLimited);
        }
        if !process.acquire_with_clock(clock) {
            return Err(AdmissionError::ProcessBudget);
        }
        if !local.acquire_with_clock(clock) {
            process.release();
            return Err(AdmissionError::LocalBudget);
        }
        let was_idle = source.in_flight == 0;
        source.in_flight = source.in_flight.saturating_add(1);
        if was_idle {
            unlink_idle(&mut state, key);
        }
        Ok(Ticket { gate: self.inner.clone(), key, process, local })
    }
    /// The predicate runs under the gate lock and must not reenter the gate.
    pub fn erase_idle_if(&self, mut predicate: impl FnMut(&Source<Extra>) -> bool) {
        let mut state = lock(&self.inner.state);
        let mut next = state.idle_first;
        while let Some(key) = next {
            let Some(source) = state.sources.get(&key) else { break };
            next = source.idle.and_then(|links| links.next);
            if predicate(source) {
                unlink_idle(&mut state, key);
                state.sources.remove(&key);
            }
        }
    }
}

/// Non-cloneable ownership of both decrypt pools and one live source entry.
pub struct Ticket<Extra: Default> {
    gate: Arc<GateInner<Extra>>,
    key: IpAddr,
    process: Arc<DecryptBudget>,
    local: Arc<DecryptBudget>,
}
impl<Extra: Default> Ticket<Extra> {
    pub fn source(&self) -> SocketAddr {
        SocketAddr::new(self.key, 0)
    }
    /// Access per-source state only while holding admission. The closure runs
    /// under the gate lock and must not reenter this gate. A live ticket pins
    /// its source, so the result is always `Some`.
    pub fn with_source<R>(&self, function: impl FnOnce(&mut Source<Extra>) -> R) -> Option<R> {
        let mut state = lock(&self.gate.state);
        state.sources.get_mut(&self.key).map(function)
    }
}
impl<Extra: Default> Drop for Ticket<Extra> {
    fn drop(&mut self) {
        self.local.release();
        self.process.release();
        let mut state = lock(&self.gate.state);
        let Some(source) = state.sources.get_mut(&self.key) else { return };
        source.in_flight = source.in_flight.saturating_sub(1);
        if source.in_flight == 0 && source.idle.is_none() {
            push_idle(&mut state, self.key);
        }
    }
}

fn valid_time(now: f64) -> bool {
    now.is_finite() && now >= 0.0
}
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A user callback may panic while holding the gate. Accounting is private;
    // recover the state so ticket unwinding can still release its credits.
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
fn idle_links<Extra>(state: &mut GateState<Extra>, key: IpAddr) -> Option<&mut IdleLinks> {
    state.sources.get_mut(&key).and_then(|source| source.idle.as_mut())
}
/// Remove an idle source from the LRU list; a source that is not on it is
/// left as it is.
fn unlink_idle<Extra>(state: &mut GateState<Extra>, key: IpAddr) {
    let Some(links) = state.sources.get_mut(&key).and_then(|source| source.idle.take()) else {
        return;
    };
    match links.previous.and_then(|previous| idle_links(state, previous)) {
        Some(previous) => previous.next = links.next,
        None => state.idle_first = links.next,
    }
    match links.next.and_then(|next| idle_links(state, next)) {
        Some(next) => next.previous = links.previous,
        None => state.idle_last = links.previous,
    }
}
/// Append a source to the LRU list; a source already on it, or unknown, is
/// left as it is.
fn push_idle<Extra>(state: &mut GateState<Extra>, key: IpAddr) {
    if state.sources.get(&key).is_none_or(|source| source.idle.is_some()) {
        return;
    }
    let previous = state.idle_last;
    match previous.and_then(|previous| idle_links(state, previous)) {
        Some(previous) => previous.next = Some(key),
        None => state.idle_first = Some(key),
    }
    state.idle_last = Some(key);
    if let Some(source) = state.sources.get_mut(&key) {
        source.idle = Some(IdleLinks { previous, next: None });
    }
}
