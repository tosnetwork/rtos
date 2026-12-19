/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
use super::*;
use rtos_block::{BlockIdExt, ShardIdent, UInt256};
use std::sync::Mutex as StdMutex;
use storage::types::PersistentStatePartId;

/// The reference per-source heavy allowance: a quarter of 64 per 1 s window.
const NATIVE_SOURCE_ALLOWANCE: usize = 16;
const NATIVE_WINDOW: Duration = Duration::from_secs(1);
/// The requester's own deadline for one persistent-state slice.
const NATIVE_SLICE_DEADLINE: Duration = Duration::from_secs(20);

fn peer(byte: u8) -> Arc<KeyId> {
    KeyId::from_data([byte; 32])
}

fn max_in_any_window(times: &[Instant], window: Duration) -> usize {
    times
        .iter()
        .map(|start| times.iter().filter(|t| **t >= *start && **t < *start + window).count())
        .max()
        .unwrap_or(0)
}

#[test]
fn reservations_never_exceed_the_limit_in_a_window() {
    let pacer = HeavyRequestPacer::new(PACING_LIMIT, PACING_WINDOW);
    let start = Instant::now();
    let a = peer(1);
    let b = peer(2);
    // A burst of requests at one instant is spread over windows.
    let times: Vec<_> = (0..40).map(|_| pacer.reserve(&a, start)).collect();
    assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(times.iter().filter(|t| **t == start).count(), PACING_LIMIT);
    assert_eq!(times[PACING_LIMIT], start + PACING_WINDOW);
    assert_eq!(times[2 * PACING_LIMIT], start + 2 * PACING_WINDOW);
    assert_eq!(max_in_any_window(&times, PACING_WINDOW), PACING_LIMIT);
    // Another peer has its own allowance.
    assert_eq!(pacer.reserve(&b, start), start);
    // Once the window has passed, a request goes at once.
    let later = start + 10 * PACING_WINDOW;
    assert_eq!(pacer.reserve(&a, later), later);
    // A zero limit still lets one request through per window.
    let strict = HeavyRequestPacer::new(0, PACING_WINDOW);
    assert_eq!(strict.reserve(&a, start), start);
    assert_eq!(strict.reserve(&a, start), start + PACING_WINDOW);
}

#[test]
fn tracked_peers_are_bounded() {
    let pacer = HeavyRequestPacer::new(PACING_LIMIT, PACING_WINDOW);
    let start = Instant::now();
    for i in 0..(MAX_TRACKED_PEERS + 10) {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&(i as u64).to_be_bytes());
        pacer.reserve(&KeyId::from_data(key), start);
    }
    assert!(pacer.sends.lock().unwrap().len() <= MAX_TRACKED_PEERS);
}

/// A serving node with the reference admission: it answers a heavy request
/// only while the source has sent fewer than its allowance within the last
/// window, and drops the rest unanswered, so the requester times out.
struct NativeServer {
    admitted: StdMutex<Vec<Instant>>,
    dropped: StdMutex<usize>,
}

impl NativeServer {
    fn new() -> Self {
        Self { admitted: StdMutex::new(Vec::new()), dropped: StdMutex::new(0) }
    }

    fn admit(&self, now: Instant) -> bool {
        let mut admitted = self.admitted.lock().unwrap();
        let recent = admitted.iter().filter(|t| now.duration_since(**t) < NATIVE_WINDOW).count();
        if recent >= NATIVE_SOURCE_ALLOWANCE {
            *self.dropped.lock().unwrap() += 1;
            false
        } else {
            admitted.push(now);
            true
        }
    }
}

async fn download_from_native(paced: bool) -> (Duration, usize, Vec<u8>) {
    let id = PersistentStatePartId::WholeState(BlockIdExt::with_params(
        ShardIdent::masterchain(),
        1,
        UInt256::default(),
        UInt256::default(),
    ));
    // About the size of the local network's masterchain state: 98 slices.
    let size = 98 * (1 << 21) + 12345;
    // The requester parses a BOC header in the first slice only.
    let mut state: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let header = rtos_block::write_boc(&rtos_block::Cell::default()).unwrap();
    state[..header.len()].copy_from_slice(&header);
    let server = NativeServer::new();
    let pacer = HeavyRequestPacer::new(PACING_LIMIT, PACING_WINDOW);
    let provider = peer(7);
    let started = Instant::now();
    let mut dest = std::io::Cursor::new(Vec::new());
    crate::full_node::state_helper::download_slices(
        &id,
        size,
        &mut dest,
        &|| Ok(()),
        rtos_api::WireProfile::T0,
        |offset, max_size, _attempt| {
            let bytes = state[offset..offset + max_size].to_vec();
            let server = &server;
            let pacer = &pacer;
            let provider = &provider;
            async move {
                if paced {
                    pacer.pace(provider).await;
                }
                if !server.admit(Instant::now()) {
                    tokio::time::sleep(NATIVE_SLICE_DEADLINE).await;
                    return Err(adnl::QuicQueryTimeout::Stream.into());
                }
                // A fast local link: a 2 MiB slice comes back in 5 ms.
                tokio::time::sleep(Duration::from_millis(5)).await;
                Ok(bytes)
            }
        },
    )
    .await
    .unwrap();
    let dropped = *server.dropped.lock().unwrap();
    (started.elapsed(), dropped, dest.into_inner())
}

/// Paced, a whole persistent state arrives from a node with the reference
/// admission without a single dropped slice; unpaced (the red control), every
/// sixteen slices one is dropped and costs the 20 s slice deadline.
#[tokio::test(start_paused = true)]
async fn paced_slices_stay_inside_the_native_source_allowance() {
    let (elapsed, dropped, received) = download_from_native(true).await;
    assert_eq!(dropped, 0);
    assert_eq!(received.len(), 98 * (1 << 21) + 12345);
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");

    let (elapsed, dropped, _) = download_from_native(false).await;
    assert!(dropped >= 5, "{dropped}");
    assert!(elapsed > Duration::from_secs(100), "{elapsed:?}");
}

#[test]
fn constants_follow_the_reference_admission() {
    // A quarter of the reference heavy window of 64, less one for margin.
    assert_eq!(PACING_LIMIT + 1, 64 / 4);
    assert!(PACING_WINDOW > NATIVE_WINDOW);
}
