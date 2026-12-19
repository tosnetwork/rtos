// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Compression amplification on the real ADNL and RLDP receive path.
//!
//! `DataCompression::decompress_raw` expands every compressed ADNL message
//! and inbound RLDP transfer. Its compressed form carries the output size the
//! sender claims, up to 16 MiB. The test binary counts every heap allocation,
//! so it can measure what a small message that claims a large output really
//! costs, alone and from many sources at once, and that honest messages are
//! served again afterwards.

use adnl::node::DataCompression;
use rtos_block::{lz4_block_output_len, lz4_compress, lz4_decompress, Lz4DecompressMode};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Barrier,
    },
};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const CLAIM: u32 = 16 << 20;
const TAG_COMPRESSED: u8 = 0x80;

/// A compressed ADNL message: claimed size, LZ4 block, tag byte.
fn message(claimed: u32, block: &[u8]) -> Vec<u8> {
    let mut out = claimed.to_le_bytes().to_vec();
    out.extend_from_slice(block);
    out.push(TAG_COMPRESSED);
    out
}

/// The bytes allocated at the peak while `f` runs, above what was live
/// before it started.
fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CURRENT.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let out = f();
    (out, PEAK.load(Ordering::SeqCst).saturating_sub(base))
}

fn record(name: &str, value: usize) {
    println!("EVIDENCE {name}={value}");
}

#[test]
fn compressed_messages_cost_their_real_expansion_not_their_claim() {
    // One small honest block: 1 KiB of text, about 30 bytes compressed.
    let honest: Vec<u8> = (0..1024u32).map(|i| b"abcdefgh"[(i % 8) as usize]).collect();
    let honest_block = lz4_compress(&honest, false).unwrap();
    assert!(honest_block.len() < 64, "{}", honest_block.len());

    // 1. A message that claims 16 MiB but holds a 1 KiB block is refused,
    //    and refusing it allocates only what the block really expands to.
    let bomb = message(CLAIM, &honest_block);
    let (result, peak) = peak_during(|| DataCompression::decompress_raw(&bomb));
    assert!(result.is_none());
    record("single_claimed_16MiB_peak_bytes", peak);
    assert!(peak < 64 << 10, "a {}-byte message cost {peak} bytes", bomb.len());

    // 2. Many sources at once: every thread sends such messages concurrently.
    //    The peak is bounded by the sources times the real expansion, not by
    //    the sources times the claim (which would be 2 GiB here).
    const SOURCES: usize = 128;
    const ROUNDS: usize = 8;
    let bomb = Arc::new(bomb);
    let barrier = Arc::new(Barrier::new(SOURCES));
    let (refused, peak) = peak_during(|| {
        let handles: Vec<_> = (0..SOURCES)
            .map(|_| {
                let bomb = bomb.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    (0..ROUNDS).filter(|_| DataCompression::decompress_raw(&bomb).is_none()).count()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum::<usize>()
    });
    assert_eq!(refused, SOURCES * ROUNDS);
    record("concurrent_sources", SOURCES);
    record("concurrent_peak_bytes", peak);
    // Thread stacks are not heap; each source holds at most one real
    // expansion (1 KiB) plus thread bookkeeping.
    assert!(peak < 16 << 20, "{SOURCES} sources cost {peak} bytes");

    // 3. The honest maximum: an LZ4 block cannot expand by more than about
    //    255 times its length, so an honest 16 MiB message is a block of at
    //    least 64 KiB, and costs what it delivers.
    let zeros = vec![0u8; CLAIM as usize];
    let dense = lz4_compress(&zeros, false).unwrap();
    let ratio = zeros.len() / dense.len();
    record("max_lz4_ratio", ratio);
    assert!(ratio <= 256, "ratio {ratio}");
    assert_eq!(lz4_block_output_len(&dense, CLAIM as usize).unwrap(), zeros.len());
    drop(zeros);

    // 4. Malformed claims are refused before any output is allocated:
    //    truncated block, offset before the output, claim above the cap.
    let truncated = message(1024, &honest_block[..honest_block.len() - 3]);
    let mut bad_offset = honest_block.clone();
    // The first sequence's offset follows its literals; point it far back.
    let literals = (bad_offset[0] >> 4) as usize;
    if literals < 15 {
        bad_offset[1 + literals] = 0xff;
        bad_offset[2 + literals] = 0xff;
    }
    let bad_offset = message(1024, &bad_offset);
    let above_cap = message(CLAIM + 1, &honest_block);
    for (name, input) in
        [("truncated", &truncated), ("bad_offset", &bad_offset), ("above_cap", &above_cap)]
    {
        let (result, peak) = peak_during(|| DataCompression::decompress_raw(input));
        assert!(result.is_none(), "{name}");
        assert!(peak < 64 << 10, "{name} cost {peak} bytes");
    }

    // 5. Recovery: after all the refusals, honest messages from every source
    //    decode exactly.
    let good = message(honest.len() as u32, &honest_block);
    let handles: Vec<_> = (0..SOURCES)
        .map(|_| {
            let good = good.clone();
            std::thread::spawn(move || DataCompression::decompress_raw(&good))
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().unwrap().as_deref(), Some(honest.as_slice()));
    }
    let round_trip = DataCompression::compress_raw(&honest).unwrap();
    assert_eq!(DataCompression::decompress_raw(&round_trip).as_deref(), Some(honest.as_slice()));

    // 6. The shared primitive behaves the same for every other caller that
    //    passes a fixed maximum (block broadcasts, candidates, downloads).
    let (result, peak) = peak_during(|| {
        lz4_decompress(&honest_block, Lz4DecompressMode::WithMaxSize(CLAIM as i32)).unwrap()
    });
    assert_eq!(result, honest);
    record("fixed_max_16MiB_honest_1KiB_peak_bytes", peak);
    assert!(peak < 64 << 10, "{peak}");
    assert!(lz4_decompress(&honest_block, Lz4DecompressMode::WithMaxSize(1023)).is_err());
}
