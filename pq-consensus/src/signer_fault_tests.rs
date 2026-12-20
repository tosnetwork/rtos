// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Fault and destruction matrix of the consensus signer.
//!
//! For every signing purpose the store serves (Simplex consensus, validator
//! election, configuration vote) each fault is injected into the exact
//! production signing sequence: entropy failure, signer (backend) refusal,
//! cancellation by unwinding out of the signature, a deadline crossed or a
//! clock lost while the signature is computed, and use after the key was
//! retired or removed. No fault returns bytes, counts a signature, or leaves a
//! key that later signs wrongly, and the secret buffer is wiped before its
//! memory is returned to the allocator however the store is destroyed.
use crate::{
    store::{native_sign, native_sign_with, os_random},
    ConsensusKeyStore, Error, PqConsensusCustody, CONFIG_VOTE_CONTEXT, ELECTION_CONTEXT,
};
use rtos_block::{UInt256, ValidatorDescr};
use rtos_pq_crypto::SIMPLEX_CONTEXT;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

/// The test binary's allocator: it forwards to the system allocator and,
/// when one heap block is watched, inspects that block's bytes as it is
/// freed, while the memory is still owned.
struct WipeWatch;
static WATCHED: AtomicUsize = AtomicUsize::new(0);
static OBSERVED: AtomicU8 = AtomicU8::new(UNSEEN);
const UNSEEN: u8 = 0;
const WIPED: u8 = 1;
const NOT_WIPED: u8 = 2;
static WATCH: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for WipeWatch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged under the caller's contract.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let watched = WATCHED.load(Ordering::SeqCst);
        if watched != 0 && ptr as usize == watched {
            // SAFETY: the block is still allocated with this layout until the
            // system allocator receives it below.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            let state = if bytes.iter().all(|byte| *byte == 0) { WIPED } else { NOT_WIPED };
            OBSERVED.store(state, Ordering::SeqCst);
            WATCHED.store(0, Ordering::SeqCst);
        }
        // SAFETY: forwarded unchanged under the caller's contract.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged under the caller's contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}
#[global_allocator]
static ALLOCATOR: WipeWatch = WipeWatch;

/// Run `destroy` with the heap block at `address` watched, and report what
/// its bytes were when it was freed.
fn watch_free(address: usize, destroy: impl FnOnce()) -> u8 {
    OBSERVED.store(UNSEEN, Ordering::SeqCst);
    WATCHED.store(address, Ordering::SeqCst);
    destroy();
    WATCHED.store(0, Ordering::SeqCst);
    OBSERVED.load(Ordering::SeqCst)
}

const CONTEXTS: [&[u8]; 3] = [SIMPLEX_CONTEXT, ELECTION_CONTEXT, CONFIG_VOTE_CONTEXT];

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
/// The public signing entry point of `context`.
fn sign_public(
    store: &ConsensusKeyStore,
    context: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let signature = match context {
        SIMPLEX_CONTEXT => store.sign_consensus(message),
        ELECTION_CONTEXT => store.sign_election(message),
        _ => store.sign_config_vote(message),
    }?;
    Ok(signature.bytes)
}
/// The signature verifies under exactly its own purpose.
fn assert_verifies_only_as(store: &ConsensusKeyStore, context: &[u8], message: &[u8], sig: &[u8]) {
    let public = &store.consensus_key().public_key;
    for other in CONTEXTS {
        assert_eq!(
            rtos_pq_crypto::verify(message, other, sig, public),
            Ok(other == context),
            "{} signature checked as {}",
            String::from_utf8_lossy(context),
            String::from_utf8_lossy(other)
        );
    }
}

#[test]
fn the_secret_is_wiped_before_its_memory_is_freed_however_the_store_ends() {
    let _guard = WATCH.lock().unwrap();
    // Probe check: a buffer that is not wiped is reported as not wiped.
    let plain = vec![0xa5u8; 2560];
    let address = plain.as_ptr() as usize;
    assert_eq!(watch_free(address, || drop(plain)), NOT_WIPED, "the probe sees unwiped bytes");

    type Prepare = fn(&ConsensusKeyStore);
    let cases: [(&str, Prepare); 5] = [
        ("unused", |_| {}),
        ("after signing every purpose", |store| {
            for context in CONTEXTS {
                sign_public(store, context, b"signed before destruction").unwrap();
            }
        }),
        ("after an entropy failure", |store| {
            let _ = store.sign_within_deadline(
                b"m",
                SIMPLEX_CONTEXT,
                || Some(now()),
                |m, c, s| native_sign_with(m, c, s, |_| Err(Error::Randomness), |_, _, _, _, _| 0),
            );
        }),
        ("after a backend refusal", |store| {
            let _ = store.sign_within_deadline(
                b"m",
                ELECTION_CONTEXT,
                || Some(now()),
                |m, c, s| native_sign_with(m, c, s, os_random, |_, _, _, _, _| -1),
            );
        }),
        ("after retirement", |store| {
            assert!(store.expired_at(u64::MAX));
        }),
    ];
    // Seeds no other test of this crate uses: retirement is latched per
    // process, so a seed another test lets expire could not be loaded here.
    for (seed, (case, prepare)) in (0xf0u8..).zip(cases) {
        let deadline = (now() + 3600) as u32;
        let store = Arc::new(ConsensusKeyStore::from_seed(&[seed; 32], deadline).unwrap());
        prepare(&store);
        let (address, length) = store.secret_for_test().heap_for_test();
        assert!(length >= 2560, "{case}");
        // Another holder keeps the secret alive; the last one wipes it.
        let other = store.clone();
        assert_eq!(watch_free(address, || drop(store)), UNSEEN, "{case}: still held");
        assert_eq!(watch_free(address, || drop(other)), WIPED, "{case}");
    }
    // A store dropped by custody removal is wiped the same way.
    let store = Arc::new(ConsensusKeyStore::from_seed(&[0x6f; 32], 0).unwrap());
    let (address, _) = store.secret_for_test().heap_for_test();
    let validator = UInt256::from([7; 32]);
    let mut custody = PqConsensusCustody::default();
    custody.install(validator.clone(), store.clone(), 0, 0).unwrap();
    let key_id = *store.consensus_key().key_id.as_array();
    drop(store);
    assert_eq!(watch_free(address, || assert!(custody.remove_key(&validator, &key_id))), WIPED);
}

#[test]
fn entropy_failure_returns_nothing_for_every_purpose_and_the_key_stays_correct() {
    let store = ConsensusKeyStore::from_seed(&[0x70; 32], 0).unwrap();
    for context in CONTEXTS {
        let entered = Cell::new(false);
        let result = store.sign_within_deadline(
            b"no entropy",
            context,
            || Some(now()),
            |m, c, s| {
                native_sign_with(
                    m,
                    c,
                    s,
                    |random| {
                        random[..16].fill(0x33);
                        Err(Error::Randomness)
                    },
                    |_, _, _, _, _| {
                        entered.set(true);
                        0
                    },
                )
            },
        );
        assert_eq!(result, Err(Error::Randomness));
        assert!(!entered.get(), "the backend never runs without randomness");
        let signature = sign_public(&store, context, b"after an entropy failure").unwrap();
        assert_verifies_only_as(&store, context, b"after an entropy failure", &signature);
    }
    assert_eq!(store.consensus_signatures_produced(), 1, "only the Simplex success counts");
}

#[test]
fn signer_refusal_returns_no_partial_bytes_for_every_purpose() {
    let store = ConsensusKeyStore::from_seed(&[0x71; 32], 0).unwrap();
    for context in CONTEXTS {
        for code in [-1, -4, 1, i32::MIN] {
            let result = store.sign_within_deadline(
                b"refused",
                context,
                || Some(now()),
                |m, c, s| {
                    native_sign_with(m, c, s, os_random, |out, _, _, _, _| {
                        out.fill(0x55);
                        code
                    })
                },
            );
            assert_eq!(result, Err(Error::Backend(code)));
        }
        let signature = sign_public(&store, context, b"after refusals").unwrap();
        assert_verifies_only_as(&store, context, b"after refusals", &signature);
    }
    let counted = store.consensus_signatures_produced();
    let result = store.sign_consensus_with(
        b"refused",
        || Some(now()),
        |m, c, s| native_sign_with(m, c, s, os_random, |_, _, _, _, _| -1),
    );
    assert_eq!(result, Err(Error::Backend(-1)));
    assert_eq!(store.consensus_signatures_produced(), counted, "a refusal counts nothing");
}

#[test]
fn cancellation_by_unwinding_out_of_a_signature_leaves_no_output() {
    let store = ConsensusKeyStore::from_seed(&[0x72; 32], 0).unwrap();
    for context in CONTEXTS {
        let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.sign_within_deadline(
                b"cancelled",
                context,
                || Some(now()),
                |m, c, s| {
                    native_sign_with(m, c, s, os_random, |out, _, _, _, _| {
                        out.fill(0x77);
                        panic!("cancelled while signing");
                    })
                },
            )
        }));
        assert!(output.is_err(), "the cancellation reaches the caller, not a signature");
        let signature = sign_public(&store, context, b"after a cancellation").unwrap();
        assert_verifies_only_as(&store, context, b"after a cancellation", &signature);
    }
    assert_eq!(store.consensus_signatures_produced(), 1);
}

#[test]
fn a_deadline_or_clock_lost_while_signing_discards_the_signature_and_destroys_authority() {
    for (seed, lose_clock) in [(0x73u8, false), (0x74, true)] {
        for context in CONTEXTS {
            // Each case uses its own key: a crossed deadline retires the
            // identity for the rest of the process.
            let seed =
                seed.wrapping_add(CONTEXTS.iter().position(|c| *c == context).unwrap() as u8 * 8);
            let deadline = now() + 3600;
            let store = ConsensusKeyStore::from_seed(&[seed; 32], deadline as u32).unwrap();
            let calls = Cell::new(0u32);
            let clock = || {
                calls.set(calls.get() + 1);
                match (calls.get(), lose_clock) {
                    (1, _) => Some(now()),
                    (_, true) => None,
                    (_, false) => Some(deadline),
                }
            };
            let computed = Cell::new(false);
            let result = store.sign_within_deadline(b"crossing", context, clock, |m, c, s| {
                let signature = native_sign(m, c, s)?;
                computed.set(true);
                Ok(signature)
            });
            assert!(computed.get(), "a real signature was computed and then withheld");
            assert_eq!(result, Err(Error::Expired));
            assert!(store.retired());
            assert_eq!(store.consensus_signatures_produced(), 0);
            assert_eq!(store.signatures_refused_after_expiry(), 1);
            // Use after destruction: no purpose signs again at any clock, and
            // the same seed cannot be loaded again in this process.
            for any in CONTEXTS {
                assert_eq!(sign_public(&store, any, b"after destruction"), Err(Error::Expired));
            }
            assert!(matches!(
                ConsensusKeyStore::from_seed(&[seed; 32], deadline as u32),
                Err(Error::Retired)
            ));
            let mut custody = PqConsensusCustody::default();
            assert_eq!(
                custody.install(UInt256::from([8; 32]), Arc::new(store), 0, deadline as u32),
                Err(Error::Retired)
            );
        }
    }
}

#[test]
fn a_removed_key_is_no_longer_selected_for_its_descriptor() {
    let store = Arc::new(ConsensusKeyStore::from_seed(&[0x7f; 32], 0).unwrap());
    let validator = UInt256::from([9; 32]);
    let descriptor = ValidatorDescr::with_pq_params(
        validator.clone(),
        store.consensus_key().clone(),
        1,
        UInt256::from([2; 32]),
    );
    let mut custody = PqConsensusCustody::default();
    custody.install(validator.clone(), store.clone(), 0, 0).unwrap();
    assert!(custody.get_matching_store(&validator, &descriptor, 1).is_some());
    let key_id = *store.consensus_key().key_id.as_array();
    assert!(custody.remove_key(&validator, &key_id));
    assert!(custody.get_matching_store(&validator, &descriptor, 1).is_none());
    assert!(!custody.remove_key(&validator, &key_id), "a second removal finds nothing");
}
