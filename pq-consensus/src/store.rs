// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use crate::{backend::SecretKey, Error};
use rtos_block::{derive_consensus_key_id, PqConsensusKey, MLDSA44_ALGORITHM_ID};
use rtos_pq_crypto::{MAX_MESSAGE_BYTES, SIMPLEX_CONTEXT};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const SEED_BYTES: usize = 32;
pub const CONFIG_VOTE_CONTEXT: &[u8] = b"TOS-VALIDATOR-CONFIG-VOTE-v1";
pub const ELECTION_CONTEXT: &[u8] = b"TOS-VALIDATOR-ELECTION-v1";

fn retired_keys() -> &'static Mutex<BTreeSet<[u8; 32]>> {
    static KEYS: OnceLock<Mutex<BTreeSet<[u8; 32]>>> = OnceLock::new();
    KEYS.get_or_init(Mutex::default)
}
fn registry() -> std::sync::MutexGuard<'static, BTreeSet<[u8; 32]>> {
    // Losing retirement records must never turn a failed registry into a fresh
    // one. Allocation failure also aborts through Rust's allocation handler.
    retired_keys().lock().unwrap_or_else(|_| std::process::abort())
}
pub fn consensus_key_retired(key_id: &[u8; 32]) -> bool {
    registry().contains(key_id)
}
fn retire(key_id: [u8; 32]) {
    registry().insert(key_id);
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsensusSignature {
    pub algorithm_id: u16,
    pub bytes: Vec<u8>,
}

/// Secret material cannot be cloned, formatted, serialized or exported. Share
/// an immutable Arc instead. The deadline is fixed before a store can be shared.
pub struct ConsensusKeyStore {
    key: PqConsensusKey,
    secret: SecretKey,
    expire_at: u32,
    signatures_produced: AtomicU64,
    refused_after_expiry: AtomicU64,
    #[cfg(unix)]
    key_file_lock: Option<std::sync::Arc<std::fs::File>>,
}

impl ConsensusKeyStore {
    /// The caller retains responsibility for wiping its own seed buffer.
    pub fn from_seed(seed: &[u8], expire_at: u32) -> Result<Self, Error> {
        Self::from_seed_for_suite(MLDSA44_ALGORITHM_ID, seed, expire_at)
    }
    pub fn from_seed_for_suite(
        algorithm_id: u16,
        seed: &[u8],
        expire_at: u32,
    ) -> Result<Self, Error> {
        let seed = seed.try_into().map_err(|_| Error::SeedLength(seed.len()))?;
        let (public_key, secret) = SecretKey::derive(algorithm_id, seed)?;
        let key = PqConsensusKey {
            algorithm_id,
            key_id: derive_consensus_key_id(algorithm_id, &public_key),
            public_key,
        };
        if consensus_key_retired(key.key_id.as_array()) {
            return Err(Error::Retired);
        }
        Ok(Self {
            key,
            secret,
            expire_at,
            signatures_produced: AtomicU64::new(0),
            refused_after_expiry: AtomicU64::new(0),
            #[cfg(unix)]
            key_file_lock: None,
        })
    }
    #[cfg(unix)]
    pub(super) fn with_file_lock(mut self, lock: std::sync::Arc<std::fs::File>) -> Self {
        self.key_file_lock = Some(lock);
        self
    }
    pub fn generate(expire_at: u32) -> Result<Self, Error> {
        Self::generate_for_suite(MLDSA44_ALGORITHM_ID, expire_at)
    }
    pub fn generate_for_suite(algorithm_id: u16, expire_at: u32) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; SEED_BYTES]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Randomness)?;
        Self::from_seed_for_suite(algorithm_id, seed.as_ref(), expire_at)
    }
    #[cfg(test)]
    pub(crate) fn secret_for_test(&self) -> &SecretKey {
        &self.secret
    }
    pub fn consensus_key(&self) -> &PqConsensusKey {
        &self.key
    }
    pub fn expire_at(&self) -> u32 {
        self.expire_at
    }
    pub fn retired(&self) -> bool {
        consensus_key_retired(self.key.key_id.as_array())
    }
    /// A custody observation past the deadline also permanently retires this
    /// identity in this process. valid_from is a stake-election rule only.
    pub fn expired_at(&self, now: u64) -> bool {
        if self.retired() {
            return true;
        }
        if self.expire_at != 0 && now >= u64::from(self.expire_at) {
            retire(*self.key.key_id.as_array());
            return true;
        }
        false
    }
    pub fn expired_now(&self) -> bool {
        self.expired_with_clock(system_clock)
    }
    pub(crate) fn expired_with_clock(&self, clock: impl FnOnce() -> Option<u64>) -> bool {
        if self.retired() {
            return true;
        }
        if self.expire_at == 0 {
            return false;
        }
        match clock() {
            Some(now) => self.expired_at(now),
            None => {
                retire(*self.key.key_id.as_array());
                true
            }
        }
    }
    pub fn consensus_signatures_produced(&self) -> u64 {
        self.signatures_produced.load(Ordering::Relaxed)
    }
    pub fn signatures_refused_after_expiry(&self) -> u64 {
        self.refused_after_expiry.load(Ordering::Relaxed)
    }
    pub fn sign_consensus(&self, message: &[u8]) -> Result<ConsensusSignature, Error> {
        self.sign_consensus_with(message, system_clock, native_sign)
    }
    pub(crate) fn sign_consensus_with(
        &self,
        message: &[u8],
        clock: impl Fn() -> Option<u64>,
        backend: impl FnOnce(&[u8], &[u8], &SecretKey) -> Result<Vec<u8>, Error>,
    ) -> Result<ConsensusSignature, Error> {
        let signature = self.sign_within_deadline(message, SIMPLEX_CONTEXT, clock, backend)?;
        self.signatures_produced.fetch_add(1, Ordering::Relaxed);
        Ok(signature)
    }
    pub fn sign_config_vote(&self, message: &[u8]) -> Result<ConsensusSignature, Error> {
        self.sign_within_deadline(message, CONFIG_VOTE_CONTEXT, system_clock, native_sign)
    }
    pub fn sign_election(&self, message: &[u8]) -> Result<ConsensusSignature, Error> {
        self.sign_within_deadline(message, ELECTION_CONTEXT, system_clock, native_sign)
    }
    // No public arbitrary-context API or replaceable clock/backend. Test-only
    // callers in this crate exercise deadline crossing through this same path.
    pub(crate) fn sign_within_deadline(
        &self,
        message: &[u8],
        context: &[u8],
        clock: impl Fn() -> Option<u64>,
        backend: impl FnOnce(&[u8], &[u8], &SecretKey) -> Result<Vec<u8>, Error>,
    ) -> Result<ConsensusSignature, Error> {
        let refuse = || {
            if self.expired_with_clock(&clock) {
                self.refused_after_expiry.fetch_add(1, Ordering::Relaxed);
                Err(Error::Expired)
            } else {
                Ok(())
            }
        };
        refuse()?;
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(Error::MessageTooLong);
        }
        let signature = backend(message, context, &self.secret)?;
        refuse()?;
        Ok(ConsensusSignature { algorithm_id: self.key.algorithm_id, bytes: signature })
    }
}
fn system_clock() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|time| time.as_secs())
}

pub(crate) fn native_sign(
    message: &[u8],
    context: &[u8],
    secret: &SecretKey,
) -> Result<Vec<u8>, Error> {
    native_sign_with(message, context, secret, os_random, |out, msg, prefix, random, key| {
        key.sign(out, msg, prefix, random)
    })
}

pub(crate) fn os_random(bytes: &mut [u8]) -> Result<(), Error> {
    getrandom::getrandom(bytes).map_err(|_| Error::Randomness)
}

pub(crate) fn native_sign_with(
    message: &[u8],
    context: &[u8],
    secret: &SecretKey,
    random_source: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    backend: impl FnOnce(&mut [u8], &[u8], &[u8], &[u8; 32], &SecretKey) -> i32,
) -> Result<Vec<u8>, Error> {
    // Production fixes both callbacks above. No runtime provider or public RNG
    // override exists; failure tests execute this exact production sequence.
    assert!(matches!(context, SIMPLEX_CONTEXT | CONFIG_VOTE_CONTEXT | ELECTION_CONTEXT));
    let mut prefix = Vec::with_capacity(2 + context.len());
    prefix.extend_from_slice(&[0, context.len() as u8]);
    prefix.extend_from_slice(context);
    let mut random = Zeroizing::new([0; 32]);
    random_source(random.as_mut())?;
    let mut signature = vec![0; secret.signature_bytes];
    let code = backend(&mut signature, message, &prefix, &random, secret);
    if code != 0 {
        return Err(Error::Backend(code));
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn randomness_failure_never_enters_native_or_counts_signature() {
        let key = ConsensusKeyStore::from_seed(&[111; 32], 0).unwrap();
        key.sign_consensus(b"baseline success").unwrap();
        let entered = std::cell::Cell::new(false);
        let result =
            key.sign_consensus_with(b"must not sign", system_clock, |message, context, secret| {
                native_sign_with(
                    message,
                    context,
                    secret,
                    |random| {
                        random[..8].fill(0x55);
                        Err(Error::Randomness)
                    },
                    |_, _, _, _, _| {
                        entered.set(true);
                        0
                    },
                )
            });
        assert_eq!(result, Err(Error::Randomness));
        assert!(!entered.get());
        assert_eq!(key.consensus_signatures_produced(), 1);
    }
    #[test]
    fn native_failure_never_returns_partial_output_or_counts_signature() {
        let key = ConsensusKeyStore::from_seed(&[112; 32], 0).unwrap();
        key.sign_consensus(b"baseline success").unwrap();
        let entered = std::cell::Cell::new(false);
        let result = key.sign_consensus_with(
            b"backend failure",
            system_clock,
            |message, context, secret| {
                native_sign_with(message, context, secret, os_random, |out, _, _, _, _| {
                    entered.set(true);
                    out.fill(0x55);
                    -4
                })
            },
        );
        assert_eq!(result, Err(Error::Backend(-4)));
        assert!(entered.get());
        assert_eq!(key.consensus_signatures_produced(), 1);
    }

    #[test]
    #[cfg(unix)]
    fn poisoned_registry_aborts() {
        use std::os::unix::process::ExitStatusExt;
        if std::env::var_os("RTOS_PQ_REGISTRY_POISON_CHILD").is_some() {
            // A controlled subprocess must not leave a core file containing
            // other tests' memory or consume disk space when it aborts.
            let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }, 0);
            let _ = std::panic::catch_unwind(|| {
                let _guard = retired_keys().lock().unwrap();
                panic!("controlled registry poisoning");
            });
            consensus_key_retired(&[0; 32]);
            panic!("a poisoned retirement registry was silently reused");
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "store::tests::poisoned_registry_aborts", "--nocapture"])
            .env("RTOS_PQ_REGISTRY_POISON_CHILD", "1")
            .output()
            .unwrap();
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGABRT),
            "child output: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
