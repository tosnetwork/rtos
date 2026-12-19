// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, SEED_BYTES};
use rtos_block::{
    consensus_public_key_bytes, consensus_signature_bytes, MLDSA44_ALGORITHM_ID,
    MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID,
};
use zeroize::Zeroizing;

type Keypair = unsafe extern "C" fn(*mut u8, *mut u8, *const u8) -> i32;
type Sign = unsafe extern "C" fn(
    *mut u8,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    *const u8,
    i32,
) -> i32;

macro_rules! declare_suite {
    ($keypair:ident, $sign:ident) => {
        extern "C" {
            fn $keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> i32;
            fn $sign(
                sig: *mut u8,
                message: *const u8,
                message_len: usize,
                prefix: *const u8,
                prefix_len: usize,
                randomness: *const u8,
                secret: *const u8,
                external_mu: i32,
            ) -> i32;
        }
    };
}

declare_suite!(
    rtos_pq_consensus_native_keypair_internal,
    rtos_pq_consensus_native_signature_internal
);
declare_suite!(
    rtos_pq_consensus65_native_keypair_internal,
    rtos_pq_consensus65_native_signature_internal
);
declare_suite!(
    rtos_pq_consensus87_native_keypair_internal,
    rtos_pq_consensus87_native_signature_internal
);

pub(crate) struct SecretKey {
    bytes: Zeroizing<Vec<u8>>,
    sign: Sign,
    pub(crate) signature_bytes: usize,
}

impl SecretKey {
    pub(crate) fn derive(
        algorithm: u16,
        seed: &[u8; SEED_BYTES],
    ) -> Result<(Vec<u8>, Self), Error> {
        let (keypair, sign, secret_bytes): (Keypair, Sign, usize) = match algorithm {
            MLDSA44_ALGORITHM_ID => (
                rtos_pq_consensus_native_keypair_internal,
                rtos_pq_consensus_native_signature_internal,
                2560,
            ),
            MLDSA65_ALGORITHM_ID => (
                rtos_pq_consensus65_native_keypair_internal,
                rtos_pq_consensus65_native_signature_internal,
                4032,
            ),
            MLDSA87_ALGORITHM_ID => (
                rtos_pq_consensus87_native_keypair_internal,
                rtos_pq_consensus87_native_signature_internal,
                4896,
            ),
            _ => return Err(Error::UnsupportedAlgorithm(algorithm)),
        };
        let signature_bytes = consensus_signature_bytes(algorithm).expect("implemented suite");
        let mut public = vec![0; consensus_public_key_bytes(algorithm).expect("implemented suite")];
        let mut bytes = Zeroizing::new(vec![0; secret_bytes]);
        // SAFETY: all buffers match this suite's ABI widths and are disjoint.
        // The seed is borrowed only for the synchronous call.
        let code = unsafe { keypair(public.as_mut_ptr(), bytes.as_mut_ptr(), seed.as_ptr()) };
        if code != 0 {
            return Err(Error::Backend(code));
        }
        Ok((public, Self { bytes, sign, signature_bytes }))
    }

    /// Address and length of the secret's heap buffer, for tests that watch
    /// it being wiped before it is freed.
    #[cfg(test)]
    pub(crate) fn heap_for_test(&self) -> (usize, usize) {
        (self.bytes.as_ptr() as usize, self.bytes.len())
    }

    pub(crate) fn sign(
        &self,
        signature: &mut [u8],
        message: &[u8],
        prefix: &[u8],
        random: &[u8; 32],
    ) -> i32 {
        assert_eq!(signature.len(), self.signature_bytes);
        let empty = 0;
        let message_ptr = if message.is_empty() { &empty } else { message.as_ptr() };
        // SAFETY: the suite determines the signature and secret widths, and the
        // message and prefix lengths match the borrowed slices. No pointers escape.
        unsafe {
            (self.sign)(
                signature.as_mut_ptr(),
                message_ptr,
                message.len(),
                prefix.as_ptr(),
                prefix.len(),
                random.as_ptr(),
                self.bytes.as_ptr(),
                0,
            )
        }
    }
}
