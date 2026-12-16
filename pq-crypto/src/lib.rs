// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Bounded verification using pinned portable cryptographic backends.
//!
//! This crate verifies a signature under a supplied public key. It does not
//! establish that the key is authorized by a network, session, or validator set.
#![deny(unsafe_op_in_unsafe_fn)]

use std::{error::Error, fmt, os::raw::c_int};

pub mod elector;
pub mod falcon512;
pub mod lms_fee;
pub mod mldsa65;
pub mod mldsa87;
pub mod slhdsa128s;

pub const PUBLIC_KEY_BYTES: usize = 1312;
pub const SIGNATURE_BYTES: usize = 2420;
pub const MAX_MESSAGE_BYTES: usize = 8192;
pub const MAX_CONTEXT_BYTES: usize = 255;
pub const SIMPLEX_CONTEXT: &[u8] = b"TOS-CONSENSUS-SIMPLEX-v1";

/// Frozen authority domains. Selecting a domain does not authorize a key.
#[derive(Clone, Copy, Debug)]
pub enum ConsensusSurface {
    Simplex,
    ValidatorElection,
    ValidatorConfigVote,
    ConfigAdmin,
}
impl ConsensusSurface {
    pub fn context(self) -> &'static [u8] {
        match self {
            Self::Simplex => SIMPLEX_CONTEXT,
            Self::ValidatorElection => b"TOS-VALIDATOR-ELECTION-v1",
            Self::ValidatorConfigVote => b"TOS-VALIDATOR-CONFIG-VOTE-v1",
            Self::ConfigAdmin => b"TOS-CONFIG-ADMIN-v1",
        }
    }
}

pub fn verify_consensus(
    surface: ConsensusSurface,
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, VerifyError> {
    verify(message, surface.context(), signature, public_key)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    PublicKeyLength(usize),
    SignatureLength(usize),
    MessageLength(usize),
    ContextLength(usize),
    Backend(c_int),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKeyLength(n) => {
                write!(f, "incorrect ML-DSA public key length {n}")
            }
            Self::SignatureLength(n) => {
                write!(f, "incorrect ML-DSA signature length {n}")
            }
            Self::MessageLength(n) => {
                write!(f, "ML-DSA message length {n} exceeds {MAX_MESSAGE_BYTES}")
            }
            Self::ContextLength(n) => {
                write!(f, "ML-DSA context length {n} exceeds {MAX_CONTEXT_BYTES}")
            }
            Self::Backend(code) => write!(f, "ML-DSA verification backend failed ({code})"),
        }
    }
}

impl Error for VerifyError {}

extern "C" {
    fn rtos_mldsa44_native_verify(
        signature: *const [u8; SIGNATURE_BYTES],
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: usize,
        public_key: *const [u8; PUBLIC_KEY_BYTES],
    ) -> c_int;
}

/// Verify pure ML-DSA-44, including the FIPS 204 context string.
///
/// `Ok(false)` means a mathematical signature rejection. Malformed input or
/// a backend fault returns `Err`; neither result authorizes the message.
pub fn verify(
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, VerifyError> {
    verify_native::<SIGNATURE_BYTES, PUBLIC_KEY_BYTES>(
        message,
        context,
        signature,
        public_key,
        rtos_mldsa44_native_verify,
    )
}

/// Verify a Simplex consensus preimage with the frozen consensus context.
/// The caller must independently authenticate membership and build the exact
/// protocol preimage, including its session and vote role.
pub fn verify_simplex(
    preimage: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, VerifyError> {
    verify(preimage, SIMPLEX_CONTEXT, signature, public_key)
}

// A private callback allows boundary tests to prove malformed inputs never
// enter native code. Production always invokes the fixed native verifier.
fn verify_with<const SIGNATURE: usize, const PUBLIC_KEY: usize>(
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    public_key: &[u8],
    backend: impl FnOnce(&[u8], &[u8], &[u8; SIGNATURE], &[u8; PUBLIC_KEY]) -> c_int,
) -> Result<bool, VerifyError> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(VerifyError::MessageLength(message.len()));
    }
    if context.len() > MAX_CONTEXT_BYTES {
        return Err(VerifyError::ContextLength(context.len()));
    }
    let signature =
        signature.try_into().map_err(|_| VerifyError::SignatureLength(signature.len()))?;
    let public_key =
        public_key.try_into().map_err(|_| VerifyError::PublicKeyLength(public_key.len()))?;
    match backend(message, context, signature, public_key) {
        0 => Ok(true),
        -6 => Ok(false),
        code => Err(VerifyError::Backend(code)),
    }
}

type NativeVerify<const SIGNATURE: usize, const PUBLIC_KEY: usize> = unsafe extern "C" fn(
    signature: *const [u8; SIGNATURE],
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    public_key: *const [u8; PUBLIC_KEY],
) -> c_int;

// Each wrapper selects a fixed native symbol and the matching ABI-checked sizes.
fn verify_native<const SIGNATURE: usize, const PUBLIC_KEY: usize>(
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    public_key: &[u8],
    backend: NativeVerify<SIGNATURE, PUBLIC_KEY>,
) -> Result<bool, VerifyError> {
    verify_with::<SIGNATURE, PUBLIC_KEY>(message, context, signature, public_key, |m, c, s, k| {
        // Give C a readable byte even when the corresponding slice is empty.
        let empty = 0u8;
        let message_ptr = if m.is_empty() { &empty } else { m.as_ptr() };
        let context_ptr = if c.is_empty() { &empty } else { c.as_ptr() };
        // SAFETY: checked array sizes match the selected C ABI. All buffers
        // remain readable and immutable for the synchronous verification call.
        unsafe { backend(s, message_ptr, m.len(), context_ptr, c.len(), k) }
    })
}

#[cfg(test)]
mod tests;
