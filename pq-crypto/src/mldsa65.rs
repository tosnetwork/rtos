// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
use super::{verify_native, VerifyError};
use std::os::raw::c_int;

pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;

extern "C" {
    fn rtos_mldsa65_native_verify(
        signature: *const [u8; SIGNATURE_BYTES],
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: usize,
        public_key: *const [u8; PUBLIC_KEY_BYTES],
    ) -> c_int;
}

/// Verify pure ML-DSA-65 with the supplied FIPS 204 context.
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
        rtos_mldsa65_native_verify,
    )
}
