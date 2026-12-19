// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Pure SLH-DSA-SHA2-128s (FIPS 205), with an explicit context string.
use std::{error::Error, fmt, os::raw::c_int};

pub const PUBLIC_KEY_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 7856;
pub const MAX_MESSAGE_BYTES: usize = 8192;
pub const MAX_CONTEXT_BYTES: usize = 255;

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
        write!(f, "SLH-DSA-SHA2-128s verification error: {self:?}")
    }
}
impl Error for VerifyError {}

extern "C" {
    fn rtos_slhdsa128s_native_verify(
        message: *const u8,
        message_len: usize,
        context: *const u8,
        context_len: usize,
        signature: *const u8,
        signature_len: usize,
        key: *const u8,
        key_len: usize,
    ) -> c_int;
}

/// Verify the pure FIPS 205 profile, including its context/domain prefix.
/// Malformed lengths return `Err` before native code; mathematical rejection
/// returns `Ok(false)`. HashSLH-DSA and the internal no-context mode are not exposed.
pub fn verify(
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, VerifyError> {
    verify_with(message, context, signature, public_key, native_verify)
}

fn verify_with(
    message: &[u8],
    context: &[u8],
    signature: &[u8],
    public_key: &[u8],
    backend: impl FnOnce(&[u8], &[u8], &[u8; SIGNATURE_BYTES], &[u8; PUBLIC_KEY_BYTES]) -> c_int,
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
        1 => Ok(true),
        0 => Ok(false),
        code => Err(VerifyError::Backend(code)),
    }
}

fn native_verify(
    message: &[u8],
    context: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
    public_key: &[u8; PUBLIC_KEY_BYTES],
) -> c_int {
    // A real byte also backs empty slices, for zero-length C pointer arithmetic.
    let empty = 0u8;
    let message_ptr = if message.is_empty() { &empty } else { message.as_ptr() };
    let context_ptr = if context.is_empty() { &empty } else { context.as_ptr() };
    // SAFETY: all inputs are readable and immutable for this synchronous call.
    // Key/signature lengths and resource bounds are checked before entry. The
    // fixed parameter backend retains no pointers and performs no callbacks.
    unsafe {
        rtos_slhdsa128s_native_verify(
            message_ptr,
            message.len(),
            context_ptr,
            context.len(),
            signature.as_ptr(),
            signature.len(),
            public_key.as_ptr(),
            public_key.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" {
        fn rtos_slhdsa_sha256_backend() -> *const std::os::raw::c_char;
        fn rtos_slhdsa_sha256_force_portable(on: c_int);
        fn rtos_slhdsa_sha256_compress_for_test(sp: *mut u32);
        #[cfg(target_arch = "x86_64")]
        fn rtos_slhdsa_sha256_accepts_cpu(leaf1_ecx: u32, leaf7_ebx: u32) -> c_int;
    }

    /// The portable pin is process-wide; tests that read or switch it hold this.
    static BACKEND_SWITCH: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn backend_name() -> String {
        // SAFETY: the backend returns a pointer to a static NUL-terminated string.
        unsafe { std::ffi::CStr::from_ptr(rtos_slhdsa_sha256_backend()) }
            .to_string_lossy()
            .into_owned()
    }

    /// One compression of the SLH layout: big-endian chaining words, then the block.
    fn compress(state: &[u8; 32], block: &[u8; 64]) -> [u8; 32] {
        let mut sp = [0u32; 24];
        // SAFETY: `sp` is 96 writable bytes; the copies fill exactly its two parts.
        unsafe {
            std::ptr::copy_nonoverlapping(state.as_ptr(), sp.as_mut_ptr() as *mut u8, 32);
            std::ptr::copy_nonoverlapping(block.as_ptr(), (sp.as_mut_ptr() as *mut u8).add(32), 64);
            rtos_slhdsa_sha256_compress_for_test(sp.as_mut_ptr());
        }
        let mut out = [0u8; 32];
        // SAFETY: the chaining value occupies the first 32 bytes of `sp`.
        unsafe { std::ptr::copy_nonoverlapping(sp.as_ptr() as *const u8, out.as_mut_ptr(), 32) };
        out
    }

    const SHA256_H0: [u8; 32] = [
        0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85, 0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5,
        0x3A, 0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05, 0x68, 0x8C, 0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0,
        0xCD, 0x19,
    ];

    #[test]
    fn hardware_backend_is_selected_where_the_cpu_has_it() {
        let _switch = BACKEND_SWITCH.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(target_arch = "x86_64")]
        let expected = if std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("sse4.2")
        {
            "sha-ni"
        } else {
            "portable"
        };
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        let expected = if std::arch::is_aarch64_feature_detected!("sha2")
            && std::arch::is_aarch64_feature_detected!("aes")
        {
            "armv8-sha2"
        } else {
            "portable"
        };
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_os = "linux")
        )))]
        let expected = "portable";
        assert_eq!(backend_name(), expected);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn cpu_probe_requires_every_extension_of_the_transform() {
        const SSSE3: u32 = 1 << 9;
        const SSE41: u32 = 1 << 19;
        const SSE42: u32 = 1 << 20;
        const SHA: u32 = 1 << 29;
        let all = SSSE3 | SSE41 | SSE42;
        // SAFETY: a pure function of its two arguments.
        let accepts = |ecx, ebx| unsafe { rtos_slhdsa_sha256_accepts_cpu(ecx, ebx) } != 0;
        assert!(accepts(all, SHA));
        assert!(!accepts(all, 0));
        for missing in [SSSE3, SSE41, SSE42] {
            assert!(!accepts(all & !missing, SHA));
        }
    }

    #[test]
    fn compression_matches_the_standard_and_the_portable_path() {
        // FIPS 180-4 example: SHA-256("abc") is one padded block.
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(compress(&SHA256_H0, &block), expected);
        // Pseudo-random chaining values and blocks, hardware (when present) against portable.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let cases: Vec<([u8; 32], [u8; 64])> = (0..2000)
            .map(|_| {
                let mut s = [0u8; 32];
                let mut b = [0u8; 64];
                s.iter_mut().chain(b.iter_mut()).for_each(|v| *v = next() as u8);
                (s, b)
            })
            .collect();
        let _switch = BACKEND_SWITCH.lock().unwrap_or_else(|e| e.into_inner());
        let selected: Vec<_> = cases.iter().map(|(s, b)| compress(s, b)).collect();
        // SAFETY: switches a process-wide backend choice; both paths give the same hashes.
        unsafe { rtos_slhdsa_sha256_force_portable(1) };
        let portable: Vec<_> = cases.iter().map(|(s, b)| compress(s, b)).collect();
        let portable_name = backend_name();
        // SAFETY: as above; returns to CPU detection.
        unsafe { rtos_slhdsa_sha256_force_portable(0) };
        assert_eq!(portable_name, "portable");
        assert_eq!(selected, portable);
    }

    #[test]
    fn bounds_precede_native_and_backend_codes_are_exact() {
        let sig = [0; SIGNATURE_BYTES];
        let pk = [0; PUBLIC_KEY_BYTES];
        let never =
            |_: &[u8], _: &[u8], _: &[u8; SIGNATURE_BYTES], _: &[u8; PUBLIC_KEY_BYTES]| -> c_int {
                panic!("malformed input entered native code")
            };
        assert_eq!(
            verify_with(&[0; 8193], &[], &sig, &pk, never),
            Err(VerifyError::MessageLength(8193))
        );
        assert_eq!(
            verify_with(&[], &[0; 256], &sig, &pk, never),
            Err(VerifyError::ContextLength(256))
        );
        for n in [0, 1, 7855, 7857, 8192] {
            assert_eq!(
                verify_with(&[], &[], &vec![0; n], &pk, never),
                Err(VerifyError::SignatureLength(n))
            );
        }
        for n in [0, 1, 31, 33, 64] {
            assert_eq!(
                verify_with(&[], &[], &sig, &vec![0; n], never),
                Err(VerifyError::PublicKeyLength(n))
            );
        }
        for n in [0, 1, 8191, 8192] {
            for c in [0, 1, 254, 255] {
                for (code, expected) in [
                    (1, Ok(true)),
                    (0, Ok(false)),
                    (-1, Err(VerifyError::Backend(-1))),
                    (2, Err(VerifyError::Backend(2))),
                ] {
                    assert_eq!(
                        verify_with(&vec![0; n], &vec![0; c], &sig, &pk, |_, _, _, _| code),
                        expected
                    );
                }
            }
        }
    }
}
