/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    crypto::{key_material::KeyMaterial, symmetric_key_in_memory::SymmetricKeyInMemory},
    errors::error::VaultError,
    memory::protected_memory::{ProtectedMemory, ProtectedMemoryInner},
    types::{algorithm::Algorithm, metadata::Metadata, secret::SymmetricKey},
};

/// An in-memory symmetric key has no cipher of its own. Encrypt and decrypt
/// refuse with the typed "operation not supported" error instead of panicking.
#[tokio::test]
async fn in_memory_symmetric_key_refuses_encrypt_and_decrypt_with_a_typed_error(
) -> anyhow::Result<()> {
    let key: ProtectedMemory =
        ProtectedMemoryInner::from_slice(b"this_is_a_32_byte_symmetric_key!")?.into();
    let metadata = Metadata::new(None, Algorithm::Aes256Gcm, false);
    let symmetric = SymmetricKeyInMemory::new(&metadata, KeyMaterial::new(Some(key), None)?);
    for result in [symmetric.encrypt(b"plaintext").await, symmetric.decrypt(b"ciphertext").await] {
        let error = result.expect_err("an in-memory symmetric key has no cipher");
        let vault = error.downcast_ref::<VaultError>().expect("typed vault error");
        assert_eq!(vault.code(), VaultError::OPERATION_NOT_SUPPORTED, "{error}");
    }
    Ok(())
}
