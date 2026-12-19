/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    crypto::{
        crypto_trait::Crypto,
        factory::{CryptoFactory, DefaultCryptoFactory},
        key_material::KeyMaterial,
        key_pair_in_memory::KeyPairInMemory,
    },
    errors::error::VaultError,
    make_secret_id,
    memory::protected_memory::{ProtectedMemory, ProtectedMemoryInner},
    storage::{file_json::FileJsonStorage, storage_trait::Storage},
    tests::fixture::*,
    types::{
        algorithm::Algorithm,
        metadata::Metadata,
        secret::{Secret, SecretInMemoryFactory},
        secret_id::SecretId,
        store_mode::StoreMode,
    },
};
use std::{path::PathBuf, sync::Arc};

struct V1Vault {
    file_path: PathBuf,
    _temp_dir: tempfile::TempDir,
}

async fn add_ed25519_key_to_vault(
    secret_id: SecretId,
    crypto: Arc<dyn Crypto>,
    storage: &FileJsonStorage,
    is_corrupt: bool,
) -> anyhow::Result<()> {
    // Create a 64-byte "expanded" private key (simulating the old bug)
    let mut key_material = KeyMaterial::generate_new(Algorithm::Ed25519, None, crypto.as_ref())?;

    if is_corrupt {
        // Build a new 64-byte secret_key = original 32-byte secret_key || public_key.
        let secret_key =
            key_material.secret_key.as_ref().ok_or_else(|| VaultError::empty_secret_key(""))?;
        let mut new_inner = ProtectedMemoryInner::new(0)?;
        {
            let mut handle = new_inner.write_handle()?;
            let read = secret_key.lock()?;
            handle.extend_from_slice(&read)?;
            handle.extend_from_slice(key_material.public_key.as_ref().unwrap())?;
        }
        let new_secret_key: ProtectedMemory = new_inner.into();
        key_material.secret_key = Some(new_secret_key);
    }

    // Build a Secret::KeyPair with the 64-byte secret key
    let metadata = Metadata::new(Some(&secret_id), Algorithm::Ed25519, true);
    let keypair = KeyPairInMemory::new(&metadata, key_material, crypto);
    let secret = Secret::KeyPair { keypair: Box::new(keypair) };

    // Store the secret via real FileJsonStorage
    storage.store(&secret, StoreMode::NewOnly, None).await?;

    Ok(())
}

async fn create_and_fill_v1_vault() -> anyhow::Result<V1Vault> {
    let crypto = DefaultCryptoFactory {}.new_crypto()?;

    let master_key = create_test_master_key().await?;
    let temp_dir = tempfile::TempDir::new()?;
    let file_path = temp_dir.path().join("vault.json");
    let storage = FileJsonStorage::new(master_key, &file_path, false, crypto.clone()).await?;

    add_ed25519_key_to_vault(make_secret_id!("Secret_1"), crypto.clone(), &storage, true).await?;
    add_ed25519_key_to_vault(make_secret_id!("Secret_2"), crypto.clone(), &storage, false).await?;
    storage.flush().await?;

    // Patch the on-disk file: set version to 1 to simulate old format
    let json_str = tokio::fs::read_to_string(&file_path).await?;
    let mut json_value: serde_json::Value = serde_json::from_str(&json_str)?;
    json_value["version"] = serde_json::json!(1);
    let patched = serde_json::to_string_pretty(&json_value)?;
    tokio::fs::write(&file_path, &patched).await?;

    Ok(V1Vault { file_path, _temp_dir: temp_dir })
}

#[tokio::test]
#[serial_test::serial]
async fn test_migrate_from_v1() -> anyhow::Result<()> {
    let crypto = DefaultCryptoFactory {}.new_crypto()?;

    for config in fixture() {
        if config.storage_type != StorageType::FileJson {
            continue;
        }

        let master_key = create_test_master_key().await?;
        let vault_v1_into = create_and_fill_v1_vault().await?;

        // Run migration
        let storage =
            FileJsonStorage::new(master_key, &vault_v1_into.file_path, true, crypto.clone())
                .await?;

        // Decrypt the migrated secret and verify the key is now 32 bytes
        let meta_1 = storage
            .load_metadata(&make_secret_id!("Secret_1"))
            .await?
            .ok_or_else(|| VaultError::empty_metadata(""))?;
        let secret_1 = storage.load(&make_secret_id!("Secret_1")).await?;

        let meta_2 = storage
            .load_metadata(&make_secret_id!("Secret_2"))
            .await?
            .ok_or_else(|| VaultError::empty_metadata(""))?;
        let secret_2 = storage.load(&make_secret_id!("Secret_2")).await?;

        assert_eq!(meta_1.algorithm, Algorithm::Ed25519);
        assert_eq!(meta_2.algorithm, Algorithm::Ed25519);

        let key_pair_1 = secret_1.as_keypair()?;
        let key_pair_2 = secret_2.as_keypair()?;

        let pub_key_1 = key_pair_1.public_key().unwrap();
        let pub_key_2 = key_pair_2.public_key().unwrap();

        let pvt_key_1 = key_pair_1.private_key()?.lock()?.to_vec();
        let pvt_key_2 = key_pair_2.private_key()?.lock()?.to_vec();

        assert_eq!(pub_key_1.len(), 32, "Public key should be 32 bytes after migration");
        assert_eq!(pub_key_2.len(), 32, "Public key should be 32 bytes after migration");
        assert_eq!(pvt_key_1.len(), 32, "Private key should be 32 bytes after migration");
        assert_eq!(pvt_key_2.len(), 32, "Private key should be 32 bytes after migration");

        assert_eq!(crypto.pub_key_from_pvt(Algorithm::Ed25519, &pvt_key_1)?, pub_key_1);
        assert_eq!(crypto.pub_key_from_pvt(Algorithm::Ed25519, &pvt_key_2)?, pub_key_2);
    }

    Ok(())
}

#[tokio::test]
#[serial_test::serial]
async fn test_auto_migrate_false_rejects_v1() -> anyhow::Result<()> {
    let crypto = DefaultCryptoFactory {}.new_crypto()?;

    for config in fixture() {
        if config.storage_type != StorageType::FileJson {
            continue;
        }

        let master_key = create_test_master_key().await?;
        let vault_v1 = create_and_fill_v1_vault().await?;

        let result =
            FileJsonStorage::new(master_key, &vault_v1.file_path, false, crypto.clone()).await;

        assert!(result.is_err());
        let err_msg = result.err().unwrap().to_string();
        assert!(
            err_msg.contains("Wrong vault format version"),
            "Expected format version error, got: {}",
            err_msg
        );
    }

    Ok(())
}

#[tokio::test]
#[serial_test::serial]
async fn test_migrate_creates_backup() -> anyhow::Result<()> {
    let crypto = DefaultCryptoFactory {}.new_crypto()?;

    for config in fixture() {
        if config.storage_type != StorageType::FileJson {
            continue;
        }

        let master_key = create_test_master_key().await?;
        let vault_v1 = create_and_fill_v1_vault().await?;

        let original_content = tokio::fs::read_to_string(&vault_v1.file_path).await?;

        // Run migration
        FileJsonStorage::migrate(&vault_v1.file_path, master_key.key_material(), crypto.clone())
            .await?;

        // Verify a backup file was created
        let dir = vault_v1.file_path.parent().unwrap();
        let mut backup_found = false;
        let mut backup_content = String::new();
        let mut entries = tokio::fs::read_dir(dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains("backup_v1") {
                backup_found = true;
                backup_content = tokio::fs::read_to_string(entry.path()).await?;
                break;
            }
        }

        assert!(backup_found, "Backup file should be created during migration");
        assert_eq!(
            backup_content, original_content,
            "Backup should contain the original v1 content"
        );
    }

    Ok(())
}

/// Public, documented seeds: each is SHA-256 of a fixed label, so no secret of a
/// real deployment can appear in the fixture or in what the migration writes.
fn public_fixture_seed(label: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(format!("rtos secrets-vault public migration fixture {label}")).into()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

/// Every plaintext form a secret could take on disk: raw bytes, lower and upper
/// hex, and standard base64.
fn plaintext_forms(secret: &[u8]) -> Vec<Vec<u8>> {
    vec![
        secret.to_vec(),
        hex::encode(secret).into_bytes(),
        hex::encode_upper(secret).into_bytes(),
        base64::encode(secret).into_bytes(),
    ]
}

#[tokio::test]
#[serial_test::serial]
async fn test_migration_carries_exactly_the_public_fixture_secrets() -> anyhow::Result<()> {
    let crypto = DefaultCryptoFactory {}.new_crypto()?;
    let temp_dir = tempfile::TempDir::new()?;
    let file_path = temp_dir.path().join("vault.json");

    let expanded_seed = public_fixture_seed("expanded");
    let seed = public_fixture_seed("seed");
    let blob = public_fixture_seed("blob");
    let expanded_pub = crypto.pub_key_from_pvt(Algorithm::Ed25519, &expanded_seed)?;
    let seed_pub = crypto.pub_key_from_pvt(Algorithm::Ed25519, &seed)?;

    // A version-1 vault: one key in the old 64-byte (seed || public key) form,
    // one key already in seed form and one raw blob.
    {
        let storage = FileJsonStorage::new(
            create_test_master_key().await?,
            &file_path,
            false,
            crypto.clone(),
        )
        .await?;
        let mut expanded = expanded_seed.to_vec();
        expanded.extend_from_slice(&expanded_pub);
        let key_material = KeyMaterial::new(
            Some(ProtectedMemoryInner::from_slice(&expanded)?.into()),
            Some(expanded_pub.clone()),
        )?;
        let metadata = Metadata::new(Some(&make_secret_id!("Expanded")), Algorithm::Ed25519, true);
        let keypair = KeyPairInMemory::new(&metadata, key_material, crypto.clone());
        storage
            .store(&Secret::KeyPair { keypair: Box::new(keypair) }, StoreMode::NewOnly, None)
            .await?;
        let metadata = Metadata::new(Some(&make_secret_id!("Seed")), Algorithm::Ed25519, true);
        let secret = SecretInMemoryFactory::new_ed25519_pvtkey(&seed, metadata, crypto.clone())?;
        storage.store(&secret, StoreMode::NewOnly, None).await?;
        let metadata = Metadata::new(Some(&make_secret_id!("Blob")), Algorithm::None, true);
        let secret = SecretInMemoryFactory::new_raw(&blob, metadata, crypto.clone())?;
        storage.store(&secret, StoreMode::NewOnly, None).await?;
        storage.flush().await?;
    }
    let mut json_value: serde_json::Value =
        serde_json::from_str(&tokio::fs::read_to_string(&file_path).await?)?;
    json_value["version"] = serde_json::json!(1);
    tokio::fs::write(&file_path, serde_json::to_string_pretty(&json_value)?).await?;

    let master_key = create_test_master_key().await?;
    FileJsonStorage::migrate(&file_path, master_key.key_material(), crypto.clone()).await?;

    // The migration writes the migrated vault and one backup, nothing else.
    let mut written = Vec::new();
    let mut entries = tokio::fs::read_dir(temp_dir.path()).await?;
    while let Some(entry) = entries.next_entry().await? {
        written.push(entry.path());
    }
    written.sort();
    assert_eq!(written.len(), 2, "unexpected files after migration: {written:?}");
    assert!(written.iter().any(|path| path == &file_path));
    assert!(written.iter().any(|path| path.to_string_lossy().contains("vault.json.backup_v1_")));

    // No plaintext form of any secret reaches the disk, before or after.
    let mut expanded = expanded_seed.to_vec();
    expanded.extend_from_slice(&expanded_pub);
    for path in &written {
        let bytes = tokio::fs::read(path).await?;
        for secret in [&expanded_seed[..], &seed[..], &blob[..], &expanded[..]] {
            for form in plaintext_forms(secret) {
                assert!(!contains_bytes(&bytes, &form), "plaintext secret in {}", path.display());
            }
        }
    }

    // Exactly the stored secrets come back, with the same key pairs and bytes.
    let storage = FileJsonStorage::new(master_key, &file_path, false, crypto.clone()).await?;
    let mut ids: Vec<String> = storage
        .list_metadata()
        .await?
        .into_iter()
        .filter_map(|metadata| metadata.secret_id.map(|id| id.as_str().to_string()))
        .collect();
    ids.sort();
    assert_eq!(ids, ["Blob", "Expanded", "Seed"]);
    for (id, expected_seed, expected_pub) in
        [("Expanded", &expanded_seed, &expanded_pub), ("Seed", &seed, &seed_pub)]
    {
        let secret = storage.load(&make_secret_id!(id)).await?;
        let keypair = secret.as_keypair()?;
        assert_eq!(keypair.private_key()?.lock()?.to_vec(), expected_seed.to_vec(), "{id}");
        assert_eq!(keypair.public_key().map(<[u8]>::to_vec), Some(expected_pub.clone()), "{id}");
    }
    let secret = storage.load(&make_secret_id!("Blob")).await?;
    assert_eq!(secret.as_blob()?.data().lock()?.to_vec(), blob.to_vec());
    Ok(())
}
