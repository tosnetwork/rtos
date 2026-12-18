// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A shadow run of the real engine startup holds no consensus key and cannot
//! sign. A configured consensus key section stops the startup before its key
//! file is opened: the kernel's own record of opens on that file (inotify)
//! shows none, so the secret never entered the process. The same
//! configuration without the shadow option is the positive control: startup
//! opens the key, the engine holds it in custody, and the production signer
//! selected from that custody signs.
use super::*;
use crate::{engine_traits::EngineOperations, network::node_network::NodeNetwork};
use std::{
    ffi::CString,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
};

/// Counts the opens of one file the kernel reports, from any thread of this
/// process or any other.
struct OpenWatch {
    fd: i32,
}

impl OpenWatch {
    fn new(path: &Path) -> Self {
        // SAFETY: plain syscalls on owned arguments; the path is NUL-terminated.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify_init1: {}", std::io::Error::last_os_error());
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: as above.
        let watch = unsafe { libc::inotify_add_watch(fd, name.as_ptr(), libc::IN_OPEN) };
        assert!(watch >= 0, "inotify_add_watch: {}", std::io::Error::last_os_error());
        Self { fd }
    }

    /// The opens reported since the last call.
    fn opens(&self) -> usize {
        let header = std::mem::size_of::<libc::inotify_event>();
        let mut opens = 0;
        let mut buffer = vec![0u8; 4096];
        loop {
            // SAFETY: the buffer is valid for its whole length.
            let read = unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read <= 0 {
                break;
            }
            let read = read as usize;
            let mut at = 0;
            while at + header <= read {
                // SAFETY: the kernel wrote a whole event header at `at`.
                let event: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buffer[at..].as_ptr().cast()) };
                if event.mask & libc::IN_OPEN != 0 {
                    opens += 1;
                }
                at += header + event.len as usize;
            }
        }
        opens
    }
}

impl Drop for OpenWatch {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by this watch.
        unsafe { libc::close(self.fd) };
    }
}

struct ShadowFixture {
    dir: tempfile::TempDir,
    key_file: PathBuf,
    key: rtos_block::PqConsensusKey,
    validator: UInt256,
}

/// A node configuration in a private directory with a freshly generated
/// consensus key, and the key section when `with_key` is set.
fn shadow_fixture(with_key: bool) -> ShadowFixture {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = dir.path().join("consensus.key");
    let key =
        rtos_pq_consensus::generate_consensus_key_file(&key_file, rtos_block::MLDSA44_ALGORITHM_ID)
            .unwrap();
    let validator = UInt256::from(*key.key_id.as_array());
    let (adnl, _) = adnl::node::AdnlNodeConfig::with_ip_address_and_private_key_tags(
        "127.0.0.1:0",
        vec![NodeNetwork::TAG_DHT_KEY, NodeNetwork::TAG_OVERLAY_KEY],
    )
    .unwrap();
    let quic = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let quic_address = format!("127.0.0.1:{}", quic.local_addr().unwrap().port());
    let anchor = serde_json::json!({"workchain": -1, "shard": i64::MIN, "seqno": 0,
        "root_hash": rtos_block::base64_encode([1u8; 32]), "file_hash": rtos_block::base64_encode([2u8; 32])});
    std::fs::write(
        dir.path().join("global.json"),
        serde_json::to_vec(&serde_json::json!({"@type": "config.global",
            "dht": {"@type": "dht.config.global", "k": 6, "a": 3,
                "static_nodes": {"@type": "dht.nodes", "nodes": []}},
            "validator": {"@type": "validator.config.global", "zero_state": anchor,
                "hardforks": []}}))
        .unwrap(),
    )
    .unwrap();
    let mut config = serde_json::json!({
        "ton_global_config_name": "global.json", "boot_from_zerostate": true,
        "internal_db_path": dir.path().join("db"), "restore_db": false,
        "sync_by_archives": false, "adnl_node": adnl, "ip_address_quic": quic_address,
        "validator_keys": [], "validator_key_ring": {}, "json_rpc_server": null,
        "control_server": null, "lite_server": null,
        "test_bundles_config": {"collator": {"path": ""}, "validator": {"path": ""}},
    });
    if with_key {
        config[crate::pq_consensus_config::CONFIG_FIELD] =
            crate::pq_consensus_config::PqConsensusConfig {
                validator_id: validator.clone(),
                keys: vec![rtos_pq_consensus::ConfiguredKey {
                    key_file: key_file.clone(),
                    valid_from: 0,
                    expire_at: 0,
                }],
            }
            .to_json();
    }
    std::fs::write(dir.path().join("config.json"), serde_json::to_vec(&config).unwrap()).unwrap();
    ShadowFixture { dir, key_file, key, validator }
}

async fn start_engine(dir: &Path, shadow: bool) -> Result<Arc<Engine>> {
    let mut config =
        TonNodeConfig::from_file(dir.to_str().unwrap(), "config.json", None, "config.json", None)
            .await?;
    config.set_shadow(shadow);
    Engine::new(
        config,
        EngineFlags { initial_sync_disabled: true, force_check_db: false, truncate_db: None },
        Arc::new(Stopper::new()),
    )
    .await
}

/// Select the production signer for the fixture's descriptor from the
/// engine's custody, as validator group admission does, and sign once.
/// Returns the signatures that key store has produced.
fn sign_through_production_signer(engine: &Engine, fixture: &ShadowFixture) -> Result<u64> {
    let custody = engine
        .pq_consensus_custody()
        .ok_or_else(|| error!("the engine holds no consensus custody"))?;
    let descriptor = rtos_block::ValidatorDescr::with_pq_params(
        fixture.validator.clone(),
        fixture.key.clone(),
        1,
        UInt256::from([7u8; 32]),
    );
    let now = crate::pq_consensus_config::pq_custody_now();
    let signer = custody.read(|custody| {
        simplex::SessionSigner::from_custody_match(custody, &fixture.validator, &descriptor, now)
    })?;
    let before = signer.store().consensus_signatures_produced();
    let signature = signer.store().sign_consensus(b"shadow startup positive control")?;
    if signature.bytes.is_empty() {
        fail!("the production signer returned an empty signature");
    }
    Ok(signer.store().consensus_signatures_produced().saturating_sub(before))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_startup_refuses_a_configured_consensus_key_before_opening_it() {
    let fixture = shadow_fixture(true);
    let watch = OpenWatch::new(&fixture.key_file);
    let refused = match start_engine(fixture.dir.path(), true).await {
        Ok(engine) => {
            let held = engine.pq_consensus_custody().is_some();
            engine.wait_stop().await.unwrap();
            panic!("a shadow startup with a consensus key section started (custody held: {held})");
        }
        Err(error) => error.to_string(),
    };
    assert!(refused.contains(crate::pq_consensus_config::SHADOW_REFUSAL), "{refused}");
    assert_eq!(watch.opens(), 0, "the shadow startup opened the consensus key file");
    // Startup stopped before the database or the network existed.
    assert!(!fixture.dir.path().join("db").exists(), "the shadow startup opened its database");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validator_startup_of_the_same_configuration_loads_the_key_and_signs() {
    let fixture = shadow_fixture(true);
    let watch = OpenWatch::new(&fixture.key_file);
    let engine = start_engine(fixture.dir.path(), false).await.unwrap();
    let outcome = (|| -> Result<(usize, Vec<[u8; 32]>, u64)> {
        let opens = watch.opens();
        let custody = engine
            .pq_consensus_custody()
            .ok_or_else(|| error!("the validator startup holds no custody"))?;
        let held = custody.usable_key_ids(crate::pq_consensus_config::pq_custody_now());
        let signed = sign_through_production_signer(&engine, &fixture)?;
        Ok((opens, held, signed))
    })();
    let has_keys = engine.has_local_validator_keys();
    engine.wait_stop().await.unwrap();
    let (opens, held, signed) = outcome.unwrap();
    assert!(opens >= 1, "the validator startup never opened its consensus key file");
    assert_eq!(held, vec![*fixture.key.key_id.as_array()]);
    assert!(has_keys);
    assert_eq!(signed, 1, "the production signer did not sign");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_startup_without_a_key_section_runs_with_no_custody_and_no_signer() {
    let fixture = shadow_fixture(false);
    let watch = OpenWatch::new(&fixture.key_file);
    let engine = start_engine(fixture.dir.path(), true).await.unwrap();
    let custody = engine.pq_consensus_custody().is_some();
    let has_keys = engine.has_local_validator_keys();
    let signed = sign_through_production_signer(&engine, &fixture);
    engine.wait_stop().await.unwrap();
    assert!(!custody, "a shadow engine holds consensus custody");
    assert!(!has_keys, "a shadow engine reports a local validator key");
    let refused = signed.err().map(|error| error.to_string()).unwrap_or_default();
    assert!(refused.contains("holds no consensus custody"), "{refused}");
    assert_eq!(watch.opens(), 0, "the shadow engine opened a consensus key file");
}

#[test]
fn shadow_refusal_reads_the_configuration_file_as_written() {
    let fixture = shadow_fixture(true);
    let watch = OpenWatch::new(&fixture.key_file);
    // The loaded configuration may state no section while the file does.
    let refused =
        crate::pq_consensus_config::refuse_pq_consensus_in_shadow(fixture.dir.path(), false)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
    assert!(refused.contains(crate::pq_consensus_config::SHADOW_REFUSAL), "{refused}");
    let plain = shadow_fixture(false);
    assert!(
        crate::pq_consensus_config::refuse_pq_consensus_in_shadow(plain.dir.path(), false).is_ok()
    );
    let mut null = serde_json::from_slice::<serde_json::Value>(
        &std::fs::read(plain.dir.path().join("config.json")).unwrap(),
    )
    .unwrap();
    null[crate::pq_consensus_config::CONFIG_FIELD] = serde_json::Value::Null;
    std::fs::write(plain.dir.path().join("config.json"), serde_json::to_vec(&null).unwrap())
        .unwrap();
    assert!(
        crate::pq_consensus_config::refuse_pq_consensus_in_shadow(plain.dir.path(), false).is_ok(),
        "a null section states no key"
    );
    assert!(
        crate::pq_consensus_config::refuse_pq_consensus_in_shadow(plain.dir.path(), true).is_err()
    );
    assert_eq!(watch.opens(), 0);
}
