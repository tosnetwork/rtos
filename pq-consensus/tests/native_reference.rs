// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use rtos_pq_consensus::{
    ConsensusKeyStore, CONFIG_VOTE_CONTEXT, ELECTION_CONTEXT, SIMPLEX_CONTEXT,
};
use std::{fs, path::PathBuf, process::Command};

#[test]
#[ignore = "requires the separately built fixed-reference executable; see memo evidence"]
fn actual_fixed_reference_signer_and_verifier_roundtrip() {
    let reference = PathBuf::from(
        std::env::var_os("RTOS_PQ_NATIVE_REFERENCE")
            .expect("fixed-reference executable must be supplied"),
    );
    let directory = tempfile::tempdir_in(reference.parent().unwrap()).unwrap();
    let run = |mode| {
        let output = Command::new(&reference).arg(mode).arg(directory.path()).output().unwrap();
        assert!(
            output.status.success(),
            "reference {mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run("emit");
    let key = ConsensusKeyStore::from_seed(&[0x42; 32], 0).unwrap();
    assert_eq!(
        key.consensus_key().public_key,
        fs::read(directory.path().join("public.bin")).unwrap()
    );
    assert_eq!(
        key.consensus_key().key_id.as_array().as_slice(),
        fs::read(directory.path().join("key-id.bin")).unwrap()
    );
    let message = b"native consensus parity fixture";
    let contexts = [SIMPLEX_CONTEXT, CONFIG_VOTE_CONTEXT, ELECTION_CONTEXT];
    let signatures = [
        key.sign_consensus(message).unwrap(),
        key.sign_config_vote(message).unwrap(),
        key.sign_election(message).unwrap(),
    ];
    for (i, context) in contexts.iter().enumerate() {
        let signature = fs::read(directory.path().join(format!("native-{i}.sig"))).unwrap();
        assert_eq!(
            rtos_pq_crypto::verify(message, context, &signature, &key.consensus_key().public_key),
            Ok(true)
        );
        for other in contexts
            .iter()
            .copied()
            .chain([b"tos.pq.wallet.v1".as_slice(), b"TOS-CONFIG-ADMIN-v1".as_slice()])
        {
            assert_eq!(
                rtos_pq_crypto::verify(message, other, &signature, &key.consensus_key().public_key),
                Ok(other == *context)
            );
        }
        fs::write(directory.path().join(format!("rust-{i}.sig")), &signatures[i].bytes).unwrap();
    }
    run("verify");
}

#[cfg(unix)]
#[test]
#[ignore = "requires the separately built v17 C++ reference helper"]
fn actual_v17_key_files_and_signatures_roundtrip() {
    use rtos_block::{MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID};
    use rtos_pq_consensus::{import_consensus_key_file, load_consensus_key};
    use std::os::unix::fs::PermissionsExt;

    let reference = PathBuf::from(
        std::env::var_os("RTOS_PQ_V17_NATIVE_REFERENCE")
            .expect("v17 C++ reference helper must be supplied"),
    );
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let run = |mode| {
        let output = Command::new(&reference).arg(mode).arg(directory.path()).output().unwrap();
        assert!(
            output.status.success(),
            "reference {mode}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run("emit");
    let message = b"native consensus parity fixture";
    let contexts = [SIMPLEX_CONTEXT, CONFIG_VOTE_CONTEXT, ELECTION_CONTEXT];
    for (suite, verify) in [
        (MLDSA44_ALGORITHM_ID, rtos_pq_crypto::verify as fn(&[u8], &[u8], &[u8], &[u8]) -> _),
        (MLDSA65_ALGORITHM_ID, rtos_pq_crypto::mldsa65::verify),
        (MLDSA87_ALGORITHM_ID, rtos_pq_crypto::mldsa87::verify),
    ] {
        let path = |suffix: &str| directory.path().join(format!("{suite}.{suffix}"));
        let key = load_consensus_key(path("native.key"), 0).unwrap();
        let native_public = fs::read(path("public")).unwrap();
        let native_id = fs::read(path("id")).unwrap();
        assert_eq!(key.consensus_key().algorithm_id, suite);
        assert_eq!(key.consensus_key().public_key, native_public);
        assert_eq!(key.consensus_key().key_id.as_slice(), native_id.as_slice());
        let mut encoded = Vec::new();
        if suite != MLDSA44_ALGORITHM_ID {
            encoded.extend_from_slice(b"TOSPQ\x02");
            encoded.extend_from_slice(&suite.to_le_bytes());
        }
        encoded.extend_from_slice(&[0x42; 32]);
        let rust_key = import_consensus_key_file(path("rust.key"), &encoded).unwrap();
        assert_eq!(&rust_key, key.consensus_key());
        assert_eq!(fs::read(path("native.key")).unwrap(), encoded);
        let signatures = [
            key.sign_consensus(message).unwrap(),
            key.sign_config_vote(message).unwrap(),
            key.sign_election(message).unwrap(),
        ];
        for (index, (signature, context)) in signatures.into_iter().zip(contexts).enumerate() {
            let native_signature = fs::read(path(&format!("native.{index}"))).unwrap();
            assert_eq!(verify(message, context, &native_signature, &native_public), Ok(true));
            assert_eq!(signature.algorithm_id, suite);
            fs::write(path(&format!("rust.{index}")), signature.bytes).unwrap();
        }
    }
    run("verify");
}
