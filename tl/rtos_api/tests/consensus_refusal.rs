// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The verifier and the network signature set refuse unaccepted algorithms,
//! wrong parameters and unverifiable input in the shared refusal classes; a
//! mathematically invalid signature is a verdict without a class.
#[path = "common/pq_finality.rs"]
mod fixture;
use rtos_api::pq_finality::*;
use rtos_block::*;

fn governing_key() -> PqConsensusKey {
    let set = fixture::config().validator_set().unwrap();
    set.list()[0].pq_key().unwrap().clone()
}

type Case = (&'static str, PqConsensusKey, Vec<u8>, Vec<u8>, Option<ConsensusRefusal>);

fn class_of(result: Result<()>) -> Option<ConsensusRefusal> {
    consensus_refusal(&result.expect_err("the input must be refused"))
}

#[test]
fn verifier_refusals_share_one_classification() {
    let key = governing_key();
    let width = consensus_signature_bytes(key.algorithm_id).unwrap();
    let message = b"consensus refusal table";
    let mut unknown = key.clone();
    let mut short_key = key.clone();
    short_key.public_key.pop();
    let cases: Vec<Case> = vec![
        (
            "unknown-algorithm-0",
            {
                unknown.algorithm_id = 0;
                unknown.clone()
            },
            message.to_vec(),
            vec![0; width],
            Some(ConsensusRefusal::UnacceptedAlgorithm),
        ),
        (
            "unknown-algorithm-2",
            {
                unknown.algorithm_id = 2;
                unknown.clone()
            },
            message.to_vec(),
            vec![0; width],
            Some(ConsensusRefusal::UnacceptedAlgorithm),
        ),
        (
            "unknown-algorithm-max",
            {
                unknown.algorithm_id = u16::MAX;
                unknown.clone()
            },
            message.to_vec(),
            vec![0; width],
            Some(ConsensusRefusal::UnacceptedAlgorithm),
        ),
        (
            "short-public-key",
            short_key,
            message.to_vec(),
            vec![0; width],
            Some(ConsensusRefusal::WrongParameters),
        ),
        (
            "short-signature",
            key.clone(),
            message.to_vec(),
            vec![0; width - 1],
            Some(ConsensusRefusal::WrongParameters),
        ),
        (
            "long-signature",
            key.clone(),
            message.to_vec(),
            vec![0; width + 1],
            Some(ConsensusRefusal::WrongParameters),
        ),
        (
            "oversized-message",
            key.clone(),
            vec![0; 8193],
            vec![0; width],
            Some(ConsensusRefusal::Unverifiable),
        ),
        // A well-formed but wrong signature is a verdict, not a refusal class.
        ("invalid-signature", key.clone(), message.to_vec(), vec![0; width], None),
    ];
    for (name, key, message, signature, expected) in cases {
        let result = verify_simplex_signature(&key, &message, &signature);
        assert_eq!(class_of(result), expected, "{name}");
    }
}

#[test]
fn network_signature_set_refusals_share_one_classification() {
    let good = PqNetworkSignatureSet::from_final_fields(&fixture::signed(
        &[1],
        "finalize",
        "TOS-CONSENSUS-SIMPLEX-v1",
    ))
    .unwrap();
    let node = good.to_node();
    PqNetworkSignatureSet::from_node(node.clone()).unwrap();
    for (algorithm, trim, expected) in [
        (2, false, ConsensusRefusal::UnacceptedAlgorithm),
        (7, false, ConsensusRefusal::UnacceptedAlgorithm),
        (1, true, ConsensusRefusal::WrongParameters),
        // An accepted algorithm whose width the carried signature does not have.
        (5, false, ConsensusRefusal::WrongParameters),
    ] {
        let mut bad = node.clone();
        bad.signatures[0].algorithm_id = algorithm;
        if trim {
            bad.signatures[0].signature.pop();
        }
        let error = PqNetworkSignatureSet::from_node(bad).unwrap_err();
        assert_eq!(consensus_refusal(&error), Some(expected), "algorithm {algorithm}: {error}");
    }
}
