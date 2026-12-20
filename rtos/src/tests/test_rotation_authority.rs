// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Historical authority across real validator-set rotations.
//!
//! Over the synthetic history in `rotation_chain` (four committees with keys
//! of their own, three key blocks), every certificate is checked by the three
//! production verifiers: the pinned `MasterchainProofVerifier` used for sync
//! and apply, the `BootstrapAuthority` walk used by cold boot and recovery,
//! and the raw check against the governing key block proof or zero state.
//! A certificate counts only when it comes from the committee of the epoch
//! the block belongs to; no other committee, earlier or later, and no
//! previous-set (Param32) member gains authority from having been eligible.
use super::{
    rotation_chain::{all, RotationChain, EPOCHS, ORDINARY},
    BlockProofStuff, BootstrapAuthority, MasterchainProofVerifier,
};
use crate::history_read_budget::{HistoryReadBudget, HistoryReadLimits};

/// Authorities walked from the zero state, one per epoch.
fn walked(chain: &RotationChain) -> Vec<BootstrapAuthority> {
    let mut authorities = vec![BootstrapAuthority::from_zerostate(
        &chain.zero_pin,
        chain.zero_state.clone(),
    )
    .unwrap()];
    for (id, proof) in chain.key_ids.iter().zip(&chain.key_proofs) {
        let next = authorities.last().unwrap().advance_key_block(id, proof.clone()).unwrap();
        authorities.push(next);
    }
    authorities
}

/// The raw check against the governing anchor of `epoch`.
fn raw(chain: &RotationChain, epoch: usize, proof: &BlockProofStuff) -> rtos_block::Result<()> {
    if epoch == 0 {
        proof.check_with_master_state(&chain.zero_state)
    } else {
        proof.check_with_prev_key_block_proof(&chain.key_proofs[epoch - 1])
    }
}

/// Every verifier must agree on `expected` for `proof` in `epoch`.
async fn judge(
    chain: &RotationChain,
    engine: &super::rotation_chain::RotationEngine,
    authorities: &[BootstrapAuthority],
    epoch: usize,
    proof: &BlockProofStuff,
    expected: bool,
    case: &str,
) {
    let verifier = MasterchainProofVerifier::default();
    let pinned = verifier.verify(engine, proof).await;
    assert_eq!(pinned.is_ok(), expected, "{case}: pinned verifier {pinned:?}");
    let budget = HistoryReadBudget::new(HistoryReadLimits::default());
    let bounded = verifier.verify_bounded(engine, proof, budget).await;
    assert_eq!(bounded.is_ok(), expected, "{case}: bounded verifier {bounded:?}");
    let walk = authorities[epoch].authenticate_block(proof.id(), proof.clone());
    assert_eq!(walk.is_ok(), expected, "{case}: bootstrap authority {walk:?}");
    let direct = raw(chain, epoch, proof);
    assert_eq!(direct.is_ok(), expected, "{case}: raw anchor check {direct:?}");
}

#[tokio::test]
async fn rotation_accepts_only_the_committee_of_the_governing_epoch() {
    let chain = RotationChain::new().unwrap();
    let engine = chain.engine(chain.zero_pin.clone()).unwrap();
    let authorities = walked(&chain);
    // Ordinary blocks: an old-epoch block signed by a newer committee, a
    // new-epoch block signed by an older one, and every honest pairing.
    for (epoch, seqno) in ORDINARY.iter().enumerate() {
        for (signer, committee) in chain.committees.iter().enumerate() {
            for session in [epoch, signer] {
                let proof =
                    chain.ordinary(*seqno, EPOCHS[epoch], session, &all(committee)).unwrap();
                let case = format!(
                    "block {seqno} of epoch {} signed by {} in the session of epoch {}",
                    EPOCHS[epoch], committee.name, EPOCHS[session]
                );
                judge(&chain, &engine, &authorities, epoch, &proof, signer == epoch, &case).await;
            }
        }
    }
    // Key blocks: each rotation is authorized only by the outgoing committee,
    // never by the committee it installs or by any other.
    let verifier = MasterchainProofVerifier::default();
    for epoch in 1..EPOCHS.len() {
        for (signer, committee) in chain.committees.iter().enumerate() {
            for session in [epoch - 1, signer] {
                let proof = chain.resigned_key(epoch, session, &all(committee)).unwrap();
                let expected = signer == epoch - 1;
                let case = format!(
                    "key block {} signed by {} in the session of epoch {}",
                    EPOCHS[epoch], committee.name, EPOCHS[session]
                );
                judge(&chain, &engine, &authorities, epoch - 1, &proof, expected, &case).await;
                let advanced = authorities[epoch - 1].advance_key_block(proof.id(), proof.clone());
                assert_eq!(advanced.is_ok(), expected, "{case}: advance {advanced:?}");
                let pinned = verifier.verify(&engine, &proof).await;
                assert_eq!(pinned.is_ok(), expected, "{case}: pinned verifier {pinned:?}");
            }
        }
    }
}

#[tokio::test]
async fn rotation_walks_consecutive_key_blocks_and_cold_starts_from_later_checkpoints() {
    let chain = RotationChain::new().unwrap();
    let authorities = walked(&chain);
    for (index, authority) in authorities.iter().enumerate() {
        assert_eq!(authority.id().seq_no, EPOCHS[index]);
        assert_eq!(authority.anchor(), &chain.zero_pin);
        assert_eq!(
            authority.config().unwrap().validator_set().unwrap(),
            chain.committees[index].set,
            "epoch {index} governs with the committee its key block installed"
        );
    }
    // The walk cannot skip a rotation, replay one, or step backwards.
    let k = &chain.key_proofs;
    let ids = &chain.key_ids;
    for (from, to) in [(0, 1), (0, 2), (1, 2), (1, 0), (2, 0), (2, 1), (3, 0), (3, 1), (3, 2)] {
        assert!(
            authorities[from].advance_key_block(&ids[to], k[to].clone()).is_err(),
            "authority at epoch {} advanced to K{}",
            EPOCHS[from],
            to + 1
        );
    }

    // Cold start from each nonzero checkpoint reached after rotations.
    let honest = |epoch: usize| {
        chain
            .ordinary(ORDINARY[epoch], EPOCHS[epoch], epoch, &all(&chain.committees[epoch]))
            .unwrap()
    };
    let verifier = MasterchainProofVerifier::default();
    for pin in 1..EPOCHS.len() {
        let mut authority =
            BootstrapAuthority::from_checkpoint(&ids[pin - 1], k[pin - 1].clone()).unwrap();
        assert_eq!(authority.anchor(), &ids[pin - 1]);
        // The checkpoint commits to its own state, not to another epoch's.
        authority.authenticate_current_state(chain.key_states[pin - 1].clone()).unwrap();
        for other in (0..chain.key_states.len()).filter(|other| *other != pin - 1) {
            assert!(authority.authenticate_current_state(chain.key_states[other].clone()).is_err());
        }
        for next in pin..ids.len() {
            authority = authority.advance_key_block(&ids[next], k[next].clone()).unwrap();
            assert_eq!(authority.anchor(), &ids[pin - 1]);
        }
        authority.authenticate_block(honest(3).id(), honest(3)).unwrap();

        let engine = chain.engine(ids[pin - 1].clone()).unwrap();
        for epoch in 0..EPOCHS.len() {
            let result = verifier.verify(&engine, &honest(epoch)).await;
            if epoch < pin {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("outside the locally pinned history"), "{error}");
            } else {
                result.unwrap();
            }
            let budget = HistoryReadBudget::new(HistoryReadLimits::default());
            let bounded = verifier.verify_bounded(&engine, &honest(epoch), budget).await;
            assert_eq!(bounded.is_ok(), epoch >= pin, "pin K{pin}, epoch {epoch}: {bounded:?}");
        }
        // After rotations the old committees certify nothing for this node.
        for epoch in pin..EPOCHS.len() {
            for signer in (0..chain.committees.len()).filter(|signer| *signer != epoch) {
                let forged = chain
                    .ordinary(
                        ORDINARY[epoch],
                        EPOCHS[epoch],
                        epoch,
                        &all(&chain.committees[signer]),
                    )
                    .unwrap();
                assert!(verifier.verify(&engine, &forged).await.is_err());
            }
        }
    }
}

#[tokio::test]
async fn previous_set_member_signature_has_no_current_authority() {
    let chain = RotationChain::new().unwrap();
    let engine = chain.engine(chain.zero_pin.clone()).unwrap();
    let authorities = walked(&chain);
    let [a, b, c, _] = &chain.committees[..] else { panic!("four committees") };
    // Epoch 1 is governed by B, and its key block records A as Param32.
    let config = authorities[1].config().unwrap();
    assert_eq!(config.prev_validator_set().unwrap(), a.set);
    assert_eq!(config.validator_set().unwrap(), b.set);
    // Two of A's validator IDs are still members of B, with rotated keys.
    assert_eq!(&a.ids[..2], &b.ids[..2]);
    assert_ne!(a.set.list()[0].pq_key(), b.set.list()[0].pq_key());

    let seqno = ORDINARY[1];
    type Signers<'a> = Vec<(&'a super::rotation_chain::Committee, usize)>;
    let cases: Vec<(&str, Signers, bool)> = vec![
        ("current quorum B0 B1 B2", vec![(b, 0), (b, 1), (b, 2)], true),
        ("current quorum B1 B2 B3", vec![(b, 1), (b, 2), (b, 3)], true),
        ("whole previous set", all(a), false),
        ("previous-only members A2 A3 with B2 B3", vec![(b, 2), (b, 3), (a, 2), (a, 3)], false),
        // The quorum already holds; the extra Param32 signer must still poison it.
        ("current quorum plus previous member A3", vec![(b, 0), (b, 1), (b, 2), (a, 3)], false),
        // A retained validator ID signs with its pre-rotation key.
        ("retained ID with old key A0", vec![(a, 0), (b, 2), (b, 3)], false),
        ("retained IDs with old keys A0 A1", vec![(a, 0), (a, 1), (b, 2), (b, 3)], false),
        // A Param32 member below quorum gains nothing from a later committee.
        ("previous member A3 with C", vec![(a, 3), (c, 0), (c, 1), (c, 2)], false),
    ];
    for (name, signers, expected) in cases {
        let proof = chain.ordinary(seqno, EPOCHS[1], 1, &signers).unwrap();
        judge(&chain, &engine, &authorities, 1, &proof, expected, name).await;
        if expected {
            continue;
        }
        let id = proof.id().clone();
        let error = authorities[1].authenticate_block(&id, proof).unwrap_err().to_string();
        assert!(
            ["unknown", "invalid PQ Simplex signature", "insufficient"]
                .iter()
                .any(|reason| error.contains(reason)),
            "{name}: {error}"
        );
    }
    // The rotation out of epoch 1 is equally refused to the previous set.
    for (name, signers) in [
        ("K2 by previous set A", all(a)),
        ("K2 by B0 B1 and A2 A3", vec![(b, 0), (b, 1), (a, 2), (a, 3)]),
    ] {
        let proof = chain.resigned_key(2, 1, &signers).unwrap();
        judge(&chain, &engine, &authorities, 1, &proof, false, name).await;
        let id = proof.id().clone();
        assert!(authorities[1].advance_key_block(&id, proof).is_err(), "{name}");
    }
}

#[tokio::test]
async fn superseded_committee_cannot_certify_beyond_a_known_rotation() {
    let chain = RotationChain::new().unwrap();
    let engine = chain.engine(chain.zero_pin.clone()).unwrap();
    let authorities = walked(&chain);
    let verifier = MasterchainProofVerifier::default();
    // Block 15 claiming epoch 0, block 25 claiming epoch 10, block 35 claiming
    // epoch 20: each is certified by the committee that really governed the
    // claimed epoch, after the node has authenticated the later rotation.
    for (claimed, seqno) in [(0usize, 15u32), (1, 25), (2, 35), (0, 35)] {
        let committee = &chain.committees[claimed];
        let forged = chain.ordinary(seqno, EPOCHS[claimed], claimed, &all(committee)).unwrap();
        let case =
            format!("block {seqno} claiming epoch {} by {}", EPOCHS[claimed], committee.name);
        let error = verifier.verify(&engine, &forged).await.unwrap_err().to_string();
        assert!(error.contains("superseded"), "{case}: {error}");
        let budget = HistoryReadBudget::new(HistoryReadLimits::default());
        let error = verifier.verify_bounded(&engine, &forged, budget).await.unwrap_err();
        assert!(error.to_string().contains("superseded"), "{case}: {error}");
        let (block, _) = forged.virtualize_block().unwrap();
        let error = verifier.pq_broadcast_context(&engine, forged.id(), &block).await.unwrap_err();
        assert!(error.to_string().contains("superseded"), "{case}: {error}");
        // The authority of the true epoch refuses the stale epoch claim.
        let actual = RotationChain::epoch_of(seqno);
        let id = forged.id().clone();
        assert!(authorities[actual].authenticate_block(&id, forged).is_err(), "{case}");
    }
    // Blocks inside their own epoch remain valid, including the last block
    // before each rotation.
    for (epoch, seqno) in [(0usize, 9u32), (1, 19), (2, 29), (3, 39)] {
        let proof =
            chain.ordinary(seqno, EPOCHS[epoch], epoch, &all(&chain.committees[epoch])).unwrap();
        verifier.verify(&engine, &proof).await.unwrap();
        let (block, _) = proof.virtualize_block().unwrap();
        verifier.pq_broadcast_context(&engine, proof.id(), &block).await.unwrap();
    }
}

/// A retired masterchain session anchored at each nonzero key block of the
/// rotating history: recovery rebuilds its identity from the state that key
/// block commits to, walked from the zero-state pin, and refuses a session
/// of another epoch's committee bound to that anchor.
#[tokio::test]
async fn retired_session_anchored_at_a_rotated_key_block() {
    use crate::validator::{
        retired_session_auth::{authenticate_retired_session, recovery_record_of},
        validator_utils::try_calc_subset_for_workchain_standard,
    };
    use consensus_common::session_runtime::{AuthenticatedSessionRuntime, SessionNetworkPin};
    use rtos_api::session_identity::SessionCoordinates;
    use rtos_block::ShardIdent;
    let chain = RotationChain::new().unwrap();
    let engine = chain.engine(chain.zero_pin.clone()).unwrap();
    let shard = ShardIdent::masterchain();
    // `committee_epoch` selects whose configuration derives the session.
    let record = |anchor: usize, committee_epoch: usize, claimed_key: u32| {
        let state = &chain.key_states[anchor - 1];
        let config = &chain.configs[committee_epoch];
        let cc = state.shard_state_extra().unwrap().validator_info.catchain_seqno;
        let subset = try_calc_subset_for_workchain_standard(
            &config.validator_set().unwrap(),
            config,
            &shard,
            cc,
        )
        .unwrap()
        .unwrap();
        let local = subset.validators[0].adnl_addr().unwrap();
        let runtime = AuthenticatedSessionRuntime::from_authenticated_config(
            SessionNetworkPin {
                global_id: super::rotation_chain::GLOBAL_ID,
                zerostate: chain.zero_pin.clone(),
            },
            config,
            SessionCoordinates {
                shard: &shard,
                catchain_seqno: cc,
                vertical_seqno: 0,
                last_key_block_seqno: claimed_key,
                new_catchain_ids: false,
            },
            subset.validators,
            local,
        )
        .unwrap()
        .bind_recovery_anchor(chain.key_ids[anchor - 1].clone())
        .unwrap();
        recovery_record_of(&engine, &runtime, state).unwrap()
    };
    for anchor in 1..EPOCHS.len() {
        let honest = record(anchor, anchor, EPOCHS[anchor]);
        let authenticated = authenticate_retired_session(&engine, &honest).await.unwrap();
        assert_eq!(authenticated.runtime().session_id(), &honest.session_id);
        assert_eq!(
            authenticated.runtime().recovery_binding().unwrap().governing_masterchain,
            chain.key_ids[anchor - 1]
        );
        // Every other committee's session bound to this anchor is refused,
        // the outgoing Param32 committee included.
        for other in (0..EPOCHS.len()).filter(|other| *other != anchor) {
            let forged = record(anchor, other, EPOCHS[anchor]);
            assert!(
                authenticate_retired_session(&engine, &forged).await.is_err(),
                "anchor K{anchor} accepted the session of committee {}",
                chain.committees[other].name
            );
        }
        // So is an honest session claiming another governing epoch.
        let stale = record(anchor, anchor, EPOCHS[anchor - 1]);
        assert!(authenticate_retired_session(&engine, &stale).await.is_err());
        // And a node pinned past the anchor cannot recover it at all.
        if anchor < EPOCHS.len() - 1 {
            let later = chain.engine(chain.key_ids[anchor].clone()).unwrap();
            assert!(authenticate_retired_session(&later, &honest).await.is_err());
        }
    }
}

/// A workchain block header naming masterchain block `master` and claiming
/// governing epoch `epoch`, with the workchain subset hash of `config`.
fn workchain_block(
    chain: &RotationChain,
    master: u32,
    epoch: u32,
    config: &rtos_block::ConfigParams,
) -> (rtos_block::Block, rtos_block::BlockIdExt) {
    use rtos_block::{
        BlkMasterInfo, Block, BlockExtra, BlockIdExt, BlockInfo, ExtBlkRef, Serializable,
        ShardIdent, ValueFlow,
    };
    let shard = ShardIdent::with_tagged_prefix(0, rtos_block::SHARD_FULL).unwrap();
    let seqno = master.saturating_add(100);
    let provisional =
        BlockIdExt::with_params(shard.clone(), seqno, Default::default(), Default::default());
    let subset = rtos_api::pq_finality::PqVerificationContext::from_governing_config(
        super::rotation_chain::GLOBAL_ID,
        config,
        provisional,
        0,
        epoch,
        super::rotation_chain::CATCHAIN_SEQNO,
    )
    .unwrap()
    .subset_hash();
    let mut info = BlockInfo::default();
    info.set_seq_no(seqno).unwrap();
    info.set_shard(shard.clone());
    info.set_gen_utime(super::rotation_chain::utime(master));
    info.set_prev_key_block_seqno(epoch);
    info.set_gen_catchain_seqno(super::rotation_chain::CATCHAIN_SEQNO);
    info.set_gen_validator_list_hash_short(subset);
    info.set_vertical_stuff(0, 0, None).unwrap();
    let master_id = if master == 0 {
        chain.zero_pin.clone()
    } else {
        BlockIdExt::with_params(
            ShardIdent::masterchain(),
            master,
            rtos_block::UInt256::from([master as u8; 32]),
            rtos_block::UInt256::from([master as u8; 32]),
        )
    };
    info.write_master_ref(Some(&BlkMasterInfo {
        master: ExtBlkRef {
            end_lt: 1,
            seq_no: master_id.seq_no,
            root_hash: master_id.root_hash.clone(),
            file_hash: master_id.file_hash.clone(),
        },
    }))
    .unwrap();
    let block = Block::with_params(
        super::rotation_chain::GLOBAL_ID,
        info,
        ValueFlow::default(),
        Default::default(),
        BlockExtra::default(),
    )
    .unwrap();
    let root = block.serialize().unwrap();
    let id = BlockIdExt::with_params(
        shard,
        seqno,
        root.repr_hash().clone(),
        rtos_block::UInt256::calc_file_hash(&rtos_block::write_boc(&root).unwrap()),
    );
    (block, id)
}

/// Workchain broadcasts from an old epoch after rotations: the context is
/// the one of the epoch the masterchain reference falls in, so only that
/// epoch's committee can sign; a header claiming an older epoch than the
/// newest key block below its masterchain reference is refused as superseded,
/// and one claiming a later epoch (or the next committee's set) is refused.
#[tokio::test]
async fn workchain_broadcast_after_rotation_takes_the_epoch_of_its_master_reference() {
    use crate::full_node::shard_client::resolve_pq_broadcast_context;
    let chain = RotationChain::new().unwrap();
    let engine = chain.engine(chain.zero_pin.clone()).unwrap();
    let verifier = MasterchainProofVerifier::default();
    let budget = HistoryReadBudget::new(HistoryReadLimits::default());
    for (index, master) in ORDINARY.iter().enumerate() {
        let epoch = EPOCHS[index];
        let (block, id) = workchain_block(&chain, *master, epoch, &chain.configs[index]);
        let context = resolve_pq_broadcast_context(&engine, &chain.head_state, &id, &block).await;
        let context = match context {
            Ok(context) => context,
            Err(error) => panic!("epoch {epoch} at master {master}: {error}"),
        };
        verifier.pq_broadcast_context_bounded(&engine, &id, &block, budget.clone()).await.unwrap();
        // Only the committee of that epoch carries the workchain session.
        for (other, committee) in chain.committees.iter().enumerate() {
            let carrier = super::rotation_chain::certificate(
                &id,
                epoch,
                &chain.configs[index],
                &all(committee),
            )
            .unwrap();
            assert_eq!(
                context.verify_final(&carrier).is_ok(),
                other == index,
                "workchain epoch {epoch} signed by {}",
                committee.name
            );
        }
        // Every older epoch's header at this masterchain position is superseded,
        // and a later epoch cannot govern a block naming an earlier masterchain
        // block, on the historical and on the current-state path alike.
        for (claimed, config) in chain.configs.iter().enumerate().filter(|(c, _)| *c != index) {
            let (forged, forged_id) = workchain_block(&chain, *master, EPOCHS[claimed], config);
            let error = verifier
                .pq_broadcast_context(&engine, &forged_id, &forged)
                .await
                .expect_err("forged workchain epoch")
                .to_string();
            if claimed < index {
                assert!(error.contains("superseded"), "{error}");
            } else {
                assert!(error.contains("not below its masterchain position"), "{error}");
            }
            let resolved =
                resolve_pq_broadcast_context(&engine, &chain.head_state, &forged_id, &forged).await;
            assert!(resolved.is_err(), "epoch {} at master {master}", EPOCHS[claimed]);
        }
        // The right epoch with the next committee's set in the header.
        if let Some(next) = chain.configs.get(index + 1) {
            let (forged, forged_id) = workchain_block(&chain, *master, epoch, next);
            assert!(verifier.pq_broadcast_context(&engine, &forged_id, &forged).await.is_err());
        }
    }
    // A shard block with no masterchain reference is refused outright.
    let (mut block, id) = workchain_block(&chain, ORDINARY[1], EPOCHS[1], &chain.configs[1]);
    let mut info = block.read_info().unwrap();
    info.write_master_ref(None).unwrap();
    block.write_info(&info).unwrap();
    assert!(verifier.pq_broadcast_context(&engine, &id, &block).await.is_err());
}

/// Classical (non-PQ) broadcasts are judged only against the current set:
/// after a rotation, a broadcast whose header names a rotated-out committee
/// is refused by its validator-set hash, and an old-epoch classical block
/// has no historical path. D8 networks are PQ-only, so this path only fails
/// closed there.
#[test]
fn classical_broadcast_of_a_rotated_out_committee_is_refused() {
    use crate::{
        full_node::shard_client::validate_brodcast_v2,
        validator::validator_utils::calc_subset_for_masterchain,
    };
    use rtos_block::{BlockSignatures, BlockSignaturesVariant, ValidatorBaseInfo};
    let chain = RotationChain::new().unwrap();
    let head = &chain.head_state;
    let current = head.config_params().unwrap();
    let id = rtos_block::BlockIdExt::with_params(
        rtos_block::ShardIdent::masterchain(),
        41,
        rtos_block::UInt256::from([0x41; 32]),
        rtos_block::UInt256::from([0x42; 32]),
    );
    let signatures = |hash: u32| {
        BlockSignaturesVariant::Ordinary(BlockSignatures::with_params(
            ValidatorBaseInfo::with_params(hash, super::rotation_chain::CATCHAIN_SEQNO),
            Default::default(),
        ))
    };
    let mut refused = 0;
    for (index, config) in chain.configs.iter().enumerate() {
        let subset = calc_subset_for_masterchain(
            &config.validator_set().unwrap(),
            config,
            super::rotation_chain::CATCHAIN_SEQNO,
        )
        .unwrap();
        let result = validate_brodcast_v2(&signatures(subset.short_hash), head, &id);
        let error = result.err().map(|e| e.to_string()).unwrap_or_default();
        if config.validator_set().unwrap() == current.validator_set().unwrap() {
            // The current committee's hash passes the set check; the empty
            // signature list is then refused for its weight.
            assert!(!error.contains("Bad validator set hash"), "{error}");
        } else {
            assert!(error.contains("Bad validator set hash"), "committee {index}: {error}");
            refused += 1;
        }
    }
    assert_eq!(refused, EPOCHS.len() - 1);
}
