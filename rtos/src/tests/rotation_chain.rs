// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Synthetic masterchain history whose validator set really changes at every
//! key block, each committee holding post-quantum keys of its own.
//!
//! - The zero state names committee A.
//! - Key block K1 (seqno 10) is signed by A and installs B (Param32 = A).
//! - Key block K2 (seqno 20) is signed by B and installs C (Param32 = B).
//! - Key block K3 (seqno 30) is signed by C and installs D (Param32 = C).
//!
//! B keeps two of A's validator IDs with rotated consensus keys, so a stable
//! membership identity survives the rotation while its old key loses authority.
//! Every key block commits to a real state (its Merkle update names the state
//! root), and the head state at seqno 40 indexes all four governing blocks.
//! Ordinary blocks O5, O15, O25 and O35 sit in the four epochs.
use crate::{block_proof::BlockProofStuff, engine_traits::EngineOperations};
use rtos_api::pq_finality::{final_vote_preimage, PqVerificationContext};
use rtos_block::{
    write_boc, Block, BlockExtra, BlockIdExt, BlockInfo, BlockProof, BlockSignaturesSimplexPq,
    BlockSignaturesVariant, BuilderData, Cell, ConfigParam32, ConfigParam34, ConfigParam36,
    ConfigParamEnum, ConfigParams, ExtBlkRef, HashmapAugType, KeyExtBlkRef, KeyMaxLt, McBlockExtra,
    McStateExtra, MerkleProof, MerkleUpdate, PqBlockSignaturePair, Result, Serializable,
    ShardIdent, ShardStateUnsplit, UInt256, ValidatorBaseInfo, ValidatorDescr, ValidatorSet,
    ValueFlow,
};
use rtos_pq_consensus::ConsensusKeyStore;
use std::{collections::HashMap, sync::Arc};

#[path = "../../../tl/rtos_api/tests/common/pq_finality.rs"]
#[allow(dead_code)]
mod pq_fixture;

pub(crate) const GLOBAL_ID: i32 = -239;
/// Governing seqnos: the zero state and the three key blocks.
pub(crate) const EPOCHS: [u32; 4] = [0, 10, 20, 30];
/// One ordinary block inside each epoch.
pub(crate) const ORDINARY: [u32; 4] = [5, 15, 25, 35];
pub(crate) const HEAD: u32 = 40;
pub(crate) const CATCHAIN_SEQNO: u32 = 0;

pub(crate) struct Committee {
    pub(crate) name: &'static str,
    pub(crate) stores: Vec<ConsensusKeyStore>,
    pub(crate) ids: Vec<UInt256>,
    pub(crate) set: ValidatorSet,
}

impl Committee {
    /// `members` lists (validator ID byte, key seed byte) pairs; all weights are 1.
    fn new(name: &'static str, tag: u8, members: &[(u8, u8)], since: u32) -> Result<Self> {
        let mut stores = Vec::new();
        let mut ids = Vec::new();
        let mut list = Vec::new();
        for (id, seed) in members {
            let mut key_seed = [0x5b; 32];
            key_seed[0] = tag;
            key_seed[1] = *seed;
            let store = ConsensusKeyStore::from_seed(&key_seed, 0)?;
            let id = UInt256::from([*id; 32]);
            list.push(ValidatorDescr::with_pq_params(
                id.clone(),
                store.consensus_key().clone(),
                1,
                UInt256::from([seed.wrapping_add(0x80); 32]),
            ));
            ids.push(id);
            stores.push(store);
        }
        let main = u16::try_from(list.len())?;
        let set = ValidatorSet::new(since, since.saturating_add(10_000), main, list)?;
        Ok(Self { name, stores, ids, set })
    }

    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }
}

/// Configuration in force after a key block that installs `current`.
pub(crate) fn governing_config(
    current: &Committee,
    previous: Option<&Committee>,
    next: Option<&Committee>,
) -> Result<ConfigParams> {
    let mut config = pq_fixture::config();
    // Protocol 2, the one the local TOS network runs, which retired-session
    // recovery requires.
    let simplex = rtos_block::SimplexConfig {
        protocol_version: 2,
        noncritical_params: rtos_block::NoncriticalParams {
            target_rate_ms: 2400,
            ..Default::default()
        },
        ..Default::default()
    };
    config.set_config(ConfigParamEnum::ConfigParam30(rtos_block::NewConsensusConfigAll {
        mc: Some(simplex.clone()),
        shard: Some(simplex),
    }))?;
    // A workchain session takes the whole four-member committee.
    let mut catchain = config.catchain_config()?;
    catchain.shard_validators_num = 4;
    config.set_config(ConfigParamEnum::ConfigParam28(catchain))?;
    config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 {
        cur_validators: current.set.clone(),
    }))?;
    if let Some(previous) = previous {
        config.set_config(ConfigParamEnum::ConfigParam32(ConfigParam32 {
            prev_validators: previous.set.clone(),
        }))?;
    }
    if let Some(next) = next {
        config.set_config(ConfigParamEnum::ConfigParam36(ConfigParam36 {
            next_validators: next.set.clone(),
        }))?;
    }
    Ok(config)
}

pub(crate) struct RotationChain {
    pub(crate) committees: Vec<Committee>,
    /// The configuration in force in each epoch, indexed like `EPOCHS`.
    pub(crate) configs: Vec<ConfigParams>,
    pub(crate) zero_pin: BlockIdExt,
    pub(crate) zero_state: Arc<crate::shard_state::ShardStateStuff>,
    /// K1..K3, with the proofs the governing committee signed.
    pub(crate) key_ids: Vec<BlockIdExt>,
    pub(crate) key_proofs: Vec<BlockProofStuff>,
    pub(crate) key_states: Vec<Arc<crate::shard_state::ShardStateStuff>>,
    pub(crate) head_state: Arc<crate::shard_state::ShardStateStuff>,
}

fn state_stuff(
    id: BlockIdExt,
    state: ShardStateUnsplit,
) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
    crate::shard_state::ShardStateStuff::from_state(
        id,
        state,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &crate::collator_test_bundle::create_engine_allocated(),
    )
}

fn id_of(seqno: u32, root: &Cell) -> Result<BlockIdExt> {
    Ok(BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seqno,
        root.repr_hash().clone(),
        UInt256::calc_file_hash(&write_boc(root)?),
    ))
}

fn ext_ref(id: &BlockIdExt) -> ExtBlkRef {
    ExtBlkRef {
        end_lt: u64::from(id.seq_no).saturating_mul(1000),
        seq_no: id.seq_no,
        root_hash: id.root_hash.clone(),
        file_hash: id.file_hash.clone(),
    }
}

/// gen_utime of a masterchain block of this test history.
pub(crate) fn utime(seqno: u32) -> u32 {
    1_000u32.saturating_add(seqno.saturating_mul(10))
}

/// A masterchain block. A key block carries `config` and its Merkle update
/// commits to `update`; an ordinary block keeps the default update.
pub(crate) fn block(
    seqno: u32,
    prev_key: u32,
    config: Option<&ConfigParams>,
    update: Option<MerkleUpdate>,
    header_subset: Option<u32>,
) -> Result<(Block, Cell, BlockIdExt)> {
    let mut info = BlockInfo::default();
    info.set_seq_no(seqno)?;
    info.set_shard(ShardIdent::masterchain());
    info.set_gen_utime(utime(seqno));
    info.set_start_lt(u64::from(seqno).saturating_mul(1000));
    info.set_end_lt(u64::from(seqno).saturating_mul(1000).saturating_add(1));
    info.set_prev_key_block_seqno(prev_key);
    info.set_gen_catchain_seqno(CATCHAIN_SEQNO);
    if let Some(subset) = header_subset {
        info.set_gen_validator_list_hash_short(subset);
    }
    info.set_vertical_stuff(0, 0, None)?;
    let mut extra = BlockExtra::default();
    if let Some(config) = config {
        info.set_key_block(true);
        let mut custom = McBlockExtra::default();
        custom.set_config(config.clone());
        extra.write_custom(&custom)?;
    }
    let block = Block::with_params(
        GLOBAL_ID,
        info,
        ValueFlow::default(),
        update.unwrap_or_default(),
        extra,
    )?;
    let root = block.serialize()?;
    let id = id_of(seqno, &root)?;
    Ok((block, root, id))
}

/// The masterchain subset hash a header governed by `config` carries.
pub(crate) fn header_subset(config: &ConfigParams, prev_key: u32) -> Result<u32> {
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        prev_key.saturating_add(1),
        UInt256::default(),
        UInt256::default(),
    );
    Ok(PqVerificationContext::from_governing_config(
        GLOBAL_ID,
        config,
        id,
        0,
        prev_key,
        CATCHAIN_SEQNO,
    )?
    .subset_hash())
}

/// TL candidateHashDataEmpty for `id` with a fixed parent candidate.
fn candidate(id: &BlockIdExt) -> Result<Cell> {
    let mut bytes = 0x8354642du32.to_le_bytes().to_vec();
    bytes.extend(id.shard().workchain_id().to_le_bytes());
    bytes.extend(id.shard().shard_prefix_with_tag().to_le_bytes());
    bytes.extend(id.seq_no.to_le_bytes());
    bytes.extend(id.root_hash.as_slice());
    bytes.extend(id.file_hash.as_slice());
    bytes.extend(id.seq_no.saturating_sub(1).to_le_bytes());
    bytes.extend([5; 32]);
    let bits = bytes.len().saturating_mul(8);
    BuilderData::with_raw(bytes, bits)?.into_cell()
}

/// A final certificate for `id` whose claimed session follows `session_config`
/// and whose signatures come from `signers` (committee, member index) pairs.
pub(crate) fn certificate(
    id: &BlockIdExt,
    prev_key: u32,
    session_config: &ConfigParams,
    signers: &[(&Committee, usize)],
) -> Result<BlockSignaturesSimplexPq> {
    let context = PqVerificationContext::from_governing_config(
        GLOBAL_ID,
        session_config,
        id.clone(),
        0,
        prev_key,
        CATCHAIN_SEQNO,
    )?;
    let mut carrier = BlockSignaturesSimplexPq {
        validator_info: ValidatorBaseInfo::with_params(context.subset_hash(), CATCHAIN_SEQNO),
        sig_count: 0,
        sig_weight: 0,
        signatures: vec![],
        session_id: context.expected_session_id().clone(),
        slot: id.seq_no.saturating_mul(4),
        candidate_data: candidate(id)?,
    };
    let message = final_vote_preimage(id, &carrier)?;
    for (committee, index) in signers {
        let signature = committee.stores[*index].sign_consensus(&message)?;
        carrier.signatures.push(PqBlockSignaturePair {
            validator_id: committee.ids[*index].clone(),
            algorithm_id: signature.algorithm_id,
            signature: signature.bytes,
        });
        carrier.sig_count = carrier.sig_count.saturating_add(1);
        carrier.sig_weight = carrier.sig_weight.saturating_add(1);
    }
    Ok(carrier)
}

pub(crate) fn proof(
    root: &Cell,
    id: &BlockIdExt,
    carrier: Option<BlockSignaturesSimplexPq>,
) -> Result<BlockProofStuff> {
    let signed = carrier.is_some();
    BlockProofStuff::new(
        BlockProof::with_params(
            id.clone(),
            MerkleProof::create(root, |_| true)?.serialize()?,
            carrier.map(BlockSignaturesVariant::SimplexPq),
        ),
        !signed,
    )
}

pub(crate) fn all(committee: &Committee) -> Vec<(&Committee, usize)> {
    (0..committee.len()).map(|index| (committee, index)).collect()
}

impl RotationChain {
    pub(crate) fn new() -> Result<Self> {
        // A: four fresh members. B: A's members 1 and 2 with rotated keys,
        // plus two new members. C and D: entirely new members.
        let committees = vec![
            Committee::new("A", 0xa1, &[(0x11, 1), (0x12, 2), (0x13, 3), (0x14, 4)], 0)?,
            Committee::new("B", 0xb2, &[(0x11, 11), (0x12, 12), (0x25, 13), (0x26, 14)], 1100)?,
            Committee::new("C", 0xc3, &[(0x31, 21), (0x32, 22), (0x33, 23), (0x34, 24)], 1200)?,
            Committee::new("D", 0xd4, &[(0x41, 31), (0x42, 32), (0x43, 33), (0x44, 34)], 1300)?,
        ];
        let c = &committees;
        let configs = vec![
            governing_config(&c[0], None, None)?,
            governing_config(&c[1], Some(&c[0]), None)?,
            governing_config(&c[2], Some(&c[1]), None)?,
            governing_config(&c[3], Some(&c[2]), None)?,
        ];

        let mut zero = ShardStateUnsplit::default();
        zero.set_global_id(GLOBAL_ID);
        zero.set_shard(ShardIdent::masterchain());
        zero.set_gen_time(utime(0));
        let mut custom = McStateExtra::default();
        custom.config = configs[0].clone();
        zero.write_custom(Some(&custom))?;
        let zero_root = zero.serialize()?;
        let zero_bytes = write_boc(&zero_root)?;
        let zero_pin = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            0,
            zero_root.repr_hash().clone(),
            UInt256::calc_file_hash(&zero_bytes),
        );
        let zero_state = crate::shard_state::ShardStateStuff::deserialize_zerostate(
            zero_pin.clone(),
            &zero_bytes,
            #[cfg(feature = "telemetry")]
            &crate::collator_test_bundle::create_engine_telemetry(),
            &crate::collator_test_bundle::create_engine_allocated(),
        )?;

        let mut key_ids = Vec::new();
        let mut key_proofs = Vec::new();
        let mut key_states = Vec::new();
        let mut governing_ids = vec![zero_pin.clone()];
        let mut previous_root = zero_root;
        for epoch in 1..4 {
            let seqno = EPOCHS[epoch];
            let prev_key = EPOCHS[epoch - 1];
            // The state this key block produces: the new configuration, and
            // the index of every earlier governing block.
            let mut state = ShardStateUnsplit::default();
            state.set_global_id(GLOBAL_ID);
            state.set_shard(ShardIdent::masterchain());
            state.set_seq_no(seqno);
            state.set_gen_time(utime(seqno));
            let mut extra = McStateExtra::default();
            extra.config = configs[epoch].clone();
            extra.after_key_block = true;
            for governing in &governing_ids {
                extra.prev_blocks.set(
                    &governing.seq_no,
                    &KeyExtBlkRef { key: true, blk_ref: ext_ref(governing) },
                    &KeyMaxLt { key: true, max_end_lt: ext_ref(governing).end_lt },
                )?;
            }
            extra.last_key_block = governing_ids.last().map(ext_ref);
            state.write_custom(Some(&extra))?;
            let state_root = state.serialize()?;
            let update = MerkleUpdate::create(&previous_root, &state_root)?;
            let header = header_subset(&configs[epoch - 1], prev_key)?;
            let (_, root, id) =
                block(seqno, prev_key, Some(&configs[epoch]), Some(update), Some(header))?;
            let carrier =
                certificate(&id, prev_key, &configs[epoch - 1], &all(&committees[epoch - 1]))?;
            key_proofs.push(proof(&root, &id, Some(carrier))?);
            key_states.push(state_stuff(id.clone(), state)?);
            governing_ids.push(id.clone());
            key_ids.push(id);
            previous_root = state_root;
        }

        let mut head = ShardStateUnsplit::default();
        head.set_global_id(GLOBAL_ID);
        head.set_shard(ShardIdent::masterchain());
        head.set_seq_no(HEAD);
        head.set_gen_time(utime(HEAD));
        let mut extra = McStateExtra::default();
        extra.config = configs[3].clone();
        for governing in &governing_ids {
            extra.prev_blocks.set(
                &governing.seq_no,
                &KeyExtBlkRef { key: true, blk_ref: ext_ref(governing) },
                &KeyMaxLt { key: true, max_end_lt: ext_ref(governing).end_lt },
            )?;
        }
        extra.last_key_block = governing_ids.last().map(ext_ref);
        head.write_custom(Some(&extra))?;
        let head_id = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            HEAD,
            UInt256::default(),
            UInt256::default(),
        );
        let head_state = state_stuff(head_id, head)?;

        Ok(Self {
            committees,
            configs,
            zero_pin,
            zero_state,
            key_ids,
            key_proofs,
            key_states,
            head_state,
        })
    }

    /// Index into `EPOCHS` of the epoch that governs a block at `seqno`.
    pub(crate) fn epoch_of(seqno: u32) -> usize {
        EPOCHS.iter().rposition(|epoch| *epoch < seqno).unwrap_or(0)
    }

    /// An ordinary block at `seqno` whose header claims epoch `prev_key`,
    /// signed by `signers`. Its claimed session is the one the configuration
    /// of epoch index `session` derives, so `session` other than the claimed
    /// epoch models an honest committee of another epoch.
    pub(crate) fn ordinary(
        &self,
        seqno: u32,
        prev_key: u32,
        session: usize,
        signers: &[(&Committee, usize)],
    ) -> Result<BlockProofStuff> {
        let epoch = EPOCHS
            .iter()
            .position(|epoch| *epoch == prev_key)
            .ok_or_else(|| rtos_block::error!("not a governing seqno"))?;
        let header = header_subset(&self.configs[epoch], prev_key)?;
        let (_, root, id) = block(seqno, prev_key, None, None, Some(header))?;
        let carrier = certificate(&id, prev_key, &self.configs[session], signers)?;
        proof(&root, &id, Some(carrier))
    }

    /// Key block K`epoch` with its honest contents, re-signed by `signers`
    /// under the session of epoch index `session`.
    pub(crate) fn resigned_key(
        &self,
        epoch: usize,
        session: usize,
        signers: &[(&Committee, usize)],
    ) -> Result<BlockProofStuff> {
        let honest = &self.key_proofs[epoch - 1];
        let carrier = certificate(honest.id(), EPOCHS[epoch - 1], &self.configs[session], signers)?;
        BlockProofStuff::new(
            BlockProof::with_params(
                honest.id().clone(),
                honest.proof.root.clone(),
                Some(BlockSignaturesVariant::SimplexPq(carrier)),
            ),
            false,
        )
    }

    pub(crate) fn engine(&self, pin: BlockIdExt) -> Result<RotationEngine> {
        let mut proofs = HashMap::new();
        for proof in &self.key_proofs {
            proofs.insert(proof.id().clone(), proof.clone());
        }
        Ok(RotationEngine {
            pin,
            zero_pin: self.zero_pin.clone(),
            zero_state: self.zero_state.clone(),
            head: Some(self.head_state.clone()),
            proofs,
            states: self.key_states.clone(),
            root: tempfile::tempdir()?,
        })
    }
}

/// I/O adapter over the synthetic history: the explicit pin, the zero state,
/// the last applied state as a lookup index, and key-block proofs as a peer
/// would serve them. It carries no authentication shortcut.
pub(crate) struct RotationEngine {
    pub(crate) pin: BlockIdExt,
    zero_pin: BlockIdExt,
    zero_state: Arc<crate::shard_state::ShardStateStuff>,
    pub(crate) head: Option<Arc<crate::shard_state::ShardStateStuff>>,
    pub(crate) proofs: HashMap<BlockIdExt, BlockProofStuff>,
    states: Vec<Arc<crate::shard_state::ShardStateStuff>>,
    root: tempfile::TempDir,
}

#[async_trait::async_trait]
impl EngineOperations for RotationEngine {
    fn zerostate_id(&self) -> Result<&BlockIdExt> {
        Ok(&self.zero_pin)
    }
    fn init_mc_block_id(&self) -> &BlockIdExt {
        &self.pin
    }
    fn db_root_dir(&self) -> Result<&str> {
        self.root.path().to_str().ok_or_else(|| rtos_block::error!("temporary path"))
    }
    fn hardforks(&self) -> &[BlockIdExt] {
        &[]
    }
    fn check_stop(&self) -> bool {
        false
    }
    fn load_block_handle(
        &self,
        _: &BlockIdExt,
    ) -> Result<Option<Arc<storage::block_handle_db::BlockHandle>>> {
        Ok(None)
    }
    async fn load_mc_zero_state(&self) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        Ok(self.zero_state.clone())
    }
    async fn load_last_applied_mc_state(&self) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        self.head.clone().ok_or_else(|| rtos_block::error!("no applied masterchain state"))
    }
    async fn load_state(
        &self,
        id: &BlockIdExt,
    ) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        if id == &self.zero_pin {
            return Ok(self.zero_state.clone());
        }
        self.states
            .iter()
            .chain(self.head.iter())
            .find(|state| state.block_id() == id)
            .cloned()
            .ok_or_else(|| rtos_block::error!("state {id} unavailable"))
    }
    fn load_last_applied_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(self.head.as_ref().map(|state| Arc::new(state.block_id().clone())))
    }
    async fn load_state_bounded(
        &self,
        id: &BlockIdExt,
        _budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        self.load_state(id).await
    }
    async fn download_block_proof(
        &self,
        id: &BlockIdExt,
        _is_link: bool,
        _key_block: bool,
    ) -> Result<BlockProofStuff> {
        self.proofs.get(id).cloned().ok_or_else(|| rtos_block::error!("proof {id} unavailable"))
    }
    async fn download_block_proof_bounded(
        &self,
        id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<BlockProofStuff> {
        let proof = self.download_block_proof(id, is_link, key_block).await?;
        budget.proof(&proof)?;
        Ok(proof)
    }
}
