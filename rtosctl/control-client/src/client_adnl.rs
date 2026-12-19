/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::client_api::{
    Account, AddAdnlAddressRq, AddValidatorAdnlAddrRq, AddValidatorPermKeyRq,
    AddValidatorTempKeyRq, BlockchainConfigInfo, ClientAPI, EngineValidatorConfig,
    ImportShardOverlayCertificateRq, ShardAccountState, Shutdown, SignRq,
    SignShardOverlayCertificateRq,
};
use adnl::client::{AdnlClient, AdnlClientConfig, AdnlClientConfigJson};
use anyhow::Context;
use rtos_api::{
    AnyBoxedSerialize, IntoBoxed, TLObject, WireProfile, serialize_boxed,
    ton::{
        self, engine::validator::ControlQueryError as TonControlQueryError,
        rpc::engine::validator::ControlQuery as TonControlQuery,
    },
};
use rtos_block::{BlockIdExt, Cell, Deserializable, MsgAddressInt, UInt256};
use std::str::FromStr;

pub trait ToFromTL {
    type Rq;
    type Rs;

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject>;
    fn deserialize(answer: TLObject) -> anyhow::Result<Self::Rs>;
}

fn downcast<T: rtos_api::AnyBoxedSerialize>(data: TLObject) -> anyhow::Result<T> {
    match data.downcast::<T>() {
        Ok(result) => Ok(result),
        Err(obj) => anyhow::bail!("Wrong downcast {:?} to {}", obj, std::any::type_name::<T>()),
    }
}

struct GetValidatorConfigRqRs {}

impl ToFromTL for GetValidatorConfigRqRs {
    type Rq = ();
    type Rs = EngineValidatorConfig;

    fn serialize(_: &Self::Rq) -> anyhow::Result<TLObject> {
        Ok(ton::rpc::engine::validator::GetConfig.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        let config = downcast::<rtos_api::ton::engine::validator::JsonConfig>(rs)?;
        let engine_validator_config =
            serde_json::from_str::<EngineValidatorConfig>(config.data().as_str()?)?;
        Ok(engine_validator_config)
    }
}

struct SignRqRs {}

impl ToFromTL for SignRqRs {
    type Rq = SignRq;
    type Rs = Vec<u8>;

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let key_hash = UInt256::from_raw(rq.key_hash.clone(), 256);
        let ret = ton::rpc::engine::validator::Sign { key_hash, data: rq.data.clone() };
        Ok(ret.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        let answer = downcast::<rtos_api::ton::engine::validator::Signature>(rs)?;
        let signature = answer.signature().clone();

        Ok(signature)
    }
}

struct GenerateKeyPairRqRs {}

impl ToFromTL for GenerateKeyPairRqRs {
    type Rq = ();
    type Rs = Vec<u8>;

    fn serialize(_: &Self::Rq) -> anyhow::Result<TLObject> {
        Ok(ton::rpc::engine::validator::GenerateKeyPair.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        let ton_key_hash = downcast::<rtos_api::ton::engine::validator::KeyHash>(rs)?;
        let key_hash = ton_key_hash.key_hash().as_slice().to_vec();

        Ok(key_hash)
    }
}

struct ExportKeyPubRqRs {}

impl ToFromTL for ExportKeyPubRqRs {
    type Rq = Vec<u8>;
    type Rs = Vec<u8>;

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let key_hash = UInt256::from_raw(rq.to_owned(), 256);

        let ret = ton::rpc::engine::validator::ExportPublicKey { key_hash };
        Ok(ret.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        let answer = downcast::<rtos_api::ton::PublicKey>(rs)?;
        let pub_key = match answer.key() {
            Some(key) => key.clone().into_vec(),
            None => anyhow::bail!("Public key not found in answer!"),
        };

        Ok(pub_key)
    }
}

struct AddValidatorPermKeyRqRs {}

impl ToFromTL for AddValidatorPermKeyRqRs {
    type Rq = AddValidatorPermKeyRq;
    type Rs = ();

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let key_hash = UInt256::from_raw(rq.key_hash.clone(), 256);
        let election_date = rq.election_date;
        // The wire field carries the absolute expiry.
        let ttl = rq.expire_at;

        let ret =
            ton::rpc::engine::validator::AddValidatorPermanentKey { key_hash, election_date, ttl };
        Ok(ret.into_tl_object())
    }

    fn deserialize(_: TLObject) -> anyhow::Result<Self::Rs> {
        Ok(())
    }
}

struct AddValidatorTempKeyRqRs {}

impl ToFromTL for AddValidatorTempKeyRqRs {
    type Rq = AddValidatorTempKeyRq;
    type Rs = ();

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let perm_key_hash = UInt256::from_raw(rq.perm_key_hash.clone(), 256);
        let key_hash = UInt256::from_raw(rq.key_hash.clone(), 256);
        let ttl = rq.expire_at;

        let ret = ton::rpc::engine::validator::AddValidatorTempKey {
            permanent_key_hash: perm_key_hash,
            key_hash,
            ttl,
        };

        Ok(ret.into_tl_object())
    }

    fn deserialize(_: TLObject) -> anyhow::Result<Self::Rs> {
        Ok(())
    }
}

struct AddAdnlAddressRqRs {}

impl ToFromTL for AddAdnlAddressRqRs {
    type Rq = AddAdnlAddressRq;
    type Rs = ();

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let key_hash = UInt256::from_raw(rq.key_hash.clone(), 256);
        let category = rq.category;

        if !(0..=15).contains(&category) {
            anyhow::bail!("category must be not negative and less than 16")
        }
        let ret = ton::rpc::engine::validator::AddAdnlId { key_hash, category };

        Ok(ret.into_tl_object())
    }

    fn deserialize(_: TLObject) -> anyhow::Result<Self::Rs> {
        Ok(())
    }
}

struct AddValidatorAdnlAddrRqRs {}

impl ToFromTL for AddValidatorAdnlAddrRqRs {
    type Rq = AddValidatorAdnlAddrRq;
    type Rs = ();

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let perm_key_hash = UInt256::from_raw(rq.perm_key_hash.clone(), 256);
        let key_hash = UInt256::from_raw(rq.key_hash.clone(), 256);
        let ttl = rq.expire_at;

        let ret = ton::rpc::engine::validator::AddValidatorAdnlAddress {
            permanent_key_hash: perm_key_hash,
            key_hash,
            ttl,
        };

        Ok(ret.into_tl_object())
    }

    fn deserialize(_: TLObject) -> anyhow::Result<Self::Rs> {
        Ok(())
    }
}

fn key_hash_boxed(key_hash: &[u8]) -> anyhow::Result<ton::engine::validator::KeyHash> {
    let key_hash: [u8; 32] =
        key_hash.try_into().map_err(|_| anyhow::anyhow!("key hash must be 32 bytes"))?;
    Ok(ton::engine::validator::keyhash::KeyHash { key_hash: UInt256::from(key_hash) }.into_boxed())
}

struct SignShardOverlayCertificateRqRs {}

impl ToFromTL for SignShardOverlayCertificateRqRs {
    type Rq = SignShardOverlayCertificateRq;
    type Rs = Vec<u8>;

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let ret = ton::rpc::engine::validator::SignShardOverlayCertificate {
            workchain: rq.workchain,
            shard: rq.shard,
            signed_key: key_hash_boxed(&rq.key_hash)?,
            expire_at: rq.expire_at,
            // The wire field is signed; the size keeps its bit pattern.
            max_size: rq.max_size as i32,
        };
        Ok(ret.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        let certificate = downcast::<ton::overlay::Certificate>(rs)?;
        serialize_boxed(&certificate)
    }
}

struct ImportShardOverlayCertificateRqRs {}

impl ToFromTL for ImportShardOverlayCertificateRqRs {
    type Rq = ImportShardOverlayCertificateRq;
    type Rs = ();

    fn serialize(rq: &Self::Rq) -> anyhow::Result<TLObject> {
        let cert = rtos_api::deserialize_boxed(&rq.certificate)?
            .downcast::<ton::overlay::Certificate>()
            .map_err(|object| anyhow::anyhow!("incorrect certificate: {object:?}"))?;
        let ret = ton::rpc::engine::validator::ImportShardOverlayCertificate {
            workchain: rq.workchain,
            shard: rq.shard,
            signed_key: key_hash_boxed(&rq.key_hash)?,
            cert,
        };
        Ok(ret.into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        downcast::<ton::engine::validator::Success>(rs)?;
        Ok(())
    }
}

struct SetExtMessagesBroadcastDisabledRqRs {}

impl ToFromTL for SetExtMessagesBroadcastDisabledRqRs {
    type Rq = bool;
    type Rs = ();

    fn serialize(disabled: &Self::Rq) -> anyhow::Result<TLObject> {
        let disabled = if *disabled { ton::Bool::BoolTrue } else { ton::Bool::BoolFalse };
        Ok(ton::rpc::engine::validator::SetExtMessagesBroadcastDisabled { disabled }
            .into_tl_object())
    }

    fn deserialize(rs: TLObject) -> anyhow::Result<Self::Rs> {
        downcast::<ton::engine::validator::Success>(rs)?;
        Ok(())
    }
}

pub struct ControlClientAdnl {
    config: AdnlClientConfig,
    adnl: Option<AdnlClient>,
    max_rq_attempts: u32,
}

impl ControlClientAdnl {
    /// Create a new disconnected control client.
    ///
    /// Connection will be established when the first request is made.
    pub fn new(config: AdnlClientConfig, max_rq_attempts: u32) -> Self {
        Self { config, adnl: None, max_rq_attempts }
    }

    /// Create a new disconnected control client from a JSON configuration.
    ///
    /// Connection will be established when the first request is made.
    pub fn new_from_json(config_json: &AdnlClientConfigJson) -> anyhow::Result<Self> {
        let (_, config) = AdnlClientConfig::from_json_config(config_json)?;
        Ok(Self::new(config, 4))
    }

    /// Establish connection to the Control Server via ADNL.
    ///
    /// If connection is already established, do nothing.
    /// It is not necessary to call this method before making requests,
    /// but it can be used to force connection establishment.
    pub async fn connect(&mut self) -> anyhow::Result<()> {
        if self.adnl.is_none() {
            self.adnl = Some(
                AdnlClient::connect(&self.config)
                    .await
                    .context("failed to connect to Control Server")?,
            );
        }
        Ok(())
    }

    /// Shutdown the Control Client.
    ///
    /// If connection is not established, do nothing.
    /// Call this method to ensure the connection is closed.
    pub async fn shutdown(&mut self) -> anyhow::Result<()> {
        if let Some(adnl) = self.adnl.take() {
            adnl.shutdown().await?;
        }
        Ok(())
    }

    pub async fn ping(&mut self) -> anyhow::Result<u64> {
        let adnl = self.adnl.as_mut().context("ADNL client not connected")?;
        adnl.ping().await
    }

    pub async fn reconnect(&mut self) -> anyhow::Result<()> {
        if let Some(adnl) = self.adnl.take() {
            if let Err(e) = adnl.shutdown().await {
                tracing::error!(target: "control-client", "failed to shut down ADNL client: {}", e)
            }
        }

        self.adnl = Some(AdnlClient::connect(&self.config).await?);
        Ok(())
    }

    async fn do_rq<T>(&mut self, rq: &T::Rq) -> anyhow::Result<T::Rs>
    where
        T: ToFromTL,
    {
        let tl_object_rq = T::serialize(rq)?;
        let tl_object_rq_boxed =
            TonControlQuery { data: serialize_boxed(&tl_object_rq)? }.into_tl_object().into();

        // Establish connection if not established yet
        self.connect().await?;

        let mut attempt = 1;

        loop {
            let adnl = self.adnl.as_mut().context("control client not connected")?;
            let res = adnl.query(&tl_object_rq_boxed).await;

            match res {
                Ok(tl_object) => match tl_object.downcast::<TonControlQueryError>() {
                    Err(tl_object_rs) => match T::deserialize(tl_object_rs) {
                        Err(err) => {
                            anyhow::bail!("Wrong response to {:?}: {:?}", tl_object_rq, err)
                        }
                        Ok(result) => return Ok(result),
                    },
                    Ok(error) => anyhow::bail!("Error response to {:?}: {:?}", tl_object_rq, error),
                },
                Err(err) => {
                    tracing::debug!(target: "control-client", "control query error: {}", err);
                    if attempt >= self.max_rq_attempts {
                        tracing::error!(target: "control-client", "max reconnecting attempts reached");
                        anyhow::bail!("control query error: {}", err)
                    }

                    tracing::debug!( target: "control-client",
                        "reconnect and repeat request: attempt {}/{}",
                        attempt,
                        self.max_rq_attempts,
                    );

                    self.reconnect().await?;
                    attempt += 1;
                    continue;
                }
            }
        }
    }
}

/// Account, configuration and message queries go to the node's lite-server
/// path on the control port: a `liteServer.query` whose function and answer
/// are encoded in the network wire profile, as the reference engine and its
/// lite-server clients exchange them.
impl ControlClientAdnl {
    async fn lite_query<Q, A>(&mut self, function: &Q) -> anyhow::Result<A>
    where
        Q: rtos_api::BoxedSerialize + std::fmt::Debug,
        A: rtos_api::AnyBoxedSerialize,
    {
        let data = WireProfile::T0.serialize(function)?;
        let wrapped: TLObject = ton::rpc::lite_server::Query { data }.into_tl_object();
        let wrapped = wrapped.into();
        self.connect().await?;
        let mut attempt = 1;
        let answer = loop {
            let adnl = self.adnl.as_mut().context("control client not connected")?;
            match adnl.query_raw(&wrapped, WireProfile::Legacy).await {
                Ok(answer) => break answer,
                Err(err) if attempt < self.max_rq_attempts => {
                    tracing::debug!(target: "control-client", "lite query error: {err}");
                    self.reconnect().await?;
                    attempt += 1;
                }
                Err(err) => anyhow::bail!("lite query error: {err}"),
            }
        };
        let object = WireProfile::T0.deserialize(&answer)?;
        let object = match object.downcast::<ton::lite_server::Error>() {
            Ok(error) => {
                let error = error.only();
                anyhow::bail!("Error response to {:?}: {} {}", function, error.code, error.message)
            }
            Err(object) => object,
        };
        downcast::<A>(object)
    }

    async fn last_masterchain_block(&mut self) -> anyhow::Result<BlockIdExt> {
        let info: ton::lite_server::MasterchainInfo =
            self.lite_query(&ton::rpc::lite_server::GetMasterchainInfo).await?;
        Ok(info.only().last)
    }

    async fn lite_account_state(&mut self, address: &str) -> anyhow::Result<Account> {
        let address = MsgAddressInt::from_str(address)
            .map_err(|e| anyhow::anyhow!("bad account address {address}: {e}"))?;
        let reference = self.last_masterchain_block().await?;
        let id = reference.clone();
        let account = ton::lite_server::accountid::AccountId {
            workchain: address.workchain_id(),
            id: UInt256::from_slice(&address.address().get_bytestring(0)),
        };
        let query = ton::rpc::lite_server::GetAccountState { id, account };
        let state: ton::lite_server::AccountState = self.lite_query(&query).await?;
        account_from_lite_state(&address, &reference, &state.only())
    }

    async fn lite_config(
        &mut self,
        param: Option<u32>,
    ) -> anyhow::Result<(BlockIdExt, ton::lite_server::configinfo::ConfigInfo)> {
        let reference = self.last_masterchain_block().await?;
        let id = reference.clone();
        let info: ton::lite_server::ConfigInfo = match param {
            None => self.lite_query(&ton::rpc::lite_server::GetConfigAll { mode: 0, id }).await?,
            Some(param) => {
                let param = i32::try_from(param)
                    .map_err(|_| anyhow::anyhow!("id value does not fit into i32"))?;
                let query =
                    ton::rpc::lite_server::GetConfigParams { mode: 0, id, param_list: vec![param] };
                self.lite_query(&query).await?
            }
        };
        Ok((reference, info.only()))
    }

    /// One configuration parameter in the JSON form the callers read, taken
    /// from the configuration proof of the requested block's state; `None`
    /// when that proof shows the parameter is absent.
    async fn lite_config_param(&mut self, param: u32) -> anyhow::Result<Option<Vec<u8>>> {
        let (reference, info) = self.lite_config(Some(param)).await?;
        config_param_from_proof(&reference, &info, param)
    }

    async fn lite_send_boc(&mut self, boc: &[u8]) -> anyhow::Result<()> {
        let query = ton::rpc::lite_server::SendMessage { body: boc.to_vec() };
        let _: ton::lite_server::SendMsgStatus = self.lite_query(&query).await?;
        Ok(())
    }
}

/// The state root hash a block commits to, read from `state_proof`, a Merkle
/// proof of the block's header and state update whose root must be the
/// block's own root hash. A zerostate has no block: its root hash is the
/// state hash and its answer carries no state proof.
fn proven_state_hash(block: &BlockIdExt, state_proof: Option<&Cell>) -> anyhow::Result<UInt256> {
    let Some(state_proof) = state_proof else {
        anyhow::ensure!(block.seq_no == 0, "the answer carries no state proof for block {block}");
        return Ok(block.root_hash.clone());
    };
    let proof = rtos_block::MerkleProof::construct_from_cell(state_proof.clone())?;
    anyhow::ensure!(
        proof.hash == block.root_hash,
        "the state proof is not a proof of block {block}"
    );
    let block_header: rtos_block::Block = proof.virtualize()?;
    Ok(block_header.read_state_update()?.new_hash)
}

/// The state a Merkle proof proves, after checking that the proof's root is
/// `state_hash`.
fn proven_state(
    proof: &Cell,
    state_hash: &UInt256,
) -> anyhow::Result<rtos_block::ShardStateUnsplit> {
    let proof = rtos_block::MerkleProof::construct_from_cell(proof.clone())?;
    anyhow::ensure!(
        &proof.hash == state_hash,
        "the state proof is not a proof of the block's state"
    );
    proof.virtualize()
}

fn proof_roots(bytes: &[u8], what: &str) -> anyhow::Result<Vec<Cell>> {
    anyhow::ensure!(!bytes.is_empty(), "the answer carries no {what}");
    let roots = rtos_block::read_boc(bytes)?.roots;
    anyhow::ensure!(roots.len() == 2, "the {what} has {} roots, not 2", roots.len());
    Ok(roots)
}

/// An account from a lite-server account state answer for `reference`, the
/// masterchain block the query named. Every value comes from what the proofs
/// bind to `reference`: the shard block from the masterchain state, the
/// account cell from the shard state. The account bytes must be exactly the
/// proven account cell, and an empty state is an account that does not exist
/// only when the proven state holds no account at the address. A missing,
/// foreign or inconsistent proof is an error, never a fallback to the
/// answer's own claims.
fn account_from_lite_state(
    address: &MsgAddressInt,
    reference: &BlockIdExt,
    answer: &ton::lite_server::accountstate::AccountState,
) -> anyhow::Result<Account> {
    anyhow::ensure!(
        &answer.id == reference,
        "the answer is for block {}, not the requested {reference}",
        answer.id
    );
    let proof = proof_roots(&answer.proof, "account state proof")?;
    if address.workchain_id() == rtos_block::MASTERCHAIN_ID {
        anyhow::ensure!(
            answer.shardblk == *reference,
            "a masterchain account is read from the reference block itself"
        );
    } else {
        let shard_proof = proof_roots(&answer.shard_proof, "shard proof")?;
        let mc_state_hash = proven_state_hash(reference, shard_proof.first())?;
        let mc_state = proven_state(&shard_proof[1], &mc_state_hash)?;
        let shards =
            mc_state.read_custom()?.context("the shard proof holds no masterchain state")?;
        let record = shards
            .shards()
            .find_shard(answer.shardblk.shard())?
            .context("the shard block is not a shard of the reference block")?;
        anyhow::ensure!(
            record.block_id() == &answer.shardblk,
            "the shard block is not the reference block's top block of its shard"
        );
        anyhow::ensure!(
            answer.shardblk.shard().contains_address(address)?,
            "the shard block does not hold the account"
        );
    }
    let state_hash = proven_state_hash(&answer.shardblk, proof.first())?;
    let shard_state = proven_state(&proof[1], &state_hash)?;
    let Some(shard_account) = shard_state.read_accounts()?.account(address.address())? else {
        anyhow::ensure!(
            answer.state.is_empty(),
            "the answer states an account the proven state does not hold"
        );
        return Ok(Account::Nonexist);
    };
    anyhow::ensure!(
        !answer.state.is_empty(),
        "the proven state holds the account but the answer carries no account state"
    );
    let account_root = rtos_block::read_single_root_boc(&answer.state)?;
    anyhow::ensure!(
        account_root.repr_hash() == shard_account.account_cell().repr_hash(),
        "the account state is not the account the proof holds"
    );
    let account = rtos_block::Account::construct_from_cell(account_root)?;
    Ok(Account::ShardAccountState(ShardAccountState {
        status: account.status(),
        balance: account.balance().map_or(0, |val| val.coins.as_u128()),
        last_paid: account.last_paid(),
        last_trans: shard_account.last_trans_lt(),
        data: answer.state.to_vec(),
    }))
}

/// One configuration parameter of a configuration answer for `reference`, in
/// the JSON form the callers read, taken from the configuration proof after
/// binding it to the reference block's state. `None` only when the proven
/// configuration holds no such parameter.
fn config_param_from_proof(
    reference: &BlockIdExt,
    info: &ton::lite_server::configinfo::ConfigInfo,
    param: u32,
) -> anyhow::Result<Option<Vec<u8>>> {
    anyhow::ensure!(
        &info.id == reference,
        "the answer is for block {}, not the requested {reference}",
        info.id
    );
    let state_proof = if info.state_proof.is_empty() {
        None
    } else {
        Some(rtos_block::read_single_root_boc(&info.state_proof)?)
    };
    let state_hash = proven_state_hash(reference, state_proof.as_ref())?;
    anyhow::ensure!(!info.config_proof.is_empty(), "the answer carries no configuration proof");
    let config_proof = rtos_block::read_single_root_boc(&info.config_proof)?;
    let state = proven_state(&config_proof, &state_hash)?;
    let config =
        state.read_custom()?.context("the configuration proof holds no masterchain state")?.config;
    if config.config(param)?.is_none() {
        return Ok(None);
    }
    Ok(Some(rtos_block_json::serialize_config_param(&config, param)?.into_bytes()))
}

#[async_trait::async_trait]
impl ClientAPI for ControlClientAdnl {
    async fn get_account_state(&mut self, address: &str) -> anyhow::Result<Account> {
        self.lite_account_state(address).await
    }

    async fn get_blockchain_config(&mut self) -> anyhow::Result<BlockchainConfigInfo> {
        let (_, info) = self.lite_config(None).await?;
        Ok(BlockchainConfigInfo { state_proof: info.state_proof, config_proof: info.config_proof })
    }

    async fn get_validator_config(&mut self) -> anyhow::Result<EngineValidatorConfig> {
        self.do_rq::<GetValidatorConfigRqRs>(&()).await
    }

    async fn get_config_param(&mut self, id: u32) -> anyhow::Result<Vec<u8>> {
        self.lite_config_param(id)
            .await?
            .with_context(|| format!("the proven configuration holds no parameter {id}"))
    }

    async fn get_config_param_opt(&mut self, id: u32) -> anyhow::Result<Option<Vec<u8>>> {
        self.lite_config_param(id).await
    }

    async fn sign(&mut self, rq: &SignRq) -> anyhow::Result<Vec<u8>> {
        self.do_rq::<SignRqRs>(rq).await
    }

    async fn generate_key_pair(&mut self) -> anyhow::Result<Vec<u8>> {
        self.do_rq::<GenerateKeyPairRqRs>(&()).await
    }

    async fn export_key_pub(&mut self, key_hash: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.do_rq::<ExportKeyPubRqRs>(&key_hash.to_vec()).await
    }

    async fn add_validator_perm_key(&mut self, rq: &AddValidatorPermKeyRq) -> anyhow::Result<()> {
        self.do_rq::<AddValidatorPermKeyRqRs>(rq).await
    }

    async fn add_validator_temp_key(&mut self, rq: &AddValidatorTempKeyRq) -> anyhow::Result<()> {
        self.do_rq::<AddValidatorTempKeyRqRs>(rq).await
    }

    async fn add_adnl_address(&mut self, rq: &AddAdnlAddressRq) -> anyhow::Result<()> {
        self.do_rq::<AddAdnlAddressRqRs>(rq).await
    }

    async fn add_validator_adnl_addr(&mut self, rq: &AddValidatorAdnlAddrRq) -> anyhow::Result<()> {
        self.do_rq::<AddValidatorAdnlAddrRqRs>(rq).await
    }

    async fn send_boc(&mut self, boc: &[u8]) -> anyhow::Result<()> {
        self.lite_send_boc(boc).await
    }

    async fn sign_shard_overlay_certificate(
        &mut self,
        rq: &SignShardOverlayCertificateRq,
    ) -> anyhow::Result<Vec<u8>> {
        self.do_rq::<SignShardOverlayCertificateRqRs>(rq).await
    }

    async fn import_shard_overlay_certificate(
        &mut self,
        rq: &ImportShardOverlayCertificateRq,
    ) -> anyhow::Result<()> {
        self.do_rq::<ImportShardOverlayCertificateRqRs>(rq).await
    }

    async fn set_ext_messages_broadcast_disabled(&mut self, disabled: bool) -> anyhow::Result<()> {
        self.do_rq::<SetExtMessagesBroadcastDisabledRqRs>(&disabled).await
    }
}

#[async_trait::async_trait]
impl Shutdown for ControlClientAdnl {
    async fn shutdown(&mut self) -> anyhow::Result<()> {
        ControlClientAdnl::shutdown(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adnl::common::Timeouts;
    use rtos_block::{Ed25519KeyOption, ZeroizingBytes};
    use std::time::{Duration, Instant};

    /// Verifies that connecting to an unreachable peer does not park the
    /// tokio worker thread, by running another async task concurrently on a
    /// single-worker runtime and asserting that the other task makes progress
    /// before the ADNL connect timeout elapses.
    ///
    /// With the legacy synchronous `AdnlClient::connect` this test would fail:
    /// the worker would be parked inside `socket2::Socket::connect_timeout`
    /// for the entire timeout window, the timer would not fire, and the probe
    /// would finish only after the connect attempt returned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn connect_to_unreachable_peer_does_not_starve_runtime() {
        // RFC 5737 TEST-NET-1: guaranteed unreachable.
        let blackhole = "192.0.2.1:12345".parse().unwrap();
        let timeouts = Timeouts::with_duration(Duration::from_millis(800));
        let server_key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
        let config = AdnlClientConfig::new(None, blackhole, server_key, timeouts);
        let mut client = ControlClientAdnl::new(config, 1);

        let start = Instant::now();

        let probe = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Instant::now()
        };
        let try_connect = async {
            let res = client.connect().await;
            assert!(res.is_err(), "connect to blackhole must fail");
            Instant::now()
        };

        let (probe_done, connect_done) = tokio::join!(probe, try_connect);

        let probe_elapsed = probe_done.duration_since(start);
        let connect_elapsed = connect_done.duration_since(start);

        // If the environment returns a near-instant connect error (e.g. a CI
        // sandbox without a default route, giving EHOSTUNREACH), the slow
        // path is not exercised and the starvation check is meaningless.
        // Skip rather than fail in that case.
        if connect_elapsed < Duration::from_millis(100) {
            eprintln!(
                "skipping starvation check: connect to {} returned in {:?} \
                 (environment does not block the route)",
                blackhole, connect_elapsed,
            );
            return;
        }

        assert!(
            probe_elapsed < Duration::from_millis(500),
            "probe took {probe_elapsed:?}; runtime appears starved by ADNL connect"
        );
        assert!(
            connect_elapsed >= Duration::from_millis(700),
            "connect returned in {connect_elapsed:?}, expected ~800ms timeout"
        );
    }
}

#[cfg(test)]
mod key_request_tests {
    use super::*;

    /// The reference engine reads the `ttl` field of the key requests as the
    /// absolute expiry, and its console sends the expiry unchanged.
    #[test]
    fn key_requests_send_the_absolute_expiry() {
        let perm = AddValidatorPermKeyRq {
            key_hash: vec![1; 32],
            election_date: 1000,
            expire_at: 2_000_000_001,
        };
        let query = AddValidatorPermKeyRqRs::serialize(&perm)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::AddValidatorPermanentKey>()
            .unwrap();
        assert_eq!((query.election_date, query.ttl), (1000, 2_000_000_001));
        let temp = AddValidatorTempKeyRq {
            perm_key_hash: vec![1; 32],
            key_hash: vec![2; 32],
            expire_at: -16,
        };
        let query = AddValidatorTempKeyRqRs::serialize(&temp)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::AddValidatorTempKey>()
            .unwrap();
        assert_eq!(query.ttl, -16);
        let addr = AddValidatorAdnlAddrRq {
            perm_key_hash: vec![1; 32],
            key_hash: vec![3; 32],
            expire_at: 5,
        };
        let query = AddValidatorAdnlAddrRqRs::serialize(&addr)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::AddValidatorAdnlAddress>()
            .unwrap();
        assert_eq!(query.ttl, 5);
    }
}

#[cfg(test)]
mod certificate_tests {
    use super::*;

    fn certificate() -> ton::overlay::Certificate {
        ton::overlay::certificate::Certificate {
            issued_by: ton::PublicKey::Pub_Ed25519(ton::pub_::publickey::Ed25519 {
                key: UInt256::from([7; 32]),
            }),
            expire_at: 5,
            max_size: -1,
            signature: vec![9; 64].into(),
        }
        .into_boxed()
    }

    #[test]
    fn certificate_requests_keep_wire_bit_patterns_and_bytes() {
        let rq = SignShardOverlayCertificateRq {
            workchain: 0,
            shard: i64::MIN,
            key_hash: vec![1; 32],
            expire_at: -5,
            max_size: u32::MAX,
        };
        let query = SignShardOverlayCertificateRqRs::serialize(&rq)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::SignShardOverlayCertificate>()
            .unwrap();
        assert_eq!((query.shard, query.expire_at, query.max_size), (i64::MIN, -5, -1));
        let bytes = serialize_boxed(&certificate()).unwrap();
        let reply =
            SignShardOverlayCertificateRqRs::deserialize(certificate().into_tl_object()).unwrap();
        assert_eq!(reply, bytes, "the reply is returned byte for byte");
        let import = ImportShardOverlayCertificateRq {
            workchain: -1,
            shard: i64::MIN,
            key_hash: vec![2; 32],
            certificate: bytes,
        };
        let query = ImportShardOverlayCertificateRqRs::serialize(&import)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::ImportShardOverlayCertificate>()
            .unwrap();
        assert_eq!(query.cert, certificate());
        let short = SignShardOverlayCertificateRq { key_hash: vec![1; 31], ..rq };
        assert!(SignShardOverlayCertificateRqRs::serialize(&short).is_err());
        let query = SetExtMessagesBroadcastDisabledRqRs::serialize(&true)
            .unwrap()
            .downcast::<ton::rpc::engine::validator::SetExtMessagesBroadcastDisabled>()
            .unwrap();
        assert_eq!(query.disabled, ton::Bool::BoolTrue);
    }
}

#[cfg(test)]
mod lite_answer_tests {
    //! Lite answers built as the node's lite server builds them: a state proof
    //! of each block's header and state update, the masterchain state proof
    //! of the shard's top block, and the shard state proof of the account.
    //! Every negative case changes one part a dishonest or broken node could
    //! change and keeps the rest valid.
    use super::*;
    use rtos_block::{
        AccountStatus, Block, BlockExtra, BlockInfo, BocWriter, ConfigParam15, ConfigParamEnum,
        ConfigParams, CurrencyCollection, McStateExtra, MerkleProof, MerkleUpdate, Serializable,
        ShardDescr, ShardIdent, ShardStateUnsplit, UsageTree, ValueFlow,
    };
    use std::collections::HashSet;

    fn address() -> MsgAddressInt {
        MsgAddressInt::from_str(
            "0:1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap()
    }

    fn other_address() -> MsgAddressInt {
        MsgAddressInt::from_str(
            "0:2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap()
    }

    fn boc(roots: Vec<Cell>) -> Vec<u8> {
        BocWriter::with_roots(roots).unwrap().write_to_vec().unwrap()
    }

    /// A block of `shard` committing to `state_root`, and the proof of its
    /// header and state update.
    fn block_over(shard: ShardIdent, seq_no: u32, state_root: &Cell) -> (BlockIdExt, Cell) {
        let mut info = BlockInfo::default();
        info.set_shard(shard.clone());
        info.set_seq_no(seq_no).unwrap();
        let update = MerkleUpdate::create(state_root, state_root).unwrap();
        let block =
            Block::with_params(0, info, ValueFlow::default(), update, BlockExtra::default())
                .unwrap();
        let root = block.serialize().unwrap();
        let usage = UsageTree::with_params(root.clone(), true);
        let used = Block::construct_from_cell(usage.root_cell()).unwrap();
        used.read_info().unwrap();
        assert_eq!(&used.read_state_update().unwrap().new_hash, state_root.repr_hash());
        let proof = MerkleProof::create_by_usage_tree(&root, &usage).unwrap();
        let id =
            BlockIdExt::with_params(shard, seq_no, root.repr_hash().clone(), UInt256::default());
        (id, proof.serialize().unwrap())
    }

    /// A proof of `root` that keeps the path `visit` reads.
    fn state_proof(root: &Cell, visit: impl Fn(&ShardStateUnsplit)) -> Cell {
        let usage = UsageTree::with_params(root.clone(), true);
        let used = ShardStateUnsplit::construct_from_cell(usage.root_cell()).unwrap();
        visit(&used);
        MerkleProof::create_by_usage_tree(root, &usage).unwrap().serialize().unwrap()
    }

    struct AccountAnswer {
        reference: BlockIdExt,
        answer: ton::lite_server::accountstate::AccountState,
        account_boc: Vec<u8>,
    }

    /// A basechain account answer for `address`, the account holding 7000
    /// with `last_trans_lt` when `present`.
    fn account_answer(address: &MsgAddressInt, last_trans_lt: u64, present: bool) -> AccountAnswer {
        let shard = ShardIdent::full(0);
        let mut state = ShardStateUnsplit::with_ident(shard.clone());
        let held = if present { address.clone() } else { other_address() };
        let account = rtos_block::Account::with_address_and_ballance(
            &held,
            &CurrencyCollection::with_coins(7_000),
        );
        let shard_account =
            rtos_block::ShardAccount::with_params(&account, UInt256::default(), last_trans_lt)
                .unwrap();
        state.insert_account(held.address(), &shard_account).unwrap();
        let shard_root = state.serialize().unwrap();
        let (shardblk, shard_block_proof) = block_over(shard.clone(), 5, &shard_root);
        let account_proof = state_proof(&shard_root, |used| {
            used.read_accounts().unwrap().account(address.address()).unwrap();
        });
        let account_boc = if present { boc(vec![account.serialize().unwrap()]) } else { vec![] };

        let mut extra = McStateExtra::default();
        let descr = ShardDescr {
            seq_no: shardblk.seq_no,
            root_hash: shardblk.root_hash.clone(),
            file_hash: shardblk.file_hash.clone(),
            ..ShardDescr::default()
        };
        extra.add_workchain(0, &descr).unwrap();
        let mut mc_state = ShardStateUnsplit::with_ident(ShardIdent::masterchain());
        mc_state.write_custom(Some(&extra)).unwrap();
        let mc_root = mc_state.serialize().unwrap();
        let (reference, mc_block_proof) = block_over(ShardIdent::masterchain(), 9, &mc_root);
        let shard_in_mc = state_proof(&mc_root, |used| {
            used.read_custom().unwrap().unwrap().shards().find_shard(&shard).unwrap().unwrap();
        });
        AccountAnswer {
            reference: reference.clone(),
            answer: ton::lite_server::accountstate::AccountState {
                id: reference,
                shardblk,
                shard_proof: boc(vec![mc_block_proof, shard_in_mc]),
                proof: boc(vec![shard_block_proof, account_proof]),
                state: account_boc.clone(),
            },
            account_boc,
        }
    }

    fn read(fixture: &AccountAnswer) -> anyhow::Result<Account> {
        account_from_lite_state(&address(), &fixture.reference, &fixture.answer)
    }

    #[test]
    fn account_answer_reads_the_proven_account_and_its_last_transaction() {
        let fixture = account_answer(&address(), 0x1234, true);
        let Account::ShardAccountState(account) = read(&fixture).unwrap() else {
            panic!("the account exists");
        };
        assert_eq!(account.status, AccountStatus::AccStateUninit);
        assert_eq!(account.balance, 7_000);
        assert_eq!(account.last_trans, 0x1234);
        assert_eq!(account.data, fixture.account_boc, "the account is returned as received");
    }

    #[test]
    fn a_proven_absent_account_does_not_exist() {
        let fixture = account_answer(&address(), 1, false);
        assert!(matches!(read(&fixture).unwrap(), Account::Nonexist));
    }

    #[test]
    fn an_empty_answer_without_a_proof_is_refused_not_taken_as_absence() {
        let mut fixture = account_answer(&address(), 1, true);
        fixture.answer.state.clear();
        let error = read(&fixture).unwrap_err().to_string();
        assert!(error.contains("carries no account state"), "{error}");
        // The empty default a lite server returns while it postpones a big
        // account carries no proof at all.
        fixture.answer.proof.clear();
        fixture.answer.shard_proof.clear();
        let error = read(&fixture).unwrap_err().to_string();
        assert!(error.contains("carries no"), "{error}");
    }

    #[test]
    fn account_bytes_other_than_the_proven_account_are_refused() {
        let mut fixture = account_answer(&address(), 1, true);
        let richer = rtos_block::Account::with_address_and_ballance(
            &address(),
            &CurrencyCollection::with_coins(9_000_000),
        );
        fixture.answer.state = boc(vec![richer.serialize().unwrap()]);
        let error = read(&fixture).unwrap_err().to_string();
        assert!(error.contains("not the account the proof holds"), "{error}");
        // An account claimed where the proven state holds none.
        let mut absent = account_answer(&address(), 1, false);
        absent.answer.state = fixture.answer.state.clone();
        let error = read(&absent).unwrap_err().to_string();
        assert!(error.contains("does not hold"), "{error}");
    }

    #[test]
    fn proofs_not_bound_to_the_reference_block_are_refused() {
        let good = account_answer(&address(), 1, true);
        let other = account_answer(&address(), 2, true);
        // An answer for another reference block.
        let mut wrong_id = account_answer(&address(), 1, true);
        wrong_id.reference = other.reference.clone();
        assert!(read(&wrong_id).unwrap_err().to_string().contains("not the requested"));
        // The shard-to-state proof of another state, under the right block.
        let mut swapped = account_answer(&address(), 1, true);
        let good_roots = rtos_block::read_boc(&good.answer.proof).unwrap().roots;
        let other_roots = rtos_block::read_boc(&other.answer.proof).unwrap().roots;
        swapped.answer.proof = boc(vec![good_roots[0].clone(), other_roots[1].clone()]);
        let error = read(&swapped).unwrap_err().to_string();
        assert!(error.contains("not a proof of the block's state"), "{error}");
        // A shard block the reference masterchain state does not name.
        let mut foreign = account_answer(&address(), 1, true);
        foreign.answer.shardblk = other.answer.shardblk.clone();
        foreign.answer.proof = other.answer.proof.clone();
        let error = read(&foreign).unwrap_err().to_string();
        assert!(error.contains("not the reference block's top block"), "{error}");
        // A block-to-state proof that is not a proof of the shard block.
        let mut header = account_answer(&address(), 1, true);
        let header_roots = rtos_block::read_boc(&header.answer.proof).unwrap().roots;
        let mc_roots = rtos_block::read_boc(&header.answer.shard_proof).unwrap().roots;
        header.answer.proof = boc(vec![mc_roots[0].clone(), header_roots[1].clone()]);
        let error = read(&header).unwrap_err().to_string();
        assert!(error.contains("is not a proof of block"), "{error}");
        // A missing shard proof for a basechain account.
        let mut no_shard = account_answer(&address(), 1, true);
        no_shard.answer.shard_proof.clear();
        assert!(read(&no_shard).unwrap_err().to_string().contains("no shard proof"));
        // A single-root proof has no state proof.
        let mut single = account_answer(&address(), 1, true);
        single.answer.proof = boc(vec![header_roots[0].clone()]);
        assert!(read(&single).unwrap_err().to_string().contains("not 2"));
        assert!(read(&good).is_ok());
    }

    /// A configuration answer for parameter 15 of a masterchain state, proved
    /// as the lite server proves it.
    fn config_answer(
        with_param: bool,
    ) -> (BlockIdExt, ton::lite_server::configinfo::ConfigInfo, String) {
        let param = ConfigParam15 {
            validators_elected_for: 65536,
            elections_start_before: 32768,
            elections_end_before: 8192,
            stake_held_for: 4096,
        };
        proven_config_answer(15, with_param.then_some(ConfigParamEnum::ConfigParam15(param)))
    }

    /// A configuration answer for parameter `index` proved as the lite server
    /// proves it; the configuration holds `param`, or only parameter 16 when
    /// `param` is `None`.
    fn proven_config_answer(
        index: u32,
        param: Option<ConfigParamEnum>,
    ) -> (BlockIdExt, ton::lite_server::configinfo::ConfigInfo, String) {
        let mut config = ConfigParams::default();
        let expected = match param {
            Some(param) => {
                config.set_config(param).unwrap();
                rtos_block_json::serialize_config_param(&config, index).unwrap()
            }
            None => {
                config.set_config(ConfigParamEnum::ConfigParam16(Default::default())).unwrap();
                String::new()
            }
        };
        let extra = McStateExtra { config, ..Default::default() };
        let mut state = ShardStateUnsplit::with_ident(ShardIdent::masterchain());
        state.write_custom(Some(&extra)).unwrap();
        let root = state.serialize().unwrap();
        let usage = UsageTree::with_params(root.clone(), true);
        let used = ShardStateUnsplit::construct_from_cell(usage.root_cell()).unwrap();
        let config = used.read_custom().unwrap().unwrap().config;
        let key = rtos_block::SliceData::load_builder(index.write_to_new_cell().unwrap()).unwrap();
        let subtrees: HashSet<UInt256> = config
            .config_params
            .get(key)
            .unwrap()
            .map(|leaf| leaf.cell().unwrap().repr_hash().clone())
            .into_iter()
            .collect();
        let proof = MerkleProof::create_with_subtrees(
            &root,
            |h| usage.contains(h),
            |h| subtrees.contains(h),
        )
        .unwrap();
        let (id, block_proof) = block_over(ShardIdent::masterchain(), 9, &root);
        let info = ton::lite_server::configinfo::ConfigInfo {
            mode: 0,
            id: id.clone(),
            state_proof: boc(vec![block_proof]),
            config_proof: proof.write_to_bytes().unwrap(),
        };
        (id, info, expected)
    }

    #[test]
    fn config_param_comes_from_the_proof_bound_to_the_reference_state() {
        let (reference, info, expected) = config_answer(true);
        let answer = config_param_from_proof(&reference, &info, 15).unwrap().unwrap();
        assert_eq!(String::from_utf8(answer).unwrap(), expected);
        assert!(expected.contains("65536"), "{expected}");
    }

    #[test]
    fn only_a_proven_configuration_shows_a_parameter_absent() {
        let (reference, info, _) = config_answer(false);
        assert!(config_param_from_proof(&reference, &info, 15).unwrap().is_none());
        // A configuration proof of another state under the reference block.
        let (_, other, _) = config_answer(true);
        let mut swapped = info.clone();
        swapped.config_proof = other.config_proof.clone();
        let error = config_param_from_proof(&reference, &swapped, 15).unwrap_err().to_string();
        assert!(error.contains("not a proof of the block's state"), "{error}");
        // No state proof for a block that is not a zerostate.
        let mut unproven = info.clone();
        unproven.state_proof.clear();
        let error = config_param_from_proof(&reference, &unproven, 15).unwrap_err().to_string();
        assert!(error.contains("no state proof"), "{error}");
        // No configuration proof at all.
        let mut empty = info.clone();
        empty.config_proof.clear();
        let error = config_param_from_proof(&reference, &empty, 15).unwrap_err().to_string();
        assert!(error.contains("no configuration proof"), "{error}");
        // An answer for another block.
        let error = config_param_from_proof(&other.id, &info, 15).unwrap_err().to_string();
        assert!(error.contains("not the requested"), "{error}");
    }

    /// The next validator set the elections runner reads: parameter 36 from
    /// the proof bound to the reference block, parsed as the provider parses
    /// it. Only a proven configuration without it means "no next set"; any
    /// other proof failure is an error, never "no next set".
    #[test]
    fn next_validator_set_is_read_only_from_a_proven_configuration() {
        use crate::config_params::parse_config_param_36;
        use rtos_block::{ConfigParam36, SigPubKey, ValidatorDescr, ValidatorSet};
        let set = ValidatorSet::new(
            100,
            200,
            1,
            vec![
                ValidatorDescr::with_params(SigPubKey::with_bytes([3; 32]), 7, None),
                ValidatorDescr::with_params(
                    SigPubKey::with_bytes([4; 32]),
                    9,
                    Some(UInt256::from([5; 32])),
                ),
            ],
        )
        .unwrap();
        let param = ConfigParamEnum::ConfigParam36(ConfigParam36 { next_validators: set.clone() });
        let (reference, info, _) = proven_config_answer(36, Some(param));
        let bytes = config_param_from_proof(&reference, &info, 36).unwrap().unwrap();
        assert_eq!(parse_config_param_36(&bytes).unwrap(), set);

        let (absent_reference, absent, _) = proven_config_answer(36, None);
        assert!(config_param_from_proof(&absent_reference, &absent, 36).unwrap().is_none());

        // A proof of another configuration, a missing state or configuration
        // proof, or an answer for another block is an error.
        let mut swapped = info.clone();
        swapped.config_proof = absent.config_proof.clone();
        let mut unproven = info.clone();
        unproven.state_proof.clear();
        let mut empty = absent.clone();
        empty.config_proof.clear();
        for (reference, answer) in [
            (&reference, &swapped),
            (&reference, &unproven),
            (&absent_reference, &empty),
            (&absent_reference, &info),
        ] {
            assert!(config_param_from_proof(reference, answer, 36).is_err());
        }
    }
}
