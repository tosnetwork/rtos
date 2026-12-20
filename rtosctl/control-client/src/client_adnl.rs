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
use common::auth_level::{Anchor, AnchorTrust, AuthFailure, Leveled};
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

/// A lite answer's value at its authentication level, together with the
/// exact answer bytes the node sent, in the network wire profile, so that
/// another verifier can check the same reply.
#[derive(Debug, Clone)]
pub struct LiteAnswer<T> {
    pub value: Leveled<T>,
    pub raw: Vec<u8>,
}

/// Configuration parameters by number, each `None` when the proven
/// configuration holds no such parameter.
pub type ConfigValues = Vec<(u32, Option<Vec<u8>>)>;

/// A transaction of a list bound by a hash chain to a trusted transaction,
/// with the block the node attributes it to. The protocol carries no proof
/// of that block, so the block id is only the node's claim.
#[derive(Debug, Clone)]
pub struct ChainedTransaction {
    pub transaction: rtos_block::Transaction,
    pub claimed_block: Leveled<BlockIdExt>,
}

/// The result of checking an answer's proofs: a failure that is not already
/// an authentication failure (a missing proof is reported as one where it is
/// found) means the proof is present but does not bind the value.
fn checked<T>(result: anyhow::Result<T>) -> anyhow::Result<T> {
    result.map_err(|error| {
        if AuthFailure::of(&error).is_some() {
            error
        } else {
            AuthFailure::rejected(format!("{error:#}")).into()
        }
    })
}

/// The error for an answer that lacks something authentication needs.
fn unauthenticatable(missing: impl Into<String>) -> anyhow::Error {
    AuthFailure::unauthenticatable(missing).into()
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
        Ok(self.lite_query_raw(function).await?.0)
    }

    async fn lite_query_raw<Q, A>(&mut self, function: &Q) -> anyhow::Result<(A, Vec<u8>)>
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
        Ok((downcast::<A>(object)?, answer))
    }

    /// The newest masterchain block the node reports. Nothing proves it: it
    /// is the node's own claim, and values proven against it carry
    /// [`AnchorTrust::EndpointReported`].
    pub async fn last_masterchain_block(&mut self) -> anyhow::Result<Leveled<BlockIdExt>> {
        let info: ton::lite_server::MasterchainInfo =
            self.lite_query(&ton::rpc::lite_server::GetMasterchainInfo).await?;
        Ok(Leveled::downloaded(info.only().last))
    }

    /// The node's newest masterchain block, used as the anchor of a query.
    async fn endpoint_reference(&mut self) -> anyhow::Result<BlockIdExt> {
        Ok(self.last_masterchain_block().await?.accept_unproven())
    }

    async fn lite_account_state(&mut self, address: &str) -> anyhow::Result<Leveled<Account>> {
        let reference = self.endpoint_reference().await?;
        let ((address, state), _) = self.query_account_state(&reference, address).await?;
        leveled_account(&address, &reference, &state, AnchorTrust::EndpointReported)
    }

    async fn query_account_state(
        &mut self,
        reference: &BlockIdExt,
        address: &str,
    ) -> anyhow::Result<((MsgAddressInt, ton::lite_server::accountstate::AccountState), Vec<u8>)>
    {
        anyhow::ensure!(
            reference.shard().is_masterchain(),
            "the reference block {reference} is not a masterchain block"
        );
        let address = MsgAddressInt::from_str(address)
            .map_err(|e| anyhow::anyhow!("bad account address {address}: {e}"))?;
        let account = ton::lite_server::accountid::AccountId {
            workchain: address.workchain_id(),
            id: UInt256::from_slice(&address.address().get_bytestring(0)),
        };
        let query = ton::rpc::lite_server::GetAccountState { id: reference.clone(), account };
        let (state, raw): (ton::lite_server::AccountState, _) = self.lite_query_raw(&query).await?;
        Ok(((address, state.only()), raw))
    }

    /// The state of the account at `address` in the masterchain block
    /// `reference`, which the caller already trusts, such as a historical
    /// block from an authenticated archive. The account is accepted only from
    /// the proofs bound to `reference`, as for the latest block.
    pub async fn account_state_at(
        &mut self,
        reference: &BlockIdExt,
        address: &str,
    ) -> anyhow::Result<LiteAnswer<Account>> {
        let ((address, state), raw) = self.query_account_state(reference, address).await?;
        let value = leveled_account(&address, reference, &state, AnchorTrust::CallerTrusted)?;
        Ok(LiteAnswer { value, raw })
    }

    /// The configuration parameters `params` of the masterchain block
    /// `reference`, which the caller already trusts, each `None` when the
    /// proven configuration holds no such parameter. Every value comes from
    /// the configuration proof bound to `reference`.
    pub async fn config_params_at(
        &mut self,
        reference: &BlockIdExt,
        params: &[u32],
    ) -> anyhow::Result<LiteAnswer<ConfigValues>> {
        anyhow::ensure!(
            reference.shard().is_masterchain(),
            "the reference block {reference} is not a masterchain block"
        );
        anyhow::ensure!(!params.is_empty(), "no configuration parameter was requested");
        let param_list = params
            .iter()
            .map(|param| {
                i32::try_from(*param).map_err(|_| anyhow::anyhow!("id value does not fit into i32"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let query =
            ton::rpc::lite_server::GetConfigParams { mode: 0, id: reference.clone(), param_list };
        let (info, raw): (ton::lite_server::ConfigInfo, _) = self.lite_query_raw(&query).await?;
        let value =
            leveled_config_params(reference, &info.only(), params, AnchorTrust::CallerTrusted)?;
        Ok(LiteAnswer { value, raw })
    }

    /// The transaction of the account at `address` with logical time `lt` in
    /// `block`, which the caller already trusts. The transaction is accepted
    /// only from the block proof bound to `block`; an answer without a
    /// transaction is an error, never a proven absence.
    pub async fn transaction_at(
        &mut self,
        block: &BlockIdExt,
        address: &str,
        lt: u64,
    ) -> anyhow::Result<LiteAnswer<rtos_block::Transaction>> {
        let address = MsgAddressInt::from_str(address)
            .map_err(|e| anyhow::anyhow!("bad account address {address}: {e}"))?;
        anyhow::ensure!(
            block.shard().contains_address(&address)?,
            "block {block} cannot hold account {address}"
        );
        let account = ton::lite_server::accountid::AccountId {
            workchain: address.workchain_id(),
            id: UInt256::from_slice(&address.address().get_bytestring(0)),
        };
        let lt_wire =
            i64::try_from(lt).map_err(|_| anyhow::anyhow!("logical time {lt} is out of range"))?;
        let query =
            ton::rpc::lite_server::GetOneTransaction { id: block.clone(), account, lt: lt_wire };
        let (info, raw): (ton::lite_server::TransactionInfo, _) =
            self.lite_query_raw(&query).await?;
        let value = leveled_transaction(block, &address, lt, &info.only())?;
        Ok(LiteAnswer { value, raw })
    }

    /// Up to `count` transactions of the account at `address`, newest first,
    /// starting from the transaction with logical time `lt` and hash `hash`,
    /// which the caller already trusts, for example from a proven account
    /// state. Every transaction must be the one its successor names, so the
    /// whole list is bound to the starting hash. The answer carries no proof
    /// of the block each transaction belongs to: those block ids are the
    /// node's claims, checked only to be of a shard that can hold the
    /// account, and each carries the downloaded level. Confirm a
    /// transaction's block with [`Self::transaction_at`].
    pub async fn transactions_from(
        &mut self,
        address: &str,
        lt: u64,
        hash: &UInt256,
        count: u32,
    ) -> anyhow::Result<LiteAnswer<Vec<ChainedTransaction>>> {
        anyhow::ensure!(count > 0, "at least one transaction must be requested");
        let address = MsgAddressInt::from_str(address)
            .map_err(|e| anyhow::anyhow!("bad account address {address}: {e}"))?;
        let account = ton::lite_server::accountid::AccountId {
            workchain: address.workchain_id(),
            id: UInt256::from_slice(&address.address().get_bytestring(0)),
        };
        let lt_wire =
            i64::try_from(lt).map_err(|_| anyhow::anyhow!("logical time {lt} is out of range"))?;
        let count_wire =
            i32::try_from(count).map_err(|_| anyhow::anyhow!("count {count} is out of range"))?;
        let query = ton::rpc::lite_server::GetTransactions {
            count: count_wire,
            account,
            lt: lt_wire,
            hash: hash.clone(),
        };
        let (list, raw): (ton::lite_server::TransactionList, _) =
            self.lite_query_raw(&query).await?;
        let value = leveled_chain(&address, lt, hash, count, &list.only())?;
        Ok(LiteAnswer { value, raw })
    }

    async fn lite_config(
        &mut self,
        param: Option<u32>,
    ) -> anyhow::Result<(BlockIdExt, ton::lite_server::configinfo::ConfigInfo)> {
        let reference = self.endpoint_reference().await?;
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
    async fn lite_config_param(&mut self, param: u32) -> anyhow::Result<Leveled<Option<Vec<u8>>>> {
        let (reference, info) = self.lite_config(Some(param)).await?;
        let value = checked(config_param_from_proof(&reference, &info, param))?;
        Ok(Leveled::proven(value, Anchor::Block(reference), AnchorTrust::EndpointReported))
    }

    async fn lite_send_boc(&mut self, boc: &[u8]) -> anyhow::Result<()> {
        let query = ton::rpc::lite_server::SendMessage { body: boc.to_vec() };
        let _: ton::lite_server::SendMsgStatus = self.lite_query(&query).await?;
        Ok(())
    }

    /// What a get-method of the account at `address` needs, bound by proofs
    /// to the node's newest masterchain block. That block is the node's own
    /// claim, so the value carries [`AnchorTrust::EndpointReported`].
    pub async fn get_method_state(
        &mut self,
        address: &str,
    ) -> anyhow::Result<Leveled<GetMethodState>> {
        let reference = self.endpoint_reference().await?;
        let (state, _) = self
            .query_get_method_state(
                &reference,
                address,
                GET_METHOD_CONFIG_MODE,
                AnchorTrust::EndpointReported,
            )
            .await?;
        Ok(state)
    }

    /// What a get-method of the account at `address` needs, bound by proofs
    /// to `reference`, which the caller already trusts, together with the
    /// exact answers the node sent. `config_mode` is the configuration query
    /// mode, normally [`GET_METHOD_CONFIG_MODE`]; a mode that leaves out part
    /// of the get-method context gives a state the method cannot run on.
    pub async fn get_method_state_at(
        &mut self,
        reference: &BlockIdExt,
        address: &str,
        config_mode: i32,
    ) -> anyhow::Result<(Leveled<GetMethodState>, GetMethodRaw)> {
        self.query_get_method_state(reference, address, config_mode, AnchorTrust::CallerTrusted)
            .await
    }

    async fn query_get_method_state(
        &mut self,
        reference: &BlockIdExt,
        address: &str,
        config_mode: i32,
        trust: AnchorTrust,
    ) -> anyhow::Result<(Leveled<GetMethodState>, GetMethodRaw)> {
        let ((address, account), account_raw) =
            self.query_account_state(reference, address).await?;
        let query =
            ton::rpc::lite_server::GetConfigAll { mode: config_mode, id: reference.clone() };
        let (config, config_raw): (ton::lite_server::ConfigInfo, _) =
            self.lite_query_raw(&query).await?;
        let value =
            checked(get_method_state_from_answers(&address, reference, &account, &config.only()))?;
        Ok((
            Leveled::proven(value, Anchor::Block(reference.clone()), trust),
            GetMethodRaw { account: account_raw, config: config_raw },
        ))
    }
}

/// The configuration query mode of [`ControlClientAdnl::get_method_state`]:
/// the libraries root (2), the previous-block history (128) and the
/// capabilities (512), on top of the whole configuration `getConfigAll`
/// always proves. These are the parts of the masterchain state a get-method
/// context reads, as the reference lite server extracts them for its own
/// get-method runs.
pub const GET_METHOD_CONFIG_MODE: i32 = 0x2 | 0x80 | 0x200;

/// The inputs of a get-method, every one bound by proofs to `reference`.
#[derive(Debug, Clone)]
pub struct GetMethodState {
    /// The masterchain block the proofs bind to.
    pub reference: BlockIdExt,
    /// The account's complete state: the answer's account cell, whose hash
    /// the account proof fixes.
    pub account: rtos_block::Account,
    /// The root of the masterchain state of `reference`, a virtual cell over
    /// the configuration proof. Only what the proof holds can be read: a
    /// pruned subtree, such as history the node left out, fails on access.
    pub mc_state: Cell,
    /// Creation time and logical time of the proven state.
    pub gen_utime: u32,
    pub gen_lt: u64,
}

/// The two answers a [`GetMethodState`] is read from, as the node sent them
/// in the network wire profile, so that another verifier can check the same
/// replies.
#[derive(Debug, Clone)]
pub struct GetMethodRaw {
    pub account: Vec<u8>,
    pub config: Vec<u8>,
}

fn lite_answer<A: rtos_api::AnyBoxedSerialize>(raw: &[u8], what: &str) -> anyhow::Result<A> {
    let object = WireProfile::T0.deserialize(raw)?;
    let object = match object.downcast::<ton::lite_server::Error>() {
        Ok(error) => {
            let error = error.only();
            anyhow::bail!("the {what} answer is an error: {} {}", error.code, error.message)
        }
        Err(object) => object,
    };
    downcast::<A>(object)
}

/// A [`GetMethodState`] from the exact answers of a node to the account and
/// configuration queries [`ControlClientAdnl::get_method_state_at`] sends,
/// checked as on receipt. `trust` states why the caller trusts `reference`.
pub fn get_method_state_from_raw(
    reference: &BlockIdExt,
    address: &str,
    account_raw: &[u8],
    config_raw: &[u8],
    trust: AnchorTrust,
) -> anyhow::Result<Leveled<GetMethodState>> {
    let address = MsgAddressInt::from_str(address)
        .map_err(|e| anyhow::anyhow!("bad account address {address}: {e}"))?;
    let account: ton::lite_server::AccountState = lite_answer(account_raw, "account state")?;
    let config: ton::lite_server::ConfigInfo = lite_answer(config_raw, "configuration")?;
    let value = checked(get_method_state_from_answers(
        &address,
        reference,
        &account.only(),
        &config.only(),
    ))?;
    Ok(Leveled::proven(value, Anchor::Block(reference.clone()), trust))
}

/// The get-method inputs two answers prove for `reference`: the account from
/// its account proof, and the masterchain state from the configuration proof
/// bound to the same block. The account must exist in the proven state; its
/// absence is proven, but no get-method can run on it.
fn get_method_state_from_answers(
    address: &MsgAddressInt,
    reference: &BlockIdExt,
    account: &ton::lite_server::accountstate::AccountState,
    config: &ton::lite_server::configinfo::ConfigInfo,
) -> anyhow::Result<GetMethodState> {
    let account = match account_from_lite_state(address, reference, account)? {
        Account::Nonexist => {
            anyhow::bail!("the proven state of {reference} holds no account {address}")
        }
        Account::ShardAccountState(state) => {
            rtos_block::Account::construct_from_bytes(&state.data)?
        }
    };
    anyhow::ensure!(
        &config.id == reference,
        "the configuration answer is for block {}, not the requested {reference}",
        config.id
    );
    let state_proof = if config.state_proof.is_empty() {
        None
    } else {
        Some(rtos_block::read_single_root_boc(&config.state_proof)?)
    };
    let state_hash = proven_state_hash(reference, state_proof.as_ref())?;
    if config.config_proof.is_empty() {
        return Err(unauthenticatable("the answer carries no configuration proof"));
    }
    let proof = rtos_block::MerkleProof::construct_from_cell(rtos_block::read_single_root_boc(
        &config.config_proof,
    )?)?;
    anyhow::ensure!(
        proof.hash == state_hash,
        "the configuration proof is not a proof of the state of {reference}"
    );
    let mc_state = proof.proof.virtualize(1);
    let state = rtos_block::ShardStateUnsplit::construct_from_cell(mc_state.clone())?;
    anyhow::ensure!(
        state.shard().is_masterchain() && state.seq_no() == reference.seq_no(),
        "the proven state is not the masterchain state of {reference}"
    );
    Ok(GetMethodState {
        reference: reference.clone(),
        account,
        mc_state,
        gen_utime: state.gen_time(),
        gen_lt: state.gen_lt(),
    })
}

/// The account an answer proves for `reference`, at the proven level with
/// the anchor trust the caller has for `reference`.
fn leveled_account(
    address: &MsgAddressInt,
    reference: &BlockIdExt,
    answer: &ton::lite_server::accountstate::AccountState,
    trust: AnchorTrust,
) -> anyhow::Result<Leveled<Account>> {
    let value = checked(account_from_lite_state(address, reference, answer))?;
    Ok(Leveled::proven(value, Anchor::Block(reference.clone()), trust))
}

/// The configuration parameters an answer proves for `reference`.
fn leveled_config_params(
    reference: &BlockIdExt,
    info: &ton::lite_server::configinfo::ConfigInfo,
    params: &[u32],
    trust: AnchorTrust,
) -> anyhow::Result<Leveled<ConfigValues>> {
    let value = checked(config_params_from_proof(reference, info, params))?;
    Ok(Leveled::proven(value, Anchor::Block(reference.clone()), trust))
}

/// The transaction an answer proves for `block`, which the caller trusts.
fn leveled_transaction(
    block: &BlockIdExt,
    address: &MsgAddressInt,
    lt: u64,
    answer: &ton::lite_server::transactioninfo::TransactionInfo,
) -> anyhow::Result<Leveled<rtos_block::Transaction>> {
    let value = checked(transaction_from_proof(block, address, lt, answer))?;
    Ok(Leveled::proven(value, Anchor::Block(block.clone()), AnchorTrust::CallerTrusted))
}

/// A transaction list bound by its hash chain to the trusted transaction
/// `lt`/`hash`. The block each entry names stays at the downloaded level.
fn leveled_chain(
    address: &MsgAddressInt,
    lt: u64,
    hash: &UInt256,
    count: u32,
    answer: &ton::lite_server::transactionlist::TransactionList,
) -> anyhow::Result<Leveled<Vec<ChainedTransaction>>> {
    let value = checked(transactions_from_chain(address, lt, hash, count, answer))?
        .into_iter()
        .map(|(block, transaction)| ChainedTransaction {
            transaction,
            claimed_block: Leveled::downloaded(block),
        })
        .collect();
    let anchor = Anchor::Transaction { lt, hash: hash.clone() };
    Ok(Leveled::proven(value, anchor, AnchorTrust::CallerTrusted))
}

/// The state root hash a block commits to, read from `state_proof`, a Merkle
/// proof of the block's header and state update whose root must be the
/// block's own root hash. A zerostate has no block: its root hash is the
/// state hash and its answer carries no state proof.
fn proven_state_hash(block: &BlockIdExt, state_proof: Option<&Cell>) -> anyhow::Result<UInt256> {
    let Some(state_proof) = state_proof else {
        if block.seq_no != 0 {
            return Err(unauthenticatable(format!(
                "the answer carries no state proof for block {block}"
            )));
        }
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

/// The transaction a `liteServer.transactionInfo` answer proves for the
/// account `address` at logical time `lt` in `block`: the proof must be a
/// Merkle proof of `block` whose header names the same shard and sequence
/// number, and whose account block references exactly the answered
/// transaction.
fn transaction_from_proof(
    block: &BlockIdExt,
    address: &MsgAddressInt,
    lt: u64,
    answer: &ton::lite_server::transactioninfo::TransactionInfo,
) -> anyhow::Result<rtos_block::Transaction> {
    anyhow::ensure!(
        &answer.id == block,
        "the answer is for block {}, not the requested {block}",
        answer.id
    );
    if answer.proof.is_empty() {
        return Err(unauthenticatable("the answer carries no block proof"));
    }
    if answer.transaction.is_empty() {
        return Err(unauthenticatable(format!(
            "the node reports no transaction {lt} of {address} in block {block}, and an absence is never proven"
        )));
    }
    let proof_root = rtos_block::read_single_root_boc(&answer.proof)?;
    let proof = rtos_block::MerkleProof::construct_from_cell(proof_root)?;
    anyhow::ensure!(proof.hash == block.root_hash, "the proof is not a proof of block {block}");
    let header: rtos_block::Block = proof.virtualize()?;
    let info = header.read_info()?;
    anyhow::ensure!(
        info.seq_no() == block.seq_no() && info.shard() == block.shard(),
        "the proven block header names a block other than {block}"
    );
    let root = rtos_block::read_single_root_boc(&answer.transaction)?;
    let transaction = rtos_block::Transaction::construct_from_cell(root)?;
    anyhow::ensure!(
        transaction.logical_time() == lt,
        "the answer holds transaction {}, not the requested {lt}",
        transaction.logical_time()
    );
    anyhow::ensure!(
        transaction.account_id() == address.address(),
        "the answer holds a transaction of another account"
    );
    rtos_block::check_transaction_proof(&proof, &transaction, &block.root_hash)?;
    Ok(transaction)
}

/// The transactions a `liteServer.transactionList` answer holds, checked as a
/// chain from the trusted starting point `lt`/`hash`: each transaction must
/// have exactly the expected hash and logical time, belong to `address`, and
/// come from a block of a shard that can hold the account. The next expected
/// transaction is the one the current transaction names as its predecessor.
fn transactions_from_chain(
    address: &MsgAddressInt,
    lt: u64,
    hash: &UInt256,
    count: u32,
    answer: &ton::lite_server::transactionlist::TransactionList,
) -> anyhow::Result<Vec<(BlockIdExt, rtos_block::Transaction)>> {
    anyhow::ensure!(!answer.ids.is_empty(), "the answer holds no transaction");
    anyhow::ensure!(
        u32::try_from(answer.ids.len()).is_ok_and(|len| len <= count),
        "the answer holds {} transactions, more than the requested {count}",
        answer.ids.len()
    );
    let roots = rtos_block::read_boc(&answer.transactions)?.roots;
    anyhow::ensure!(
        roots.len() == answer.ids.len(),
        "the answer holds {} transactions for {} block ids",
        roots.len(),
        answer.ids.len()
    );
    let account = address.address();
    let mut expected_lt = lt;
    let mut expected_hash = hash.clone();
    let mut chain = Vec::with_capacity(roots.len());
    for (block, root) in answer.ids.iter().zip(roots) {
        anyhow::ensure!(
            root.repr_hash() == &expected_hash,
            "transaction {expected_lt} of the chain has a hash other than its successor names"
        );
        let transaction = rtos_block::Transaction::construct_from_cell(root)?;
        anyhow::ensure!(
            transaction.logical_time() == expected_lt,
            "the chain holds transaction {} where {expected_lt} was expected",
            transaction.logical_time()
        );
        anyhow::ensure!(
            transaction.account_id() == account,
            "the chain holds a transaction of another account"
        );
        anyhow::ensure!(
            block.shard().contains_address(address)?,
            "transaction {expected_lt} is attributed to block {block}, which cannot hold the account"
        );
        expected_lt = transaction.prev_trans_lt();
        expected_hash = transaction.prev_trans_hash().clone();
        chain.push((block.clone(), transaction));
    }
    Ok(chain)
}

fn proof_roots(bytes: &[u8], what: &str) -> anyhow::Result<Vec<Cell>> {
    if bytes.is_empty() {
        return Err(unauthenticatable(format!("the answer carries no {what}")));
    }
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
    if answer.state.is_empty() {
        return Err(unauthenticatable(
            "the proven state holds the account but the answer carries no account state",
        ));
    }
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
    let mut values = config_params_from_proof(reference, info, &[param])?;
    Ok(values.pop().and_then(|(_, value)| value))
}

/// Each of `params` from one configuration answer for `reference`, bound once
/// to the reference block's state; a parameter is `None` only when the proven
/// configuration holds no such parameter.
fn config_params_from_proof(
    reference: &BlockIdExt,
    info: &ton::lite_server::configinfo::ConfigInfo,
    params: &[u32],
) -> anyhow::Result<Vec<(u32, Option<Vec<u8>>)>> {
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
    if info.config_proof.is_empty() {
        return Err(unauthenticatable("the answer carries no configuration proof"));
    }
    let config_proof = rtos_block::read_single_root_boc(&info.config_proof)?;
    let state = proven_state(&config_proof, &state_hash)?;
    let config =
        state.read_custom()?.context("the configuration proof holds no masterchain state")?.config;
    params
        .iter()
        .map(|&param| {
            if config.config(param)?.is_none() {
                return Ok((param, None));
            }
            Ok((param, Some(rtos_block_json::serialize_config_param(&config, param)?.into_bytes())))
        })
        .collect()
}

#[async_trait::async_trait]
impl ClientAPI for ControlClientAdnl {
    async fn get_account_state(&mut self, address: &str) -> anyhow::Result<Leveled<Account>> {
        self.lite_account_state(address).await
    }

    async fn get_blockchain_config(&mut self) -> anyhow::Result<Leveled<BlockchainConfigInfo>> {
        let (_, info) = self.lite_config(None).await?;
        Ok(Leveled::downloaded(BlockchainConfigInfo {
            state_proof: info.state_proof,
            config_proof: info.config_proof,
        }))
    }

    async fn get_validator_config(&mut self) -> anyhow::Result<EngineValidatorConfig> {
        self.do_rq::<GetValidatorConfigRqRs>(&()).await
    }

    async fn get_config_param(&mut self, id: u32) -> anyhow::Result<Leveled<Vec<u8>>> {
        self.lite_config_param(id).await?.try_map(|value| {
            value.with_context(|| format!("the proven configuration holds no parameter {id}"))
        })
    }

    async fn get_config_param_opt(&mut self, id: u32) -> anyhow::Result<Leveled<Option<Vec<u8>>>> {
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

    /// Several parameters read from one answer are each bound to the
    /// reference state: present ones carry their value, absent ones are
    /// `None`, and the whole answer is refused when it is bound to another
    /// block or state.
    #[test]
    fn several_config_params_come_from_one_proof_bound_to_the_reference() {
        let (reference, info, expected) = config_answer(true);
        let values = config_params_from_proof(&reference, &info, &[15, 16]).unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].0, 15);
        assert_eq!(values[0].1.as_deref().map(String::from_utf8_lossy), Some(expected.into()));
        assert_eq!(values[1], (16, None));
        let (_, other, _) = config_answer(false);
        let error = config_params_from_proof(&other.id, &info, &[15, 16]).unwrap_err().to_string();
        assert!(error.contains("not the requested"), "{error}");
        let mut swapped = info.clone();
        swapped.config_proof = other.config_proof.clone();
        let error =
            config_params_from_proof(&reference, &swapped, &[15, 16]).unwrap_err().to_string();
        assert!(error.contains("not a proof of the block's state"), "{error}");
    }

    /// A historical query names a masterchain reference and at least one
    /// parameter; anything else is refused before any request is sent.
    #[tokio::test]
    async fn historical_queries_require_a_masterchain_reference() {
        use adnl::common::Timeouts;
        use rtos_block::{Ed25519KeyOption, ZeroizingBytes};
        let unreachable = "192.0.2.1:12345".parse().unwrap();
        let timeouts = Timeouts::with_duration(std::time::Duration::from_secs(30));
        let server_key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
        let config = AdnlClientConfig::new(None, unreachable, server_key, timeouts);
        let mut client = ControlClientAdnl::new(config, 1);
        let shard_block = account_answer(&address(), 1, true).answer.shardblk;
        let started = std::time::Instant::now();
        let error = client
            .account_state_at(&shard_block, &address().to_string())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a masterchain block"), "{error}");
        let error = client.config_params_at(&shard_block, &[15]).await.unwrap_err().to_string();
        assert!(error.contains("not a masterchain block"), "{error}");
        let (reference, _, _) = config_answer(true);
        let error = client.config_params_at(&reference, &[]).await.unwrap_err().to_string();
        assert!(error.contains("no configuration parameter"), "{error}");
        assert!(client.adnl.is_none(), "no connection was attempted");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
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

    fn auth_failure(result: anyhow::Result<impl std::fmt::Debug>) -> AuthFailure {
        let error = result.unwrap_err();
        AuthFailure::of(&error).cloned().unwrap_or_else(|| panic!("not classified: {error:#}"))
    }

    /// A proven account carries the anchor and the trust its caller has in
    /// it. Only the caller's own anchor or a final-authenticated one passes
    /// `require_final`; the node's reported head is proven but not final.
    #[test]
    fn proven_accounts_carry_their_anchor_and_trust() {
        use common::auth_level::AuthLevel;
        let good = account_answer(&address(), 1, true);
        for trust in [AnchorTrust::CallerTrusted, AnchorTrust::EndpointReported] {
            let value = leveled_account(&address(), &good.reference, &good.answer, trust).unwrap();
            let anchor = Anchor::Block(good.reference.clone());
            assert_eq!(value.level(), &AuthLevel::Proven { anchor, trust });
            assert!(value.clone().require_proof().is_ok());
            assert!(matches!(value.require_final(), Err(AuthFailure::InsufficientLevel { .. })));
        }
    }

    /// Every way an account answer can lack a proof is reported as not
    /// authenticatable; every way a present proof can fail to bind the
    /// account is reported as rejected. Neither is ever an absent account.
    #[test]
    fn account_answers_tell_a_missing_proof_from_a_rejected_one() {
        let leveled = |fixture: &AccountAnswer| {
            leveled_account(
                &address(),
                &fixture.reference,
                &fixture.answer,
                AnchorTrust::CallerTrusted,
            )
        };
        let mut no_state = account_answer(&address(), 1, true);
        no_state.answer.state.clear();
        let mut no_proof = account_answer(&address(), 1, true);
        no_proof.answer.proof.clear();
        let mut no_shard_proof = account_answer(&address(), 1, true);
        no_shard_proof.answer.shard_proof.clear();
        let mut postponed = account_answer(&address(), 1, true);
        postponed.answer.state.clear();
        postponed.answer.proof.clear();
        postponed.answer.shard_proof.clear();
        for fixture in [&no_state, &no_proof, &no_shard_proof, &postponed] {
            let failure = auth_failure(leveled(fixture));
            assert!(matches!(failure, AuthFailure::Unauthenticatable { .. }), "{failure}");
        }
        let other = account_answer(&address(), 2, true);
        let mut wrong_id = account_answer(&address(), 1, true);
        wrong_id.reference = other.reference.clone();
        let mut foreign = account_answer(&address(), 1, true);
        foreign.answer.shardblk = other.answer.shardblk.clone();
        foreign.answer.proof = other.answer.proof.clone();
        let mut claimed = account_answer(&address(), 1, false);
        claimed.answer.state = other.answer.state.clone();
        for fixture in [&wrong_id, &foreign, &claimed] {
            let failure = auth_failure(leveled(fixture));
            assert!(matches!(failure, AuthFailure::Rejected { .. }), "{failure}");
        }
    }

    #[test]
    fn config_answers_tell_a_missing_proof_from_a_rejected_one() {
        use common::auth_level::AuthLevel;
        let (reference, info, _) = config_answer(true);
        let value =
            leveled_config_params(&reference, &info, &[15], AnchorTrust::CallerTrusted).unwrap();
        let anchor = Anchor::Block(reference.clone());
        assert_eq!(value.level(), &AuthLevel::Proven { anchor, trust: AnchorTrust::CallerTrusted });
        let read = |info: &ton::lite_server::configinfo::ConfigInfo| {
            leveled_config_params(&reference, info, &[15], AnchorTrust::EndpointReported)
        };
        let mut no_state_proof = info.clone();
        no_state_proof.state_proof.clear();
        let mut no_config_proof = info.clone();
        no_config_proof.config_proof.clear();
        for unproven in [&no_state_proof, &no_config_proof] {
            let failure = auth_failure(read(unproven));
            assert!(matches!(failure, AuthFailure::Unauthenticatable { .. }), "{failure}");
        }
        let (_, other, _) = config_answer(false);
        let mut swapped = info.clone();
        swapped.config_proof = other.config_proof.clone();
        let failure = auth_failure(read(&swapped));
        assert!(matches!(failure, AuthFailure::Rejected { .. }), "{failure}");
        let failure = auth_failure(leveled_config_params(
            &other.id,
            &info,
            &[15],
            AnchorTrust::CallerTrusted,
        ));
        assert!(matches!(failure, AuthFailure::Rejected { .. }), "{failure}");
    }
}

#[cfg(test)]
mod history_answer_tests {
    //! Answers captured from a node serving a history built by archive
    //! import: transaction 673000001 of one workchain account from shard block
    //! (0,4000000000000000,603), and the newest page of that account's
    //! transaction list. Every negative case changes one part of a real
    //! answer and keeps the rest as the node sent it.
    use super::*;
    use rtos_block::{BocWriter, GetRepresentationHash, ShardIdent};

    const ONE_TRANSACTION: &[u8] = include_bytes!("test_data/archive_history/one_transaction.tl");
    const TRANSACTION_PAGE: &[u8] = include_bytes!("test_data/archive_history/transaction_page.tl");
    const ACCOUNT: &str = "0:0202A9715594F2BED466BA3463DF56E5758C391FC29F50676B727B8F17E7BE99";
    const TRANSACTION_LT: u64 = 673_000_001;
    const TRANSACTION_HASH: &str =
        "963B6E8FC93D1E4ADAD2A02129D9D7BC4CDEEFD196773770407D696B6DAEA250";
    const NEWEST_LT: u64 = 1_050_000_001;
    const NEWEST_HASH: &str = "B82128F26AE980F8E93F2BDEBD1D2199BB89A1E339B4CF2C81859297508190F9";

    fn hash(hex: &str) -> UInt256 {
        UInt256::from_str(hex).unwrap()
    }

    fn address() -> MsgAddressInt {
        MsgAddressInt::from_str(ACCOUNT).unwrap()
    }

    fn block_603() -> BlockIdExt {
        BlockIdExt::with_params(
            ShardIdent::with_tagged_prefix(0, 0x4000_0000_0000_0000).unwrap(),
            603,
            hash("DD37451CF7DBCF70924C5C1EF4D88A2CD6C888E2F05841D0B68BB4AF8819296B"),
            hash("CCAC6F13C3F3D8329A4236C62EB43DC481ED5BE5085CAA9A27B7F77E85FC2159"),
        )
    }

    fn one_transaction() -> ton::lite_server::transactioninfo::TransactionInfo {
        let object = WireProfile::T0.deserialize(ONE_TRANSACTION).unwrap();
        downcast::<ton::lite_server::TransactionInfo>(object).unwrap().only()
    }

    fn page() -> ton::lite_server::transactionlist::TransactionList {
        let object = WireProfile::T0.deserialize(TRANSACTION_PAGE).unwrap();
        downcast::<ton::lite_server::TransactionList>(object).unwrap().only()
    }

    fn boc(roots: Vec<Cell>) -> Vec<u8> {
        BocWriter::with_roots(roots).unwrap().write_to_vec().unwrap()
    }

    #[test]
    fn a_historical_transaction_is_accepted_from_its_block_proof() {
        let transaction =
            transaction_from_proof(&block_603(), &address(), TRANSACTION_LT, &one_transaction())
                .unwrap();
        assert_eq!(transaction.hash().unwrap(), hash(TRANSACTION_HASH));
        assert_eq!(transaction.logical_time(), TRANSACTION_LT);
    }

    #[test]
    fn a_transaction_answer_for_another_block_is_refused() {
        let mut answer = one_transaction();
        answer.id.seq_no += 1;
        assert!(transaction_from_proof(&block_603(), &address(), TRANSACTION_LT, &answer).is_err());

        // The node names the requested block, but the proof is of another one.
        let mut other = block_603();
        other.root_hash = hash(TRANSACTION_HASH);
        let mut answer = one_transaction();
        answer.id = other.clone();
        assert!(transaction_from_proof(&other, &address(), TRANSACTION_LT, &answer).is_err());

        // The right root hash under another sequence number: the proven
        // header names block 603, not the requested one.
        let mut renumbered = block_603();
        renumbered.seq_no = 604;
        let mut answer = one_transaction();
        answer.id = renumbered.clone();
        assert!(transaction_from_proof(&renumbered, &address(), TRANSACTION_LT, &answer).is_err());
    }

    #[test]
    fn a_transaction_of_another_time_or_account_is_refused() {
        let answer = one_transaction();
        let block = block_603();
        assert!(transaction_from_proof(&block, &address(), TRANSACTION_LT + 1, &answer).is_err());
        let neighbour = MsgAddressInt::from_str(
            "0:0300000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert!(block.shard().contains_address(&neighbour).unwrap());
        assert!(transaction_from_proof(&block, &neighbour, TRANSACTION_LT, &answer).is_err());
    }

    #[test]
    fn an_answer_without_its_transaction_or_proof_is_refused() {
        let mut answer = one_transaction();
        answer.transaction.clear();
        assert!(transaction_from_proof(&block_603(), &address(), TRANSACTION_LT, &answer).is_err());
        let mut answer = one_transaction();
        answer.proof.clear();
        assert!(transaction_from_proof(&block_603(), &address(), TRANSACTION_LT, &answer).is_err());
    }

    #[test]
    fn a_transaction_the_proof_does_not_hold_is_refused() {
        // A real transaction of the same account from another block, sent
        // with this block's proof and claimed for its own logical time.
        let list = page();
        let foreign = rtos_block::read_boc(&list.transactions).unwrap().roots.remove(0);
        let foreign_lt =
            rtos_block::Transaction::construct_from_cell(foreign.clone()).unwrap().logical_time();
        let mut answer = one_transaction();
        answer.transaction = boc(vec![foreign]);
        assert!(transaction_from_proof(&block_603(), &address(), foreign_lt, &answer).is_err());
    }

    #[test]
    fn a_transaction_chain_is_bound_to_its_starting_hash() {
        let chain = transactions_from_chain(&address(), NEWEST_LT, &hash(NEWEST_HASH), 16, &page())
            .unwrap();
        assert_eq!(chain.len(), 16);
        assert_eq!(chain[0].1.hash().unwrap(), hash(NEWEST_HASH));
        for pair in chain.windows(2) {
            assert_eq!(pair[0].1.prev_trans_hash(), &pair[1].1.hash().unwrap());
            assert_eq!(pair[0].1.prev_trans_lt(), pair[1].1.logical_time());
            assert!(pair[0].0.shard().contains_address(&address()).unwrap());
        }
    }

    #[test]
    fn a_chain_with_another_start_or_a_broken_link_is_refused() {
        let start = hash(NEWEST_HASH);
        assert!(
            transactions_from_chain(&address(), NEWEST_LT, &hash(TRANSACTION_HASH), 16, &page())
                .is_err()
        );
        assert!(transactions_from_chain(&address(), NEWEST_LT + 1, &start, 16, &page()).is_err());
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 15, &page()).is_err());
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 0, &page()).is_err());

        // One transaction left out of the middle of the chain.
        let mut gapped = page();
        let mut roots = rtos_block::read_boc(&gapped.transactions).unwrap().roots;
        roots.remove(5);
        gapped.ids.remove(5);
        gapped.transactions = boc(roots);
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 16, &gapped).is_err());

        // Two neighbours swapped.
        let mut swapped = page();
        let mut roots = rtos_block::read_boc(&swapped.transactions).unwrap().roots;
        roots.swap(3, 4);
        swapped.transactions = boc(roots);
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 16, &swapped).is_err());

        // A transaction attributed to a block of a shard that cannot hold
        // the account.
        let mut misplaced = page();
        misplaced.ids[0].shard_id =
            ShardIdent::with_tagged_prefix(0, 0xc000_0000_0000_0000).unwrap();
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 16, &misplaced).is_err());

        // Fewer block ids than transactions.
        let mut short = page();
        short.ids.pop();
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 16, &short).is_err());

        // An empty list.
        let mut empty = page();
        empty.ids.clear();
        empty.transactions = boc(Vec::new());
        assert!(transactions_from_chain(&address(), NEWEST_LT, &start, 16, &empty).is_err());
    }

    fn auth_failure(result: anyhow::Result<impl std::fmt::Debug>) -> AuthFailure {
        let error = result.unwrap_err();
        AuthFailure::of(&error).cloned().unwrap_or_else(|| panic!("not classified: {error:#}"))
    }

    /// A transaction read from its block proof is proven to the caller's
    /// block. A missing proof, or a missing transaction the node claims is
    /// absent, cannot be authenticated; a proof of something else is
    /// rejected.
    #[test]
    fn transaction_answers_carry_their_level_and_failure_kind() {
        use common::auth_level::AuthLevel;
        let value =
            leveled_transaction(&block_603(), &address(), TRANSACTION_LT, &one_transaction())
                .unwrap();
        assert_eq!(
            value.level(),
            &AuthLevel::Proven {
                anchor: Anchor::Block(block_603()),
                trust: AnchorTrust::CallerTrusted
            }
        );
        let mut no_transaction = one_transaction();
        no_transaction.transaction.clear();
        let mut no_proof = one_transaction();
        no_proof.proof.clear();
        for answer in [&no_transaction, &no_proof] {
            let failure =
                auth_failure(leveled_transaction(&block_603(), &address(), TRANSACTION_LT, answer));
            assert!(matches!(failure, AuthFailure::Unauthenticatable { .. }), "{failure}");
        }
        let failure = auth_failure(leveled_transaction(
            &block_603(),
            &address(),
            TRANSACTION_LT + 1,
            &one_transaction(),
        ));
        assert!(matches!(failure, AuthFailure::Rejected { .. }), "{failure}");
    }

    /// A transaction list is proven to its starting transaction, but the
    /// block each entry names is only downloaded: requiring a proof of it
    /// reports it as not authenticatable.
    #[test]
    fn a_chain_is_proven_to_its_start_but_its_block_ids_are_only_downloaded() {
        use common::auth_level::AuthLevel;
        let start = hash(NEWEST_HASH);
        let chain = leveled_chain(&address(), NEWEST_LT, &start, 16, &page()).unwrap();
        assert_eq!(
            chain.level(),
            &AuthLevel::Proven {
                anchor: Anchor::Transaction { lt: NEWEST_LT, hash: start.clone() },
                trust: AnchorTrust::CallerTrusted
            }
        );
        let entries = chain.accept_unproven();
        assert_eq!(entries.len(), 16);
        for entry in entries {
            assert_eq!(entry.claimed_block.level(), &AuthLevel::Downloaded);
            assert!(matches!(
                entry.claimed_block.require_proof(),
                Err(AuthFailure::Unauthenticatable { .. })
            ));
        }
        let mut gapped = page();
        let mut roots = rtos_block::read_boc(&gapped.transactions).unwrap().roots;
        roots.remove(3);
        gapped.ids.remove(3);
        gapped.transactions = boc(roots);
        let failure = auth_failure(leveled_chain(&address(), NEWEST_LT, &start, 16, &gapped));
        assert!(matches!(failure, AuthFailure::Rejected { .. }), "{failure}");
    }
}
