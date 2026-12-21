// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Own decisions are separate from peer caches. The production signer is a
//! `SessionSigner`, the custody store the committee descriptor records for this
//! validator; it journals into a schema-4 namespace it owns. Synchronous waits
//! run on the session thread, never on the independent storage worker or a
//! storage callback. A write the storage reports as failed poisons this
//! coordinator, because its outcome on disk is unknown; a signature the custody
//! store refuses drops only that decision.
//!
//! A write that is merely slow is not a failure. The reference awaits its
//! journal writes without any deadline. Here the session thread waits a
//! bounded time, and a process pause (SIGSTOP, a paused VM) does not count
//! toward that bound. If the bound still runs out, the write stays pending: the
//! decision is not signed, nothing is poisoned, and every later decision first
//! settles that write. It is committed to memory once storage confirms it, and
//! it poisons the coordinator only if storage reports it failed. No decision is
//! admitted while a write's outcome is unknown, so a write that lands late can
//! never conflict with a later decision.
//!
//! Remaining differences from the reference node: own candidates are journalled
//! here (kind 3) although the reference journals only votes, and a journal write
//! failure stops every later decision of the session where the reference drops
//! only the affected vote.
use crate::{block::SlotIndex, database::SimplexDbPtr, simplex_state::Vote, utils};
use consensus_common::ValidatorIdentity;
use rtos_api::{
    ton::consensus::{simplex, CandidateData},
    IntoBoxed,
};
use rtos_block::{error, fail, Result, ShardIdent, UInt256};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) const PREFIX: &[u8; 4] = b"RSJ1";
const HEADER: &[u8] = b"RSJ1H";
/// Production journals carry neither a persisted retirement latch nor the key
/// deadline in their binding: the custody store owns the deadline and the
/// process-global retirement registry owns retirement, as in the reference.
pub(crate) const PRODUCTION_SCHEMA: u32 = 4;
/// Ownership marker of a production journal, inside the session namespace.
pub(crate) const OWNER_FILE: &str = "signer.owner";
const MAX_RECORD: usize = 64 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);
/// One wait for a journal write. The budget of a wait is consumed in steps,
/// and no step counts for more than [`WAIT_STEP_CAP`], so a process that was
/// stopped while it waited does not find its whole budget spent.
const WAIT_STEP: Duration = Duration::from_millis(200);
const WAIT_STEP_CAP: Duration = Duration::from_millis(400);

/// Wait up to `budget` of counted time for a storage result. Each step counts
/// at least [`WAIT_STEP`], so a result that answers at once still runs the
/// budget out, and at most [`WAIT_STEP_CAP`], so a pause of the whole process
/// counts as one step. `None` means the result is still pending.
fn wait_counted<T>(
    result: &consensus_common::StorageAsyncResultPtr<T>,
    budget: Duration,
) -> Option<Result<T>> {
    let mut counted = Duration::ZERO;
    loop {
        let step_started = Instant::now();
        if let Some(outcome) = result.wait_timeout(WAIT_STEP) {
            return Some(outcome);
        }
        counted = counted.saturating_add(step_started.elapsed().clamp(WAIT_STEP, WAIT_STEP_CAP));
        if counted >= budget {
            return None;
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SigningBinding {
    pub schema: u32,
    /// Required constructor-domain binding; absent historical headers fail closed.
    pub wire_profile: u8,
    pub global_id: i32,
    pub zerostate_workchain: i32,
    pub zerostate_root: [u8; 32],
    pub zerostate_file: [u8; 32],
    pub profile: [u8; 32],
    pub session: [u8; 32],
    pub committee: [u8; 32],
    pub validator: [u8; 32],
    pub algorithm: u32,
    pub key_id: [u8; 32],
    pub public_key: Vec<u8>,
    /// Internal metadata. A production namespace always uses generation 1; it
    /// is not a rollback-prevention mechanism.
    pub generation: u64,
    /// Present in schemas 2 and 3 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<u64>,
    pub shard_workchain: i32,
    pub shard_prefix: u64,
    /// Carrier envelope version. This retains the schema-2 meaning.
    pub protocol: u32,
    /// Schema 3 independently binds the typed Param30 protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simplex_protocol: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_adnl: Option<[u8; 32]>,
    pub local_index: u32,
    pub validator_count: u32,
    pub slots_per_window: u32,
}

impl SigningBinding {
    /// Construct schema 3 solely from an authenticated runtime. Provisioning and
    /// custody remain separate capabilities; this does not enable a signer.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    pub(crate) fn from_authenticated_runtime(
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
        generation: u64,
        expire_at: u64,
    ) -> Result<Self> {
        Self::for_runtime(runtime, 3, generation, Some(expire_at))
    }
    /// The production binding: schema 4, generation 1, no deadline.
    pub(crate) fn production(
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    ) -> Result<Self> {
        Self::for_runtime(runtime, PRODUCTION_SCHEMA, 1, None)
    }
    /// The binding `runtime` implies for an existing header's schema.
    pub(crate) fn for_runtime(
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
        schema: u32,
        generation: u64,
        expire_at: Option<u64>,
    ) -> Result<Self> {
        if schema != 3 && schema != PRODUCTION_SCHEMA {
            fail!("Authenticated runtime has no signing binding schema {schema}");
        }
        let consensus_common::session_runtime::LocalRole::Validator(index) = runtime.local_role()
        else {
            fail!("Observer cannot own a signing journal");
        };
        let member = runtime
            .committee()
            .get(index as usize)
            .ok_or_else(|| error!("Runtime validator index is outside committee"))?;
        let identity = ValidatorIdentity::from_descriptor(member)?;
        let key =
            identity.pq_key().ok_or_else(|| error!("Authenticated journal requires PQ key"))?;
        let pin = runtime.pin();
        let binding = Self {
            schema,
            wire_profile: runtime.wire_profile() as u8,
            global_id: pin.global_id,
            zerostate_workchain: pin.zerostate.shard().workchain_id(),
            zerostate_root: *pin.zerostate.root_hash().as_array(),
            zerostate_file: *pin.zerostate.file_hash().as_array(),
            profile: *runtime.profile().as_array(),
            session: *runtime.session_id().as_array(),
            committee: *runtime.committee_digest()?.as_array(),
            validator: *identity.id().data(),
            algorithm: u32::from(key.algorithm_id),
            key_id: *key.key_id.as_array(),
            public_key: key.public_key.clone(),
            generation,
            expire_at,
            shard_workchain: runtime.shard().workchain_id(),
            shard_prefix: runtime.shard().shard_prefix_with_tag(),
            protocol: runtime.carrier_version(),
            simplex_protocol: Some(runtime.protocol().version()),
            local_adnl: Some(*runtime.local_adnl().data()),
            local_index: index,
            validator_count: runtime.committee().len().try_into()?,
            slots_per_window: runtime.slots_per_leader_window(),
        };
        binding.validate_schema()?;
        Ok(binding)
    }

    fn validate_schema(&self) -> Result<()> {
        match (self.schema, self.simplex_protocol, self.local_adnl, self.expire_at) {
            (2, None, None, Some(_)) => Ok(()),
            (3, Some(protocol), Some(adnl), Some(_)) if protocol <= 2 && adnl != [0; 32] => Ok(()),
            (PRODUCTION_SCHEMA, Some(protocol), Some(adnl), None)
                if protocol <= 2 && adnl != [0; 32] && self.generation == 1 =>
            {
                Ok(())
            }
            _ => fail!("unsupported or inconsistent signing binding schema"),
        }
    }
    fn production_schema(&self) -> bool {
        self.schema == PRODUCTION_SCHEMA
    }

    fn wire(&self) -> Result<rtos_api::WireProfile> {
        match self.wire_profile {
            0 => Ok(rtos_api::WireProfile::Legacy),
            1 => Ok(rtos_api::WireProfile::T0),
            _ => fail!("unknown signing wire profile"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    binding: SigningBinding,
    /// Persisted only by schemas 2 and 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired: Option<bool>,
}
impl Header {
    fn new(binding: SigningBinding) -> Self {
        let retired = (!binding.production_schema()).then_some(false);
        Self { binding, retired }
    }
    fn validate(&self) -> Result<()> {
        self.binding.validate_schema()?;
        if self.retired.is_some() == self.binding.production_schema() {
            fail!("signing header retirement field differs from its schema");
        }
        Ok(())
    }
    fn retired(&self) -> bool {
        self.retired == Some(true)
    }
}
// Byte fields of decision records are canonical standard base64 strings.
// A JSON number array spent about 3.6 bytes per byte, so every own vote with
// its post-quantum signature took about 12 KB, five times the reference
// node's TL record of the same vote, and the journal was the largest share
// of the consensus database's growth.
mod journal_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    fn decode<E: Error>(text: &str) -> Result<Vec<u8>, E> {
        STANDARD.decode(text).map_err(E::custom)
    }
    fn fixed<E: Error>(bytes: Vec<u8>) -> Result<[u8; 32], E> {
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            E::custom(format!("expected 32 bytes, found {}", bytes.len()))
        })
    }

    pub(super) mod vec {
        use super::*;
        pub(crate) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&STANDARD.encode(bytes))
        }
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            decode(&String::deserialize(d)?)
        }
    }
    pub(super) mod opt_vec {
        use super::*;
        pub(crate) fn serialize<S: Serializer>(
            bytes: &Option<Vec<u8>>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(bytes) => s.serialize_some(&STANDARD.encode(bytes)),
                None => s.serialize_none(),
            }
        }
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?.map(|text| decode(&text)).transpose()
        }
    }
    pub(super) mod hash {
        use super::*;
        pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&STANDARD.encode(bytes))
        }
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
            fixed(decode(&String::deserialize(d)?)?)
        }
    }
    pub(super) mod opt_hash {
        use super::*;
        pub(crate) fn serialize<S: Serializer>(
            bytes: &Option<[u8; 32]>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(bytes) => s.serialize_some(&STANDARD.encode(bytes)),
                None => s.serialize_none(),
            }
        }
        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<[u8; 32]>, D::Error> {
            Option::<String>::deserialize(d)?.map(|text| fixed(decode(&text)?)).transpose()
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    // 0=notarize, 1=finalize, 2=skip, 3=candidate. Hash absent only for skip.
    kind: u8,
    slot: u32,
    #[serde(with = "journal_bytes::opt_hash")]
    hash: Option<[u8; 32]>,
    #[serde(with = "journal_bytes::vec")]
    unsigned: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    sequence: u64,
    #[serde(with = "journal_bytes::hash")]
    binding: [u8; 32],
    decision: Decision,
    // Complete boxed publication object, never a signature-only cache.
    #[serde(with = "journal_bytes::opt_vec")]
    signed: Option<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    binding: SigningBinding,
    database: String,
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}
fn decode<T: Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_RECORD {
        fail!("signing journal record exceeds limit");
    }
    let result: T = serde_json::from_slice(bytes)?;
    if encode(&result)? != bytes {
        fail!("noncanonical signing journal record");
    }
    Ok(result)
}
fn tl<T: rtos_api::AnyBoxedSerialize>(bytes: &[u8]) -> Result<T> {
    tl_with_profile(rtos_api::WireProfile::Legacy, bytes)
}
fn tl_with_profile<T: rtos_api::AnyBoxedSerialize>(
    profile: rtos_api::WireProfile,
    bytes: &[u8],
) -> Result<T> {
    let value = profile.deserialize_typed::<T>(bytes)?;
    if profile.serialize(&value)? != bytes {
        fail!("noncanonical signing carrier");
    }
    Ok(value)
}
fn key(decision: &Decision) -> Result<Vec<u8>> {
    let mut result = PREFIX.to_vec();
    result.push(b'D');
    result.extend_from_slice(UInt256::calc_file_hash(&encode(decision)?).as_slice());
    Ok(result)
}
pub(crate) fn validate_record(key_bytes: &[u8], value: &[u8]) -> Result<()> {
    if key_bytes == HEADER {
        let header: Header = decode(value)?;
        header.validate().map_err(|e| error!("unsupported signing header schema: {e}"))?;
        header.binding.wire()?;
    } else {
        let record: Record = decode(value)?;
        if key(&record.decision)? != key_bytes {
            fail!("signing decision key mismatch");
        }
        if record.decision.kind > 3 || (record.decision.kind == 2) != record.decision.hash.is_none()
        {
            fail!("invalid signing decision role");
        }
    }
    Ok(())
}
fn compatible(a: &Decision, b: &Decision) -> bool {
    if a.slot != b.slot {
        return true;
    }
    if a.kind == 3 || b.kind == 3 {
        return a.kind != b.kind || a == b;
    }
    if a.kind == 2 || b.kind == 2 {
        return a.kind != 1 && b.kind != 1;
    }
    a.hash == b.hash
}

pub(crate) enum Signer {
    #[cfg(test)]
    Disabled,
    Custody(CustodySigner),
    #[cfg(test)]
    PublicTest(Box<dyn Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync>),
}
impl Signer {
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        match self {
            #[cfg(test)]
            Self::Disabled => {
                let _ = bytes;
                fail!("PQ consensus signer is Disabled")
            }
            Self::Custody(signer) => {
                let signature = signer.store.sign_consensus(bytes)?;
                #[cfg(test)]
                signer.observe_probe_signature(bytes, &signature.bytes)?;
                if u32::from(signature.algorithm_id) != signer.algorithm {
                    fail!("custody returned an unexpected signature algorithm");
                }
                Ok(signature.bytes.to_vec())
            }
            #[cfg(test)]
            Self::PublicTest(sign) => sign(bytes),
        }
    }
}
/// A custody store bound to the validator identity it signs for. Production code
/// builds it only through `SessionSigner::from_custody_match`.
pub(crate) struct CustodySigner {
    validator: [u8; 32],
    algorithm: u32,
    store: std::sync::Arc<rtos_pq_consensus::ConsensusKeyStore>,
}
#[cfg(test)]
impl CustodySigner {
    fn observe_probe_signature(&self, bytes: &[u8], signature: &[u8]) -> Result<()> {
        if std::env::var("RTOS_SIGNING_PROBE_CUSTODY").is_err() {
            return Ok(());
        }
        let root = std::path::PathBuf::from(std::env::var("RTOS_SIGNING_PROBE_ROOT")?);
        let count_path = root.join("sign-count");
        let count: u64 =
            std::fs::read_to_string(&count_path).unwrap_or_else(|_| "0".into()).parse()?;
        let mut count_file = File::create(count_path)?;
        write!(count_file, "{}", count + 1)?;
        count_file.sync_all()?;
        let mut output = OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("native-signatures.jsonl"))?;
        writeln!(
            output,
            "{}",
            serde_json::json!({
                "preimage": hex::encode(bytes), "signature": hex::encode(signature),
                "public_key": hex::encode(&self.store.consensus_key().public_key),
                "native_count_this_process": self.store.consensus_signatures_produced(),
            })
        )?;
        output.sync_all()?;
        Ok(())
    }
}
impl Signer {
    // Production builds have only the custody signer.
    #[allow(irrefutable_let_patterns)]
    fn check_binding(&self, binding: &SigningBinding) -> Result<()> {
        if let Self::Custody(signer) = self {
            let key = signer.store.consensus_key();
            let identity_differs = signer.validator != binding.validator
                || signer.algorithm != binding.algorithm
                || *key.key_id.as_array() != binding.key_id
                || key.public_key != binding.public_key;
            // Schemas 2 and 3 bind the deadline and refuse an expired key at
            // open. A production journal leaves the deadline to the store, which
            // checks it around each signature.
            let deadline_differs = !binding.production_schema()
                && (Some(u64::from(signer.store.expire_at())) != binding.expire_at
                    || signer.store.expired_now());
            if identity_differs || deadline_differs {
                fail!("custody/signing journal identity or deadline mismatch");
            }
        } else if binding.production_schema() {
            fail!("a production signing journal requires a custody signer");
        }
        Ok(())
    }
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    pub(crate) fn from_test_custody(
        custody: &rtos_pq_consensus::PqConsensusCustody,
        validator: &UInt256,
        descriptor: &rtos_block::ValidatorDescr,
    ) -> Result<Self> {
        let now = u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let store = custody
            .get_matching_store(validator, descriptor, now)
            .ok_or_else(|| error!("authenticated custody key is unavailable"))?;
        Ok(Self::Custody(CustodySigner {
            validator: *validator.as_array(),
            algorithm: u32::from(store.consensus_key().algorithm_id),
            store,
        }))
    }
}
/// The production consensus signer of one session. It holds exactly the custody
/// store that matches, byte for byte, the descriptor the committee records for
/// this validator: `PqConsensusCustody::get_matching_store` is its only source,
/// so no other held key, network key or validator identity alone can sign.
#[derive(Clone)]
pub struct SessionSigner {
    validator: UInt256,
    descriptor: rtos_block::ValidatorDescr,
    store: std::sync::Arc<rtos_pq_consensus::ConsensusKeyStore>,
    /// The custody's rollback anchor directory, when it has one.
    anchor_dir: Option<std::path::PathBuf>,
}
impl SessionSigner {
    /// The signer for `descriptor` at `now`, or why there is none.
    pub fn from_custody_match(
        custody: &rtos_pq_consensus::PqConsensusCustody,
        validator: &UInt256,
        descriptor: &rtos_block::ValidatorDescr,
        now: u32,
    ) -> Result<Self> {
        let store = custody.get_matching_store(validator, descriptor, now).ok_or_else(|| {
            error!(
                "this node does not custody, unexpired, the exact consensus key the set \
                 records for validator {}",
                validator.to_hex_string()
            )
        })?;
        if descriptor.validator_id()? != *validator
            || descriptor.pq_key() != Some(store.consensus_key())
        {
            fail!("custody returned a store that differs from the descriptor");
        }
        Ok(Self {
            validator: validator.clone(),
            descriptor: descriptor.clone(),
            store,
            anchor_dir: custody.signing_anchor_dir().map(Path::to_path_buf),
        })
    }
    pub fn validator(&self) -> &UInt256 {
        &self.validator
    }
    pub fn descriptor(&self) -> &rtos_block::ValidatorDescr {
        &self.descriptor
    }
    pub fn store(&self) -> &std::sync::Arc<rtos_pq_consensus::ConsensusKeyStore> {
        &self.store
    }
    /// The operator fence guard of the session `runtime` describes, when the
    /// custody has a signing anchor directory.
    fn fence_guard(
        &self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    ) -> Option<crate::signing_fence::FenceGuard> {
        self.anchor_dir.as_deref().map(|dir| {
            crate::signing_fence::FenceGuard::new(
                dir,
                &self.validator,
                runtime.shard(),
                runtime.catchain_seqno(),
            )
        })
    }
    /// Whether the operator signing fence lets this signer sign in the session
    /// `runtime` describes. The node asks before it creates the session's
    /// group, so a fenced session is never built and retried; `open` checks
    /// the fence again before it touches the journal.
    pub fn admits_fence(
        &self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    ) -> Result<()> {
        match self.fence_guard(runtime) {
            Some(fence) => fence.check(),
            None => Ok(()),
        }
    }
    /// Open the production journal of the session `runtime` admits this node to
    /// as validator. The runtime's member at the local index must be exactly
    /// the descriptor this signer was selected for.
    pub(crate) fn open(
        &self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
        db: SimplexDbPtr,
    ) -> Result<std::sync::Arc<SigningCoordinator>> {
        let consensus_common::session_runtime::LocalRole::Validator(index) = runtime.local_role()
        else {
            fail!("An observer session has no consensus signer");
        };
        let member = runtime
            .committee()
            .get(index as usize)
            .ok_or_else(|| error!("Runtime validator index is outside committee"))?;
        if member.validator_id()? != self.validator
            || member.pq_key() != self.descriptor.pq_key()
            || member.pq_key().is_none()
        {
            fail!("The session's local member is not the descriptor this signer was selected for");
        }
        // The operator fence is judged before the journal or its anchor is
        // touched: a fenced session neither creates nor fences anything.
        let fence = self.fence_guard(runtime);
        if let Some(fence) = &fence {
            fence.check()?;
        }
        let binding = SigningBinding::production(runtime)?;
        let signer = Signer::Custody(CustodySigner {
            validator: *self.validator.as_array(),
            algorithm: u32::from(self.store.consensus_key().algorithm_id),
            store: self.store.clone(),
        });
        let mut coordinator = SigningCoordinator::open_namespace(
            db,
            binding,
            ValidatorIdentity::from_descriptor(member)?,
            signer,
            self.anchor_dir.as_deref(),
        )?;
        coordinator.fence = fence;
        Ok(std::sync::Arc::new(coordinator))
    }
}

/// Isolated test capability: compiled out of production and never sourced from
/// node configuration. It exercises the actual session worker/journal/custody path.
#[cfg(any(test, feature = "isolated-consensus-signing"))]
pub(crate) struct TestSessionSigner {
    pub store: std::sync::Arc<rtos_pq_consensus::ConsensusKeyStore>,
    pub owner_root: std::path::PathBuf,
    pub generation: u64,
    pub initialize: bool,
}
#[cfg(any(test, feature = "isolated-consensus-signing"))]
impl TestSessionSigner {
    pub(crate) fn open(
        self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
        db: SimplexDbPtr,
    ) -> Result<std::sync::Arc<SigningCoordinator>> {
        let binding = SigningBinding::from_authenticated_runtime(
            runtime,
            self.generation,
            u64::from(self.store.expire_at()),
        )?;
        let member = &runtime.committee()[binding.local_index as usize];
        let stable = member.validator_id()?;
        let mut custody = rtos_pq_consensus::PqConsensusCustody::default();
        custody.install(stable.clone(), self.store.clone(), 0, self.store.expire_at())?;
        let signer = Signer::from_test_custody(&custody, &stable, member)?;
        Ok(std::sync::Arc::new(SigningCoordinator::open(
            db,
            binding,
            ValidatorIdentity::from_descriptor(member)?,
            &self.owner_root,
            self.initialize,
            signer,
        )?))
    }
}

/// The signer a session is created with: the production custody signer, or
/// the isolated test capability, which is compiled out of production builds.
pub(crate) enum OwnSigner {
    Production(SessionSigner),
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    Isolated(TestSessionSigner),
}
impl OwnSigner {
    pub(crate) fn open(
        self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
        db: SimplexDbPtr,
    ) -> Result<std::sync::Arc<SigningCoordinator>> {
        match self {
            Self::Production(signer) => signer.open(runtime, db),
            #[cfg(any(test, feature = "isolated-consensus-signing"))]
            Self::Isolated(signer) => signer.open(runtime, db),
        }
    }
}

/// Signed decisions further than this many slots behind the newest decision
/// keep only an [`Archived`] summary in memory; the journal keeps them whole.
const RETAINED_SLOTS: u32 = 1024;

/// A signed decision whose slot left the retained window: what refuses a
/// conflicting decision for its slot, and what authenticates its journal
/// record when its released bytes are needed again.
struct Archived {
    sequence: u64,
    kind: u8,
    hash: Option<[u8; 32]>,
    /// Hash of the journal record, as encoded.
    digest: [u8; 32],
}

enum Entry {
    Full(Record),
    Archived(Archived),
}

impl Entry {
    fn sequence(&self) -> u64 {
        match self {
            Self::Full(record) => record.sequence,
            Self::Archived(archived) => archived.sequence,
        }
    }
    /// [`compatible`] with a decision of the same slot whose journal key is
    /// `key`. Equal journal keys mean equal decisions.
    fn compatible_with(&self, own_key: &[u8], key: &[u8], decision: &Decision) -> bool {
        match self {
            Self::Full(record) => compatible(&record.decision, decision),
            Self::Archived(archived) => {
                if archived.kind == 3 || decision.kind == 3 {
                    return archived.kind != decision.kind || own_key == key;
                }
                if archived.kind == 2 || decision.kind == 2 {
                    return archived.kind != 1 && decision.kind != 1;
                }
                archived.hash == decision.hash
            }
        }
    }
}

/// Journal entries by slot, then journal key.
type Entries = BTreeMap<(u32, Vec<u8>), Entry>;

struct State {
    header: Header,
    records: Entries,
    /// Highest journal sequence; 0 for an empty journal.
    max_sequence: u64,
    /// Signed entries of slots below this one are archived.
    archived_below: u32,
    poisoned: bool,
    /// A journal write whose wait ran out before storage reported its outcome.
    /// While it is set, no decision is admitted.
    pending: Option<PendingWrite>,
}

/// A journal record handed to storage whose outcome is not known yet.
struct PendingWrite {
    slot_key: (u32, Vec<u8>),
    record: Record,
    result: consensus_common::StorageAsyncResultPtr<()>,
}

/// What became of a wait for a journal write.
enum Written {
    Durable,
    /// The wait ran out and the write is still in storage's hands.
    Pending(consensus_common::StorageAsyncResultPtr<()>),
}

impl State {
    fn new(header: Header, records: Records) -> Self {
        let max_sequence = records.values().map(|r| r.sequence).max().unwrap_or(0);
        let records = records
            .into_iter()
            .map(|(k, record)| ((record.decision.slot, k), Entry::Full(record)))
            .collect();
        Self { header, records, max_sequence, archived_below: 0, poisoned: false, pending: None }
    }
    fn slot_entries(&self, slot: u32) -> impl Iterator<Item = (&Vec<u8>, &Entry)> {
        self.records
            .range((slot, Vec::new())..)
            .take_while(move |((s, _), _)| *s == slot)
            .map(|((_, k), entry)| (k, entry))
    }
    /// Keep only summaries of signed entries more than [`RETAINED_SLOTS`]
    /// behind `newest_slot`. Unsigned intents stay whole.
    fn archive_before(&mut self, newest_slot: u32) -> Result<()> {
        let floor = newest_slot.saturating_sub(RETAINED_SLOTS);
        if floor <= self.archived_below {
            return Ok(());
        }
        for (_, entry) in
            self.records.range_mut((self.archived_below, Vec::new())..(floor, Vec::new()))
        {
            if let Entry::Full(record) = entry {
                if record.signed.is_some() {
                    *entry = Entry::Archived(Archived {
                        sequence: record.sequence,
                        kind: record.decision.kind,
                        hash: record.decision.hash,
                        digest: *UInt256::calc_file_hash(&encode(&*record)?).as_array(),
                    });
                }
            }
        }
        self.archived_below = floor;
        Ok(())
    }
}

// No public constructor or configuration enables this capability. Provisioning
// the complete authenticated binding and safe custody is a separate gate.
#[allow(dead_code)]
pub(crate) struct SigningCoordinator {
    db: SimplexDbPtr,
    identity: ValidatorIdentity,
    signer: Signer,
    state: Mutex<State>,
    _ownership: crate::owner_lock::OwnedLock,
    /// The rollback anchor of a production journal whose custody has one.
    anchor: Option<crate::signing_anchor::SigningAnchor>,
    /// The operator signing fence of a production session, rechecked before
    /// every new intent.
    fence: Option<crate::signing_fence::FenceGuard>,
    #[cfg(test)]
    pub test_time: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    pub fail_at: Mutex<Option<&'static str>>,
    /// Test-only shorter budget of one wait for a journal write.
    #[cfg(test)]
    pub write_budget: Mutex<Option<Duration>>,
    /// Test-only replacement of the storage write, to delay or fail it.
    #[cfg(test)]
    pub write_hook: Mutex<Option<WriteHook>>,
}
#[cfg(test)]
pub(crate) type WriteHook = std::sync::Arc<
    dyn Fn(&SimplexDbPtr, Vec<u8>, Vec<u8>) -> consensus_common::StorageAsyncResultPtr<()>
        + Send
        + Sync,
>;
#[allow(dead_code)]
impl SigningCoordinator {
    /// Schemas 2 and 3 (isolated and test journals). `initialize` is explicit
    /// trusted provisioning, never inferred from an empty DB. Recover requires
    /// the durable ownership marker and DB header. The caller selects one
    /// protected identity-wide directory on this host. This is not distributed
    /// fencing or protection from storage rollback.
    pub fn open(
        db: SimplexDbPtr,
        binding: SigningBinding,
        identity: ValidatorIdentity,
        owner_root: &Path,
        initialize: bool,
        signer: Signer,
    ) -> Result<Self> {
        if binding.production_schema() {
            fail!("a production signing journal is opened through its namespace");
        }
        Self::validate_binding(&binding, &identity, &signer)?;
        // The protected directory must already exist; provisioning is outside
        // session cache lifecycle and must not be created by untrusted requests.
        let owner_path = owner_root.join(format!("{}.signer", hex::encode(binding.validator)));
        let mut owned = crate::owner_lock::try_own(
            OpenOptions::new().read(true).write(true).create_new(initialize).open(&owner_path)?,
        )?
        .ok_or_else(|| error!("identity writer already owns journal"))?;
        let owner = owned.file_mut();
        let expected = Self::ownership(&db, &binding)?;
        if initialize {
            owner.write_all(&expected)?;
            owner.sync_all()?;
            File::open(owner_root)?.sync_all()?;
        } else if Self::read_owner(owner)? != expected {
            fail!("identity ownership binding/database/generation mismatch");
        }
        let (header, records) = Self::load_journal(&db)?;
        if initialize && (!records.is_empty() || header.is_some()) {
            fail!("cannot initialize existing signing journal");
        }
        let header = match header {
            Some(h) if h.binding == binding => h,
            Some(_) => fail!("signing journal binding mismatch"),
            None if initialize => Self::write_header(&db, binding)?,
            None => fail!("initialized signing journal header missing"),
        };
        Self::admit(db, identity, signer, owned, header, records)
    }

    /// A production journal in its own session namespace: the ownership marker
    /// `<namespace>/signer.owner` and the journal header both bind this session.
    /// A namespace whose journal prefix is empty is fresh, as an empty database
    /// is in the reference node. Initialization is crash-recoverable at every
    /// step without ever replacing a complete conflicting binding:
    /// - no marker, empty journal: create the marker, then the header;
    /// - an empty or incomplete (unparseable) marker with an empty journal: no
    ///   decision can exist yet, so the marker is rewritten;
    /// - the exact marker with an empty journal: write the header;
    /// - a complete marker for another binding, a missing or incomplete marker
    ///   beside a nonempty journal, records without a header, or a header of
    ///   another schema or binding (including schema-3 and retired headers):
    ///   refused, with nothing rewritten or erased.
    ///
    /// The marker's lock is held until the coordinator is dropped.
    pub fn open_namespace(
        db: SimplexDbPtr,
        binding: SigningBinding,
        identity: ValidatorIdentity,
        signer: Signer,
        anchor_dir: Option<&Path>,
    ) -> Result<Self> {
        if !binding.production_schema() {
            fail!("a namespace-owned signing journal requires the production schema");
        }
        Self::validate_binding(&binding, &identity, &signer)?;
        let namespace = db.get_path().to_path_buf();
        let owner_path = namespace.join(OWNER_FILE);
        let owner = match OpenOptions::new().read(true).write(true).open(&owner_path) {
            Ok(owner) => owner,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !db.storage.get_by_prefix(PREFIX.to_vec(), None).wait()?.is_empty() {
                    fail!("signing journal exists without its ownership marker");
                }
                // Never truncated here: an incomplete marker is judged below.
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&owner_path)?
            }
            Err(error) => return Err(error.into()),
        };
        let mut owned = crate::owner_lock::try_own(owner)?
            .ok_or_else(|| error!("another writer owns this signing namespace"))?;
        let owner = owned.file_mut();
        test_cut(&namespace, "owner_locked")?;
        let expected = Self::ownership(&db, &binding)?;
        let persisted = Self::read_owner(owner)?;
        let (header, records) = Self::load_journal(&db)?;
        let fresh = header.is_none() && records.is_empty();
        if persisted != expected {
            if !fresh {
                fail!("signing namespace ownership marker differs from its nonempty journal");
            }
            if decode::<Ownership>(&persisted).is_ok() {
                fail!("signing namespace is owned by another binding");
            }
            owner.set_len(0)?;
            std::io::Seek::rewind(&mut *owner)?;
            test_cut_partial(&namespace, owner, &expected)?;
            owner.write_all(&expected)?;
            owner.sync_all()?;
            File::open(&namespace)?.sync_all()?;
        }
        test_cut(&namespace, "owner_committed")?;
        let header = match header {
            Some(h) if h.binding.schema != PRODUCTION_SCHEMA => fail!(
                "signing journal schema {} is not the production schema; it is not migrated",
                h.binding.schema
            ),
            Some(h) if h.binding == binding => h,
            Some(_) => fail!("signing journal binding mismatch"),
            None if records.is_empty() => Self::write_header(&db, binding)?,
            None => fail!("signing journal records exist without a header"),
        };
        test_cut(&namespace, "header_committed")?;
        let coordinator = Self::admit(db, identity, signer, owned, header, records)?;
        // The anchor is opened after the journal was admitted, so a journal
        // that is refused for its own reasons never takes a fencing epoch.
        match anchor_dir {
            Some(directory) => coordinator.attach_anchor(directory),
            None => Ok(coordinator),
        }
    }
    fn attach_anchor(mut self, directory: &Path) -> Result<Self> {
        let (binding, sequence) = {
            let state = self.state.lock().map_err(|_| error!("journal lock poisoned"))?;
            let sequence = state.max_sequence;
            (*UInt256::calc_file_hash(&encode(&state.header.binding)?).as_array(), sequence)
        };
        self.anchor =
            Some(crate::signing_anchor::SigningAnchor::open(directory, &binding, sequence)?);
        Ok(self)
    }

    fn validate_binding(
        binding: &SigningBinding,
        identity: &ValidatorIdentity,
        signer: &Signer,
    ) -> Result<()> {
        let pq = identity.pq_key().ok_or_else(|| error!("journal requires PQ identity"))?;
        binding.validate_schema()?;
        crate::SessionOptions::validate_carrier(binding.wire()?, binding.protocol)?;
        if binding.generation == 0
            || binding.slots_per_window == 0
            || binding.validator_count == 0
            || binding.local_index >= binding.validator_count
            || binding.validator != *identity.id().data()
            || binding.algorithm != pq.algorithm_id as u32
            || binding.key_id != *pq.key_id.as_array()
            || binding.public_key != pq.public_key
        {
            fail!("signing identity/profile binding mismatch");
        }
        signer.check_binding(binding)?;
        ShardIdent::with_tagged_prefix(binding.shard_workchain, binding.shard_prefix)?;
        Ok(())
    }
    fn ownership(db: &SimplexDbPtr, binding: &SigningBinding) -> Result<Vec<u8>> {
        encode(&Ownership {
            binding: binding.clone(),
            database: db.get_path().canonicalize()?.to_string_lossy().into_owned(),
        })
    }
    fn read_owner(owner: &mut File) -> Result<Vec<u8>> {
        let mut persisted = Vec::new();
        owner.take((MAX_RECORD + 1) as u64).read_to_end(&mut persisted)?;
        Ok(persisted)
    }
    fn load_journal(db: &SimplexDbPtr) -> Result<(Option<Header>, Records)> {
        let raw = db.storage.get_by_prefix(PREFIX.to_vec(), None).wait()?;
        let mut header = None;
        let mut records = BTreeMap::new();
        for (k, v) in &raw {
            validate_record(k, v)?;
            if k == HEADER {
                header = Some(decode::<Header>(v)?);
            } else {
                records.insert(k.clone(), decode::<Record>(v)?);
            }
        }
        Ok((header, records))
    }
    fn write_header(db: &SimplexDbPtr, binding: SigningBinding) -> Result<Header> {
        let h = Header::new(binding);
        db.storage
            .set(HEADER.to_vec(), encode(&h)?, None)
            .wait_timeout(TIMEOUT)
            .ok_or_else(|| error!("journal initialization timeout"))??;
        // Persist newly created DB directory entries as well as its WAL.
        File::open(db.get_path())?.sync_all()?;
        if let Some(parent) = db.get_path().parent() {
            File::open(parent)?.sync_all()?;
        }
        Ok(h)
    }
    fn admit(
        db: SimplexDbPtr,
        identity: ValidatorIdentity,
        signer: Signer,
        owner: crate::owner_lock::OwnedLock,
        header: Header,
        records: Records,
    ) -> Result<Self> {
        let result = Self {
            db,
            identity,
            signer,
            state: Mutex::new(State::new(header, records)),
            _ownership: owner,
            anchor: None,
            fence: None,
            #[cfg(test)]
            test_time: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            fail_at: Mutex::new(None),
            #[cfg(test)]
            write_budget: Mutex::new(None),
            #[cfg(test)]
            write_hook: Mutex::new(None),
        };
        {
            let state = result.state.lock().map_err(|_| error!("journal lock poisoned"))?;
            if state.header.retired() {
                fail!("signing generation retired");
            }
            // Entries are ordered by slot, and only decisions of one slot can
            // conflict, so each is compared with the earlier ones of its slot.
            let mut previous: Vec<&Decision> = Vec::new();
            let mut sequences = std::collections::BTreeSet::new();
            for entry in state.records.values() {
                let Entry::Full(record) = entry else {
                    fail!("archived journal entry at admission");
                };
                Self::verify_record(&result.identity, &state.header.binding, record)?;
                if !sequences.insert(record.sequence) {
                    fail!("duplicate journal sequence");
                }
                if previous.first().is_some_and(|p| p.slot != record.decision.slot) {
                    previous.clear();
                }
                if previous.iter().any(|p| !compatible(p, &record.decision)) {
                    fail!("conflicting durable signing intents");
                }
                previous.push(&record.decision);
            }
            if sequences.iter().copied().ne(1..=sequences.len() as u64) {
                fail!("signing journal sequence gap");
            }
        }
        Ok(result)
    }
    pub fn check_session(
        &self,
        description: &crate::session_description::SessionDescription,
    ) -> Result<()> {
        description.require_validator_index()?;
        let state = self.state.lock().map_err(|_| error!("journal lock poisoned"))?;
        let b = &state.header.binding;
        if let Some(runtime) = description.authenticated_runtime() {
            let expected =
                SigningBinding::for_runtime(runtime, b.schema, b.generation, b.expire_at)?;
            if b != &expected {
                fail!("Signing journal differs from authenticated runtime domain");
            }
        }
        if b.session != *description.get_session_id().as_array()
            || b.committee != *description.committee_digest().as_array()
            || b.validator
                != *description.get_source_public_key_hash(description.get_self_idx()).data()
            || b.protocol != description.opts().proto_version
            || match b.simplex_protocol {
                Some(protocol) => protocol != description.opts().protocol.version(),
                None => description.opts().protocol.version() > 1,
            }
            || b.local_adnl.is_some_and(|adnl| {
                adnl != *description.get_source_adnl_id(description.get_self_idx()).data()
            })
            || b.wire()? != description.opts().wire_profile
            || b.local_index != description.get_self_idx().value()
            || b.validator_count as usize != description.get_total_nodes()
            || b.slots_per_window != description.opts().slots_per_leader_window
            || ShardIdent::with_tagged_prefix(b.shard_workchain, b.shard_prefix)?
                != *description.get_shard()
        {
            fail!("coordinator/session binding mismatch");
        }
        Ok(())
    }
    fn now(&self) -> Result<u64> {
        #[cfg(test)]
        {
            let now = self.test_time.load(std::sync::atomic::Ordering::SeqCst);
            if now != 0 {
                return Ok(now);
            }
        }
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    }
    fn checkpoint(&self, point: &'static str) -> Result<()> {
        #[cfg(test)]
        if self.fail_at.lock().unwrap().as_ref() == Some(&point) {
            fail!("injected signing boundary {point}");
        }
        #[cfg(test)]
        {
            if std::env::var("RTOS_SIGNING_PROBE_ROOT").is_ok() {
                if std::env::var("RTOS_SIGNING_HOLD_AT").as_deref() == Ok(point) {
                    let root = std::path::PathBuf::from(std::env::var("RTOS_SIGNING_PROBE_ROOT")?);
                    File::create(root.join("held"))?.sync_all()?;
                    let start = std::time::Instant::now();
                    while !root.join("release").exists() {
                        if start.elapsed() > Duration::from_secs(10) {
                            fail!("test writer hold timeout");
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                if std::env::var("RTOS_SIGNING_CRASH_AT").as_deref() == Ok(point) {
                    std::process::exit(77);
                }
                if std::env::var("RTOS_SIGNING_ARM_AT").as_deref() == Ok(point) {
                    File::create(std::env::var("RTOS_WAL_FAIL_ARM")?)?.sync_all()?;
                }
            }
        }
        let _ = point;
        Ok(())
    }
    fn live(&self, state: &mut State) -> Result<()> {
        if state.poisoned || state.header.retired() {
            fail!("signing journal stopped/retired");
        }
        // Production journals have no deadline of their own: the custody store
        // checks it immediately before and after each signature, as the
        // reference does, and nothing here re-checks it after storage waits.
        let Some(expire_at) = state.header.binding.expire_at else {
            return Ok(());
        };
        if expire_at != 0 && self.now()? >= expire_at {
            // Failed persistence poisons this process. Without an external
            // monotonic anchor, an old active header plus clock rollback after
            // restart cannot prove that expiry was previously observed.
            state.header.retired = Some(true);
            self.put(HEADER.to_vec(), encode(&state.header)?)?;
            fail!("signing generation expired and retired");
        }
        Ok(())
    }
    /// The released bytes of an archived decision, read back from the journal
    /// and authenticated against the archived digest.
    /// `None` when the read did not answer in time; a read changes nothing, so
    /// that only fails this attempt.
    fn archived_bytes(&self, key: &[u8], archived: &Archived) -> Result<Option<Vec<u8>>> {
        let read = self.db.storage.get(key.to_vec(), None);
        let Some(value) = wait_counted(&read, self.write_budget()) else {
            return Ok(None);
        };
        let value = value?.ok_or_else(|| error!("archived signing journal record missing"))?;
        if *UInt256::calc_file_hash(&value).as_array() != archived.digest {
            fail!("archived signing journal record changed");
        }
        decode::<Record>(&value)?
            .signed
            .map(Some)
            .ok_or_else(|| error!("archived signing journal record is unsigned"))
    }
    /// Counted time one wait for a journal write or read may take.
    fn write_budget(&self) -> Duration {
        #[cfg(test)]
        if let Some(budget) = self.write_budget.lock().ok().and_then(|budget| *budget) {
            return budget;
        }
        TIMEOUT
    }
    /// Hand one record to storage and wait for its outcome. A storage error is
    /// returned as an error; a wait that runs out returns the still pending
    /// result, which the caller must keep until it is settled.
    fn write(&self, key: Vec<u8>, value: Vec<u8>) -> Result<Written> {
        if value.len() > MAX_RECORD {
            fail!("signing journal record too large");
        }
        #[cfg(test)]
        let hook = self.write_hook.lock().map_err(|_| error!("write hook lock poisoned"))?.clone();
        #[cfg(test)]
        let result = match hook {
            Some(hook) => hook(&self.db, key, value),
            None => self.db.storage.set(key, value, None),
        };
        #[cfg(not(test))]
        let result = self.db.storage.set(key, value, None);
        match wait_counted(&result, self.write_budget()) {
            Some(outcome) => outcome.map(|()| Written::Durable),
            None => Ok(Written::Pending(result)),
        }
    }
    /// A write whose outcome must be known before the caller goes on; a wait
    /// that runs out is an error.
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        match self.write(key, value)? {
            Written::Durable => Ok(()),
            Written::Pending(_) => fail!("signing journal write timeout"),
        }
    }
    /// Record in memory a journal record storage confirmed durable: an intent
    /// takes its sequence and is anchored, a signed record may archive older
    /// slots.
    fn commit(&self, state: &mut State, slot_key: (u32, Vec<u8>), record: Record) -> Result<()> {
        let sequence = record.sequence;
        let slot = record.decision.slot;
        let signed = record.signed.is_some();
        state.records.insert(slot_key, Entry::Full(record));
        if signed {
            state.archive_before(slot)?;
        } else {
            state.max_sequence = state.max_sequence.max(sequence);
            // The anchor covers the intent before any signature exists, and
            // refuses if a later opener fenced this coordinator.
            if let Some(anchor) = &self.anchor {
                anchor.record(sequence)?;
            }
        }
        Ok(())
    }
    /// Settle a write whose earlier wait ran out. `Ok(false)` means it is
    /// still pending, and no decision may be admitted yet; a write storage
    /// reports as failed is an error, which poisons the coordinator.
    fn settle_pending(&self, state: &mut State) -> Result<bool> {
        let Some(pending) = state.pending.as_ref() else {
            return Ok(true);
        };
        let outcome = match wait_counted(&pending.result, self.write_budget()) {
            None => return Ok(false),
            Some(outcome) => outcome,
        };
        let pending = state.pending.take().ok_or_else(|| error!("pending write vanished"))?;
        outcome.map_err(|e| error!("a pending signing journal write failed: {e}"))?;
        log::warn!(
            "SIGNING_FLOW: session={} a journal write of kind={} slot={} whose wait ran out \
             is durable",
            UInt256::from(state.header.binding.session).to_hex_string(),
            pending.record.decision.kind,
            pending.record.decision.slot,
        );
        self.commit(state, pending.slot_key, pending.record)?;
        Ok(true)
    }
    fn preimage(b: &SigningBinding, decision: &Decision) -> Result<Vec<u8>> {
        let unsigned = if decision.kind == 3 {
            utils::create_candidate_id_to_sign(
                SlotIndex::new(decision.slot),
                &UInt256::from(decision.hash.ok_or_else(|| error!("candidate hash missing"))?),
            )
        } else {
            decision.unsigned.clone()
        };
        Ok(utils::create_data_to_sign(&UInt256::from(b.session), &unsigned))
    }
    fn verify_record(
        identity: &ValidatorIdentity,
        b: &SigningBinding,
        record: &Record,
    ) -> Result<()> {
        if record.binding != *UInt256::calc_file_hash(&encode(b)?).as_array() {
            fail!("decision binding mismatch");
        }
        if record.sequence == 0 || record.sequence > i64::MAX as u64 {
            fail!("invalid journal sequence");
        }
        let d = &record.decision;
        let mut canonical = if d.kind == 3 {
            let candidate: CandidateData = tl_with_profile(b.wire()?, &d.unsigned)?;
            let expected = candidate_decision(candidate, b)?;
            if expected != *d {
                fail!("candidate decision/body mismatch");
            }
            None
        } else {
            let unsigned: simplex::UnsignedVote = tl(&d.unsigned)?;
            let vote = utils::tl_unsigned_to_vote(&unsigned)?;
            if vote_decision(&vote)? != *d {
                fail!("vote intent mismatch");
            }
            Some(unsigned)
        };
        if let Some(bytes) = &record.signed {
            let signature = if d.kind == 3 {
                let mut candidate: CandidateData = tl_with_profile(b.wire()?, bytes)?;
                let sig = take_signature(&mut candidate);
                if b.wire()?.serialize(&candidate)? != d.unsigned {
                    fail!("signed candidate body mismatch");
                }
                sig
            } else {
                let vote: simplex::Vote = tl(bytes)?;
                let vote = vote.only();
                if Some(vote.vote) != canonical.take() {
                    fail!("signed vote intent mismatch");
                }
                vote.signature
            };
            identity.verify_simplex(&Self::preimage(b, d)?, &signature)?;
        }
        Ok(())
    }
    fn authorize(&self, decision: Decision) -> Result<Vec<u8>> {
        match self.authorize_outcome(decision)? {
            Authorized::Bytes(bytes) => Ok(bytes),
            Authorized::Refused(error) => Err(error),
        }
    }
    /// A production journal reports a signature the custody store refused
    /// (expired or retired key, signing backend failure) as `Refused` without
    /// stopping the coordinator: the intent stays durable, no signature exists,
    /// and only this decision is dropped, as the reference drops that vote.
    fn authorize_outcome(&self, decision: Decision) -> Result<Authorized> {
        let started = Instant::now();
        let kind = decision.kind;
        let slot = decision.slot;
        let mut state = self.state.lock().map_err(|_| error!("journal lock poisoned"))?;
        let lock_elapsed = started.elapsed();
        let mut intent_elapsed = Duration::ZERO;
        let mut signing_elapsed = Duration::ZERO;
        let mut verification_elapsed = Duration::ZERO;
        let mut signed_elapsed = Duration::ZERO;
        let production = state.header.binding.production_schema();
        let mut refused = None;
        // Set when this attempt fails only because a journal operation has
        // not answered yet: the decision is not signed, and nothing is
        // poisoned.
        let mut deferred = false;
        let result = (|| {
            self.live(&mut state)?;
            if !self.settle_pending(&mut state)? {
                deferred = true;
                fail!("an earlier signing journal write is still pending; not signing");
            }
            let k = key(&decision)?;
            let slot_key = (decision.slot, k.clone());
            if state
                .slot_entries(decision.slot)
                .any(|(own_key, entry)| !entry.compatible_with(own_key, &k, &decision))
            {
                fail!("conflicting durable signing decision");
            }
            match state.records.get(&slot_key) {
                // Committed bytes are released as stored and never signed
                // again: a second randomized signature is another object.
                Some(Entry::Full(Record { signed: Some(bytes), .. })) => return Ok(bytes.clone()),
                Some(Entry::Archived(archived)) => match self.archived_bytes(&k, archived)? {
                    Some(bytes) => return Ok(bytes),
                    None => {
                        deferred = true;
                        fail!("signing journal read timeout");
                    }
                },
                Some(Entry::Full(_)) | None => {}
            }
            let sequence = match state.records.get(&slot_key) {
                Some(entry) => entry.sequence(),
                None => state
                    .max_sequence
                    .checked_add(1)
                    .ok_or_else(|| error!("journal sequence exhausted"))?,
            };
            // Committed bytes were released above; anything past here makes a
            // new signature, which a fence written since the open forbids.
            if let Some(fence) = &self.fence {
                fence.check()?;
            }
            let mut record = Record {
                sequence,
                binding: *UInt256::calc_file_hash(&encode(&state.header.binding)?).as_array(),
                decision,
                signed: None,
            };
            Self::verify_record(&self.identity, &state.header.binding, &record)?;
            self.checkpoint("before_intent")?;
            let encoded_intent = encode(&record)?;
            let phase_started = Instant::now();
            let persisted = self.write(k.clone(), encoded_intent);
            intent_elapsed = phase_started.elapsed();
            if let Written::Pending(result) = persisted? {
                state.pending = Some(PendingWrite {
                    slot_key: slot_key.clone(),
                    record: record.clone(),
                    result,
                });
                deferred = true;
                fail!("signing journal intent write still pending; not signing");
            }
            self.commit(&mut state, slot_key.clone(), record.clone())?;
            self.checkpoint("after_intent")?;
            self.live(&mut state)?;
            self.checkpoint("before_sign")?;
            let preimage = Self::preimage(&state.header.binding, &record.decision)?;
            let phase_started = Instant::now();
            let signature = self.signer.sign(&preimage);
            signing_elapsed = phase_started.elapsed();
            let signature = match signature {
                Ok(signature) => signature,
                Err(error) if production => {
                    refused = Some(error);
                    fail!("custody refused the signature");
                }
                Err(error) => return Err(error),
            };
            self.checkpoint("after_sign")?;
            self.live(&mut state)?;
            let phase_started = Instant::now();
            let verified = self.identity.verify_simplex(&preimage, &signature);
            verification_elapsed = phase_started.elapsed();
            verified?;
            let bytes = if record.decision.kind == 3 {
                let mut candidate: CandidateData =
                    tl_with_profile(state.header.binding.wire()?, &record.decision.unsigned)?;
                set_signature(&mut candidate, signature);
                state.header.binding.wire()?.serialize(&candidate)?
            } else {
                let vote = tl::<simplex::UnsignedVote>(&record.decision.unsigned)?;
                rtos_api::serialize_boxed(&simplex::vote::Vote { vote, signature }.into_boxed())?
            };
            record.signed = Some(bytes.clone());
            self.checkpoint("before_signed")?;
            let encoded_signed = encode(&record)?;
            let phase_started = Instant::now();
            let persisted = self.write(k.clone(), encoded_signed);
            signed_elapsed = phase_started.elapsed();
            if let Written::Pending(result) = persisted? {
                // The signature stays private until its record is durable.
                state.pending = Some(PendingWrite { slot_key, record, result });
                deferred = true;
                fail!("signing journal signed-record write still pending; not releasing it");
            }
            self.commit(&mut state, slot_key, record)?;
            self.checkpoint("after_signed")?;
            Ok(bytes)
        })();
        let total_elapsed = started.elapsed();
        if total_elapsed >= Duration::from_millis(100) {
            // These write timings include storage queueing and durable completion;
            // they do not identify an individual syscall. Keep intent-before-sign
            // and signed-record-before-release ordering, including error poisoning.
            let measured = lock_elapsed
                + intent_elapsed
                + signing_elapsed
                + verification_elapsed
                + signed_elapsed;
            log::warn!(
                "SIGNING_FLOW: session={} kind={} slot={} pre_release_ok={} lock_ms={} \
                intent_write_ms={} sign_ms={} verify_ms={} signed_write_ms={} other_ms={} total_ms={}",
                UInt256::from(state.header.binding.session).to_hex_string(),
                kind,
                slot,
                result.is_ok(),
                lock_elapsed.as_millis(),
                intent_elapsed.as_millis(),
                signing_elapsed.as_millis(),
                verification_elapsed.as_millis(),
                signed_elapsed.as_millis(),
                total_elapsed.saturating_sub(measured).as_millis(),
                total_elapsed.as_millis(),
            );
        }
        // Console logging can itself block. Keep the final authority/expiry
        // check after diagnostics, immediately before releasing signed bytes.
        let result = result.and_then(|bytes| {
            self.live(&mut state)?;
            Ok(bytes)
        });
        match (result, refused) {
            (Ok(bytes), _) => Ok(Authorized::Bytes(bytes)),
            (Err(_), Some(error)) => Ok(Authorized::Refused(error)),
            (Err(error), None) if deferred => Err(error),
            (Err(error), None) => {
                state.poisoned = true;
                Err(error)
            }
        }
    }
    pub fn vote(&self, vote: &Vote) -> Result<simplex::vote::Vote> {
        Ok(tl::<simplex::Vote>(&self.authorize(vote_decision(vote)?)?)?.only())
    }
    pub fn candidate(&self, candidate: CandidateData) -> Result<CandidateData> {
        let binding =
            self.state.lock().map_err(|_| error!("journal lock poisoned"))?.header.binding.clone();
        tl_with_profile(binding.wire()?, &self.authorize(candidate_decision(candidate, &binding)?)?)
    }
    /// Resume only previously committed decisions, then feed the existing
    /// authenticated startup replay. No receiver or network publication here.
    pub fn recover_bootstrap(
        &self,
        bootstrap: &mut crate::database::Bootstrap,
        local: crate::block::ValidatorIndex,
    ) -> Result<()> {
        self.verify_bootstrap(&bootstrap.own_journal)?;
        let (binding, mut records) = {
            let state = self.state.lock().map_err(|_| error!("journal lock poisoned"))?;
            let mut records = Vec::new();
            for entry in state.records.values() {
                match entry {
                    Entry::Full(record) => records.push(record.clone()),
                    Entry::Archived(_) => fail!("archived journal entry before recovery"),
                }
            }
            (state.header.binding.clone(), records)
        };
        records.sort_by_key(|r| r.sequence);
        for record in records {
            let bytes = match self.authorize_outcome(record.decision.clone())? {
                Authorized::Bytes(bytes) => bytes,
                Authorized::Refused(error) if binding.production_schema() => {
                    log::error!(
                        "SIGNING_FLOW: session={} replayed intent kind={} slot={} was not \
                         signed ({error}); not applying it",
                        UInt256::from(binding.session).to_hex_string(),
                        record.decision.kind,
                        record.decision.slot,
                    );
                    continue;
                }
                Authorized::Refused(error) => return Err(error),
            };
            let id = crate::block::RawCandidateId {
                slot: SlotIndex::new(record.decision.slot),
                hash: UInt256::from(record.decision.hash.unwrap_or_default()),
            };
            if record.decision.kind == 3 {
                let candidate: CandidateData = tl_with_profile(binding.wire()?, &bytes)?;
                let data = candidate_hash_data(&candidate, &binding)?;
                let info = crate::database::CandidateInfoRecord {
                    candidate_id: id.clone(),
                    leader_idx: local.value(),
                    candidate_hash_data: tl(&data)?,
                    signature: candidate.signature().clone(),
                };
                if let Some(old) = bootstrap.candidate_infos.iter().find(|r| r.candidate_id == id) {
                    if old.leader_idx != info.leader_idx
                        || old.signature != info.signature
                        || rtos_api::serialize_boxed(&old.candidate_hash_data)? != data
                    {
                        fail!("own candidate differs from peer cache");
                    }
                } else {
                    bootstrap.candidate_infos.push(info);
                }
                if let Some((_, old)) =
                    bootstrap.candidate_payloads.iter().find(|(key, _)| key == &id)
                {
                    if old != &bytes {
                        fail!("own candidate payload differs from cache");
                    }
                } else {
                    bootstrap.candidate_payloads.push((id, bytes));
                }
            } else {
                let hash = UInt256::calc_file_hash(&bytes);
                if !bootstrap.votes.iter().any(|r| r.vote_hash == hash && r.node_idx == local) {
                    bootstrap.votes.push(crate::database::VoteRecord {
                        vote_hash: hash,
                        data: bytes,
                        node_idx: local,
                        seqno: record.sequence as i64,
                    });
                }
            }
        }
        bootstrap.own_journal = self.db.storage.get_by_prefix(PREFIX.to_vec(), None).wait()?;
        Ok(())
    }
    /// The journal records this coordinator holds (intents and signed
    /// records), readable after the session database was closed.
    #[cfg(test)]
    pub(crate) fn record_count_for_test(&self) -> Result<usize> {
        Ok(self.state.lock().map_err(|_| error!("journal lock poisoned"))?.records.len())
    }
    pub fn verify_bootstrap(&self, raw: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
        let state = self.state.lock().map_err(|_| error!("journal lock poisoned"))?;
        // Archived entries are compared through the digest of their record.
        let mut expected = vec![(HEADER.to_vec(), encode(&state.header)?)];
        let mut archived = BTreeMap::new();
        for ((_, k), entry) in &state.records {
            match entry {
                Entry::Full(record) => expected.push((k.clone(), encode(record)?)),
                Entry::Archived(entry) => {
                    archived.insert(k.as_slice(), entry.digest);
                }
            }
        }
        let mut matched_archived = 0usize;
        let mut rest = Vec::new();
        for (k, v) in raw {
            match archived.get(k.as_slice()) {
                Some(digest) => {
                    if UInt256::calc_file_hash(v).as_array() != digest {
                        fail!("bootstrap journal differs from admitted journal");
                    }
                    matched_archived = matched_archived.saturating_add(1);
                }
                None => rest.push((k.clone(), v.clone())),
            }
        }
        rest.sort();
        expected.sort();
        if rest != expected || matched_archived != archived.len() {
            fail!("bootstrap journal differs from admitted journal");
        }
        Ok(())
    }
}
/// Read-only recovery authenticates every existing record without acquiring a
/// signer, advancing an unsigned intent, or changing the protected journal.
pub(crate) fn verify_recovery_journal(
    runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    raw: &[(Vec<u8>, Vec<u8>)],
) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let headers = raw.iter().filter(|(key, _)| key == HEADER).collect::<Vec<_>>();
    if headers.len() != 1 {
        fail!("Recovery journal requires exactly one header");
    }
    let header: Header = decode(&headers[0].1)?;
    header.validate()?;
    let expected = SigningBinding::for_runtime(
        runtime,
        header.binding.schema,
        header.binding.generation,
        header.binding.expire_at,
    )?;
    if header.binding != expected || expected.generation == 0 {
        fail!("Recovery journal authenticated binding mismatch");
    }
    let identity =
        ValidatorIdentity::from_descriptor(&runtime.committee()[expected.local_index as usize])?;
    let mut previous = Vec::new();
    let mut sequences = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for (key, value) in raw {
        validate_record(key, value)?;
        if !keys.insert(key) {
            fail!("Duplicate recovery journal key");
        }
        if key == HEADER {
            continue;
        }
        let record: Record = decode(value)?;
        SigningCoordinator::verify_record(&identity, &expected, &record)?;
        if !sequences.insert(record.sequence) {
            fail!("Duplicate recovery journal sequence");
        }
        if previous.iter().any(|old| !compatible(old, &record.decision)) {
            fail!("Conflicting recovery signing intents");
        }
        previous.push(record.decision);
    }
    if sequences.iter().copied().ne(1..=sequences.len() as u64) {
        fail!("Recovery journal sequence gap");
    }
    Ok(())
}

type Records = BTreeMap<Vec<u8>, Record>;

enum Authorized {
    Bytes(Vec<u8>),
    Refused(rtos_block::Error),
}

#[cfg(test)]
pub(crate) static NAMESPACE_CUT: Mutex<Option<(std::path::PathBuf, &'static str)>> =
    Mutex::new(None);
#[cfg(test)]
fn cut_armed(namespace: &Path, point: &str) -> bool {
    NAMESPACE_CUT
        .lock()
        .map(|cut| cut.as_ref().is_some_and(|(path, armed)| path == namespace && *armed == point))
        .unwrap_or(false)
}
/// Test-only crash cut inside namespace ownership initialization.
fn test_cut(namespace: &Path, point: &'static str) -> Result<()> {
    #[cfg(test)]
    if cut_armed(namespace, point) {
        fail!("injected namespace cut {point}");
    }
    let _ = (namespace, point);
    Ok(())
}
/// Test-only crash cut that leaves a durable, incomplete ownership marker.
fn test_cut_partial(namespace: &Path, owner: &mut File, expected: &[u8]) -> Result<()> {
    #[cfg(test)]
    if cut_armed(namespace, "owner_partial") {
        owner.write_all(&expected[..expected.len() / 2])?;
        owner.sync_all()?;
        fail!("injected namespace cut owner_partial");
    }
    let _ = (namespace, owner, expected);
    Ok(())
}

fn vote_decision(vote: &Vote) -> Result<Decision> {
    let (kind, slot, hash) = match vote {
        Vote::Notarize(v) => (0, v.slot, Some(*v.block_hash.as_array())),
        Vote::Finalize(v) => (1, v.slot, Some(*v.block_hash.as_array())),
        Vote::Skip(v) => (2, v.slot, None),
    };
    if slot.value() > i32::MAX as u32 {
        fail!("invalid signing slot");
    }
    Ok(Decision {
        kind,
        slot: slot.value(),
        hash,
        unsigned: utils::serialize_unsigned_vote(&utils::vote_to_tl_unsigned(vote)?),
    })
}
fn take_signature(candidate: &mut CandidateData) -> Vec<u8> {
    match candidate {
        CandidateData::Consensus_Block(c) => std::mem::take(&mut c.signature),
        CandidateData::Consensus_Empty(c) => std::mem::take(&mut c.signature),
    }
}
fn set_signature(candidate: &mut CandidateData, signature: Vec<u8>) {
    match candidate {
        CandidateData::Consensus_Block(c) => c.signature = signature,
        CandidateData::Consensus_Empty(c) => c.signature = signature,
    }
}
fn candidate_decision(mut candidate: CandidateData, b: &SigningBinding) -> Result<Decision> {
    if !take_signature(&mut candidate).is_empty() {
        fail!("candidate intent already signed");
    }
    let shard = ShardIdent::with_tagged_prefix(b.shard_workchain, b.shard_prefix)?;
    let (slot, hash) = match &candidate {
        CandidateData::Consensus_Empty(c) => {
            if *c.parent.slot() < 0 || *c.parent.slot() >= c.slot || c.block.shard() != &shard {
                fail!("invalid empty candidate parent/shard");
            }
            (
                c.slot,
                utils::compute_candidate_id_hash_empty(
                    &c.block,
                    (SlotIndex::new(*c.parent.slot() as u32), c.parent.hash()),
                ),
            )
        }
        CandidateData::Consensus_Block(c) => {
            let parent = match &c.parent {
                rtos_api::ton::consensus::CandidateParent::Consensus_CandidateParent(p) => {
                    if *p.id.slot() < 0 || *p.id.slot() >= c.slot {
                        fail!("invalid candidate parent");
                    }
                    Some((SlotIndex::new(*p.id.slot() as u32), p.id.hash()))
                }
                _ => None,
            };
            (
                c.slot,
                utils::compute_candidate_id_hash_from_bytes(
                    SlotIndex::new(c.slot as u32),
                    &c.candidate,
                    parent,
                    &shard,
                    MAX_RECORD,
                    b.protocol,
                )?,
            )
        }
    };
    if slot < 0 || (slot as u32 / b.slots_per_window) % b.validator_count != b.local_index {
        fail!("invalid candidate slot/leader");
    }
    Ok(Decision {
        kind: 3,
        slot: slot as u32,
        hash: Some(*hash.as_array()),
        unsigned: b.wire()?.serialize(&candidate)?,
    })
}

#[cfg(test)]
#[path = "tests/test_signing_coordinator.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "tests/test_production_signer.rs"]
mod production_tests;

#[cfg(test)]
#[path = "tests/test_signing_fence.rs"]
mod fence_tests;

#[cfg(test)]
#[path = "tests/test_signing_rollback.rs"]
mod rollback_tests;

#[cfg(test)]
#[path = "tests/test_signer_faults.rs"]
mod signer_fault_tests;

#[cfg(test)]
#[path = "tests/test_journal_write_wait.rs"]
mod journal_write_wait_tests;

#[cfg(test)]
#[path = "tests/test_cross_purpose_matrix.rs"]
mod cross_purpose_tests;

#[cfg(test)]
#[path = "tests/test_intent_only_matrix.rs"]
mod intent_matrix_tests;

fn candidate_hash_data(candidate: &CandidateData, b: &SigningBinding) -> Result<Vec<u8>> {
    Ok(match candidate {
        CandidateData::Consensus_Empty(c) => utils::build_candidate_hash_data_bytes_empty(
            &c.block,
            (SlotIndex::new(*c.parent.slot() as u32), c.parent.hash()),
        ),
        CandidateData::Consensus_Block(c) => {
            let shard = ShardIdent::with_tagged_prefix(b.shard_workchain, b.shard_prefix)?;
            let info = utils::extract_block_info_from_candidate(
                &c.candidate,
                &shard,
                MAX_RECORD,
                b.protocol,
            )?
            .ok_or_else(|| error!("full candidate has no block"))?;
            let parent = match &c.parent {
                rtos_api::ton::consensus::CandidateParent::Consensus_CandidateParent(p) => {
                    Some((SlotIndex::new(*p.id.slot() as u32), p.id.hash()))
                }
                _ => None,
            };
            utils::build_candidate_hash_data_bytes(
                Some(&info.block_id),
                Some(&info.collated_file_hash),
                parent,
            )
        }
    })
}
