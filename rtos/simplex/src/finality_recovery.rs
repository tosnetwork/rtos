// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Retired source discovery. Persisted claims never authenticate a runtime.
use consensus_common::{
    session_runtime::{SessionNetworkPin, SessionRecoveryBinding},
    simplex_protocol::SimplexProtocol,
};
use rtos_api::WireProfile;
use rtos_block::{BlockIdExt, UInt256};
use std::path::PathBuf;

/// Untrusted locator for a source session with incomplete certificate delivery.
/// Engine must authenticate the exact governing MC state against the full pin,
/// recompute the current/next-set committee and derive the same session/profile.
/// Local role and transport are claims requiring independent binding checks.
#[derive(Clone, Debug)]
pub struct SessionRecoveryRecord {
    pub pin: SessionNetworkPin,
    pub binding: SessionRecoveryBinding,
    pub protocol: SimplexProtocol,
    pub carrier_version: u32,
    pub wire_profile: WireProfile,
    pub profile: UInt256,
    pub session_id: UInt256,
    pub local_adnl: UInt256,
    pub local_validator_index: Option<u32>,
    pub prev_blocks: Vec<BlockIdExt>,
    pub start_masterchain: BlockIdExt,
    pub namespace: PathBuf,
}

use consensus_common::session_runtime::{
    AuthenticatedSessionRuntime, LocalRole, SessionRecoveryCoordinates,
};
use rtos_block::{error, fail, Result, ShardIdent};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    sync::Mutex,
};
#[path = "finality_intent_outputs.rs"]
mod outputs;
#[cfg(test)]
pub(crate) use outputs::MAX_SEALED_SET_FILE;
pub(crate) use outputs::{
    retirement_sealed_sets, ExpectedFinalityOutput, MAX_RETIREMENT_SETS, MAX_RETIREMENT_SET_BYTES,
};
const DIRECTORY: &str = "finality-intents";
const MAX_INTENT_BYTES: u64 = 16 << 20;
const MAX_INTENT_TOTAL: u64 = 64 << 20;
const MAX_INTENTS: usize = 1024;
// Completed evidence has its own finite budget. This is not retirement GC:
// reaching either completed limit deliberately backpressures further resolution.
const COMPLETED_DIRECTORY: &str = "completed-v1";
const MAX_COMPLETED: usize = 16_384;
const MAX_COMPLETED_TOTAL: u64 = 256 << 20;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CompletedIntent {
    schema: u32,
    record: DiskIntent,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskSessionStart {
    schema: u32,
    global_id: i32,
    zerostate: String,
    governing_masterchain: String,
    workchain: i32,
    shard_prefix: u64,
    catchain_seqno: u32,
    vertical_seqno: u32,
    last_key_block_seqno: u32,
    new_catchain_ids: bool,
    protocol: u32,
    carrier_version: u32,
    wire_profile: u8,
    profile: String,
    session_id: String,
    local_adnl: String,
    local_validator_index: Option<u32>,
    #[serde(deserialize_with = "bounded_prev_blocks")]
    prev_blocks: Vec<String>,
    start_masterchain: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiskIntent {
    #[serde(flatten)]
    start: DiskSessionStart,
    slot: u32,
    candidate_hash: String,
    certificate: String,
}
// Keep the original flat intent schema and byte order while sharing its
// session coordinates with the separate, certificate-free start locator.
impl std::ops::Deref for DiskIntent {
    type Target = DiskSessionStart;
    fn deref(&self) -> &Self::Target {
        &self.start
    }
}
impl std::ops::DerefMut for DiskIntent {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.start
    }
}
const SESSION_START: &str = "finality-session-start.json";
const MAX_SESSION_START_BYTES: u64 = 16 << 10;

// A torn file is only a locator for a durable, independently verified DB
// certificate. Neither its partial JSON fields nor its filename is authority.
fn interrupted_pending_id(
    path: &std::path::Path,
    error: &anyhow::Error,
) -> Option<crate::block::RawCandidateId> {
    if path.extension()?.to_str()? != "tmp" || !error.downcast_ref::<serde_json::Error>()?.is_eof()
    {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    let (slot, hash) = stem.split_once('-')?;
    let number = slot.parse::<u32>().ok()?;
    let digest = hash.parse::<UInt256>().ok()?;
    if slot != number.to_string() || hash != digest.to_hex_string() {
        return None;
    }
    Some(crate::block::RawCandidateId { slot: crate::block::SlotIndex::new(number), hash: digest })
}

/// A session has one or two parents; each is one block id in text form.
const MAX_PREV_BLOCKS: usize = 2;
const MAX_PREV_BLOCK_TEXT: usize = 512;

/// Refuses an oversized parent list while parsing, before any element beyond
/// the bound or any oversized string is allocated.
fn bounded_prev_blocks<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    struct Text(String);
    impl<'de> Deserialize<'de> for Text {
        fn deserialize<D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> std::result::Result<Self, D::Error> {
            struct Visitor;
            impl serde::de::Visitor<'_> for Visitor {
                type Value = Text;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a bounded block id")
                }
                fn visit_str<E: serde::de::Error>(
                    self,
                    value: &str,
                ) -> std::result::Result<Text, E> {
                    if value.len() > MAX_PREV_BLOCK_TEXT {
                        return Err(E::custom("session parent text too long"));
                    }
                    Ok(Text(value.to_owned()))
                }
            }
            deserializer.deserialize_str(Visitor)
        }
    }
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("at most two session parents")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Vec<String>, A::Error> {
            let mut parents = Vec::with_capacity(MAX_PREV_BLOCKS);
            while let Some(Text(parent)) = seq.next_element()? {
                if parents.len() == MAX_PREV_BLOCKS {
                    return Err(serde::de::Error::custom("too many session parents"));
                }
                parents.push(parent);
            }
            Ok(parents)
        }
    }
    deserializer.deserialize_seq(Visitor)
}

impl SessionRecoveryRecord {
    pub fn validate_runtime(&self, runtime: &AuthenticatedSessionRuntime) -> Result<()> {
        if &self.pin != runtime.pin()
            || runtime.recovery_binding() != Some(&self.binding)
            || self.protocol != runtime.protocol()
            || self.carrier_version != runtime.carrier_version()
            || self.wire_profile != runtime.wire_profile()
            || &self.profile != runtime.profile()
            || &self.session_id != runtime.session_id()
            || self.local_adnl.as_slice() != runtime.local_adnl().data()
            || self.local_validator_index
                != match runtime.local_role() {
                    LocalRole::Validator(i) => Some(i),
                    LocalRole::Observer => None,
                }
        {
            fail!("Retired source differs from authenticated historical runtime");
        }
        Ok(())
    }
    pub(crate) fn from_runtime(
        runtime: &AuthenticatedSessionRuntime,
        namespace: PathBuf,
        prev_blocks: Vec<BlockIdExt>,
        start_masterchain: BlockIdExt,
    ) -> Result<Self> {
        let binding = runtime.recovery_binding().cloned().ok_or_else(|| {
            error!(
                "Source recovery anchor unavailable; retain legacy namespace for explicit repair"
            )
        })?;
        if prev_blocks.is_empty() || prev_blocks.len() > 2 {
            fail!("Source recovery requires exact session start parents");
        }
        Ok(Self {
            pin: runtime.pin().clone(),
            binding,
            protocol: runtime.protocol(),
            carrier_version: runtime.carrier_version(),
            wire_profile: runtime.wire_profile(),
            profile: runtime.profile().clone(),
            session_id: runtime.session_id().clone(),
            local_adnl: UInt256::from(*runtime.local_adnl().data()),
            local_validator_index: match runtime.local_role() {
                LocalRole::Validator(i) => Some(i),
                LocalRole::Observer => None,
            },
            prev_blocks,
            start_masterchain,
            namespace,
        })
    }
    fn start_disk(&self) -> Result<DiskSessionStart> {
        let c = &self.binding.coordinates;
        Ok(DiskSessionStart {
            schema: 1,
            global_id: self.pin.global_id,
            zerostate: self.pin.zerostate.to_string(),
            governing_masterchain: self.binding.governing_masterchain.to_string(),
            workchain: c.shard.workchain_id(),
            shard_prefix: c.shard.shard_prefix_with_tag(),
            catchain_seqno: c.catchain_seqno,
            vertical_seqno: c.vertical_seqno,
            last_key_block_seqno: c.last_key_block_seqno,
            new_catchain_ids: c.new_catchain_ids,
            protocol: self.protocol.version(),
            carrier_version: self.carrier_version,
            wire_profile: self.wire_profile as u8,
            profile: self.profile.to_hex_string(),
            session_id: self.session_id.to_hex_string(),
            local_adnl: self.local_adnl.to_hex_string(),
            local_validator_index: self.local_validator_index,
            start_masterchain: self.start_masterchain.to_string(),
            prev_blocks: self.prev_blocks.iter().map(ToString::to_string).collect(),
        })
    }
    fn disk(&self, event: &crate::simplex_state::BlockFinalizedEvent) -> Result<DiskIntent> {
        Ok(DiskIntent {
            start: self.start_disk()?,
            slot: event.slot.value(),
            candidate_hash: event.block_hash.to_hex_string(),
            certificate: hex::encode(self.wire_profile.serialize(&event.certificate.to_tl()?)?),
        })
    }
}
fn read_intent(
    path: &std::path::Path,
    namespace: &std::path::Path,
) -> Result<(SessionRecoveryRecord, Vec<u8>)> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_INTENT_BYTES {
        fail!("Source recovery intent oversized");
    }
    let mut bytes = Vec::new();
    file.take(MAX_INTENT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INTENT_BYTES {
        fail!("Source recovery intent grew beyond bound");
    }
    decode_intent(path, namespace, &bytes)
}
fn decode_intent(
    path: &std::path::Path,
    namespace: &std::path::Path,
    bytes: &[u8],
) -> Result<(SessionRecoveryRecord, Vec<u8>)> {
    let (record, certificate, _) = decode_intent_typed(path, namespace, bytes)?;
    Ok((record, certificate))
}
fn decode_intent_typed(
    path: &std::path::Path,
    namespace: &std::path::Path,
    bytes: &[u8],
) -> Result<(SessionRecoveryRecord, Vec<u8>, rtos_api::ton::consensus::simplex::Certificate)> {
    let disk: DiskIntent = if path.extension().and_then(|s| s.to_str()) == Some("complete") {
        let completed: CompletedIntent = serde_json::from_slice(&bytes)?;
        if completed.schema != 1 {
            fail!("Unknown completed source intent schema");
        }
        completed.record
    } else {
        serde_json::from_slice(&bytes)?
    };
    if disk.schema != 1 || disk.protocol != 2 || disk.wire_profile != 1 {
        fail!("Unknown source recovery domain/schema");
    }
    let certificate = hex::decode(&disk.certificate)?;
    let wire: rtos_api::ton::consensus::simplex::Certificate =
        WireProfile::T0.deserialize_value_bounded(&certificate, certificate.len())?;
    if WireProfile::T0.serialize(&wire)? != certificate {
        fail!("Noncanonical source final certificate");
    }
    let rtos_api::ton::consensus::simplex::Certificate::Consensus_Simplex_Certificate(cert) = &wire;
    let rtos_api::ton::consensus::simplex::UnsignedVote::Consensus_Simplex_FinalizeVote(vote) =
        &cert.vote
    else {
        fail!("Source intent is not a FinalCert");
    };
    let hash: UInt256 = disk.candidate_hash.parse()?;
    if *vote.id.slot() != disk.slot as i32 || vote.id.hash() != &hash {
        fail!("Source intent identity mismatch");
    }
    if path.file_stem().and_then(|s| s.to_str())
        != Some(&format!("{}-{}", disk.slot, hash.to_hex_string()))
    {
        fail!("Source intent filename mismatch");
    }
    let record = decode_session_start(&disk, namespace)?;
    Ok((record, certificate, wire))
}

fn decode_session_start(
    disk: &DiskSessionStart,
    namespace: &std::path::Path,
) -> Result<SessionRecoveryRecord> {
    if disk.schema != 1 || disk.protocol != 2 || disk.wire_profile != 1 {
        fail!("Unknown session start domain/schema");
    }
    let pin = SessionNetworkPin { global_id: disk.global_id, zerostate: disk.zerostate.parse()? };
    let start_masterchain: BlockIdExt = disk.start_masterchain.parse()?;
    if !pin.zerostate.shard().is_masterchain()
        || pin.zerostate.seq_no() != 0
        || pin.zerostate.root_hash().is_zero()
        || pin.zerostate.file_hash().is_zero()
        || !start_masterchain.shard().is_masterchain()
        || start_masterchain.root_hash().is_zero()
        || start_masterchain.file_hash().is_zero()
        || (start_masterchain.seq_no() == 0 && start_masterchain != pin.zerostate)
    {
        fail!("Invalid recovery pin or session start anchor");
    }
    let anchor: BlockIdExt = disk.governing_masterchain.parse()?;
    if !anchor.shard().is_masterchain()
        || anchor.root_hash().is_zero()
        || anchor.file_hash().is_zero()
        || (anchor.seq_no() == 0 && anchor != pin.zerostate)
    {
        fail!("Invalid source recovery anchor");
    }
    let record = SessionRecoveryRecord {
        pin,
        binding: SessionRecoveryBinding {
            governing_masterchain: anchor,
            coordinates: SessionRecoveryCoordinates {
                shard: ShardIdent::with_tagged_prefix(disk.workchain, disk.shard_prefix)?,
                catchain_seqno: disk.catchain_seqno,
                vertical_seqno: disk.vertical_seqno,
                last_key_block_seqno: disk.last_key_block_seqno,
                new_catchain_ids: disk.new_catchain_ids,
            },
        },
        protocol: disk.protocol.try_into()?,
        carrier_version: disk.carrier_version,
        wire_profile: WireProfile::T0,
        profile: disk.profile.parse()?,
        session_id: disk.session_id.parse()?,
        local_adnl: disk.local_adnl.parse()?,
        local_validator_index: disk.local_validator_index,
        start_masterchain,
        prev_blocks: disk.prev_blocks.iter().map(|b| b.parse()).collect::<Result<Vec<_>>>()?,
        namespace: namespace.to_owned(),
    };
    if record.prev_blocks.is_empty() || record.prev_blocks.len() > 2 {
        fail!("Invalid retained session parents");
    }
    Ok(record)
}

fn read_session_start(namespace: &std::path::Path) -> Result<Option<SessionRecoveryRecord>> {
    let path = namespace.join(SESSION_START);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_SESSION_START_BYTES {
        fail!("Invalid session start file type/size");
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_SESSION_START_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SESSION_START_BYTES {
        fail!("Session start grew beyond bound");
    }
    let disk: DiskSessionStart = serde_json::from_slice(&bytes)?;
    Ok(Some(decode_session_start(&disk, namespace)?))
}

/// Owned by the same source lifetime as the pending Draft WAL. Scanner uses
/// that source lock, so it cannot race live mutation or claim a running source.
pub(crate) struct FinalityIntentStore {
    namespace: PathBuf,
    mutation: Mutex<()>,
    durable_start: Mutex<Option<Vec<u8>>>,
    legacy_output_count_cache: Mutex<Option<usize>>,
    unresolved: Mutex<Option<std::collections::HashSet<PathBuf>>>,
    output_cursor: std::sync::atomic::AtomicUsize,
    resolved_intents: std::sync::atomic::AtomicU64,
    database_replay: Mutex<std::collections::HashMap<PathBuf, (SessionRecoveryRecord, Vec<u8>)>>,
    #[cfg(test)]
    fail_resolve_once: std::sync::atomic::AtomicBool,
}
#[cfg(test)]
std::thread_local! {
    static ACCEPTED_OUTPUTS: std::cell::RefCell<std::collections::HashMap<PathBuf, Vec<u8>>> = Default::default();
}
#[cfg(test)]
pub(crate) fn accepted_outputs_for_test(path: &std::path::Path) -> Vec<u8> {
    ACCEPTED_OUTPUTS.with(|values| {
        values
            .borrow_mut()
            .remove(path)
            .expect("actual output set observed before accepted intent removal")
    })
}

impl FinalityIntentStore {
    pub(crate) fn new(namespace: &std::path::Path) -> Self {
        Self {
            namespace: namespace.to_owned(),
            mutation: Mutex::new(()),
            durable_start: Mutex::new(None),
            legacy_output_count_cache: Mutex::new(None),
            unresolved: Mutex::new(None),
            output_cursor: std::sync::atomic::AtomicUsize::new(0),
            resolved_intents: std::sync::atomic::AtomicU64::new(0),
            database_replay: Mutex::new(std::collections::HashMap::new()),
            #[cfg(test)]
            fail_resolve_once: std::sync::atomic::AtomicBool::new(false),
        }
    }
    // Called under mutation before every operation that can change intent or
    // output files, including attempts that later fail. The namespace owner is
    // the only writer; a cold owner starts without a reusable count.
    fn invalidate_legacy_output_count(&self) {
        *self.legacy_output_count_cache.lock().unwrap() = None;
    }
    #[cfg(test)]
    pub(crate) fn fail_resolution_once_for_test(&self) {
        self.fail_resolve_once.store(true, std::sync::atomic::Ordering::Release);
    }
    pub(crate) fn prepare(&self, has_existing_certificates: bool) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_legacy_output_count();
        let directory = self.namespace.join(DIRECTORY);
        if !directory.exists() {
            if has_existing_certificates {
                fail!("Legacy source certificates lack durable recovery anchors; explicit migration required");
            }
            std::fs::create_dir(&directory)?;
            File::open(&self.namespace)?.sync_all()?;
        }
        let paths = self.paths()?;
        self.recover_redundant_completion_temporary(&paths)?;
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) == Some("resolved") {
                self.complete_path(&path)?;
            }
        }
        Ok(())
    }
    // A crash between completed-temp fsync and rename must not block every
    // other intent. Only discard an exact redundant copy: the original pending
    // proof remains durable and pending, and must still pass normal replay.
    // This never promotes a temporary file to completed evidence.
    fn recover_redundant_completion_temporary(&self, paths: &[PathBuf]) -> Result<()> {
        let directory = self.namespace.join(DIRECTORY).join(COMPLETED_DIRECTORY);
        if !directory.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(&directory)? {
            let temporary = entry?.path();
            if temporary.extension().and_then(|s| s.to_str()) != Some("tmp") {
                continue;
            }
            let original = directory
                .parent()
                .unwrap()
                .join(temporary.file_name().unwrap())
                .with_extension("json");
            if !paths.contains(&original) {
                fail!("Completed temporary lacks its original pending proof");
            }
            read_intent(&original, &self.namespace)?;
            let record: DiskIntent = serde_json::from_slice(&std::fs::read(&original)?)?;
            let bytes = std::fs::read(&temporary)?;
            // paths() has already enforced regular files and physical quotas.
            // Decode with the completed schema and exact filename/domain checks.
            decode_intent(&temporary.with_extension("complete"), &self.namespace, &bytes)?;
            let completed: CompletedIntent = serde_json::from_slice(&bytes)?;
            if serde_json::to_vec(&completed.record)? != serde_json::to_vec(&record)? {
                fail!("Completed temporary conflicts with its original pending proof");
            }
            File::open(&original)?.sync_all()?;
            File::open(original.parent().unwrap())?.sync_all()?;
            std::fs::remove_file(&temporary)?;
            File::open(&directory)?.sync_all()?;
        }
        Ok(())
    }
    fn paths(&self) -> Result<Vec<PathBuf>> {
        let directory = self.namespace.join(DIRECTORY);
        if !directory.exists() {
            return Ok(Vec::new());
        }
        let mut pending_total = 0u64;
        let mut pending_count = 0usize;
        let mut completed_total = 0u64;
        let mut completed_count = 0usize;
        let mut pending_physical = 0u64;
        let mut completed_physical = 0u64;
        let mut pending_temps = 0usize;
        let mut completed_temps = 0usize;
        let mut completed_keys = std::collections::HashMap::<String, (PathBuf, u64)>::new();
        let mut paths = Vec::new();
        // Flatten only the one known completed directory, with no recursive walk.
        let mut entries = std::collections::VecDeque::from([std::fs::read_dir(&directory)?]);
        while let Some(mut entries_in_directory) = entries.pop_front() {
            for entry in &mut entries_in_directory {
                let entry = entry?;
                let path = entry.path();
                if path == directory.join("outputs-v1") {
                    if !entry.file_type()?.is_dir() {
                        fail!("Source output index not directory");
                    }
                    Self::validate_output_directory(&path)?;
                    continue;
                }
                if path == directory.join(COMPLETED_DIRECTORY) {
                    if !entry.file_type()?.is_dir() {
                        fail!("Completed intent index is not a directory");
                    }
                    entries.push_back(std::fs::read_dir(&path)?);
                    continue;
                }
                if !entry.file_type()?.is_file() {
                    fail!("Unexpected source recovery artifact");
                }
                let extension = path.extension().and_then(|s| s.to_str());
                let in_completed =
                    path.parent() == Some(directory.join(COMPLETED_DIRECTORY).as_path());
                let size = entry.metadata()?.len();
                if size > MAX_INTENT_BYTES {
                    fail!("Source recovery artifact oversized");
                }
                let completed = in_completed || extension == Some("resolved");
                if completed {
                    completed_physical += size;
                } else {
                    pending_physical += size;
                }
                if completed_physical > MAX_COMPLETED_TOTAL + MAX_INTENT_BYTES
                    || pending_physical > MAX_INTENT_TOTAL + MAX_INTENT_BYTES
                {
                    fail!("Source recovery physical quota exceeded");
                }
                if extension == Some("tmp") {
                    if completed {
                        completed_temps += 1;
                    } else {
                        pending_temps += 1;
                    }
                    if completed_temps > 1 || pending_temps > 1 {
                        fail!("Source recovery temporary quota exceeded");
                    }
                    // Pending-write temporaries are uncommitted certificate inputs.
                    // Expose intact records to authenticated replay without renaming or
                    // deleting them here. Completed-write temps remain separate evidence.
                    if completed {
                        continue;
                    }
                }
                if (in_completed && extension != Some("complete"))
                    || (!in_completed && !matches!(extension, Some("json" | "resolved" | "tmp")))
                {
                    fail!("Unexpected source recovery artifact");
                }
                if completed {
                    let key = path.file_stem().unwrap().to_string_lossy().into_owned();
                    if let Some((old, old_size)) = completed_keys.get_mut(&key) {
                        let canonical = |path: &std::path::Path| -> Result<Vec<u8>> {
                            let bytes = std::fs::read(path)?;
                            let record =
                                if path.extension().and_then(|s| s.to_str()) == Some("complete") {
                                    let value: CompletedIntent = serde_json::from_slice(&bytes)?;
                                    if value.schema != 1 {
                                        fail!("Unknown completed intent schema");
                                    }
                                    value.record
                                } else {
                                    serde_json::from_slice(&bytes)?
                                };
                            Ok(serde_json::to_vec(&record)?)
                        };
                        if canonical(old)? != canonical(&path)? {
                            fail!("Conflicting legacy/completed source intent");
                        }
                        if size > *old_size {
                            completed_total += size - *old_size;
                            *old_size = size;
                        }
                    } else {
                        completed_keys.insert(key, (path.clone(), size));
                        completed_total += size;
                        completed_count += 1;
                    }
                } else {
                    pending_total += size;
                    pending_count += 1;
                }
                if pending_total > MAX_INTENT_TOTAL
                    || pending_count > MAX_INTENTS
                    || completed_total > MAX_COMPLETED_TOTAL
                    || completed_count > MAX_COMPLETED
                {
                    fail!("Source recovery intent quota exceeded");
                }
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }
    fn prepare_temporary(path: &std::path::Path) -> Result<()> {
        for entry in std::fs::read_dir(path.parent().unwrap())? {
            let entry = entry?;
            let other = entry.path();
            if other.extension().and_then(|s| s.to_str()) == Some("tmp") && other != path {
                fail!("Another uncertain source intent temporary requires retry/repair");
            }
        }
        Ok(())
    }
    fn completed_path(&self, path: &std::path::Path) -> PathBuf {
        self.namespace
            .join(DIRECTORY)
            .join(COMPLETED_DIRECTORY)
            .join(path.file_name().unwrap())
            .with_extension("complete")
    }
    // Persist the exact original proof before removing its old representation.
    // Both copies may survive a crash; they must agree byte-for-byte semantically.
    fn complete_path(&self, path: &std::path::Path) -> Result<()> {
        let completed = self.completed_path(path);
        let directory = completed.parent().unwrap();
        let parent = directory.parent().unwrap();
        std::fs::create_dir_all(directory)?;
        File::open(parent)?.sync_all()?;
        if path.exists() {
            read_intent(path, &self.namespace)?;
            let record: DiskIntent = serde_json::from_slice(&std::fs::read(path)?)?;
            let bytes = serde_json::to_vec(&CompletedIntent { schema: 1, record })?;
            if bytes.len() as u64 > MAX_INTENT_BYTES {
                fail!("Completed intent exceeds readable bound");
            }
            if completed.exists() {
                read_intent(&completed, &self.namespace)?;
                if std::fs::read(&completed)? != bytes {
                    fail!("Conflicting completed source intent");
                }
            } else {
                let paths = self.paths()?;
                let completed_paths: Vec<_> = paths
                    .iter()
                    .filter(|p| {
                        p.as_path() != path
                            && matches!(
                                p.extension().and_then(|s| s.to_str()),
                                Some("complete" | "resolved")
                            )
                    })
                    .collect();
                let total = completed_paths.iter().try_fold(0u64, |n, p| {
                    Ok::<_, anyhow::Error>(n + std::fs::metadata(p)?.len())
                })?;
                if completed_paths.len() >= MAX_COMPLETED
                    || total + bytes.len() as u64 > MAX_COMPLETED_TOTAL
                {
                    fail!("Completed source intent backpressure");
                }
                let temporary = completed.with_extension("tmp");
                Self::prepare_temporary(&temporary)?;
                let mut file =
                    OpenOptions::new().write(true).create(true).truncate(true).open(&temporary)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                drop(file);
                #[cfg(test)]
                if std::env::var_os("RTOS_CERT_COMPLETION_CRASH").is_some() {
                    std::process::exit(78);
                }
                std::fs::rename(temporary, &completed)?;
            }
        }
        #[cfg(test)]
        if self.fail_resolve_once.swap(false, std::sync::atomic::Ordering::AcqRel) {
            fail!("Injected source resolve sync failure after rename");
        }
        read_intent(&completed, &self.namespace)?;
        File::open(&completed)?.sync_all()?;
        File::open(directory)?.sync_all()?;
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    }
    // Called under the source mutation lock, before opening any intent temp.
    // This locator carries no certificate or authority. Engine still validates
    // both anchors and ordered parents; replay requires a verified DB FinalCert.
    pub(crate) fn retain_session_start(&self, record: &SessionRecoveryRecord) -> Result<()> {
        let bytes = serde_json::to_vec(&record.start_disk()?)?;
        if bytes.len() as u64 > MAX_SESSION_START_BYTES {
            fail!("Session start exceeds bound");
        }
        let mut cached = self.durable_start.lock().unwrap();
        if let Some(existing) = cached.as_ref() {
            if existing != &bytes {
                fail!("Conflicting live session start context");
            }
            return Ok(());
        }
        let path = self.namespace.join(SESSION_START);
        let temporary = path.with_extension("tmp");
        if let Some(existing) = locate_session_start(&self.namespace)? {
            if serde_json::to_vec(&existing.start_disk()?)? != bytes {
                fail!("Conflicting durable session start context");
            }
        }
        // A failed first publication can only be retried by the same live,
        // authenticated context, and only over an exact bounded prefix. Cold
        // discovery never treats this temporary as provenance.
        let temporary_exists = match std::fs::symlink_metadata(&temporary) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() || metadata.len() > MAX_SESSION_START_BYTES {
                    fail!("Invalid session start temporary type/size");
                }
                let mut prefix = Vec::new();
                File::open(&temporary)?
                    .take(MAX_SESSION_START_BYTES + 1)
                    .read_to_end(&mut prefix)?;
                if !bytes.starts_with(&prefix) {
                    fail!("Conflicting session start temporary");
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if path.exists() {
            File::open(&path)?.sync_all()?;
            File::open(&self.namespace)?.sync_all()?;
            if temporary_exists {
                std::fs::remove_file(&temporary)?;
                File::open(&self.namespace)?.sync_all()?;
            }
        } else {
            let mut options = OpenOptions::new();
            options.write(true);
            if temporary_exists {
                options.truncate(true);
            } else {
                options.create_new(true);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, &path)?;
            File::open(&self.namespace)?.sync_all()?;
        }
        *cached = Some(bytes);
        Ok(())
    }
    pub(crate) fn retain(
        &self,
        runtime: &AuthenticatedSessionRuntime,
        prevs: Vec<BlockIdExt>,
        start_masterchain: BlockIdExt,
        event: &crate::simplex_state::BlockFinalizedEvent,
    ) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_legacy_output_count();
        let record = SessionRecoveryRecord::from_runtime(
            runtime,
            self.namespace.clone(),
            prevs,
            start_masterchain,
        )?;
        self.retain_session_start(&record)?;
        let directory = self.namespace.join(DIRECTORY);
        std::fs::create_dir_all(&directory)?;
        File::open(&self.namespace)?.sync_all()?;
        let path = directory.join(format!(
            "{}-{}.json",
            event.slot.value(),
            event.block_hash.to_hex_string()
        ));
        let resolved = path.with_extension("resolved");
        let completed = self.completed_path(&path);
        let old = if completed.exists() {
            &completed
        } else if resolved.exists() {
            &resolved
        } else {
            &path
        };
        if old.exists() {
            let (existing, certificate) = read_intent(old, &self.namespace)?;
            existing.validate_runtime(runtime)?;
            let temporary = path.with_extension("tmp");
            let redundant = match std::fs::symlink_metadata(&temporary) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file() {
                        fail!("Pending intent temporary is not a regular file");
                    }
                    let (pending, pending_certificate) = read_intent(&temporary, &self.namespace)?;
                    pending.validate_runtime(runtime)?;
                    if certificate != pending_certificate
                        || existing.prev_blocks != pending.prev_blocks
                        || existing.start_masterchain != pending.start_masterchain
                    {
                        fail!("Pending intent temporary conflicts with retained proof");
                    }
                    true
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            };
            // Only authenticated normal replay reaches this path. Make the
            // canonical proof durable before removing an exact redundant copy.
            File::open(old)?.sync_all()?;
            File::open(old.parent().unwrap())?.sync_all()?;
            File::open(&directory)?.sync_all()?;
            if redundant {
                std::fs::remove_file(temporary)?;
                File::open(&directory)?.sync_all()?;
            }
            return Ok(());
        }
        let disk = record.disk(event)?;
        if self.released_intent(&disk)? {
            return Ok(());
        }
        let bytes = serde_json::to_vec(&disk)?;
        let paths: Vec<_> = self
            .paths()?
            .into_iter()
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        let total = paths
            .iter()
            .try_fold(0u64, |n, p| Ok::<_, anyhow::Error>(n + std::fs::metadata(p)?.len()))?;
        if bytes.len() as u64 > MAX_INTENT_BYTES - 1024
            || paths.len() >= MAX_INTENTS
            || total + bytes.len() as u64 > MAX_INTENT_TOTAL
        {
            fail!("Source recovery intent backpressure");
        }
        let temporary = path.with_extension("tmp");
        Self::prepare_temporary(&temporary)?;
        if let Some(pending) = self.unresolved.lock().unwrap().as_mut() {
            pending.insert(path.clone());
        }
        let mut file =
            OpenOptions::new().write(true).create(true).truncate(true).open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(temporary, path)?;
        File::open(&directory)?.sync_all()?;
        Ok(())
    }
    /// Called only after every output of this trigger completed actual node
    /// acceptance. No propagation receipt or completed-history quota is involved.
    pub(crate) fn resolve_accepted(&self, id: &crate::block::RawCandidateId) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_legacy_output_count();
        let directory = self.namespace.join(DIRECTORY);
        let pending =
            directory.join(format!("{}-{}.json", id.slot.value(), id.hash.to_hex_string()));
        let was_pending = pending.exists()
            || self
                .unresolved
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|paths| paths.contains(&pending));
        let remove = |path: &std::path::Path| -> Result<()> {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        };
        // Delete the derived output map first. A crash before intent removal
        // leaves the authenticated certificate available to reconstruct it.
        let outputs = self.output_path(id);
        #[cfg(test)]
        if self.fail_resolve_once.swap(false, std::sync::atomic::Ordering::AcqRel) {
            fail!("Injected accepted intent resolution failure before removal");
        }
        #[cfg(test)]
        if std::env::var("RTOS_CERT_COMPLETION_CRASH").as_deref() == Ok("before_outputs") {
            std::process::exit(78);
        }
        #[cfg(test)]
        if outputs.exists() {
            ACCEPTED_OUTPUTS.with(|values| {
                values.borrow_mut().insert(outputs.clone(), std::fs::read(&outputs).unwrap());
            });
        }
        remove(&outputs)?;
        if outputs.parent().unwrap().exists() {
            File::open(outputs.parent().unwrap())?.sync_all()?;
        }
        #[cfg(test)]
        if std::env::var("RTOS_CERT_COMPLETION_CRASH").as_deref() == Ok("after_outputs") {
            std::process::exit(79);
        }
        remove(&pending)?;
        File::open(&directory)?.sync_all()?;
        if let Some(paths) = self.unresolved.lock().unwrap().as_mut() {
            paths.remove(&pending);
        }
        if was_pending {
            self.resolved_intents.fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn resolve(&self, id: &crate::block::RawCandidateId) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_legacy_output_count();
        let directory = self.namespace.join(DIRECTORY);
        let path = directory.join(format!("{}-{}.json", id.slot.value(), id.hash.to_hex_string()));
        let resolved = path.with_extension("resolved");
        let was_pending = path.exists() || resolved.exists();
        if !path.exists()
            && !resolved.exists()
            && !self.completed_path(&path).exists()
            && self.output_is_released(id)?
        {
            if let Some(pending) = self.unresolved.lock().unwrap().as_mut() {
                pending.remove(&path);
            }
            return Ok(());
        }
        if path.exists() {
            self.complete_path(&path)?;
        } else if resolved.exists() {
            self.complete_path(&resolved)?;
        } else {
            self.complete_path(&path)?;
        }
        if let Some(pending) = self.unresolved.lock().unwrap().as_mut() {
            pending.remove(&path);
        }
        if was_pending {
            self.resolved_intents.fetch_add(1, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }
    /// Scheduling progress only, after durable completion and pending removal.
    /// Repeated resolution, cold evidence and failed fsyncs never advance it.
    pub(crate) fn resolved_intent_count(&self) -> u64 {
        self.resolved_intents.load(std::sync::atomic::Ordering::Acquire)
    }
    /// Prepare only in-memory replay inputs. The source floor must come from
    /// intact records and be authenticated by the node; the exact certificate
    /// must already be durable in this session DB and pass real quorum checks.
    pub(crate) fn prepare_database_replay(
        &self,
        runtime: &AuthenticatedSessionRuntime,
        certificates: &[crate::database::FinalCertRecord],
    ) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        self.invalidate_legacy_output_count();
        self.database_replay.lock().unwrap().clear();
        let mut torn = Vec::new();
        for path in self.paths()? {
            if let Err(error) = read_intent(&path, &self.namespace) {
                let Some(id) = interrupted_pending_id(&path, &error) else {
                    return Err(error);
                };
                torn.push((path, id));
            }
        }
        if torn.is_empty() {
            return Ok(());
        }
        let context = locate_session_start(&self.namespace)?
            .ok_or_else(|| error!("Interrupted intent lacks session start provenance"))?;
        context.validate_runtime(runtime)?;
        let mut replay = std::collections::HashMap::new();
        for (path, id) in torn {
            let record = certificates
                .iter()
                .find(|record| record.candidate_id == id)
                .ok_or_else(|| error!("Interrupted intent lacks its durable FinalCert"))?;
            let wire = runtime.wire_profile().deserialize_typed(record.cert_bytes.as_slice())?;
            let verified = crate::certificate::Certificate::<crate::simplex_state::Vote>::from_authenticated_runtime(
                &wire, runtime, &|| Ok(()),
            )?;
            let crate::simplex_state::Vote::Finalize(vote) = verified.vote else {
                fail!("Interrupted intent DB input is not FinalCert");
            };
            if vote.slot != id.slot || vote.block_hash != id.hash {
                fail!("Interrupted intent DB certificate identity mismatch");
            }
            replay.insert(path, (context.clone(), record.cert_bytes.as_slice().to_vec()));
        }
        *self.database_replay.lock().unwrap() = replay;
        Ok(())
    }

    fn read_replay_input(
        &self,
        path: &std::path::Path,
    ) -> Result<(SessionRecoveryRecord, Vec<u8>)> {
        match read_intent(path, &self.namespace) {
            Ok(input) => Ok(input),
            Err(error) => {
                if interrupted_pending_id(path, &error).is_some() {
                    if let Some(input) = self.database_replay.lock().unwrap().get(path) {
                        return Ok(input.clone());
                    }
                }
                Err(error)
            }
        }
    }

    pub(crate) fn pending(&self) -> Result<Vec<Vec<u8>>> {
        let _guard = self.mutation.lock().unwrap();
        let mut pending = Vec::new();
        for path in self.paths()? {
            let (_, certificate) = self.read_replay_input(&path)?;
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                let completed = self.completed_path(&path);
                if completed.exists() {
                    let original: DiskIntent = serde_json::from_slice(&std::fs::read(&path)?)?;
                    if std::fs::read(&completed)?
                        != serde_json::to_vec(&CompletedIntent { schema: 1, record: original })?
                    {
                        fail!("Conflicting pending/completed intent");
                    }
                }
            }
            if matches!(path.extension().and_then(|s| s.to_str()), Some("json" | "tmp")) {
                if !pending.contains(&certificate) {
                    pending.push(certificate);
                }
            }
        }
        // Initialize once: after a failed rename/fsync transition the in-process
        // set remains authoritative until resolve retries finish all barriers.
        let mut cached = self.unresolved.lock().unwrap();
        if cached.is_none() {
            *cached = Some(
                self.paths()?
                    .into_iter()
                    .filter(|p| {
                        matches!(p.extension().and_then(|s| s.to_str()), Some("json" | "tmp"))
                    })
                    .map(|p| p.with_extension("json"))
                    .collect(),
            );
        }
        Ok(pending)
    }
    pub(crate) fn authenticate_pending(&self, runtime: &AuthenticatedSessionRuntime) -> Result<()> {
        let _guard = self.mutation.lock().unwrap();
        for path in self.paths()? {
            self.read_replay_input(&path)?.0.validate_runtime(runtime)?;
        }
        Ok(())
    }
    pub(crate) fn pending_count(&self) -> Result<usize> {
        if let Some(pending) = self.unresolved.lock().unwrap().as_ref() {
            return Ok(pending.len());
        }
        self.pending()?;
        Ok(self.unresolved.lock().unwrap().as_ref().unwrap().len())
    }
}

/// Bounded discovery of idle source sessions with unresolved certificate intents.
/// The result is a locator, not an ownership or authentication capability. The
/// recovery factory must acquire the namespace and recheck the runtime binding.
pub fn scan_finality_recovery(root: &std::path::Path) -> Result<Vec<SessionRecoveryRecord>> {
    let base = root.join("consensus/v2");
    if !base.exists() {
        return Ok(Vec::new());
    }
    let mut sessions = Vec::new();
    for entry in std::fs::read_dir(base)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(record) = scan_finality_recovery_namespace(&entry.path())? {
            sessions.push(record);
        }
        if sessions.len() >= 128 {
            break;
        }
    }
    Ok(sessions)
}

/// Locate the original live-session context, including already delivered intents.
/// This is untrusted input: the node must authenticate both historical anchors
/// and the ordered parents before using it to resume a signing session.
pub fn locate_session_start(namespace: &std::path::Path) -> Result<Option<SessionRecoveryRecord>> {
    Ok(locate_session_context(namespace, false)?.0)
}

pub(crate) fn locate_session_context(
    namespace: &std::path::Path,
    inspect_outputs: bool,
) -> Result<(Option<SessionRecoveryRecord>, bool)> {
    let store = FinalityIntentStore::new(namespace);
    let mut found = read_session_start(namespace)?;
    let mut interrupted = false;
    let mut pending = false;
    for path in store.paths()? {
        let (record, _) = match read_intent(&path, namespace) {
            Ok(record) => record,
            Err(error) if interrupted_pending_id(&path, &error).is_some() => {
                interrupted = true;
                pending = true;
                continue;
            }
            Err(error) => return Err(error),
        };
        pending |= matches!(path.extension().and_then(|s| s.to_str()), Some("json" | "tmp"))
            || (inspect_outputs && store.needs_output_rebuild(&path)?);
        if let Some(existing) = &found {
            if existing.binding != record.binding
                || existing.pin != record.pin
                || existing.protocol != record.protocol
                || existing.carrier_version != record.carrier_version
                || existing.wire_profile != record.wire_profile
                || existing.profile != record.profile
                || existing.session_id != record.session_id
                || existing.local_adnl != record.local_adnl
                || existing.local_validator_index != record.local_validator_index
                || existing.prev_blocks != record.prev_blocks
                || existing.start_masterchain != record.start_masterchain
            {
                fail!("Conflicting live session start contexts within namespace");
            }
        } else {
            found = Some(record);
        }
    }
    if interrupted && found.is_none() {
        fail!("Interrupted intent lacks session start provenance");
    }
    Ok((found, pending))
}

/// Scan one namespace so Engine can isolate malformed/legacy records and fairly
/// revisit other sessions. None means no idle unresolved work, not authentication.
pub fn scan_finality_recovery_namespace(
    namespace: &std::path::Path,
) -> Result<Option<SessionRecoveryRecord>> {
    let owner_path = namespace.join("finality-pending");
    if !owner_path.exists() {
        if namespace.join("session-runtime.json").exists() {
            fail!("Legacy runtime lacks source recovery provenance: {}", namespace.display());
        }
        return Ok(None);
    }
    let Some(_owner) = crate::finality_delivery::PendingFinalityStore::lock(owner_path)? else {
        return Ok(None);
    };
    let store = FinalityIntentStore::new(namespace);
    if !namespace.join(DIRECTORY).is_dir() {
        fail!("Legacy source lacks final certificate recovery provenance: {}", namespace.display());
    }
    let (context, pending) = locate_session_context(namespace, true)?;
    Ok(if pending { context } else { None })
}

#[path = "source_history_debt.rs"]
mod history_debt;
pub use history_debt::{
    authenticate_source_history_debt, SourceHistoryDebt, SourceHistoryDebtBudget,
    SourceHistoryDebtBusy,
};

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn source_finality_cert_intent_process_child() {
        let Some(root) = std::env::var_os("RTOS_CERT_INTENT_CRASH_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let (runtime, draft) = crate::finality_delivery::tests::fixture();
        let namespace = PathBuf::from(runtime.runtime_directory(root.to_str().unwrap()).unwrap());
        std::fs::create_dir_all(&namespace).unwrap();
        let consensus_common::SessionFinality::Carrier(
            rtos_block::BlockSignaturesVariant::SimplexPq(proof),
        ) = draft.finality
        else {
            unreachable!()
        };
        let candidate = rtos_api::pq_finality::PqNetworkSignatureSet::from_final_fields(&proof)
            .unwrap()
            .to_node()
            .candidate;
        let hash = UInt256::calc_file_hash(&rtos_api::serialize_boxed(&candidate).unwrap());
        let event = crate::simplex_state::BlockFinalizedEvent {
            slot: crate::block::SlotIndex::new(proof.slot),
            block_hash: hash.clone(),
            block_id: None,
            certificate: std::sync::Arc::new(crate::certificate::Certificate {
                vote: crate::simplex_state::FinalizeVote {
                    slot: crate::block::SlotIndex::new(proof.slot),
                    block_hash: hash,
                },
                signatures: proof
                    .signatures
                    .iter()
                    .enumerate()
                    .map(|(index, signature)| crate::certificate::VoteSignature {
                        validator_idx: crate::block::ValidatorIndex::new(index as u32),
                        signature: signature.signature.clone(),
                    })
                    .collect(),
            }),
        };
        let source = crate::finality_delivery::SourceFinalityDelivery::open(
            runtime.clone(),
            &namespace,
            std::sync::Arc::new(crate::finality_delivery::tests::HeldSink::default()),
        )
        .unwrap();
        source.bind_start(runtime.pin().zerostate.clone()).unwrap();
        source.retain_intent(vec![runtime.pin().zerostate.clone()], &event).unwrap();
        if std::env::var_os("RTOS_CERT_COMPLETION_CRASH").is_some() {
            let id =
                crate::block::RawCandidateId { slot: event.slot, hash: event.block_hash.clone() };
            source
                .seal_outputs(
                    &id,
                    vec![ExpectedFinalityOutput::new(
                        &draft.block_id,
                        true,
                        &draft.source_info.source.block_creator().unwrap(),
                    )],
                )
                .unwrap();
            assert!(source.sealed_output_requirements(&id).unwrap().is_some());
            source.resolve_intent(&id).unwrap();
            panic!("completion crash point was not reached");
        }
        // Exit without Drop, candidate body, source Draft, node stage or receipt.
        std::process::exit(77);
    }
    #[test]
    fn source_finality_cert_only_process_exit_retains_authentic_recovery_debt() {
        check_source_finality_process_exit(None);
        check_source_finality_process_exit(Some("before_outputs"));
        check_source_finality_process_exit(Some("after_outputs"));
    }
    fn check_source_finality_process_exit(completion_interrupted: Option<&str>) {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        if let Some(cut) = completion_interrupted {
            child.env("RTOS_CERT_COMPLETION_CRASH", cut);
        }
        let result = child
            .args([
                "--exact",
                "finality_recovery::tests::source_finality_cert_intent_process_child",
                "--nocapture",
            ])
            .env("RTOS_CERT_INTENT_CRASH_ROOT", directory.path())
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(match completion_interrupted {
                Some("after_outputs") => 79,
                Some(_) => 78,
                None => 77,
            }),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let records = scan_finality_recovery(directory.path()).unwrap();
        assert_eq!(
            records.len(),
            1,
            "source-only certificate vanished before candidate materialization"
        );
        let (runtime, _) = crate::finality_delivery::tests::fixture();
        records[0].validate_runtime(&runtime).unwrap();
        let owner =
            crate::finality_delivery::PendingFinalityStore::open(&records[0].namespace).unwrap();
        let store = FinalityIntentStore::new(&records[0].namespace);
        let original_paths = store.paths().unwrap();
        assert_eq!(original_paths.len(), 1);
        let original_bytes = std::fs::read(&original_paths[0]).unwrap();
        if let Some(cut) = completion_interrupted {
            let output_count =
                std::fs::read_dir(records[0].namespace.join(DIRECTORY).join("outputs-v1"))
                    .unwrap()
                    .count();
            assert_eq!(output_count, usize::from(cut == "before_outputs"));
        }
        let temporary = store.completed_path(&original_paths[0]).with_extension("tmp");
        assert!(!temporary.exists(), "acceptance completion creates no retained-history copy");
        store.prepare(true).unwrap();
        assert!(!temporary.exists());
        assert_eq!(std::fs::read(&original_paths[0]).unwrap(), original_bytes);
        assert!(!store.completed_path(&original_paths[0]).exists(), "not declared completed");
        assert_eq!(store.pending_count().unwrap(), 1, "normal replay remains mandatory");
        store.prepare(true).unwrap(); // cold preparation is idempotent
        let intents = store.pending().unwrap();
        assert_eq!(intents.len(), 1);
        let nodes = runtime
            .committee()
            .iter()
            .map(crate::SimplexSessionNode::from_descriptor)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let transport =
            rtos_block::Ed25519KeyOption::<rtos_block::ZeroizingBytes>::from_private_key(
                &[0x71; 32],
            )
            .unwrap();
        let options = crate::SessionOptions {
            protocol: runtime.protocol(),
            proto_version: runtime.carrier_version(),
            wire_profile: runtime.wire_profile(),
            slots_per_leader_window: runtime.slots_per_leader_window(),
            ..Default::default()
        };
        let description = crate::session_description::SessionDescription::new_with_runtime(
            &options,
            runtime.session_id().clone(),
            1,
            &nodes,
            transport,
            runtime.shard(),
            std::time::SystemTime::now(),
            None,
            Some(&runtime),
        )
        .unwrap()
        .bind_pq_session(runtime.catchain_seqno())
        .unwrap();
        let certificate = runtime.wire_profile().deserialize_typed(&intents[0]).unwrap();
        crate::certificate::Certificate::<crate::simplex_state::Vote>::from_tl(
            &certificate,
            &description,
            runtime.session_id(),
        )
        .unwrap();
        assert!(
            std::fs::read_dir(records[0].namespace.join("finality-pending"))
                .unwrap()
                .all(|entry| entry.unwrap().file_name() == ".lock"),
            "this window must precede any full Draft or node custody"
        );
        if completion_interrupted == Some("after_outputs") {
            let (_, draft) = crate::finality_delivery::tests::fixture();
            let consensus_common::SessionFinality::Carrier(
                rtos_block::BlockSignaturesVariant::SimplexPq(proof),
            ) = &draft.finality
            else {
                unreachable!()
            };
            let candidate = rtos_api::pq_finality::PqNetworkSignatureSet::from_final_fields(proof)
                .unwrap()
                .to_node()
                .candidate;
            let id = crate::block::RawCandidateId {
                slot: crate::block::SlotIndex::new(proof.slot),
                hash: UInt256::calc_file_hash(&rtos_api::serialize_boxed(&candidate).unwrap()),
            };
            assert!(store.sealed_output_requirements(&runtime, &id).unwrap().is_none());
            // Regenerate the derived requirements after authenticating the retained certificate.
            store
                .seal_outputs(
                    &id,
                    vec![ExpectedFinalityOutput::new(
                        &draft.block_id,
                        true,
                        &draft.source_info.source.block_creator().unwrap(),
                    )],
                )
                .unwrap();
            let requirements = store.sealed_output_requirements(&runtime, &id).unwrap().unwrap();
            assert_eq!(requirements.len(), 1);
            assert_eq!(requirements[0].block_id, draft.block_id.to_string());
            store.resolve_accepted(&id).unwrap();
            store.resolve_accepted(&id).unwrap();
            let reopened = FinalityIntentStore::new(&records[0].namespace);
            reopened.prepare(true).unwrap();
            assert_eq!(reopened.pending_count().unwrap(), 0);
            assert!(!reopened.output_path(&id).exists());
        }
        drop(owner);
    }
    pub(crate) fn signed_fixture_event(
        slot: u32,
    ) -> (std::sync::Arc<AuthenticatedSessionRuntime>, crate::simplex_state::BlockFinalizedEvent)
    {
        let (runtime, draft) = crate::finality_delivery::tests::fixture_at_slot(
            true,
            ShardIdent::masterchain(),
            slot + 1,
            slot,
        );
        let consensus_common::SessionFinality::Carrier(
            rtos_block::BlockSignaturesVariant::SimplexPq(proof),
        ) = draft.finality
        else {
            unreachable!()
        };
        let candidate = rtos_api::pq_finality::PqNetworkSignatureSet::from_final_fields(&proof)
            .unwrap()
            .to_node()
            .candidate;
        let hash = UInt256::calc_file_hash(&rtos_api::serialize_boxed(&candidate).unwrap());
        let event = crate::simplex_state::BlockFinalizedEvent {
            slot: crate::block::SlotIndex::new(slot),
            block_hash: hash.clone(),
            block_id: None,
            certificate: std::sync::Arc::new(crate::certificate::Certificate {
                vote: crate::simplex_state::FinalizeVote {
                    slot: crate::block::SlotIndex::new(slot),
                    block_hash: hash,
                },
                signatures: proof
                    .signatures
                    .iter()
                    .enumerate()
                    .map(|(i, signature)| crate::certificate::VoteSignature {
                        validator_idx: crate::block::ValidatorIndex::new(i as u32),
                        signature: signature.signature.clone(),
                    })
                    .collect(),
            }),
        };
        (runtime, event)
    }

    #[test]
    fn source_finality_torn_intent_uses_durable_same_candidate_certificate() {
        for (empty, prior) in [(true, true), (false, true), (true, false), (false, false)] {
            let root = crate::authenticated_fixture::TestDirectory::new();
            let (runtime, previous) = signed_fixture_event(0);
            let (_, target) = signed_fixture_event(1);
            let namespace =
                PathBuf::from(runtime.runtime_directory(root.path().to_str().unwrap()).unwrap());
            std::fs::create_dir_all(namespace.join("finality-pending")).unwrap();
            let store = FinalityIntentStore::new(&namespace);
            let prevs = vec![runtime.pin().zerostate.clone()];
            if prior {
                store
                    .retain(&runtime, prevs.clone(), runtime.pin().zerostate.clone(), &previous)
                    .unwrap();
            }
            // Match C++ and the real callback: FinalCert storage completes
            // before the source intent write can begin.
            let db =
                crate::database::SimplexDb::open(namespace.join("db"), "torn-intent-test").unwrap();
            let id =
                crate::block::RawCandidateId { slot: target.slot, hash: target.block_hash.clone() };
            db.save_final_cert_async(&id, &target.certificate)
                .unwrap()
                .wait_timeout(std::time::Duration::from_secs(10))
                .unwrap()
                .unwrap();
            db.close(Some(std::time::Duration::from_secs(10))).unwrap();
            drop(db);
            let db =
                crate::database::SimplexDb::open(namespace.join("db"), "torn-intent-test").unwrap();
            let saved =
                db.load_final_cert_by_id(&id, std::time::Duration::from_secs(10)).unwrap().unwrap();
            assert_eq!(saved.candidate_id, id);
            store.retain(&runtime, prevs, runtime.pin().zerostate.clone(), &target).unwrap();
            let canonical = namespace.join(DIRECTORY).join(format!(
                "{}-{}.json",
                id.slot.value(),
                id.hash.to_hex_string()
            ));
            let full = std::fs::read(&canonical).unwrap();
            let temporary = canonical.with_extension("tmp");
            std::fs::rename(&canonical, &temporary).unwrap();
            let prefix = &full[..if empty { 0 } else { full.len() / 2 }];
            std::fs::write(&temporary, prefix).unwrap();
            drop(store);
            let store = FinalityIntentStore::new(&namespace);
            let recovered = locate_session_start(&namespace).unwrap().unwrap();
            recovered.validate_runtime(&runtime).unwrap();
            assert_eq!(std::fs::read(&temporary).unwrap(), prefix);
            assert!(!canonical.exists());
            assert!(store.pending().is_err(), "EOF alone is not a replay certificate");
            assert!(store.prepare_database_replay(&runtime, &[]).is_err());
            assert_eq!(std::fs::read(&temporary).unwrap(), prefix);
            let mut wrong_key = saved.clone();
            wrong_key.candidate_id = crate::block::RawCandidateId {
                slot: previous.slot,
                hash: previous.block_hash.clone(),
            };
            assert!(store.prepare_database_replay(&runtime, &[wrong_key]).is_err());
            let mut wrong_proof = saved.clone();
            wrong_proof.cert_bytes =
                runtime.wire_profile().serialize(&previous.certificate.to_tl().unwrap()).unwrap();
            let error = store.prepare_database_replay(&runtime, &[wrong_proof]).unwrap_err();
            assert!(error.to_string().contains("identity mismatch"));
            let mut forged = saved.clone();
            let mut wire: rtos_api::ton::consensus::simplex::Certificate =
                runtime.wire_profile().deserialize_typed(saved.cert_bytes.as_slice()).unwrap();
            let rtos_api::ton::consensus::simplex::Certificate::Consensus_Simplex_Certificate(
                ref mut certificate,
            ) = wire;
            let rtos_api::ton::consensus::simplex::VoteSignatureSet::Consensus_Simplex_VoteSignatureSet(ref mut signatures) = certificate.signatures;
            signatures.votes = Vec::new().into();
            forged.cert_bytes = runtime.wire_profile().serialize(&wire).unwrap();
            assert!(store.prepare_database_replay(&runtime, &[forged]).is_err());
            assert_eq!(std::fs::read(&temporary).unwrap(), prefix);
            assert!(!canonical.exists());
            store.prepare_database_replay(&runtime, &[saved]).unwrap();
            store.authenticate_pending(&runtime).unwrap();
            assert_eq!(store.pending().unwrap().len(), if prior { 2 } else { 1 });
            assert_eq!(store.pending_count().unwrap(), if prior { 2 } else { 1 });
            assert_eq!(std::fs::read(&temporary).unwrap(), prefix, "preparation is read-only");
            assert!(!canonical.exists());
            store
                .retain(
                    &runtime,
                    vec![runtime.pin().zerostate.clone()],
                    runtime.pin().zerostate.clone(),
                    &target,
                )
                .unwrap();
            assert!(!temporary.exists());
            assert_eq!(std::fs::read(&canonical).unwrap(), full);
            assert!(
                !store.completed_path(&canonical).exists(),
                "retention is not completed finality"
            );
            db.close(Some(std::time::Duration::from_secs(10))).unwrap();
        }
    }

    #[test]
    fn source_finality_session_start_publication_preserves_conflicts_and_retries_prefixes() {
        for prefix_length in [0, 7, usize::MAX] {
            let root = crate::authenticated_fixture::TestDirectory::new();
            let (runtime, event) = signed_fixture_event(1);
            let namespace =
                PathBuf::from(runtime.runtime_directory(root.path().to_str().unwrap()).unwrap());
            std::fs::create_dir_all(&namespace).unwrap();
            let record = SessionRecoveryRecord::from_runtime(
                &runtime,
                namespace.clone(),
                vec![runtime.pin().zerostate.clone()],
                runtime.pin().zerostate.clone(),
            )
            .unwrap();
            let bytes = serde_json::to_vec(&record.start_disk().unwrap()).unwrap();
            let temporary = namespace.join(SESSION_START).with_extension("tmp");
            std::fs::write(&temporary, &bytes[..prefix_length.min(bytes.len())]).unwrap();
            assert!(
                locate_session_start(&namespace).unwrap().is_none(),
                "temporary is not provenance"
            );
            let store = FinalityIntentStore::new(&namespace);
            store
                .retain(
                    &runtime,
                    record.prev_blocks.clone(),
                    record.start_masterchain.clone(),
                    &event,
                )
                .unwrap();
            assert!(!temporary.exists());
            assert_eq!(std::fs::read(namespace.join(SESSION_START)).unwrap(), bytes);
            let mut changed = record.clone();
            changed.prev_blocks = vec![BlockIdExt::with_params(
                ShardIdent::masterchain(),
                1,
                UInt256::calc_file_hash(b"other parent"),
                UInt256::calc_file_hash(b"other file"),
            )];
            assert!(store
                .retain(&runtime, changed.prev_blocks, changed.start_masterchain, &event)
                .is_err());
            assert_eq!(std::fs::read(namespace.join(SESSION_START)).unwrap(), bytes);
            drop(store);
            let reopened = FinalityIntentStore::new(&namespace);
            std::fs::write(&temporary, b"conflicting context").unwrap();
            assert!(reopened
                .retain(
                    &runtime,
                    record.prev_blocks.clone(),
                    record.start_masterchain.clone(),
                    &event
                )
                .is_err());
            assert_eq!(std::fs::read(&temporary).unwrap(), b"conflicting context");
            assert_eq!(std::fs::read(namespace.join(SESSION_START)).unwrap(), bytes);
            std::fs::remove_file(&temporary).unwrap();
            let mut changed = record.start_disk().unwrap();
            changed.profile = UInt256::calc_file_hash(b"different profile").to_hex_string();
            let wrong = serde_json::to_vec(&changed).unwrap();
            std::fs::write(namespace.join(SESSION_START), &wrong).unwrap();
            assert!(
                locate_session_start(&namespace).is_err(),
                "committed locator must match intact records"
            );
            assert!(reopened
                .retain(&runtime, record.prev_blocks, record.start_masterchain, &event)
                .is_err());
            assert_eq!(std::fs::read(namespace.join(SESSION_START)).unwrap(), wrong);
        }
    }

    #[test]
    fn source_finality_pending_temporary_replays_before_unrelated_intents() {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "finality_recovery::tests::source_finality_cert_intent_process_child",
            ])
            .env("RTOS_CERT_INTENT_CRASH_ROOT", directory.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(77));
        let records = scan_finality_recovery(directory.path()).unwrap();
        let namespace = &records[0].namespace;
        let (runtime, _) = crate::finality_delivery::tests::fixture();
        let store = FinalityIntentStore::new(namespace);
        let original = store.paths().unwrap().remove(0);
        let bytes = std::fs::read(&original).unwrap();
        let temporary = original.with_extension("tmp");
        // An intact pending-write crash image, before publication. No scan may
        // promote it; only the authenticated normal certificate replay may retain it.
        std::fs::rename(&original, &temporary).unwrap();
        assert!(FinalityIntentStore::prepare_temporary(
            &namespace.join(DIRECTORY).join("other.tmp")
        )
        .is_err());
        let pending = store.pending().unwrap();
        assert_eq!(
            pending.len(),
            1,
            "intact intent temporary must be offered to normal certificate replay"
        );
        assert_eq!(store.pending_count().unwrap(), 1);
        assert_eq!(scan_finality_recovery(directory.path()).unwrap().len(), 1);
        assert!(locate_session_start(namespace).unwrap().is_some());
        store.authenticate_pending(&runtime).unwrap();
        assert_eq!(std::fs::read(&temporary).unwrap(), bytes);
        assert!(!original.exists());
        assert!(!store.completed_path(&original).exists());
        let nodes = runtime
            .committee()
            .iter()
            .map(crate::SimplexSessionNode::from_descriptor)
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let transport =
            rtos_block::Ed25519KeyOption::<rtos_block::ZeroizingBytes>::from_private_key(
                &[0x71; 32],
            )
            .unwrap();
        let options = crate::SessionOptions {
            protocol: runtime.protocol(),
            proto_version: runtime.carrier_version(),
            wire_profile: runtime.wire_profile(),
            slots_per_leader_window: runtime.slots_per_leader_window(),
            ..Default::default()
        };
        let description = crate::session_description::SessionDescription::new_with_runtime(
            &options,
            runtime.session_id().clone(),
            1,
            &nodes,
            transport,
            runtime.shard(),
            std::time::SystemTime::now(),
            None,
            Some(&runtime),
        )
        .unwrap()
        .bind_pq_session(runtime.catchain_seqno())
        .unwrap();
        let wire = runtime.wire_profile().deserialize_typed(&pending[0]).unwrap();
        let certificate = crate::certificate::Certificate::<crate::simplex_state::Vote>::from_tl(
            &wire,
            &description,
            runtime.session_id(),
        )
        .unwrap();
        let crate::simplex_state::Vote::Finalize(vote) = certificate.vote else {
            panic!("expected FinalCert")
        };
        let event = crate::simplex_state::BlockFinalizedEvent {
            slot: vote.slot,
            block_hash: vote.block_hash.clone(),
            block_id: None,
            certificate: std::sync::Arc::new(crate::certificate::Certificate {
                vote,
                signatures: certificate.signatures,
            }),
        };
        store
            .retain(
                &runtime,
                records[0].prev_blocks.clone(),
                records[0].start_masterchain.clone(),
                &event,
            )
            .unwrap();
        assert!(!temporary.exists());
        assert_eq!(std::fs::read(&original).unwrap(), bytes);
        assert_eq!(
            store.pending_count().unwrap(),
            1,
            "retention is not node ACK or completed proof"
        );
        assert!(!store.completed_path(&original).exists());
        FinalityIntentStore::prepare_temporary(&namespace.join(DIRECTORY).join("other.tmp"))
            .unwrap();

        // An exact duplicate remains uncommitted until authenticated retain has
        // re-established the canonical file/directory durability barriers.
        std::fs::write(&temporary, &bytes).unwrap();
        assert_eq!(store.pending().unwrap().len(), 1);
        assert_eq!(store.pending_count().unwrap(), 1);
        assert!(temporary.exists());
        store
            .retain(
                &runtime,
                records[0].prev_blocks.clone(),
                records[0].start_masterchain.clone(),
                &event,
            )
            .unwrap();
        assert!(!temporary.exists());

        let mut wrong_runtime: DiskIntent = serde_json::from_slice(&bytes).unwrap();
        wrong_runtime.profile = UInt256::calc_file_hash(b"other runtime").to_hex_string();
        let changed = serde_json::to_vec(&wrong_runtime).unwrap();
        std::fs::write(&temporary, &changed).unwrap();
        assert!(store.authenticate_pending(&runtime).is_err());
        assert!(store
            .retain(
                &runtime,
                records[0].prev_blocks.clone(),
                records[0].start_masterchain.clone(),
                &event
            )
            .is_err());
        assert_eq!(std::fs::read(&temporary).unwrap(), changed);
        assert_eq!(std::fs::read(&original).unwrap(), bytes);
        std::fs::remove_file(&temporary).unwrap();

        for malformed in [b"".as_slice(), b"{partial".as_slice()] {
            std::fs::write(&temporary, malformed).unwrap();
            assert!(store.pending().is_err(), "torn inputs cannot be silently omitted");
            if malformed.is_empty() {
                assert!(
                    locate_session_start(namespace).unwrap().is_some(),
                    "only the intact context is located"
                );
            } else {
                assert!(locate_session_start(namespace).is_err());
            }
            assert_eq!(std::fs::read(&temporary).unwrap(), malformed);
            std::fs::remove_file(&temporary).unwrap();
        }
        let wrong_name = temporary.with_file_name("unknown.tmp");
        std::fs::write(&wrong_name, &bytes).unwrap();
        assert!(store.pending().is_err());
        assert_eq!(std::fs::read(&wrong_name).unwrap(), bytes);
        std::fs::remove_file(wrong_name).unwrap();
        File::create(&temporary).unwrap().set_len(MAX_INTENT_BYTES + 1).unwrap();
        assert!(store.pending().is_err(), "physical quotas apply before parsing");
        assert_eq!(std::fs::metadata(&temporary).unwrap().len(), MAX_INTENT_BYTES + 1);
        std::fs::remove_file(&temporary).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&original, &temporary).unwrap();
            assert!(store.pending().is_err());
            assert!(store
                .retain(
                    &runtime,
                    records[0].prev_blocks.clone(),
                    records[0].start_masterchain.clone(),
                    &event
                )
                .is_err());
            assert!(temporary.is_symlink());
            std::fs::remove_file(&temporary).unwrap();
        }
        assert_eq!(std::fs::read(&original).unwrap(), bytes);
        assert!(!store.completed_path(&original).exists());
    }

    #[test]
    fn source_finality_completion_temporary_requires_exact_pending_proof() {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "finality_recovery::tests::source_finality_cert_intent_process_child",
            ])
            .env("RTOS_CERT_INTENT_CRASH_ROOT", directory.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(77));
        let records = scan_finality_recovery(directory.path()).unwrap();
        let namespace = &records[0].namespace;
        let _owner = crate::finality_delivery::PendingFinalityStore::open(namespace).unwrap();
        let store = FinalityIntentStore::new(namespace);
        let original = store.paths().unwrap().remove(0);
        let original_bytes = std::fs::read(&original).unwrap();
        let record: DiskIntent = serde_json::from_slice(&original_bytes).unwrap();
        let temporary = store.completed_path(&original).with_extension("tmp");
        std::fs::create_dir_all(temporary.parent().unwrap()).unwrap();
        let mut conflicting = record.clone();
        conflicting.profile = UInt256::calc_file_hash(b"other profile").to_hex_string();
        for bytes in [
            b"{partial".to_vec(),
            serde_json::to_vec(&CompletedIntent { schema: 2, record: record.clone() }).unwrap(),
            serde_json::to_vec(&CompletedIntent { schema: 1, record: conflicting }).unwrap(),
        ] {
            std::fs::write(&temporary, &bytes).unwrap();
            assert!(store.prepare(true).is_err());
            assert_eq!(std::fs::read(&temporary).unwrap(), bytes);
            assert_eq!(std::fs::read(&original).unwrap(), original_bytes);
            assert!(!store.completed_path(&original).exists());
            std::fs::remove_file(&temporary).unwrap();
        }
        let orphan = temporary.with_file_name("unknown.tmp");
        std::fs::write(
            &orphan,
            serde_json::to_vec(&CompletedIntent { schema: 1, record }).unwrap(),
        )
        .unwrap();
        assert!(store.prepare(true).is_err());
        assert!(orphan.exists(), "unknown temporary is retained");
        std::fs::remove_file(&orphan).unwrap();
        File::create(&temporary).unwrap().set_len(MAX_INTENT_BYTES + 1).unwrap();
        assert!(store.prepare(true).is_err(), "physical quotas still apply before recovery");
        assert!(temporary.exists());
        assert_eq!(std::fs::read(&original).unwrap(), original_bytes);
    }
    #[test]
    fn source_finality_legacy_namespace_is_not_silently_empty_or_upgraded() {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let (runtime, _) = crate::finality_delivery::tests::fixture();
        let namespace =
            PathBuf::from(runtime.runtime_directory(directory.path().to_str().unwrap()).unwrap());
        std::fs::create_dir_all(&namespace).unwrap();
        std::fs::write(namespace.join("session-runtime.json"), b"{}").unwrap();
        assert!(scan_finality_recovery(directory.path()).is_err());
        let owner = crate::finality_delivery::PendingFinalityStore::open(&namespace).unwrap();
        let store = FinalityIntentStore::new(&namespace);
        assert!(store.prepare(true).is_err(), "existing certs cannot be assigned invented anchors");
        assert!(!namespace.join(DIRECTORY).exists());
        drop(owner);
        assert!(scan_finality_recovery(directory.path()).is_err());
        store.prepare(false).unwrap();
        assert!(scan_finality_recovery(directory.path()).unwrap().is_empty());
    }
    #[test]
    fn source_finality_cert_intent_survives_restart_and_preserves_first_proof() {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let (runtime, draft) = crate::finality_delivery::tests::fixture();
        let namespace =
            PathBuf::from(runtime.runtime_directory(directory.path().to_str().unwrap()).unwrap());
        std::fs::create_dir_all(&namespace).unwrap();
        let consensus_common::SessionFinality::Carrier(
            rtos_block::BlockSignaturesVariant::SimplexPq(proof),
        ) = draft.finality
        else {
            unreachable!()
        };
        let wire = rtos_api::pq_finality::PqNetworkSignatureSet::from_final_fields(&proof)
            .unwrap()
            .to_node();
        let hash = UInt256::calc_file_hash(&rtos_api::serialize_boxed(&wire.candidate).unwrap());
        let event = crate::simplex_state::BlockFinalizedEvent {
            slot: crate::block::SlotIndex::new(proof.slot),
            block_hash: hash.clone(),
            block_id: None,
            certificate: std::sync::Arc::new(crate::certificate::Certificate {
                vote: crate::simplex_state::FinalizeVote {
                    slot: crate::block::SlotIndex::new(proof.slot),
                    block_hash: hash.clone(),
                },
                signatures: proof
                    .signatures
                    .iter()
                    .enumerate()
                    .map(|(i, s)| crate::certificate::VoteSignature {
                        validator_idx: crate::block::ValidatorIndex::new(i as u32),
                        signature: s.signature.clone(),
                    })
                    .collect(),
            }),
        };
        let owner = crate::finality_delivery::PendingFinalityStore::open(&namespace).unwrap();
        let store = FinalityIntentStore::new(&namespace);
        store
            .retain(
                &runtime,
                vec![runtime.pin().zerostate.clone()],
                runtime.pin().zerostate.clone(),
                &event,
            )
            .unwrap();
        let original = store.pending().unwrap();
        assert_eq!(original.len(), 1);
        assert!(
            scan_finality_recovery(directory.path()).unwrap().is_empty(),
            "live source remains exclusively owned"
        );
        drop(store);
        drop(owner);
        let records = scan_finality_recovery(directory.path()).unwrap();
        assert_eq!(records.len(), 1);
        records[0].validate_runtime(&runtime).unwrap();
        assert_eq!(records[0].start_masterchain, runtime.pin().zerostate);
        let reopened = FinalityIntentStore::new(&namespace);
        assert_eq!(reopened.pending().unwrap(), original);
        let mut different = event.clone();
        std::sync::Arc::make_mut(&mut different.certificate).signatures.clear();
        reopened
            .retain(
                &runtime,
                vec![runtime.pin().zerostate.clone()],
                runtime.pin().zerostate.clone(),
                &different,
            )
            .unwrap();
        assert_eq!(
            reopened.pending().unwrap(),
            original,
            "reconstruction must not overwrite the first proof"
        );
        let id = crate::block::RawCandidateId { slot: event.slot, hash };
        assert_eq!(reopened.pending_count().unwrap(), 1);
        assert_eq!(reopened.resolved_intent_count(), 0);
        reopened.fail_resolve_once.store(true, std::sync::atomic::Ordering::Release);
        assert!(reopened.resolve(&id).is_err());
        assert_eq!(reopened.resolved_intent_count(), 0);
        assert_eq!(
            reopened.pending_count().unwrap(),
            1,
            "rename alone cannot certify durable completion"
        );
        let uncertain_reopen = FinalityIntentStore::new(&namespace);
        assert_eq!(
            uncertain_reopen.pending_count().unwrap(),
            1,
            "index copy alone cannot skip pending debt after reopen"
        );
        reopened.resolve(&id).unwrap();
        assert_eq!(reopened.pending_count().unwrap(), 0);
        assert_eq!(reopened.resolved_intent_count(), 1);
        reopened.resolve(&id).unwrap();
        assert_eq!(
            reopened.resolved_intent_count(),
            1,
            "idempotent resolution is not new progress"
        );
        assert_eq!(
            FinalityIntentStore::new(&namespace).resolved_intent_count(),
            0,
            "cold completed evidence is not progress by the current owner"
        );
        // Resolving the certificate does not prove that its complete output set
        // was sealed. Legacy completed evidence must remain discoverable.
        let reconstruction = scan_finality_recovery(directory.path()).unwrap();
        assert_eq!(reconstruction.len(), 1);
        macro_rules! same_field {
            ($($field:ident),+ $(,)?) => { $(assert_eq!(reconstruction[0].$field, records[0].$field);)+ };
        }
        same_field!(
            pin,
            binding,
            protocol,
            carrier_version,
            wire_profile,
            profile,
            session_id,
            local_adnl,
            local_validator_index,
            prev_blocks,
            start_masterchain,
            namespace
        );
        drop(uncertain_reopen);
        drop(reopened);
        let reopened = FinalityIntentStore::new(&namespace);
        assert_eq!(reopened.pending_count().unwrap(), 0);
        assert_eq!(reopened.legacy_output_count().unwrap(), 1);
        assert_eq!(
            reopened.pending_with_legacy_outputs().unwrap(),
            original,
            "cold reconstruction must replay the exact first certificate"
        );
        reopened
            .seal_outputs(
                &id,
                vec![ExpectedFinalityOutput::new(
                    &draft.block_id,
                    true,
                    &draft.source_info.source.block_creator().unwrap(),
                )],
            )
            .unwrap();
        assert!(
            !reopened.output_is_released(&id).unwrap(),
            "sealing expected outputs does not manufacture Delivered confirmation"
        );
        let required = reopened.sealed_output_requirements(&runtime, &id).unwrap().unwrap();
        assert_eq!(required.len(), 1);
        assert_eq!(required[0].block_id, draft.block_id.to_string());
        let output_path = namespace.join("finality-intents/outputs-v1").join(format!(
            "{}-{}.outputs",
            id.slot.value(),
            id.hash.to_hex_string()
        ));
        let original_output = std::fs::read(&output_path).unwrap();
        let mut wrong_digest: serde_json::Value = serde_json::from_slice(&original_output).unwrap();
        wrong_digest["digest"] = serde_json::json!(UInt256::from([0x5e; 32]).to_hex_string());
        std::fs::write(&output_path, serde_json::to_vec(&wrong_digest).unwrap()).unwrap();
        assert!(
            reopened.sealed_output_requirements(&runtime, &id).is_err(),
            "a foreign certificate digest must not become replay requirements"
        );
        let mut wrong_metadata: serde_json::Value =
            serde_json::from_slice(&original_output).unwrap();
        wrong_metadata["metadata"]["local_adnl"] =
            serde_json::json!(UInt256::from([0x5f; 32]).to_hex_string());
        std::fs::write(&output_path, serde_json::to_vec(&wrong_metadata).unwrap()).unwrap();
        assert!(
            reopened.sealed_output_requirements(&runtime, &id).is_err(),
            "a matching digest cannot authorize changed output metadata"
        );
        std::fs::write(&output_path, &original_output).unwrap();
        assert_eq!(reopened.sealed_output_requirements(&runtime, &id).unwrap(), Some(required));
        assert_eq!(reopened.legacy_output_count().unwrap(), 0);
        assert!(scan_finality_recovery(directory.path()).unwrap().is_empty());
        let start = locate_session_start(&namespace)
            .unwrap()
            .expect("completed intent preserves live session floor");
        start.validate_runtime(&runtime).unwrap();
        assert_eq!(start.prev_blocks, records[0].prev_blocks);
        assert_eq!(start.start_masterchain, records[0].start_masterchain);
        assert_eq!(reopened.paths().unwrap().len(), 1, "canonical resolved evidence retained");
        std::fs::write(&reopened.paths().unwrap()[0], b"{broken").unwrap();
        assert!(
            scan_finality_recovery(directory.path()).is_err(),
            "bad resolved records cannot become an empty scan"
        );
    }
    #[test]
    fn source_finality_completed_index_does_not_consume_pending_quota_or_skip_holes() {
        let directory = crate::authenticated_fixture::TestDirectory::new();
        let (runtime, _) = crate::finality_delivery::tests::fixture();
        let namespace =
            PathBuf::from(runtime.runtime_directory(directory.path().to_str().unwrap()).unwrap());
        std::fs::create_dir_all(&namespace).unwrap();
        let store = FinalityIntentStore::new(&namespace);
        store.prepare(false).unwrap();
        // Storage accepts untrusted evidence. These structural certificates test
        // storage admission, not cryptographic authentication or finality.
        let event = |slot: u32| {
            let hash = UInt256::calc_file_hash(&slot.to_le_bytes());
            crate::simplex_state::BlockFinalizedEvent {
                slot: crate::block::SlotIndex::new(slot),
                block_hash: hash.clone(),
                block_id: None,
                certificate: std::sync::Arc::new(crate::certificate::Certificate {
                    vote: crate::simplex_state::FinalizeVote {
                        slot: crate::block::SlotIndex::new(slot),
                        block_hash: hash,
                    },
                    signatures: Vec::new(),
                }),
            }
        };
        let retain = |event: &crate::simplex_state::BlockFinalizedEvent| {
            store
                .retain(
                    &runtime,
                    vec![runtime.pin().zerostate.clone()],
                    runtime.pin().zerostate.clone(),
                    event,
                )
                .unwrap()
        };
        let hole = event(1u32);
        retain(&hole);
        for slot in 2u32..1104 {
            let next = event(slot);
            retain(&next);
            store
                .resolve(&crate::block::RawCandidateId { slot: next.slot, hash: next.block_hash })
                .unwrap();
        }
        assert_eq!(
            store.pending_count().unwrap(),
            1,
            "high completed slots cannot consume the hole"
        );
        assert_eq!(store.pending().unwrap().len(), 1);
        assert_eq!(store.paths().unwrap().len(), 1103);
        drop(store);
        let reopened = FinalityIntentStore::new(&namespace);
        reopened.prepare(true).unwrap();
        assert_eq!(reopened.pending_count().unwrap(), 1);
        let already = event(1103);
        reopened
            .retain(
                &runtime,
                vec![runtime.pin().zerostate.clone()],
                runtime.pin().zerostate.clone(),
                &already,
            )
            .unwrap();
        assert_eq!(reopened.pending_count().unwrap(), 1, "exact completed replay is idempotent");
        let next = event(1104);
        reopened
            .retain(
                &runtime,
                vec![runtime.pin().zerostate.clone()],
                runtime.pin().zerostate.clone(),
                &next,
            )
            .unwrap();
        assert_eq!(
            reopened.pending_count().unwrap(),
            2,
            "independent pending quota remains available"
        );
        let completed = reopened
            .paths()
            .unwrap()
            .into_iter()
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("complete"))
            .unwrap();
        let decoded: CompletedIntent =
            serde_json::from_slice(&std::fs::read(&completed).unwrap()).unwrap();
        let legacy = namespace
            .join(DIRECTORY)
            .join(completed.file_name().unwrap())
            .with_extension("resolved");
        std::fs::write(&legacy, serde_json::to_vec(&decoded.record).unwrap()).unwrap();
        std::fs::remove_file(&completed).unwrap();
        reopened.prepare(true).unwrap();
        assert!(!legacy.exists());
        assert!(completed.exists(), "legacy exact proof migrated durably");
        let temporary = namespace.join(DIRECTORY).join("oversized.tmp");
        File::create(&temporary).unwrap().set_len(MAX_INTENT_BYTES + 1).unwrap();
        assert!(reopened.paths().is_err(), "temporary bytes cannot bypass physical quota");
    }
}
