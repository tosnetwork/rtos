// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The operator signing fence of a validator identity.
//!
//! A node's signing journal records only the decisions this node made. When
//! signing authority for an identity moves to this node from somewhere else
//! (another client, another host, a restored copy), the sessions the previous
//! signer took part in may hold decisions this node has never seen, and a
//! fresh journal for such a session would sign a conflicting one.
//!
//! The fence is a small file, `signing-fence.json`, in the node's signing
//! anchor directory (`<configs>/pq-signing-anchors`). While it exists:
//!
//! - `"stop": true` refuses every new signing decision of the identity;
//! - otherwise each listed shard carries the highest catchain sequence number
//!   the previous signer may have entered, and a session of an overlapping
//!   shard signs only when its catchain sequence number is greater than every
//!   such entry;
//! - a session whose shard no entry overlaps is refused: its history is
//!   unknown.
//!
//! A file that cannot be read, is not a regular file, is too large, does not
//! parse exactly, names another validator, or lists nothing is a refusal, never
//! an absent fence. The node checks the fence before it creates a session's
//! validator group (a fenced session is never built), again when the session
//! opens its journal, and before every new signing intent, so a fence written
//! while the node runs stops the next decision. Signed bytes already in the journal are
//! released as stored; they are not new signatures.
use rtos_block::{error, fail, Result, ShardIdent, UInt256};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// File name of the fence inside the signing anchor directory.
pub const SIGNING_FENCE_FILE: &str = "signing-fence.json";
const FENCE_SCHEMA: u32 = 1;
const MAX_FENCE_BYTES: u64 = 64 * 1024;
const MAX_FENCE_SHARDS: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningFence {
    pub schema: u32,
    /// Hex of the validator identity (its public key hash).
    pub validator: String,
    /// Refuse every new decision.
    pub stop: bool,
    pub shards: Vec<ShardFence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardFence {
    pub workchain: i32,
    /// Sixteen hex digits of the tagged shard prefix.
    pub shard: String,
    /// The highest catchain sequence number the previous signer may have
    /// entered on this shard; sessions at or below it never sign here.
    pub catchain_seqno: u32,
}

impl ShardFence {
    fn ident(&self) -> Result<ShardIdent> {
        if self.shard.len() != 16 {
            fail!("signing fence shard must be sixteen hex digits");
        }
        let prefix = u64::from_str_radix(&self.shard, 16)
            .map_err(|e| error!("signing fence shard is not hex: {e}"))?;
        ShardIdent::with_tagged_prefix(self.workchain, prefix)
    }
}

impl SigningFence {
    /// The validator identity the fence is for.
    pub fn validator_id(&self) -> Result<UInt256> {
        parse_validator(&self.validator)
    }

    fn validate(&self) -> Result<UInt256> {
        if self.schema != FENCE_SCHEMA {
            fail!("signing fence schema {} is not supported", self.schema);
        }
        let validator = parse_validator(&self.validator)?;
        if !self.stop && self.shards.is_empty() {
            fail!("signing fence lists no shard and does not stop signing");
        }
        if self.shards.len() > MAX_FENCE_SHARDS {
            fail!("signing fence lists more than {MAX_FENCE_SHARDS} shards");
        }
        let mut seen = Vec::with_capacity(self.shards.len());
        for entry in &self.shards {
            let shard = entry.ident()?;
            if seen.contains(&shard) {
                fail!("signing fence lists shard {shard} twice");
            }
            seen.push(shard);
        }
        Ok(validator)
    }

    /// Whether a session of `validator` on `shard` at `catchain_seqno` may sign.
    pub fn admits(
        &self,
        validator: &UInt256,
        shard: &ShardIdent,
        catchain_seqno: u32,
    ) -> Result<()> {
        if self.validate()? != *validator {
            fail!("signing fence names another validator; refusing to sign");
        }
        if self.stop {
            fail!("signing is stopped by the operator signing fence");
        }
        let mut covered = false;
        for entry in &self.shards {
            let fenced = entry.ident()?;
            if !fenced.intersect_with(shard) {
                continue;
            }
            covered = true;
            if catchain_seqno <= entry.catchain_seqno {
                fail!(
                    "signing fence: session {shard} catchain {catchain_seqno} is not after the \
                     fenced catchain {} of {fenced}; the previous signer may have signed in it",
                    entry.catchain_seqno
                );
            }
        }
        if !covered {
            fail!("signing fence has no entry for shard {shard}; its signing history is unknown");
        }
        Ok(())
    }
}

fn parse_validator(text: &str) -> Result<UInt256> {
    let bytes = hex::decode(text).map_err(|e| error!("signing fence validator is not hex: {e}"))?;
    let array: [u8; 32] =
        bytes.try_into().map_err(|_| error!("signing fence validator must be 32 bytes"))?;
    Ok(UInt256::from(array))
}

/// The fence in `anchor_dir`, `None` when there is none. Anything else that
/// stands at the fence path and is not a valid fence is an error.
pub fn read_signing_fence(anchor_dir: &Path) -> Result<Option<SigningFence>> {
    let path = anchor_dir.join(SIGNING_FENCE_FILE);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => fail!("cannot inspect the signing fence {}: {error}", path.display()),
    };
    if !metadata.file_type().is_file() {
        fail!("signing fence {} is not a regular file", path.display());
    }
    if metadata.len() > MAX_FENCE_BYTES {
        fail!("signing fence {} exceeds {MAX_FENCE_BYTES} bytes", path.display());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|file| file.take(MAX_FENCE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| error!("cannot read the signing fence {}: {e}", path.display()))?;
    let fence: SigningFence = serde_json::from_slice(&bytes)
        .map_err(|e| error!("signing fence {} does not parse: {e}", path.display()))?;
    fence.validate()?;
    Ok(Some(fence))
}

/// The fence check of one validator session's journal.
#[derive(Clone, Debug)]
pub(crate) struct FenceGuard {
    anchor_dir: PathBuf,
    validator: UInt256,
    shard: ShardIdent,
    catchain_seqno: u32,
}

impl FenceGuard {
    pub(crate) fn new(
        anchor_dir: &Path,
        validator: &UInt256,
        shard: &ShardIdent,
        catchain_seqno: u32,
    ) -> Self {
        Self {
            anchor_dir: anchor_dir.to_path_buf(),
            validator: validator.clone(),
            shard: shard.clone(),
            catchain_seqno,
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        match read_signing_fence(&self.anchor_dir)? {
            None => Ok(()),
            Some(fence) => fence.admits(&self.validator, &self.shard, self.catchain_seqno),
        }
    }
}
