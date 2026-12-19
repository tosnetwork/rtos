// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The local rollback anchor of a production signing journal.
//!
//! A signing journal lives in the session database. Restoring an old copy of
//! that database (a backup, a snapshot, a copied directory) brings back a
//! journal that lacks every decision made after the copy, and a journal that
//! lacks a decision would sign a conflicting one. The anchor is a small file
//! per journal binding, kept outside the database in a directory the node
//! configures (`<configs>/pq-signing-anchors`), that records:
//!
//! - the highest journal sequence whose intent was durable before its
//!   signature was made;
//! - a fencing epoch: a counter and a random token, replaced each time a
//!   coordinator opens the journal.
//!
//! The journal writes an intent, then the anchor, then signs. So in every
//! state a crash can leave, the journal's highest sequence `J` and the
//! anchor's sequence `S` satisfy `S <= J <= S + 1`, and every released
//! signature is covered by `S`. Opening refuses:
//!
//! - `J < S`: the journal is older than the anchor, so it was restored and
//!   has lost a decision whose signature may have been released;
//! - `J > S + 1`, or a missing anchor beside more than one journal record: the
//!   anchor is older than the journal, so an old anchor (an expired fencing
//!   epoch) was restored.
//!
//! One coordinator holds a journal's anchor at a time on a host (an advisory
//! lock beside it). Each decision also rereads the anchor and refuses to sign
//! unless it is still the file this coordinator last wrote, carrying its
//! token: a coordinator that another opener has fenced, or whose anchor was
//! put back from a copy, never signs again, and a reopened journal always
//! draws a fresh random token, so no restored anchor revives an old epoch.
//!
//! This detects local restores only. A consistent restore of both the journal
//! and its anchor, or a copy run on another host, is not detectable here;
//! that is cross-host fencing.
use rtos_block::{error, fail, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Directory, under the node's configuration directory, of the anchors.
pub const SIGNING_ANCHOR_DIR: &str = "pq-signing-anchors";
const MAX_ANCHOR_BYTES: u64 = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorRecord {
    /// Hex of the journal binding hash the anchor belongs to.
    binding: String,
    epoch: u64,
    /// Hex of this epoch's random fencing token.
    token: String,
    sequence: u64,
}

/// The anchor a coordinator holds while its journal is open.
pub(crate) struct SigningAnchor {
    path: PathBuf,
    binding: String,
    epoch: u64,
    token: String,
    /// The sequence this coordinator last recorded and the file it wrote
    /// then: a file put back from a copy is another file, even with the same
    /// content, and is refused.
    last: Mutex<(u64, FileIdentity)>,
    /// One holder per journal on this host: the advisory lock of
    /// `<binding>.lock`, held until the coordinator is dropped.
    _holder: crate::owner_lock::OwnedLock,
}

type FileIdentity = (u64, u64);

fn identity(path: &Path) -> Result<FileIdentity> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| error!("cannot inspect signing anchor {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok((0, 0))
    }
}

fn read_record(path: &Path) -> Result<Option<AnchorRecord>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => fail!("cannot read signing anchor {}: {error}", path.display()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error!("cannot read signing anchor {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_ANCHOR_BYTES {
        fail!("signing anchor {} exceeds its size limit", path.display());
    }
    let record: AnchorRecord = serde_json::from_slice(&bytes)
        .map_err(|e| error!("signing anchor {} is not readable: {e}", path.display()))?;
    Ok(Some(record))
}

/// Replace the anchor durably: a temporary file is written and flushed, then
/// renamed over the anchor, and the directory is flushed.
fn write_record(path: &Path, record: &AnchorRecord) -> Result<()> {
    let directory = path.parent().ok_or_else(|| error!("signing anchor has no directory"))?;
    let name = path.file_name().ok_or_else(|| error!("signing anchor has no name"))?;
    let temporary = directory.join(format!(".{}.tmp", name.to_string_lossy()));
    let bytes = serde_json::to_vec(record)?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)
            .map_err(|e| error!("cannot write signing anchor {}: {e}", temporary.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    test_anchor_cut(path, "anchor_written")?;
    std::fs::rename(&temporary, path)
        .map_err(|e| error!("cannot publish signing anchor {}: {e}", path.display()))?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn fresh_token(directory: &Path) -> Result<String> {
    let mut token = [0u8; 16];
    getrandom::getrandom(&mut token)
        .map_err(|_| error!("no randomness for the signing anchor's fencing token"))?;
    #[cfg(test)]
    if fault_armed(directory, "entropy") {
        fail!("no randomness for the signing anchor's fencing token");
    }
    let _ = directory;
    Ok(hex::encode(token))
}

impl SigningAnchor {
    /// Open the anchor of the journal `binding` in `directory`, whose journal
    /// holds `journal_sequence` as its highest sequence (0 when empty), and
    /// take a new fencing epoch.
    pub(crate) fn open(
        directory: &Path,
        binding: &[u8; 32],
        journal_sequence: u64,
    ) -> Result<Self> {
        let binding = hex::encode(binding);
        let metadata = std::fs::metadata(directory).map_err(|e| {
            error!("signing anchor directory {} is unavailable: {e}", directory.display())
        })?;
        if !metadata.is_dir() {
            fail!("signing anchor directory {} is not a directory", directory.display());
        }
        let lock_path = directory.join(format!("{binding}.lock"));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| error!("cannot open signing anchor lock {}: {e}", lock_path.display()))?;
        let holder = crate::owner_lock::try_own(lock)?.ok_or_else(|| {
            error!("another coordinator holds the anchor of this signing journal")
        })?;
        let path = directory.join(format!("{binding}.anchor"));
        let (epoch, sequence) = match read_record(&path)? {
            Some(record) => {
                if record.binding != binding {
                    fail!("signing anchor {} belongs to another journal", path.display());
                }
                (record.epoch, record.sequence)
            }
            None => (0, 0),
        };
        if journal_sequence < sequence {
            fail!(
                "the signing journal is older than its anchor (journal sequence \
                 {journal_sequence}, anchor sequence {sequence}): a restored backup or \
                 snapshot of the session database never signs again"
            );
        }
        let ahead =
            sequence.checked_add(1).ok_or_else(|| error!("signing anchor sequence exhausted"))?;
        if journal_sequence > ahead {
            fail!(
                "the signing anchor is older than its journal (anchor sequence {sequence}, \
                 epoch {epoch}; journal sequence {journal_sequence}): a restored anchor \
                 never restores signing authority"
            );
        }
        let epoch = epoch.checked_add(1).ok_or_else(|| error!("signing anchor epoch exhausted"))?;
        let token = fresh_token(directory)?;
        let record = AnchorRecord {
            binding: binding.clone(),
            epoch,
            token: token.clone(),
            sequence: journal_sequence,
        };
        write_record(&path, &record)?;
        let written = identity(&path)?;
        Ok(Self {
            path,
            binding,
            epoch,
            token,
            last: Mutex::new((journal_sequence, written)),
            _holder: holder,
        })
    }

    /// Record that the intent with `sequence` is durable, after checking that
    /// no later opener fenced this coordinator. Called after the intent is
    /// written and before it is signed.
    pub(crate) fn record(&self, sequence: u64) -> Result<()> {
        let mut last = self.last.lock().map_err(|_| error!("signing anchor lock poisoned"))?;
        let current = read_record(&self.path)?
            .ok_or_else(|| error!("signing anchor {} disappeared", self.path.display()))?;
        if current.binding != self.binding
            || current.epoch != self.epoch
            || current.token != self.token
        {
            fail!(
                "this signing journal was fenced by epoch {} after it opened at epoch {}; \
                 it signs nothing more",
                current.epoch,
                self.epoch
            );
        }
        if current.sequence != last.0 || identity(&self.path)? != last.1 {
            fail!(
                "signing anchor {} was replaced under its holder; it signs nothing more",
                self.path.display()
            );
        }
        if sequence <= last.0 {
            return Ok(());
        }
        let record = AnchorRecord { sequence, ..current };
        write_record(&self.path, &record)?;
        *last = (sequence, identity(&self.path)?);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// Create the anchor directory of a node configuration directory, owner-only.
pub fn prepare_signing_anchor_dir(configs_dir: &Path) -> Result<PathBuf> {
    let directory = configs_dir.join(SIGNING_ANCHOR_DIR);
    match std::fs::create_dir(&directory) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
            }
            File::open(configs_dir)?.sync_all()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            fail!("cannot create signing anchor directory {}: {error}", directory.display())
        }
    }
    if !std::fs::metadata(&directory)?.is_dir() {
        fail!("signing anchor directory {} is not a directory", directory.display());
    }
    Ok(directory)
}

#[cfg(test)]
pub(crate) static ANCHOR_FAULT: Mutex<Option<(PathBuf, &'static str)>> = Mutex::new(None);

/// A fault armed for `point` under the directory `armed` hits only anchors
/// in that directory, so concurrent tests do not see each other's faults.
#[cfg(test)]
fn fault_armed(path: &Path, point: &str) -> bool {
    ANCHOR_FAULT
        .lock()
        .map(|fault| {
            fault.as_ref().is_some_and(|(armed, at)| *at == point && path.starts_with(armed))
        })
        .unwrap_or(false)
}

/// Test-only crash cut between the flushed temporary file and its rename.
fn test_anchor_cut(path: &Path, point: &'static str) -> Result<()> {
    #[cfg(test)]
    if fault_armed(path, point) {
        fail!("injected signing anchor cut {point}");
    }
    let _ = (path, point);
    Ok(())
}
