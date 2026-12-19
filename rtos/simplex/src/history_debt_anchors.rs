// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only inventory of the historical masterchain anchors that retained
//! source debt still needs. It feeds retired-history capsule reclamation and is
//! never authentication: anchors come from untrusted locators and can only
//! widen what is kept. Anything that cannot be read makes the scan incomplete,
//! and an incomplete scan must reclaim nothing.
use super::*;
use std::collections::BTreeSet;

/// Upper bound on namespaces inspected in one scan; more makes it incomplete.
const MAX_NAMESPACES: usize = 4096;

/// Anchors with open source debt. Every idle namespace inspected stays locked
/// until this value drops, so no recovery, retention or acknowledgement can
/// change its debt while the caller acts on the result.
pub struct HistoryDebtAnchors {
    retained: BTreeSet<BlockIdExt>,
    incomplete: Option<String>,
    _owners: Vec<Arc<PendingFinalityStore>>,
}

impl HistoryDebtAnchors {
    /// Why the scan could not account for every namespace, if it could not.
    pub fn incomplete(&self) -> Option<&str> {
        self.incomplete.as_deref()
    }
    /// Whether open debt still needs `id`. Always true for an incomplete scan.
    pub fn retains(&self, id: &BlockIdExt) -> bool {
        self.incomplete.is_some() || self.retained.contains(id)
    }
    pub fn retained(&self) -> &BTreeSet<BlockIdExt> {
        &self.retained
    }
}

enum Inspection {
    /// No open debt; the lock, if any, is held for the caller.
    Settled(Option<Arc<PendingFinalityStore>>),
    /// Open or unobservable debt on these anchors.
    Retain(Vec<BlockIdExt>, Option<Arc<PendingFinalityStore>>),
    Unknown(String),
}

/// Inventory every source namespace beneath `root`, the directory passed to
/// `runtime_directory`. A namespace owned by someone else (a live session or a
/// recovery) keeps the anchors of its session start; an idle namespace keeps
/// them while it holds a pending record, an interrupted temporary, an
/// unresolved certificate intent or an open masterchain Final closure.
/// Acknowledged records whose closure has completed or needs no anchor are
/// settled.
pub fn scan_history_debt_anchors(root: &Path) -> Result<HistoryDebtAnchors> {
    let mut result =
        HistoryDebtAnchors { retained: BTreeSet::new(), incomplete: None, _owners: Vec::new() };
    let base = root.join("consensus/v2");
    let entries = match std::fs::read_dir(&base) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(result),
        Err(error) => return Err(error.into()),
    };
    let mut namespaces = 0usize;
    for entry in entries {
        let entry = entry?;
        namespaces = namespaces.saturating_add(1);
        if namespaces > MAX_NAMESPACES {
            result.incomplete = Some("too many source namespaces".to_owned());
            return Ok(result);
        }
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            result.incomplete = Some(format!("symlinked namespace {}", entry.path().display()));
            return Ok(result);
        }
        if !file_type.is_dir() {
            continue;
        }
        match inspect(&entry.path()) {
            Inspection::Settled(owner) => result._owners.extend(owner),
            Inspection::Retain(anchors, owner) => {
                result.retained.extend(anchors);
                result._owners.extend(owner);
            }
            Inspection::Unknown(reason) => {
                result.incomplete = Some(reason);
                return Ok(result);
            }
        }
    }
    Ok(result)
}

fn session_anchors(namespace: &Path) -> std::result::Result<Vec<BlockIdExt>, String> {
    match crate::finality_recovery::locate_session_start(namespace) {
        Ok(Some(record)) => {
            Ok(vec![record.binding.governing_masterchain.clone(), record.start_masterchain.clone()])
        }
        Ok(None) => Err(format!("source debt without session start in {}", namespace.display())),
        Err(error) => {
            Err(format!("unreadable session start in {}: {error:#}", namespace.display()))
        }
    }
}

fn inspect(namespace: &Path) -> Inspection {
    let directory = namespace.join(DIRECTORY);
    let owner = match PendingFinalityStore::lock_existing(directory.clone()) {
        Ok(owner) => owner,
        Err(source_retirement::RetirementRefusal::Missing(path)) if path == directory => {
            // No source store: no source record or intent can exist here.
            return Inspection::Settled(None);
        }
        Err(source_retirement::RetirementRefusal::Busy) => {
            return match session_anchors(namespace) {
                Ok(anchors) => Inspection::Retain(anchors, None),
                Err(reason) => Inspection::Unknown(reason),
            };
        }
        Err(refusal) => {
            return Inspection::Unknown(format!(
                "source namespace {} refused: {refusal:?}",
                namespace.display()
            ))
        }
    };
    match open_debt(&owner, namespace) {
        Ok(false) => Inspection::Settled(Some(owner)),
        Ok(true) => match session_anchors(namespace) {
            Ok(anchors) => Inspection::Retain(anchors, Some(owner)),
            Err(reason) => Inspection::Unknown(reason),
        },
        Err(error) => Inspection::Unknown(format!(
            "source namespace {} unreadable: {error:#}",
            namespace.display()
        )),
    }
}

fn has_temporary(directory: &Path) -> Result<bool> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        if entry?.file_name().to_string_lossy().ends_with(".tmp") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Caller owns the namespace lock.
fn open_debt(owner: &Arc<PendingFinalityStore>, namespace: &Path) -> Result<bool> {
    // An interrupted retention, ACK, compaction or confirmation is uncertain
    // work that recovery resumes through the anchors.
    if has_temporary(&owner.directory)?
        || has_temporary(&owner.directory.join(REFERENCE_DIRECTORY))?
    {
        return Ok(true);
    }
    let mut closures = BTreeSet::new();
    for path in owner.paths()? {
        let extension = path.extension().and_then(|s| s.to_str());
        if extension == Some("json") {
            return Ok(true);
        }
        let id: UInt256 = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| error!("Invalid source record filename"))?
            .parse()?;
        closures.insert(id);
    }
    for id in closures {
        if owner.confirmed_without_backup(&id)? {
            continue;
        }
        if owner.close_locator(&id)?.is_some() {
            return Ok(true);
        }
    }
    let (_, pending) = crate::finality_recovery::locate_session_context(namespace, true)?;
    Ok(pending)
}

/// Writes a namespace's session start through the production writer, for
/// fixtures that need real locators without running a session.
#[cfg(any(test, feature = "integration-test-support"))]
pub fn retain_session_start_for_test(
    runtime: &AuthenticatedSessionRuntime,
    namespace: &Path,
    prev_blocks: Vec<BlockIdExt>,
    start_masterchain: BlockIdExt,
) -> Result<()> {
    std::fs::create_dir_all(namespace)?;
    let record = crate::finality_recovery::SessionRecoveryRecord::from_runtime(
        runtime,
        namespace.to_owned(),
        prev_blocks,
        start_masterchain,
    )?;
    crate::finality_recovery::FinalityIntentStore::new(namespace).retain_session_start(&record)
}

#[cfg(test)]
#[path = "history_debt_anchors_tests.rs"]
mod tests;
