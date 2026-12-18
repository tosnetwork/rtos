// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Process-local exclusion for wrapper-managed writable databases. External
//! directory replacement while an operation is live is outside this guarantee.
use std::{
    fmt,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, OnceLock},
};

#[derive(Debug)]
pub enum ReservationError {
    Busy(PathBuf),
    IdentityChanged(PathBuf),
    UnsupportedIdentity,
    Poisoned,
    Exhausted,
    InvalidPath(PathBuf),
    TooManyEntries(PathBuf),
    Io(io::Error),
}
impl fmt::Display for ReservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(p) => write!(f, "Writable provider reservation busy: {}", p.display()),
            Self::IdentityChanged(p) => {
                write!(f, "Provider directory identity changed: {}", p.display())
            }
            Self::UnsupportedIdentity => {
                write!(f, "Stable provider directory identity is unsupported")
            }
            Self::Poisoned => write!(f, "Provider reservation registry poisoned"),
            Self::Exhausted => write!(f, "Provider reservation identifiers exhausted"),
            Self::InvalidPath(p) => write!(f, "Invalid provider directory: {}", p.display()),
            Self::TooManyEntries(p) => write!(
                f,
                "Provider root holds more than {ROOT_WALK_LIMIT} entries to inspect before destruction: {}",
                p.display()
            ),
            Self::Io(e) => fmt::Display::fmt(e, f),
        }
    }
}
impl std::error::Error for ReservationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
impl From<io::Error> for ReservationError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
type Result<T> = std::result::Result<T, ReservationError>;

/// Most entries inspected in a registered root before its destruction. A
/// database root holds far fewer; a larger tree is refused, not walked.
const ROOT_WALK_LIMIT: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    volume: u64,
    object: u128,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Intent {
    Open,
    /// Destruction of a path that no live provider registered as its root.
    Destroy,
    /// Destruction of a provider root by the owner of its own registration.
    /// The root is a separate database: an enclosing provider never owns its
    /// files, so it may stay open while this root is destroyed.
    DestroyRoot,
}
struct Entry {
    token: u64,
    path: PathBuf,
    identity: Option<Identity>,
    intent: Intent,
}
#[derive(Default)]
struct Registry {
    next: u64,
    entries: Vec<Entry>,
}
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(Default::default)
}
fn lock_registry() -> Result<MutexGuard<'static, Registry>> {
    registry().lock().map_err(|_| ReservationError::Poisoned)
}

#[cfg(not(windows))]
fn component_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    a == b
}
#[cfg(windows)]
fn component_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let a: Vec<u16> = a.encode_wide().collect();
    let b: Vec<u16> = b.encode_wide().collect();
    let (Ok(an), Ok(bn)) = (i32::try_from(a.len()), i32::try_from(b.len())) else { return false };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(
            a: *const u16,
            an: i32,
            b: *const u16,
            bn: i32,
            ignore_case: i32,
        ) -> i32;
    }
    // SAFETY: both buffers remain valid for their explicit lengths.
    unsafe { CompareStringOrdinal(a.as_ptr(), an, b.as_ptr(), bn, 1) == 2 }
}
fn ancestor(a: &Path, b: &Path) -> bool {
    let mut other = b.components();
    a.components().all(|part| {
        other.next().is_some_and(|value| component_eq(part.as_os_str(), value.as_os_str()))
    })
}
fn same_path(a: &Path, b: &Path) -> bool {
    ancestor(a, b) && ancestor(b, a)
}
/// Whether destroying `destroyed` with `intent` excludes a provider at `other`.
/// Every destruction excludes the destroyed path and everything below it. A
/// path destruction also excludes every enclosing provider: the path may be a
/// file or directory that the enclosing provider owns. A registered root's
/// destruction does not, since that root is a separate database.
fn destruction_covers(destroyed: &Path, intent: Intent, other: &Path) -> bool {
    match intent {
        Intent::Open => false,
        Intent::Destroy => ancestor(destroyed, other) || ancestor(other, destroyed),
        Intent::DestroyRoot => ancestor(destroyed, other),
    }
}
/// Whether a directory with this name, placed directly in a RocksDB directory,
/// could be taken by that database for one of its own files or its WAL
/// archive. Native names are ASCII; any other name cannot match.
fn rocksdb_owned_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else { return false };
    const EXACT: [&str; 4] = ["CURRENT", "LOCK", "IDENTITY", "archive"];
    const PREFIXES: [&str; 4] = ["LOG", "MANIFEST-", "OPTIONS-", "METADB-"];
    const SUFFIXES: [&str; 5] = [".log", ".sst", ".ldb", ".blob", ".dbtmp"];
    EXACT.contains(&name)
        || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}
/// The name the enclosing provider at `outer` sees for the tree that holds
/// `inner`: the first component of `inner` below `outer`. None unless `outer`
/// strictly encloses `inner`.
fn name_below<'a>(outer: &Path, inner: &'a Path) -> Option<&'a std::ffi::OsStr> {
    if !ancestor(outer, inner) || same_path(outer, inner) {
        return None;
    }
    inner.components().nth(outer.components().count()).map(|part| part.as_os_str())
}
/// A provider nested in an open provider must not be named like a file that
/// the enclosing database could claim as its own.
fn misnamed_nesting(path: &Path, intent: Intent, other: &Entry) -> bool {
    let encloses = |outer: &Path, outer_intent: Intent, inner: &Path| {
        outer_intent != Intent::Destroy && name_below(outer, inner).is_some_and(rocksdb_owned_name)
    };
    encloses(&other.path, other.intent, path) || encloses(path, intent, &other.path)
}
fn conflicts(path: &Path, identity: Option<Identity>, intent: Intent, other: &Entry) -> bool {
    same_path(path, &other.path)
        || identity.is_some_and(|id| other.identity == Some(id))
        || destruction_covers(path, intent, &other.path)
        || destruction_covers(&other.path, other.intent, path)
}

/// Resolve existing ancestors before reserving a possibly missing path. IO is
/// outside the registry lock; creation cannot occur until path intent exists.
fn normalize(path: &Path) -> Result<PathBuf> {
    let mut probe =
        if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir()?.join(path) };
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(&probe) {
            Ok(mut canonical) => {
                for component in missing.into_iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let component = probe
                    .file_name()
                    .ok_or_else(|| ReservationError::InvalidPath(path.to_path_buf()))?
                    .to_os_string();
                missing.push(component);
                if !probe.pop() {
                    return Err(ReservationError::InvalidPath(path.to_path_buf()));
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?)
}
#[cfg(windows)]
fn open_directory(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x02000000)
        .open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(ReservationError::InvalidPath(path.to_path_buf()));
    }
    Ok(file)
}
#[cfg(not(any(unix, windows)))]
fn open_directory(_: &Path) -> Result<File> {
    Err(ReservationError::UnsupportedIdentity)
}
#[cfg(unix)]
fn identity(file: &File) -> Result<Identity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    Ok(Identity { volume: metadata.dev(), object: metadata.ino().into() })
}
#[cfg(windows)]
fn identity(file: &File) -> Result<Identity> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileIdInfo {
        volume: u64,
        file_id: [u8; 16],
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            handle: *mut std::ffi::c_void,
            class: i32,
            output: *mut std::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    let mut info = std::mem::MaybeUninit::<FileIdInfo>::uninit();
    // SAFETY: the directory handle is live and the output buffer has the exact
    // FILE_ID_INFO layout/size. FileIdInfo is information class 18.
    let success = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            18,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful API completion initialized the complete output.
    let info = unsafe { info.assume_init() };
    Ok(Identity { volume: info.volume, object: u128::from_le_bytes(info.file_id) })
}
#[cfg(not(any(unix, windows)))]
fn identity(_: &File) -> Result<Identity> {
    Err(ReservationError::UnsupportedIdentity)
}

struct PathIntent {
    token: u64,
}
impl PathIntent {
    fn reserve(path: PathBuf, intent: Intent) -> Result<Self> {
        let mut registry = lock_registry()?;
        if registry.entries.iter().any(|e| misnamed_nesting(&path, intent, e)) {
            return Err(ReservationError::InvalidPath(path));
        }
        if registry.entries.iter().any(|e| conflicts(&path, None, intent, e)) {
            return Err(ReservationError::Busy(path));
        }
        let token = registry.next.checked_add(1).ok_or(ReservationError::Exhausted)?;
        registry.next = token;
        registry.entries.push(Entry { token, path, identity: None, intent });
        Ok(Self { token })
    }
}
impl Drop for PathIntent {
    fn drop(&mut self) {
        registry()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .entries
            .retain(|e| e.token != self.token);
    }
}

/// Existing-directory ownership for initial bootstrap inspection. Unlike the
/// recovery owner it retains ordinary configured aliases until root inspection.
pub(crate) struct BootstrapReservation(ProviderReservation);
impl BootstrapReservation {
    pub(crate) fn into_owner(self) -> ProviderReservation {
        self.0
    }
}

pub(crate) struct ProviderReservation {
    // Registry exclusion ends only after the caller has closed native resources.
    // The pinned directory stays alive until after exclusion is unregistered.
    slot: PathIntent,
    directory: File,
    requested: PathBuf,
    path: PathBuf,
    identity: Identity,
    strict_existing: bool,
}
impl ProviderReservation {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let canonical = normalize(path)?;
        let slot = PathIntent::reserve(canonical.clone(), Intent::Open)?;
        fs::create_dir_all(&canonical)?;
        Self::finish(slot, path, canonical)
    }
    /// Reserve an existing directory without creating it or resolving through
    /// symlinks. The resulting owner must outlive native DB open/close.
    pub(crate) fn open_existing(path: &Path) -> Result<Self> {
        Self::check_existing_path(&if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        })?;
        let mut owner = Self::inspect_existing(path)?.into_owner();
        owner.require_strict_path()?;
        Ok(owner)
    }
    /// No creation or cleanup. The requested alias remains part of verification
    /// so changing its target cannot silently switch the owned provider.
    pub(crate) fn inspect_existing(path: &Path) -> Result<BootstrapReservation> {
        let canonical = fs::canonicalize(path)?;
        let slot = PathIntent::reserve(canonical.clone(), Intent::Open)?;
        Ok(BootstrapReservation(Self::finish(slot, path, canonical)?))
    }
    pub(crate) fn require_strict_path(&mut self) -> Result<()> {
        Self::check_existing_path(&self.requested)?;
        self.strict_existing = true;
        self.verify()
    }
    fn check_existing_path(path: &Path) -> Result<()> {
        let mut prefix = PathBuf::new();
        for component in path.components() {
            if matches!(component, std::path::Component::ParentDir) {
                return Err(ReservationError::InvalidPath(path.to_path_buf()));
            }
            prefix.push(component.as_os_str());
            let metadata = fs::symlink_metadata(&prefix)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(ReservationError::InvalidPath(prefix));
            }
        }
        Ok(())
    }
    pub(crate) fn verify_existing(&self) -> Result<()> {
        if !self.strict_existing {
            return Err(ReservationError::InvalidPath(self.requested.clone()));
        }
        self.verify()
    }
    pub(crate) fn destroy(path: &Path) -> Result<Option<Self>> {
        let canonical = normalize(path)?;
        let slot = PathIntent::reserve(canonical.clone(), Intent::Destroy)?;
        match fs::symlink_metadata(path) {
            Ok(_) => Self::finish(slot, path, canonical).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn finish(slot: PathIntent, requested: &Path, path: PathBuf) -> Result<Self> {
        let directory = open_directory(&path)?;
        let id = identity(&directory)?;
        let requested = if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            std::env::current_dir()?.join(requested)
        };
        let actual = fs::canonicalize(&requested)?;
        if !same_path(&actual, &path) {
            return Err(ReservationError::IdentityChanged(requested));
        }
        {
            let mut registry = lock_registry()?;
            let intent = registry
                .entries
                .iter()
                .find(|e| e.token == slot.token)
                .ok_or(ReservationError::Poisoned)?
                .intent;
            if registry
                .entries
                .iter()
                .any(|e| e.token != slot.token && conflicts(&path, Some(id), intent, e))
            {
                return Err(ReservationError::Busy(path));
            }
            registry
                .entries
                .iter_mut()
                .find(|e| e.token == slot.token)
                .ok_or(ReservationError::Poisoned)?
                .identity = Some(id);
        }
        let result =
            Self { slot, directory, requested, path, identity: id, strict_existing: false };
        result.verify()?;
        Ok(result)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn verify(&self) -> Result<()> {
        if self.strict_existing {
            Self::check_existing_path(&self.requested)?;
        }
        let actual = fs::canonicalize(&self.requested)
            .map_err(|_| ReservationError::IdentityChanged(self.requested.clone()))?;
        if !same_path(&actual, &self.path) || identity(&self.directory)? != self.identity {
            return Err(ReservationError::IdentityChanged(self.requested.clone()));
        }
        let current = open_directory(&self.path)?;
        if identity(&current)? != self.identity {
            return Err(ReservationError::IdentityChanged(self.path.clone()));
        }
        Ok(())
    }
    pub(crate) fn begin_destroy(&self) -> Result<()> {
        self.verify()?;
        let intent = {
            let registry = lock_registry()?;
            self.destroy_intent(&registry)?
        };
        if intent == Intent::DestroyRoot {
            // Native destruction follows links inside the root, such as a
            // linked WAL archive, and could unlink an enclosing provider's
            // files through them. The bounded walk runs only after the Busy
            // checks pass, outside the registry lock. A link created after the
            // walk is not detected: that needs an unregistered writer inside
            // the node's own database directory, which could delete those
            // files directly, so it is outside the threat model. Within this
            // process no provider opens at or below the reserved root.
            Self::refuse_links_below(&self.path)?;
        }
        let mut registry = lock_registry()?;
        // The registry may have changed during the walk: check again.
        let intent = self.destroy_intent(&registry)?;
        registry
            .entries
            .iter_mut()
            .find(|e| e.token == self.slot.token)
            .ok_or(ReservationError::Poisoned)?
            .intent = intent;
        Ok(())
    }
    /// The destruction intent of this reservation, or Busy if any other
    /// reservation excludes it now.
    fn destroy_intent(&self, registry: &Registry) -> Result<Intent> {
        let current = registry
            .entries
            .iter()
            .find(|e| e.token == self.slot.token)
            .ok_or(ReservationError::Poisoned)?
            .intent;
        // Only a registered provider root destroys as a root; a reservation
        // taken for path destruction keeps the stricter path rule.
        let intent = match current {
            Intent::Open | Intent::DestroyRoot => Intent::DestroyRoot,
            Intent::Destroy => Intent::Destroy,
        };
        let others = registry.entries.iter().filter(|e| e.token != self.slot.token);
        // `verify` pinned the canonical root and its identity; an enclosing
        // provider must strictly enclose it.
        let aliased = |e: &Entry| {
            ancestor(&e.path, &self.path)
                && (same_path(&e.path, &self.path) || e.identity == Some(self.identity))
        };
        let busy = |e: &Entry| {
            (intent == Intent::DestroyRoot && aliased(e))
                || conflicts(&self.path, Some(self.identity), intent, e)
        };
        if others.into_iter().any(busy) {
            return Err(ReservationError::Busy(self.path.clone()));
        }
        Ok(intent)
    }
    /// Refuses a tree that holds any symbolic link, or more entries than
    /// `ROOT_WALK_LIMIT`. Entries are inspected with `symlink_metadata`, so no
    /// link is followed while checking.
    fn refuse_links_below(root: &Path) -> Result<()> {
        #[cfg(test)]
        test_record_walk(root);
        let mut visited = 0usize;
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory)? {
                visited = visited.saturating_add(1);
                if visited > ROOT_WALK_LIMIT {
                    return Err(ReservationError::TooManyEntries(root.to_path_buf()));
                }
                let path = entry?.path();
                let kind = fs::symlink_metadata(&path)?.file_type();
                if kind.is_symlink() {
                    return Err(ReservationError::InvalidPath(path));
                }
                if kind.is_dir() {
                    pending.push(path);
                }
            }
        }
        Ok(())
    }
    /// Native destroy may already remove the directory. Never remove a new
    /// directory inode that subsequently appears at the reserved pathname.
    pub(crate) fn remove_directory_if_present(&self) -> Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(_) => {
                self.verify()?;
                fs::remove_dir_all(&self.path)?;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
#[path = "../tests/test_provider_reservation.rs"]
mod tests;

#[cfg(test)]
struct CleanupGate {
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
    finished: tokio::sync::oneshot::Sender<()>,
}
#[cfg(test)]
static CLEANUP_GATES: OnceLock<Mutex<std::collections::HashMap<PathBuf, CleanupGate>>> =
    OnceLock::new();
#[cfg(test)]
pub(crate) struct CleanupCompletion(Option<tokio::sync::oneshot::Sender<()>>);
#[cfg(test)]
impl Drop for CleanupCompletion {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}
#[cfg(test)]
pub(crate) fn test_pause_cleanup(path: &Path) -> Option<CleanupCompletion> {
    let gate = CLEANUP_GATES.get_or_init(Default::default).lock().unwrap().remove(path);
    gate.map(|gate| {
        let completion = CleanupCompletion(Some(gate.finished));
        let _ = gate.entered.send(());
        gate.release
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("cleanup owner was not released");
        completion
    })
}

#[cfg(test)]
static WALKED_ROOTS: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
#[cfg(test)]
fn test_record_walk(root: &Path) {
    if let Ok(mut walked) = WALKED_ROOTS.get_or_init(Default::default).lock() {
        walked.push(root.to_path_buf());
    }
}
#[cfg(test)]
pub(crate) fn test_root_was_walked(root: &Path) -> bool {
    WALKED_ROOTS
        .get_or_init(Default::default)
        .lock()
        .is_ok_and(|walked| walked.iter().any(|walked| same_path(walked, root)))
}
