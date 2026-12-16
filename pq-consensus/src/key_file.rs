// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(unix)]
use crate::SEED_BYTES;
use crate::{ConsensusKeyStore, Error};
use rtos_block::PqConsensusKey;
#[cfg(unix)]
use rtos_block::{MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID};
use std::path::Path;

#[cfg(unix)]
const MLDSA65_HEADER: &[u8; 8] = b"TOSPQ\x02\x05\x00";
#[cfg(unix)]
const MLDSA87_HEADER: &[u8; 8] = b"TOSPQ\x02\x06\x00";
#[cfg(unix)]
const TAGGED_KEY_BYTES: usize = 8 + SEED_BYTES;

#[cfg(unix)]
fn decode_seed(encoded: &[u8]) -> Result<(u16, &[u8]), KeyFileError> {
    match encoded.len() {
        SEED_BYTES => Ok((MLDSA44_ALGORITHM_ID, encoded)),
        TAGGED_KEY_BYTES if encoded.starts_with(MLDSA65_HEADER) => {
            Ok((MLDSA65_ALGORITHM_ID, &encoded[MLDSA65_HEADER.len()..]))
        }
        TAGGED_KEY_BYTES if encoded.starts_with(MLDSA87_HEADER) => {
            Ok((MLDSA87_ALGORITHM_ID, &encoded[MLDSA87_HEADER.len()..]))
        }
        _ => Err(KeyFileError::WrongSize),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyFileError {
    CannotOpen,
    NotRegular,
    WrongOwner,
    GroupOrWorldAccess,
    WritableDirectory,
    WrongSize,
    ReadFailed,
    AlreadyExists,
    WriteFailed,
    AlreadyLocked,
    LockFailed,
    UnsupportedLockFilesystem,
    UnsupportedPlatform,
}
impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CannotOpen => "cannot open the configured file without following a symlink",
            Self::NotRegular => "the seed is not a regular file",
            Self::WrongOwner => "the seed is owned by another user",
            Self::GroupOrWorldAccess => "the seed has group or world permission bits",
            Self::WritableDirectory => "the parent directory is writable by group or others",
            Self::WrongSize => {
                "expected a 32-byte ML-DSA-44 seed or a canonical 40-byte ML-DSA-65/87 seed"
            }
            Self::ReadFailed => "the seed could not be read completely",
            Self::AlreadyExists => "a consensus key file already exists at this path",
            Self::WriteFailed => "could not durably publish the consensus key file",
            Self::AlreadyLocked => "another process holds this consensus key file",
            Self::LockFailed => "could not acquire the consensus key file lock",
            Self::UnsupportedLockFilesystem => {
                "the consensus key file must be on a supported local filesystem"
            }
            Self::UnsupportedPlatform => {
                "protected consensus key files are unavailable on this platform"
            }
        })
    }
}
impl std::error::Error for KeyFileError {}

/// Opens a separate consensus seed, never an ADNL or wallet keyring entry.
#[cfg(unix)]
pub fn load_consensus_key(
    path: impl AsRef<Path>,
    expire_at: u32,
) -> Result<ConsensusKeyStore, Error> {
    use std::{
        ffi::CString,
        fs::{File, OpenOptions},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        },
    };
    use zeroize::Zeroizing;
    let path = path.as_ref();
    let name = path.file_name().ok_or(KeyFileError::CannotOpen)?;
    let name = CString::new(name.as_bytes()).map_err(|_| KeyFileError::CannotOpen)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    // Keep the checked parent open and open the seed relative to that fd, so a
    // rename between the permission check and open cannot redirect the lookup.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| KeyFileError::CannotOpen)?;
    let directory_metadata = directory.metadata().map_err(|_| KeyFileError::CannotOpen)?;
    if directory_metadata.mode() & 0o022 != 0 {
        return Err(KeyFileError::WritableDirectory.into());
    }
    // SAFETY: live directory fd and NUL-terminated basename. Nonblocking avoids
    // waiting on a FIFO before fstat can reject it. No creation flags are used.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(KeyFileError::CannotOpen.into());
    }
    // SAFETY: openat returned a new owned descriptor, wrapped exactly once.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|_| KeyFileError::CannotOpen)?;
    if !metadata.is_file() {
        return Err(KeyFileError::NotRegular.into());
    }
    // SAFETY: geteuid has no inputs or memory effects.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(KeyFileError::WrongOwner.into());
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(KeyFileError::GroupOrWorldAccess.into());
    }
    let length = match usize::try_from(metadata.len()) {
        Ok(length @ (SEED_BYTES | TAGGED_KEY_BYTES)) => length,
        _ => return Err(KeyFileError::WrongSize.into()),
    };
    let lock = crate::key_file_lock::acquire(&file, &metadata)?;
    let mut encoded = Zeroizing::new([0; TAGGED_KEY_BYTES]);
    file.read_exact(&mut encoded[..length]).map_err(|_| KeyFileError::ReadFailed)?;
    let mut extra = Zeroizing::new([0; 1]);
    if file.read(extra.as_mut()).map_err(|_| KeyFileError::ReadFailed)? != 0 {
        return Err(KeyFileError::WrongSize.into());
    }
    // Also reject growth or permission changes observed while reading.
    let final_metadata = file.metadata().map_err(|_| KeyFileError::ReadFailed)?;
    if final_metadata.len() != metadata.len()
        || final_metadata.mode() != metadata.mode()
        || final_metadata.uid() != metadata.uid()
    {
        return Err(KeyFileError::ReadFailed.into());
    }
    let (algorithm, seed) = decode_seed(&encoded[..length])?;
    Ok(ConsensusKeyStore::from_seed_for_suite(algorithm, seed, expire_at)?.with_file_lock(lock))
}

#[cfg(not(unix))]
pub fn load_consensus_key(_: impl AsRef<Path>, _: u32) -> Result<ConsensusKeyStore, Error> {
    Err(KeyFileError::UnsupportedPlatform.into())
}

/// Generate a fresh seed and publish it in the reference key-file format.
/// The return value contains public identity only. Existing files are preserved.
#[cfg(unix)]
pub fn generate_consensus_key_file(
    path: impl AsRef<Path>,
    algorithm: u16,
) -> Result<PqConsensusKey, Error> {
    use zeroize::Zeroizing;
    consensus_seed_header(algorithm)?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Randomness)?;
    write_consensus_key_seed(path, algorithm, &seed)
}

#[cfg(unix)]
fn consensus_seed_header(algorithm: u16) -> Result<&'static [u8], Error> {
    match algorithm {
        MLDSA44_ALGORITHM_ID => Ok(&[]),
        MLDSA65_ALGORITHM_ID => Ok(MLDSA65_HEADER),
        MLDSA87_ALGORITHM_ID => Ok(MLDSA87_HEADER),
        _ => Err(Error::UnsupportedAlgorithm(algorithm)),
    }
}

/// Publish a caller-owned seed in the reference format without replacing a key.
/// The caller retains responsibility for wiping its seed buffer.
#[cfg(unix)]
pub fn write_consensus_key_seed(
    path: impl AsRef<Path>,
    algorithm: u16,
    seed: &[u8; SEED_BYTES],
) -> Result<PqConsensusKey, Error> {
    use zeroize::Zeroizing;

    let header = consensus_seed_header(algorithm)?;
    let mut encoded = Zeroizing::new([0; TAGGED_KEY_BYTES]);
    let length = header.len() + SEED_BYTES;
    encoded[..header.len()].copy_from_slice(header);
    encoded[header.len()..length].copy_from_slice(seed);
    import_consensus_key_file(path, &encoded[..length])
}

/// Validate and publish caller-owned encoded seed material. The caller owns its
/// buffer and must wipe it when finished. Existing files are preserved.
#[cfg(unix)]
pub fn import_consensus_key_file(
    path: impl AsRef<Path>,
    encoded: &[u8],
) -> Result<PqConsensusKey, Error> {
    use std::{
        fs::{File, Permissions},
        io::Write,
        os::unix::fs::PermissionsExt,
    };

    let path = path.as_ref();
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let directory = File::open(parent).map_err(|_| KeyFileError::CannotOpen)?;
    let metadata = directory.metadata().map_err(|_| KeyFileError::CannotOpen)?;
    if !metadata.is_dir() {
        return Err(KeyFileError::CannotOpen.into());
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(KeyFileError::WritableDirectory.into());
    }

    let (algorithm, seed) = decode_seed(encoded)?;
    let store = ConsensusKeyStore::from_seed_for_suite(algorithm, seed, 0)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".consensus-key-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(parent)
        .map_err(|_| KeyFileError::WriteFailed)?;
    temp.write_all(encoded).map_err(|_| KeyFileError::WriteFailed)?;
    temp.as_file().sync_all().map_err(|_| KeyFileError::WriteFailed)?;
    temp.persist_noclobber(path).map_err(|error| match error.error.kind() {
        std::io::ErrorKind::AlreadyExists => KeyFileError::AlreadyExists,
        _ => KeyFileError::WriteFailed,
    })?;
    // A directory flush failure leaves the published file for inspection. A
    // retry will refuse the existing name instead of replacing its identity.
    directory.sync_all().map_err(|_| KeyFileError::WriteFailed)?;
    Ok(store.consensus_key().clone())
}

#[cfg(not(unix))]
pub fn generate_consensus_key_file(_: impl AsRef<Path>, _: u16) -> Result<PqConsensusKey, Error> {
    Err(KeyFileError::UnsupportedPlatform.into())
}

#[cfg(not(unix))]
pub fn import_consensus_key_file(_: impl AsRef<Path>, _: &[u8]) -> Result<PqConsensusKey, Error> {
    Err(KeyFileError::UnsupportedPlatform.into())
}

#[cfg(not(unix))]
pub fn write_consensus_key_seed(
    _: impl AsRef<Path>,
    _: u16,
    _: &[u8; crate::SEED_BYTES],
) -> Result<PqConsensusKey, Error> {
    Err(KeyFileError::UnsupportedPlatform.into())
}
