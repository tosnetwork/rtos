use rtos_block::{
    error, fail, BocReader, Cell, CellLoader, CellsTempStorage, Result, Sha256, UInt256,
};
use std::{
    cell::RefCell,
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
};
use storage::types::{
    deserialize_stored_cell, serialize_stored_cell, validate_stored_cell_layout,
    STORED_CELL_MAX_RAW_LEN,
};
use tempfile::{NamedTempFile, TempPath};

pub(super) const MAX_SPOOL_BYTES: u64 = 96 << 30;
const BUFFER_BYTES: usize = 64 * 1024;
pub(super) const REPLAY_BATCH_CELLS: usize = 4096;

/// The staging file is private to the import. The live cell writer only sees
/// records from this type, after the reconstructed root has been verified.
/// A split state can have many verified parts waiting for replay, so the
/// spool keeps only its path, and the file is reopened when it is replayed.
pub(super) struct VerifiedPssSpool {
    root: Cell,
    path: TempPath,
    identity: SpoolIdentity,
    /// SHA-256 of every byte written while the root was verified. Replay
    /// recomputes it over the bytes it stages and refuses a difference.
    digest: [u8; 32],
    records: usize,
    bytes: u64,
    loader: CellLoader,
}

/// The file written and verified; a reopened file must be the same one.
#[derive(Debug, PartialEq)]
struct SpoolIdentity {
    device: u64,
    inode: u64,
    len: u64,
}

impl SpoolIdentity {
    fn of(file: &File) -> Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self { device: metadata.dev(), inode: metadata.ino(), len: metadata.len() })
    }
}

struct StagedCells {
    writer: RefCell<BufWriter<File>>,
    digest: Sha256,
    size: u64,
    maximum_size: u64,
    offsets: Vec<u64>,
    index: Vec<(UInt256, u16)>,
    loader: CellLoader,
}

impl VerifiedPssSpool {
    pub(super) fn read(
        source: &mut (impl Read + Seek),
        scratch: NamedTempFile,
        index: Vec<(UInt256, u16)>,
        loader: CellLoader,
        expected_root: &UInt256,
        stop: &dyn Fn() -> bool,
        maximum_size: u64,
    ) -> Result<(Self, Vec<(UInt256, u16)>)> {
        let (scratch, path) = scratch.into_parts();
        let mut cells = StagedCells {
            writer: RefCell::new(BufWriter::with_capacity(BUFFER_BYTES, scratch)),
            digest: Sha256::new(),
            size: 0,
            maximum_size,
            offsets: Vec::new(),
            index,
            loader,
        };
        let root = BocReader::new()
            .set_abort(stop)
            .read_to_storage_from_reader(source, &mut cells)?
            .withdraw_single_root()?;
        if root.repr_hash() != expected_root {
            fail!("Root {:x} differs from expected {:x}", root.repr_hash(), expected_root);
        }
        let StagedCells { writer, digest, mut index, loader, size, .. } = cells;
        let records = index.len();
        index.clear();
        let file = writer.into_inner().into_inner().map_err(|error| error.into_error())?;
        let identity = SpoolIdentity::of(&file)?;
        if identity.len != size {
            fail!("Persistent state spool holds {} bytes, expected {size}", identity.len);
        }
        // Close the spool until replay; only its path is kept.
        drop(file);
        let digest = digest.finalize();
        Ok((Self { root, path, identity, digest, records, bytes: size, loader }, index))
    }

    pub(super) fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(super) fn replay(
        self,
        mut stage: impl FnMut(u32, Cell) -> Result<()>,
        check_stop: &dyn Fn() -> Result<()>,
    ) -> Result<Cell> {
        let Self { root, path, identity, digest, records, loader, .. } = self;
        let file = File::open(&path)?;
        let reopened = SpoolIdentity::of(&file)?;
        if reopened != identity {
            fail!(
                "Persistent state spool changed after verification: {reopened:?} != {identity:?}"
            );
        }
        let mut reader = BufReader::with_capacity(
            BUFFER_BYTES,
            DigestReader { inner: file, digest: Sha256::new(), len: 0, limit: identity.len },
        );
        for i in (0..records).rev() {
            check_stop()?;
            stage(i as u32, read_record(&mut reader, &loader)?)?;
        }
        // Every verified byte passes through the digest, including any that
        // no record consumed, and nothing past the verified length is read.
        // The caller publishes nothing until this returns, so a refusal here
        // releases what was staged.
        std::io::copy(&mut reader, &mut std::io::sink())?;
        let DigestReader { mut inner, digest: replayed, len, .. } = reader.into_inner();
        if len != identity.len {
            fail!("Persistent state spool is shorter than its verified {} bytes", identity.len);
        }
        if read_probe(&mut inner)? != 0 {
            fail!("Persistent state spool is longer than its verified {} bytes", identity.len);
        }
        if replayed.finalize() != digest {
            fail!("Persistent state spool changed after verification: its content differs");
        }
        Ok(root)
    }

    pub(super) fn replay_batches(
        self,
        mut stage: impl FnMut(&[Cell]) -> Result<()>,
        check_stop: &dyn Fn() -> Result<()>,
    ) -> Result<Cell> {
        let mut batch = Vec::with_capacity(REPLAY_BATCH_CELLS);
        let root = self.replay(
            |_, cell| {
                batch.push(cell);
                if batch.len() == REPLAY_BATCH_CELLS {
                    stage(&batch)?;
                    batch.clear();
                }
                Ok(())
            },
            check_stop,
        )?;
        if !batch.is_empty() {
            stage(&batch)?;
        }
        Ok(root)
    }
}

/// Hashes the bytes read through it, and reads no more than `limit` bytes:
/// past it, reads report the end of the file.
struct DigestReader {
    inner: File,
    digest: Sha256,
    len: u64,
    limit: u64,
}

impl Read for DigestReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = usize::try_from(self.limit.saturating_sub(self.len)).unwrap_or(usize::MAX);
        let buf = buf.get_mut(..remaining.min(buf.len())).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "bounded read outside buffer")
        })?;
        if buf.is_empty() {
            return Ok(0);
        }
        let read = self.inner.read(buf)?;
        let bytes = buf.get(..read).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "read past the buffer")
        })?;
        self.digest.update(bytes);
        self.len = self.len.saturating_add(read as u64);
        Ok(read)
    }
}

/// Read at most one byte past the verified length. An interrupted read is
/// retried, as `read_exact` does for the records, so a signal cannot make a
/// valid spool look damaged.
fn read_probe(reader: &mut impl Read) -> std::io::Result<usize> {
    let mut byte = [0u8];
    loop {
        match reader.read(&mut byte) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn read_record(reader: &mut impl Read, loader: &CellLoader) -> Result<Cell> {
    let mut len = [0; 2];
    reader.read_exact(&mut len)?;
    let len = u16::from_le_bytes(len) as usize;
    let mut hash = [0; 32];
    reader.read_exact(&mut hash)?;
    let mut data = [0; STORED_CELL_MAX_RAW_LEN];
    let data = data.get_mut(..len).ok_or_else(|| error!("Oversized staged state cell"))?;
    reader.read_exact(data)?;
    validate_stored_cell_layout(data)?;
    deserialize_stored_cell(&UInt256::from(hash), data, loader)
}

impl CellsTempStorage for StagedCells {
    fn prepare_file_cells(&mut self, count: usize) -> Result<()> {
        self.index.clear();
        self.index.try_reserve_exact(count)?;
        self.index.resize(count, Default::default());
        self.offsets.try_reserve_exact(count)?;
        self.offsets.resize(count, 0);
        Ok(())
    }

    fn load_hash_and_depth(&self, index: u32) -> Result<(UInt256, u16)> {
        self.index.get(index as usize).cloned().ok_or_else(|| error!("Missing staged cell index"))
    }

    fn load_cell(&self, index: u32) -> Result<Cell> {
        let (hash, _) = self.load_hash_and_depth(index)?;
        let offset = self.offsets[index as usize]
            .checked_sub(1)
            .ok_or_else(|| error!("Missing staged cell record"))?;
        let mut writer = self.writer.borrow_mut();
        writer.seek(SeekFrom::Start(offset))?;
        let result = read_record(writer.get_mut(), &self.loader);
        writer.seek(SeekFrom::Start(self.size))?;
        let cell = result?;
        if cell.repr_hash() != &hash {
            fail!("Staged cell record differs from its index");
        }
        Ok(cell)
    }

    fn store_cell(&mut self, index: u32, cell: &Cell) -> Result<()> {
        let data = serialize_stored_cell(cell)?;
        let next = self.size + 2 + 32 + data.len() as u64;
        if next > self.maximum_size {
            fail!("Persistent state spool exceeds the remaining {} bytes", self.maximum_size);
        }
        let len = u16::try_from(data.len())?.to_le_bytes();
        let writer = self.writer.get_mut();
        writer.write_all(&len)?;
        writer.write_all(cell.repr_hash().as_slice())?;
        writer.write_all(&data)?;
        self.digest.update(len);
        self.digest.update(cell.repr_hash().as_slice());
        self.digest.update(&data);
        self.index[index as usize] = (cell.repr_hash().clone(), cell.repr_depth());
        self.offsets[index as usize] = self.size + 1;
        self.size = next;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<()> {
        self.writer.get_mut().flush()?;
        Ok(())
    }

    fn loader(&self) -> &CellLoader {
        &self.loader
    }
}

/// Changes one payload data byte of a staged record in place, keeping the
/// file's length, layout and stored hash.
#[cfg(test)]
pub(super) fn tamper_spool_payload_in_place(
    spool: &VerifiedPssSpool,
    skip_records: usize,
) -> Result<()> {
    use std::os::unix::fs::FileExt;
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&spool.path)?;
    let mut offset = 0u64;
    let mut record = 0usize;
    while offset < spool.identity.len {
        let mut head = [0u8; 2 + 32 + 2];
        file.read_exact_at(&mut head, offset)?;
        let len = u64::from(u16::from_le_bytes([head[0], head[1]]));
        // d2 counts data bytes twice, so two or more means a full data byte.
        if record >= skip_records && head[35] >= 2 {
            let at = offset + 36;
            let mut byte = [0u8];
            file.read_exact_at(&mut byte, at)?;
            byte[0] ^= 0x01;
            file.write_all_at(&byte, at)?;
            return Ok(());
        }
        offset += 2 + 32 + len;
        record += 1;
    }
    fail!("No staged record holds a payload byte")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, sync::Arc};

    /// A reader that is interrupted before every successful read.
    struct Interrupting<R> {
        inner: R,
        interrupt_next: bool,
    }

    impl<R: Read> Read for Interrupting<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if std::mem::replace(&mut self.interrupt_next, false) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.interrupt_next = true;
            self.inner.read(buf)
        }
    }

    #[test]
    fn pss_spool_length_probe_retries_an_interrupted_read() -> Result<()> {
        let mut at_end =
            Interrupting { inner: Cursor::new(Vec::<u8>::new()), interrupt_next: true };
        assert_eq!(read_probe(&mut at_end)?, 0);
        let mut past_end = Interrupting { inner: Cursor::new(vec![7u8]), interrupt_next: true };
        assert_eq!(read_probe(&mut past_end)?, 1);
        let mut failing = Interrupting { inner: FailingRead, interrupt_next: true };
        assert!(read_probe(&mut failing).is_err());
        Ok(())
    }

    struct FailingRead;

    impl Read for FailingRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk read failed"))
        }
    }

    #[test]
    fn pss_spool_authenticates_real_boc_before_replay() -> Result<()> {
        for bytes in [
            include_bytes!("../../../block/src/tests/data/shard_state.boc").as_slice(),
            include_bytes!("../../../block/src/tests/data/tos-wc11-native-proof.boc").as_slice(),
        ] {
            let expected = BocReader::new().read(bytes)?.withdraw_single_root()?;
            let no_live_cell: CellLoader = Arc::new(|hash| {
                fail!("Read of {hash:x} must not reach the live DB during verification")
            });
            let (staged, _) = VerifiedPssSpool::read(
                &mut Cursor::new(bytes),
                tempfile::NamedTempFile::new()?,
                Vec::new(),
                no_live_cell.clone(),
                expected.repr_hash(),
                &|| false,
                MAX_SPOOL_BYTES,
            )?;
            assert_eq!(staged.root.repr_hash(), expected.repr_hash());
            assert!(staged.records > 0);
            let wrong_root = UInt256::default();
            let error = VerifiedPssSpool::read(
                &mut Cursor::new(bytes),
                tempfile::NamedTempFile::new()?,
                Vec::new(),
                no_live_cell,
                &wrong_root,
                &|| false,
                MAX_SPOOL_BYTES,
            )
            .err()
            .expect("A mismatched root must never produce a replayable spool");
            assert!(error.to_string().contains("differs from expected"));
        }
        Ok(())
    }

    /// Descriptors this process holds open on files inside `dir`.
    fn open_files_in(dir: &std::path::Path) -> Result<usize> {
        let mut count = 0;
        for entry in std::fs::read_dir("/proc/self/fd")? {
            if let Ok(target) = std::fs::read_link(entry?.path()) {
                count += usize::from(target.starts_with(dir));
            }
        }
        Ok(count)
    }

    #[test]
    fn pss_spool_refuses_a_payload_changed_in_place_after_verification() -> Result<()> {
        let bytes = include_bytes!("../../../block/src/tests/data/shard_state.boc").as_slice();
        let expected = BocReader::new().read(bytes)?.withdraw_single_root()?;
        let no_live_cell: CellLoader = Arc::new(|hash| fail!("Read of {hash:x}"));
        let (spool, _) = VerifiedPssSpool::read(
            &mut Cursor::new(bytes),
            tempfile::NamedTempFile::new()?,
            Vec::new(),
            no_live_cell,
            expected.repr_hash(),
            &|| false,
            MAX_SPOOL_BYTES,
        )?;
        let len = spool.identity.len;
        tamper_spool_payload_in_place(&spool, 0)?;
        assert_eq!(std::fs::metadata(&spool.path)?.len(), len, "same length, same file");
        let error = spool
            .replay(|_, _| Ok(()), &|| Ok(()))
            .err()
            .expect("a payload changed after verification must not be replayed");
        assert!(error.to_string().contains("content differs"), "{error:#}");
        Ok(())
    }

    #[test]
    fn pss_spool_refuses_a_file_grown_after_it_was_reopened() -> Result<()> {
        let bytes = include_bytes!("../../../block/src/tests/data/shard_state.boc").as_slice();
        let expected = BocReader::new().read(bytes)?.withdraw_single_root()?;
        let no_live_cell: CellLoader = Arc::new(|hash| fail!("Read of {hash:x}"));
        let (spool, _) = VerifiedPssSpool::read(
            &mut Cursor::new(bytes),
            tempfile::NamedTempFile::new()?,
            Vec::new(),
            no_live_cell,
            expected.repr_hash(),
            &|| false,
            MAX_SPOOL_BYTES,
        )?;
        let path = spool.path.to_path_buf();
        let mut appended = false;
        // The identity check passed at reopen; the file grows during replay.
        let error = spool
            .replay(
                |_, _| {
                    if !appended {
                        appended = true;
                        std::fs::OpenOptions::new()
                            .append(true)
                            .open(&path)?
                            .write_all(&[0u8; 4096])?;
                    }
                    Ok(())
                },
                &|| Ok(()),
            )
            .err()
            .expect("a spool grown after verification must not be replayed");
        assert!(appended);
        assert!(error.to_string().contains("is longer than its verified"), "{error:#}");
        Ok(())
    }

    #[test]
    fn pss_spool_replay_reads_nothing_past_the_verified_length() -> Result<()> {
        let mut file = tempfile::tempfile()?;
        file.write_all(&[7u8; 100])?;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::with_capacity(
            16,
            DigestReader { inner: file, digest: Sha256::new(), len: 0, limit: 10 },
        );
        let mut read = Vec::new();
        reader.read_to_end(&mut read)?;
        assert_eq!(read, vec![7u8; 10]);
        let DigestReader { mut inner, len, .. } = reader.into_inner();
        assert_eq!(len, 10);
        assert_eq!(inner.stream_position()?, 10, "the file is not read ahead");
        Ok(())
    }

    #[test]
    fn pss_spools_hold_no_descriptor_between_verification_and_replay() -> Result<()> {
        const PARTS: usize = 64;
        let bytes = include_bytes!("../../../block/src/tests/data/shard_state.boc").as_slice();
        let expected = BocReader::new().read(bytes)?.withdraw_single_root()?;
        let dir = tempfile::tempdir()?;
        let no_live_cell: CellLoader = Arc::new(|hash| fail!("Read of {hash:x}"));
        let mut spools = Vec::new();
        for _ in 0..PARTS {
            let (spool, _) = VerifiedPssSpool::read(
                &mut Cursor::new(bytes),
                tempfile::NamedTempFile::new_in(dir.path())?,
                Vec::new(),
                no_live_cell.clone(),
                expected.repr_hash(),
                &|| false,
                MAX_SPOOL_BYTES,
            )?;
            spools.push(spool);
        }
        // A split state can have thousands of populated parts; verified
        // spools waiting for replay must not each keep a descriptor open.
        assert_eq!(open_files_in(dir.path())?, 0);
        for spool in spools {
            let mut cells = 0;
            let root = spool.replay(
                |_, _| {
                    cells += 1;
                    Ok(())
                },
                &|| Ok(()),
            )?;
            assert_eq!(root.repr_hash(), expected.repr_hash());
            assert!(cells > 0);
        }
        assert_eq!(open_files_in(dir.path())?, 0);

        // A file put in place of a verified spool is not replayed, even with
        // the same bytes.
        for replace_inode in [true, false] {
            let (spool, _) = VerifiedPssSpool::read(
                &mut Cursor::new(bytes),
                tempfile::NamedTempFile::new_in(dir.path())?,
                Vec::new(),
                no_live_cell.clone(),
                expected.repr_hash(),
                &|| false,
                MAX_SPOOL_BYTES,
            )?;
            if replace_inode {
                // Written while the original exists, so it gets another inode.
                let copy = dir.path().join("copy");
                std::fs::copy(&spool.path, &copy)?;
                std::fs::rename(&copy, &spool.path)?;
            } else {
                std::fs::OpenOptions::new().append(true).open(&spool.path)?.write_all(&[0])?;
            }
            let error = spool
                .replay(|_, _| Ok(()), &|| Ok(()))
                .err()
                .expect("a replaced spool must not be replayed");
            assert!(error.to_string().contains("changed after verification"), "{error:#}");
        }
        Ok(())
    }

    #[test]
    fn pss_spool_refuses_cells_the_authenticated_root_cannot_reach() -> Result<()> {
        // An empty root plus a well-formed leaf that nothing references.
        let mut bytes = 0xb5ee9c72u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[1, 1, 2, 1, 0, 5, 0]);
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&[0, 2, 0xab]);
        let root = Cell::default();
        assert_eq!(BocReader::new().read(&bytes)?.withdraw_single_root()?, root);
        let no_live_cell: CellLoader =
            Arc::new(|hash| fail!("Read of {hash:x} must not reach the live DB"));
        let error = VerifiedPssSpool::read(
            &mut Cursor::new(&bytes),
            tempfile::NamedTempFile::new()?,
            Vec::new(),
            no_live_cell,
            root.repr_hash(),
            &|| false,
            MAX_SPOOL_BYTES,
        )
        .err()
        .expect("an unreachable cell must never produce a replayable spool");
        assert!(error.to_string().contains("not reachable from a root"), "{error:#}");
        Ok(())
    }
}
