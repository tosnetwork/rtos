use rtos_block::{error, fail, BocReader, Cell, CellLoader, CellsTempStorage, Result, UInt256};
use std::{
    cell::RefCell,
    fs::File,
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
};
use storage::types::{
    deserialize_stored_cell, serialize_stored_cell, validate_stored_cell_layout,
    STORED_CELL_MAX_RAW_LEN,
};

pub(super) const MAX_SPOOL_BYTES: u64 = 96 << 30;
const BUFFER_BYTES: usize = 64 * 1024;
const REPLAY_BATCH_CELLS: usize = 4096;

/// The staging file is private to the import. The live cell writer only sees
/// records from this type, after the reconstructed root has been verified.
pub(super) struct VerifiedPssSpool {
    root: Cell,
    file: File,
    records: usize,
    bytes: u64,
    loader: CellLoader,
}

struct StagedCells {
    writer: RefCell<BufWriter<File>>,
    size: u64,
    maximum_size: u64,
    offsets: Vec<u64>,
    index: Vec<(UInt256, u16)>,
    loader: CellLoader,
}

impl VerifiedPssSpool {
    pub(super) fn read(
        source: &mut (impl Read + Seek),
        scratch: File,
        index: Vec<(UInt256, u16)>,
        loader: CellLoader,
        expected_root: &UInt256,
        stop: &dyn Fn() -> bool,
        maximum_size: u64,
    ) -> Result<(Self, Vec<(UInt256, u16)>)> {
        let mut cells = StagedCells {
            writer: RefCell::new(BufWriter::with_capacity(BUFFER_BYTES, scratch)),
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
        let StagedCells { writer, mut index, loader, size, .. } = cells;
        let records = index.len();
        index.clear();
        let file = writer.into_inner().into_inner().map_err(|error| error.into_error())?;
        Ok((Self { root, file, records, bytes: size, loader }, index))
    }

    pub(super) fn bytes(&self) -> u64 {
        self.bytes
    }

    pub(super) fn replay(
        self,
        mut stage: impl FnMut(u32, Cell) -> Result<()>,
        check_stop: &dyn Fn() -> Result<()>,
    ) -> Result<Cell> {
        let Self { root, mut file, records, loader, .. } = self;
        file.seek(SeekFrom::Start(0))?;
        let mut reader = BufReader::with_capacity(BUFFER_BYTES, file);
        for i in (0..records).rev() {
            check_stop()?;
            stage(i as u32, read_record(&mut reader, &loader)?)?;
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
        let writer = self.writer.get_mut();
        writer.write_all(&u16::try_from(data.len())?.to_le_bytes())?;
        writer.write_all(cell.repr_hash().as_slice())?;
        writer.write_all(&data)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Cursor, sync::Arc};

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
                tempfile::tempfile()?,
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
                tempfile::tempfile()?,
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
            tempfile::tempfile()?,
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
