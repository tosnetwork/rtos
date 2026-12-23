/*
 * RTOS project modifications (2026-10-10): preserve repeated BOC roots and size their header fields.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    cell::{self},
    crc32_digest, error, fail, level_mask, BocCellDraft, ByteOrderRead, Cell, CellLoader,
    CellsArena, Crc32, Result, SliceData, UInt256, DEPTH_SIZE, MAX_DATA_BYTES,
    MAX_REFERENCES_COUNT, MAX_SAFE_DEPTH, SHA256_SIZE,
};
use std::{
    collections::{hash_map, HashMap, HashSet},
    fmt::Debug,
    fs::File,
    io::{BufReader, Cursor, Read, Seek, SeekFrom, Write},
    ops::BitOrAssign,
    path::{Path, PathBuf},
    sync::Arc,
};

const BOC_INDEXED_TAG: u32 = 0x68ff65f3; // deprecated, is used only for read
const BOC_INDEXED_CRC32_TAG: u32 = 0xacc3a728; // deprecated, is used only for read
const BOC_GENERIC_TAG: u32 = 0xb5ee9c72;

const MAX_ROOTS_COUNT: usize = 16384;
const MAX_CELL_WEIGHT: u32 = 0xFF;
const MAX_CELL_DISTR_WEIGHT: u32 = 64;
const FILE_BOC_READ_WINDOW: usize = 64 * 1024;
const FILE_BOC_MAX_CELLS: usize = 50_000_000;
const FILE_BOC_MAX_CELL_BYTES: u64 = 16 << 30;

// TODO: rename
pub trait CellsStorage {
    fn load_cell(&self, hash: &UInt256) -> Result<Cell>;
    fn load_cell_data(
        &self,
        hash: &UInt256,
        write_hashes: bool,
        dest: &mut dyn Write,
    ) -> Result<()>;
}

struct IntermediateState {
    file: File,
    cell_sizes: Vec<u16>,
    ref_count: usize,
    total_size: u64,
    raw_cell_size: usize,
}

const FILE_BUFFER_LEN: usize = 128 * 1024 * 1024; // 128 MB
const TEMP_REF_SIZE: usize = std::mem::size_of::<u32>();
const CHECK_ABORT_EACH: usize = 0x3FF; // 1023

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            log::warn!("failed to remove temp file: {} error: {e:?}", self.0.display());
        }
    }
}
pub struct BocWriterStack {}

impl BocWriterStack {
    //only single root boc
    //max cells count is u32::MAX
    pub fn write<T: Write, S: CellsStorage>(
        dest: &mut T,
        temp_dir: &Path,
        root_cell: Cell,
        max_depth: u16,
        cells_storage: S,
        abort: &dyn Fn() -> bool,
    ) -> Result<()> {
        //check root_cell
        if root_cell.virtualization() != 0 {
            fail!("Virtual cells serialisation is prohibited");
        }
        let depth = root_cell.repr_depth();
        if depth > max_depth {
            fail!("Cell {:x} is too deep: {} > {}", root_cell.repr_hash(), depth, max_depth);
        }
        let file_name = format!("temp_boc_{:x}", root_cell.repr_hash());
        let tmp_file_path = temp_dir.join(file_name);
        let tmp_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_file_path)?;
        let remove_on_drop = RemoveOnDrop(tmp_file_path);

        let mut state = Self::traverse(tmp_file, root_cell, cells_storage, abort)?;

        //write to the main file
        let cells_count = state.cell_sizes.len();
        let ref_size = BocWriter::number_of_bytes_to_fit(state.cell_sizes.len());

        let total_cells_size = state.raw_cell_size + state.ref_count * ref_size;
        let offset_size = BocWriter::number_of_bytes_to_fit(total_cells_size);

        debug_assert!(ref_size <= 4);
        debug_assert!(offset_size <= 8);

        // Header
        let magic = BOC_GENERIC_TAG;
        dest.write_all(&magic.to_be_bytes())?;

        // has index | has CRC | has cache bits | flags   | ref_size
        // 7         | 6       | 5              | 4 3     | 2 1 0
        dest.write_all(&[ref_size as u8])?;

        dest.write_all(&[offset_size as u8])?; // off_bytes:(## 8) { off_bytes <= 8 }
        dest.write_all(&(cells_count as u64).to_be_bytes()[(8 - ref_size)..8])?;
        dest.write_all(&(1_u64).to_be_bytes()[(8 - ref_size)..8])?;
        dest.write_all(&0_u64.to_be_bytes()[(8 - ref_size)..8])?;
        dest.write_all(&(total_cells_size as u64).to_be_bytes()[(8 - offset_size)..8])?;

        // Root's indexes
        dest.write_all(&(0u64).to_be_bytes()[(8 - ref_size)..8])?;

        // Cells
        let mut cell_buffer =
            [0; 2 + 4 * (SHA256_SIZE + DEPTH_SIZE) + MAX_DATA_BYTES + 4 * TEMP_REF_SIZE];
        for &cell_size in state.cell_sizes.iter().rev() {
            check_abort(abort)?;
            state.total_size -= cell_size as u64;
            state.file.seek(SeekFrom::Start(state.total_size))?;
            state.file.read_exact(&mut cell_buffer[..cell_size as usize])?;

            //let slice = &mut cell_buffer[0..TEMP_REF_SIZE];
            //let ref_count = u32::from_be_bytes(slice.try_into().unwrap());
            let ref_count = cell::refs_count(&cell_buffer);

            let data_size = cell_size as usize - ref_count * TEMP_REF_SIZE;
            let ref_offset = data_size;

            let raw_data_slice = &cell_buffer[..data_size];
            dest.write_all(raw_data_slice)?;

            for r in 0..ref_count {
                let ref_offset = ref_offset + r * TEMP_REF_SIZE;
                let slice = &mut cell_buffer[ref_offset..ref_offset + TEMP_REF_SIZE];
                let index = u32::from_be_bytes(slice.try_into().unwrap());
                let child_index = cells_count as u64 - index as u64 - 1;
                dest.write_all(&(child_index as u64).to_be_bytes()[(8 - ref_size)..8])?;
            }
        }

        drop(state);
        drop(remove_on_drop);

        Ok(())
    }

    //move throught boc and prepare data for writing to the main file
    //write cells to the temp file and collect aditional info
    fn traverse<S: CellsStorage>(
        file: File,
        root_cell: Cell,
        cells_storage: S,
        abort: &dyn Fn() -> bool,
    ) -> Result<IntermediateState> {
        enum StackItem {
            New(Cell),
            Loaded(LoadedCell),
        }
        struct LoadedCell {
            cell: Cell,
            //Indeses of cild cells in the file
            references: smallvec::SmallVec<[u32; 4]>,
        }

        let mut temp_file_buffer = std::io::BufWriter::with_capacity(FILE_BUFFER_LEN, file);

        //map of cell hashes to indeces and written flag
        let mut indices: HashMap<UInt256, (u32, bool)> = HashMap::default();
        //map of indeces to iteration.
        //when we write some cell to file we put it to remap
        //Key: the cell with index(u32) from indeces
        //Value: the cell serial number(u32 as [u8; 4]) into the file
        let mut remap: HashMap<u32, [u8; 4]> = HashMap::default();
        //stack of cells to process
        //we use stack because we need to write child cells first
        let mut stack: Vec<(u32, StackItem)> = Vec::with_capacity(32);

        //vec of cell sizes
        //todo we can write cell size after cell. So at the end of file we will have the size of last cell
        let mut cell_sizes: Vec<u16> = Vec::<u16>::with_capacity(FILE_BUFFER_LEN);
        //total size of all cells and its references
        let mut total_size: u64 = 0;
        //all references count in boc
        let mut ref_count = 0;
        //iteration is index of cell in the file
        let mut iteration = 0u32;
        //index in the remao map
        let mut remap_index = 0u32;
        //total size of all cells without references
        let mut raw_cell_size = 0usize;

        let mut max_stack_len: usize = 0;

        indices.insert(root_cell.repr_hash().clone(), (iteration, false));
        stack.push((iteration, StackItem::New(root_cell)));

        while let Some((index, item)) = stack.pop() {
            check_abort(abort)?;
            if stack.len() > max_stack_len {
                max_stack_len = stack.len();
            }
            match item {
                StackItem::New(cell) => {
                    let mut reference_indices = smallvec::SmallVec::with_capacity(4);

                    //references that are not written in the file yet
                    let mut cells: Vec<(u32, Cell)> = Vec::with_capacity(4);

                    for i in 0..cell.references_count() {
                        let index = match indices.entry(cell.reference_repr_hash(i)?) {
                            hash_map::Entry::Vacant(entry) => {
                                remap_index += 1;
                                entry.insert((remap_index, false));
                                cells.push((
                                    remap_index,
                                    cells_storage.load_cell(&cell.reference_repr_hash(i)?)?,
                                ));
                                remap_index
                            }
                            hash_map::Entry::Occupied(entry) => {
                                let (remap_index, written) = *entry.get();
                                if !written {
                                    cells.push((
                                        remap_index,
                                        cells_storage.load_cell(&cell.reference_repr_hash(i)?)?,
                                    ));
                                }
                                remap_index
                            }
                        };

                        reference_indices.push(index);
                    }

                    stack.push((
                        index,
                        StackItem::Loaded(LoadedCell { cell, references: reference_indices }),
                    ));

                    for (index, cell) in cells {
                        stack.push((index, StackItem::New(cell)));
                    }
                }
                StackItem::Loaded(loaded) => {
                    match remap.entry(index) {
                        hash_map::Entry::Vacant(entry) => {
                            entry.insert(iteration.to_be_bytes());
                        }
                        hash_map::Entry::Occupied(_) => continue,
                    };

                    if let Some((_, written)) = indices.get_mut(loaded.cell.repr_hash()) {
                        *written = true;
                    }

                    iteration += 1;

                    //update counters
                    let raw_cell = cell::full_len(loaded.cell.raw_data()?);
                    let cell_size = raw_cell + TEMP_REF_SIZE * loaded.cell.references_count();
                    cell_sizes.push(cell_size as u16);
                    ref_count += loaded.cell.references_count();
                    total_size += cell_size as u64;
                    raw_cell_size += raw_cell;

                    //write cella and references to the temp file
                    temp_file_buffer.write_all(loaded.cell.raw_data()?)?;
                    for index in loaded.references.iter() {
                        let index = remap.get(index).ok_or_else(|| error!("index not found"))?;
                        temp_file_buffer.write_all(index)?;
                    }
                }
            }
        }

        let mut file = temp_file_buffer.into_inner()?;
        file.flush()?;
        Ok(IntermediateState { file, cell_sizes, ref_count, total_size, raw_cell_size })
    }
}

#[derive(PartialEq, Eq)]
enum RevisitingMode {
    Previsit,
    Visit,
    Arrange,
}

// | hashes | refs  | flags |
// | count  | count |       |
// | 7 6    | 5 4 3 | 2 1 0 |
#[derive(Clone, Copy)]
pub struct CellInfoFlags(u8);
impl CellInfoFlags {
    const IS_ROOT: Self = Self(1);
    const SHOULD_CACHE: Self = Self(2);
    const STORES_HASHES: Self = Self(4);
    fn new(cell: &Cell) -> Self {
        let mut flags = if cell.store_hashes() { Self::STORES_HASHES } else { Self(0) };
        flags.0 |= (cell.references_count() as u8) << 3;
        flags.0 |= cell.level() << 6;
        flags
    }
    #[inline(always)]
    fn contains(&self, flag: CellInfoFlags) -> bool {
        (self.0 & flag.0) != 0
    }
}
impl BitOrAssign for CellInfoFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

const REVISITING_NEW: i32 = -1;
const REVISITING_PREVISITED: i32 = -2;
const REVISITING_VISITED: i32 = -3;

#[derive(Clone)]
struct CellInfo<T: Clone> {
    cell: T,
    flags: CellInfoFlags,
    weight: u8,
    data_size: u8,
    refs: [u32; MAX_REFERENCES_COUNT], // Children position in `cells` list
    revisiting_status: i32,
    new_cell_index: i32,
}

impl<T: Clone> CellInfo<T> {
    fn with_cell(cell: Cell, weight: u8, refs: [u32; MAX_REFERENCES_COUNT]) -> CellInfo<Cell> {
        CellInfo {
            data_size: cell.data().len() as u8,
            flags: CellInfoFlags::new(&cell),
            cell,
            weight,
            refs,
            revisiting_status: -1,
            new_cell_index: -1,
        }
    }

    fn with_hash(cell: &Cell) -> CellInfo<UInt256> {
        CellInfo {
            data_size: cell.data().len() as u8,
            flags: CellInfoFlags::new(cell),
            cell: cell.repr_hash().clone(),
            weight: 0,
            refs: [0; MAX_REFERENCES_COUNT],
            revisiting_status: -1,
            new_cell_index: -1,
        }
    }

    #[inline(always)]
    fn is_arranged(rs: i32) -> bool {
        rs >= 0
    }
    #[inline(always)]
    fn hashes_count(&self) -> usize {
        ((self.flags.0 & 0b1100_0000) >> 6) as usize + 1
    }
    #[inline(always)]
    fn refs_count(&self) -> usize {
        ((self.flags.0 & 0b0011_1000) >> 3) as usize
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct BocFlags: u8 {
        const None = 0;
        const Index = 1;
        const Crc32 = 2;
        const TopHash = 4;
        const IntHashes = 8;
        const CacheBits = 16;
    }
}

#[derive(Clone)]
pub struct ChunkedVec<T: Clone, const S: usize> {
    pub chunks: smallvec::SmallVec<[Vec<T>; 1]>,
}

impl<T: Clone, const S: usize> Default for ChunkedVec<T, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone, const S: usize> ChunkedVec<T, S> {
    pub fn new() -> Self {
        Self { chunks: smallvec::SmallVec::new() }
    }

    pub fn push(&mut self, value: T) {
        if self.chunks.is_empty() || self.chunks.last().unwrap().len() >= S {
            self.chunks.push(Vec::new());
        }
        self.chunks.last_mut().unwrap().push(value);
    }

    pub fn get(&self, index: usize) -> Option<&T> {
        self.chunks.get(index / S).and_then(|c| c.get(index % S))
    }

    pub fn len(&self) -> usize {
        if self.chunks.is_empty() {
            0
        } else {
            (self.chunks.len() - 1) * S + self.chunks.last().map_or(0, |chunk| chunk.len())
        }
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &T> {
        self.chunks.iter().flat_map(|chunk| chunk.iter())
    }
}

impl<T: Clone, const S: usize> core::ops::Index<usize> for ChunkedVec<T, S> {
    type Output = T;

    fn index(&self, index: usize) -> &Self::Output {
        &self.chunks[index / S][index % S]
    }
}

impl<T: Clone, const S: usize> core::ops::IndexMut<usize> for ChunkedVec<T, S> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.chunks[index / S][index % S]
    }
}

pub fn write_boc(root_cell: &Cell) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    BocWriter::with_root(root_cell)?.write(&mut buf)?;
    Ok(buf)
}

pub fn write_boc_multi(roots: Vec<Cell>) -> Result<Vec<u8>> {
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let mut buf = Vec::new();
    BocWriter::with_roots(roots)?.write(&mut buf)?;
    Ok(buf)
}

#[macro_export]
macro_rules! define_BocWriter {
    ( $writer_type_name:ident, $cell_info_type:ty, $cell_list_type:ty, $( $field_name:ident : $field_ty:ty ),* ) => {

        #[derive(Clone)]
        pub struct $writer_type_name<'a> {
            flags: BocFlags,
            roots_indexes_rev: Vec<usize>,
            // reversed list of cells
            // (the cells will be written to boc in reverse order)
            cells: $cell_list_type,
            // map of cells hashes to their position in `cells` list
            cells_index: ahash::AHashMap<UInt256, u32>,
            data_size: usize,
            references: usize,
            stored_hashes: usize,
            abort: &'a dyn Fn() -> bool,
            budget: Option<&'a dyn crate::config_read_budget::ConfigReadBudget>,
            $(
                $field_name : $field_ty,
            )*
        }

        impl<'a> $writer_type_name<'a> {

            pub fn with_params(
                root_cells: impl IntoIterator<Item = Cell>,
                max_depth: u16,
                mut flags: BocFlags,
                abort: &'a dyn Fn() -> bool,
                $(
                    $field_name : $field_ty,
                )*
            ) -> Result<Self> {

                //
                // In cpp node implementation, flag 'cell_info.is_root' is always false due to a bug.
                // (see https://github.com/ton-blockchain/ton/blob/master/crypto/vm/boc.cpp#L305)
                // So BocFlags::TopHash flag is not work whenewer it set or not.
                //
                flags.remove(BocFlags::TopHash);
                //

                let mut boc = Self {
                    flags,
                    roots_indexes_rev: Vec::new(),
                    cells: <$cell_list_type>::new(),
                    cells_index: ahash::AHashMap::new(),
                    data_size: 0,
                    references: 0,
                    stored_hashes: 0,
                    abort,
                    budget: None,
                    $(
                        $field_name,
                    )*
                };
                for root_cell in root_cells {
                    if root_cell.virtualization() != 0 {
                        fail!("Virtual cells serialisation is prohibited");
                    }
                    let root_hash = root_cell.repr_hash().clone();
                    let depth = root_cell.repr_depth();
                    if depth > max_depth {
                        fail!("Cell {:x} is too deep: {} > {}", root_hash, depth, max_depth);
                    }

                    // Every root occurrence is a reference, including a root already visited
                    // as a child. arrange_cells also sets the shared-cell cache bit.
                    let rev_index = boc.arrange_cells(root_cell)?;
                    boc.roots_indexes_rev.push(rev_index as usize);
                }

                boc.distribute_weights()?;

                boc.rearrange_cells()?;

                Ok(boc)
            }

            pub fn roots_count(&self) -> usize {
                self.roots_indexes_rev.len()
            }

            pub fn data_size(&self) -> usize {
                self.data_size
            }

            pub fn references_count(&self) -> usize {
                self.references
            }

            pub fn cells_count(&self) -> usize {
                self.cells.len()
            }

            fn budget_step(&self) -> Result<()> {
                if let Some(budget) = self.budget { budget.step()?; }
                Ok(())
            }

            pub fn write<T: Write>(self, dest: &mut T) -> Result<()> {
                if let Some(budget) = self.budget {
                    // One work unit handles at most 64 bytes of encoding or CRC.
                    // Cell/edge traversal is charged separately. The CRC buffer
                    // may grow once when a final cell write crosses its limit.
                    crate::config_read_budget::steps(budget, self.calc_boc_size().div_ceil(64))?;
                    if self.flags.contains(BocFlags::Crc32) {
                        crate::config_read_budget::steps(budget, self.calc_boc_size().div_ceil(64))?;
                        budget.workspace(CRC_BUF_SIZE * 3)?;
                    }
                }
                if self.flags.contains(BocFlags::Crc32) {
                    let mut dest_wrapped = IoCrcFilter::new_writer(dest);
                    self.write_ex_impl(&mut dest_wrapped)?;
                    dest_wrapped.finalize()
                } else {
                    self.write_ex_impl(dest)
                }
            }

            pub fn write_to_vec(self) -> Result<Vec<u8>> {
                let size = self.calc_boc_size();
                if let Some(budget) = self.budget { budget.workspace(size)?; }
                let mut v = Vec::with_capacity(size);
                self.write(&mut v)?;
                Ok(v)
            }

            pub fn write_to_file(self, path: impl AsRef<Path>) -> Result<()> {
                let mut file = File::create(path)?;
                self.write(&mut file)
            }

            pub fn calc_boc_size(&self) -> usize {
                let (ref_size, total_cells_size, offset_size) =
                    self.compute_serialization_params();
                let header_size = 4 + 1 + 1 // magic + flags_byte + offset_size_byte
                    + 3 * ref_size           // cells_count + roots_count + absent_count
                    + offset_size;           // total_cells_size field
                let roots_size = ref_size * self.roots_count();
                let index_size = if self.flags.contains(BocFlags::Index) {
                    self.cells_count() * offset_size
                } else {
                    0
                };
                let crc_size = if self.flags.contains(BocFlags::Crc32) { 4 } else { 0 };
                header_size + roots_size + index_size + total_cells_size + crc_size
            }

            fn compute_serialization_params(&self) -> (usize, usize, usize) {
                let ref_size = Self::number_of_bytes_to_fit(self.cells_count().max(self.roots_count()));
                let mut total_cells_size = self.data_size + self.references * ref_size;
                if self.flags.contains(BocFlags::IntHashes) || self.flags.contains(BocFlags::TopHash) {
                    total_cells_size += self.stored_hashes * (SHA256_SIZE + DEPTH_SIZE);
                }
                let include_cache_bits = self.flags.contains(BocFlags::CacheBits);
                let offset_size = Self::number_of_bytes_to_fit(
                    if include_cache_bits { total_cells_size * 2 } else { total_cells_size });
                (ref_size, total_cells_size, offset_size)
            }

            fn write_ex_impl<T: Write>(self, dest: &mut T) -> Result<()> {

                let (ref_size, total_cells_size, offset_size) =
                    self.compute_serialization_params();
                let include_cache_bits = self.flags.contains(BocFlags::CacheBits);

                debug_assert!(ref_size <= 4);
                debug_assert!(offset_size <= 8);

                // Header

                let magic = BOC_GENERIC_TAG;
                dest.write_all(&magic.to_be_bytes())?;

                // has index | has CRC | has cache bits | flags   | ref_size
                // 7         | 6       | 5              | 4 3     | 2 1 0
                let include_index = self.flags.contains(BocFlags::Index);
                let include_crc = self.flags.contains(BocFlags::Crc32);
                dest.write_all(&[
                        (include_index as u8) << 7 |
                        (include_crc as u8) << 6 |
                    (include_cache_bits as u8) << 5 |
                            ref_size as u8
                ])?;

                dest.write_all(&[offset_size as u8])?; // off_bytes:(## 8) { off_bytes <= 8 }
                dest.write_all(&(self.cells_count() as u64).to_be_bytes()[(8-ref_size)..8])?;
                dest.write_all(&(self.roots_count() as u64).to_be_bytes()[(8-ref_size)..8])?;
                dest.write_all(&0_u64.to_be_bytes()[(8-ref_size)..8])?;
                dest.write_all(&(total_cells_size as u64).to_be_bytes()[(8-offset_size)..8])?;

                // Root's indexes
                for index in self.roots_indexes_rev.iter() {
                    self.budget_step()?;
                    check_abort(self.abort)?;
                    dest.write_all(&((self.cells_count() - *index - 1) as u64).to_be_bytes()[(8-ref_size)..8])?;
                }

                // Index
                if include_index {
                    let mut offset = 0;
                    for (i, cell_info) in self.cells.iter().rev().enumerate() {
                        self.budget_step()?;
                        let cell_info = &self.cells[cell_info.new_cell_index as usize];
                        if i & CHECK_ABORT_EACH == 0 {
                            check_abort(self.abort)?;
                        }
                        offset += self.calc_cell_len(cell_info, ref_size);
                        let mut value = offset;
                        if self.flags.contains(BocFlags::CacheBits) {
                            value <<= 1;
                            if cell_info.flags.contains(CellInfoFlags::SHOULD_CACHE) {
                                value += 1;
                            }
                        }
                        dest.write_all(&(value as u64).to_be_bytes()[(8-offset_size)..8])?;
                    }
                }

                // Cells
                for (cell_index, cell_info) in self.cells.iter().rev().enumerate() {
                    self.budget_step()?;
                    if cell_index & CHECK_ABORT_EACH == 0 {
                        check_abort(self.abort)?;
                    }
                    let cell_info = &self.cells[cell_info.new_cell_index as usize];

                    self.write_cell_data(cell_info, dest)?;
                    for i in 0..cell_info.refs_count() {
                        self.budget_step()?;
                        let child_index = self.cells_count() - 1 - cell_info.refs[i as usize] as usize;
                        //write!(&mut log, " {} ", child_index).unwrap();
                        debug_assert!(child_index > cell_index);
                        dest.write_all(&(child_index as u64).to_be_bytes()[(8-ref_size)..8])?;
                    }
                }

                Ok(())
            }

            // This function distributes cell weights to form virtual subtrees within the overall tree.
            // Each subtree has approximately the same number of cells,
            // while the tree topology can be very different.
            // The division is based on pre-initialized weights (see arrange_cells).
            // Virtual subtrees are formed by cell weights - the weight is zero in the leaves,
            // and maximum in the root.
            fn distribute_weights(&mut self) -> Result<()> {

                for i in (0..self.cells.len()).rev() {
                    self.budget_step()?;
                    let cell_info = &self.cells[i];
                    let refs = cell_info.refs_count() as usize;
                    let mut fat_children =
                        smallvec::SmallVec::<[usize; MAX_REFERENCES_COUNT]>::new();
                    let mut sum = MAX_CELL_DISTR_WEIGHT - 1;

                    // Collect child cells with weight > limit
                    for j in 0..refs {
                        self.budget_step()?;
                        let child_info = &self.cells[cell_info.refs[j] as usize];
                        let limit = (MAX_CELL_DISTR_WEIGHT - 1 + j as u32) / refs as u32;
                        if child_info.weight as u32 <= limit {
                            sum -= child_info.weight as u32;
                        } else {
                            fat_children.push(cell_info.refs[j] as usize);
                        }
                    }

                    // Distribute limited weight between fat children
                    for j in &fat_children {
                        self.budget_step()?;
                        let limit = sum / fat_children.len() as u32;
                        sum += 1;
                        let child_info = &mut self.cells[*j];
                        child_info.weight = child_info.weight.min(limit as u8);
                    }

                    if i & CHECK_ABORT_EACH == 0 {
                        check_abort(self.abort)?;
                    }
                }

                let flags = self.flags;
                for i in 0..self.cells.len() {
                    self.budget_step()?;
                    let cell_info = &self.cells[i];
                    let mut children_weight = 1;
                    for j in 0..cell_info.refs_count() {
                        self.budget_step()?;
                        children_weight += self.cells[cell_info.refs[j as usize] as usize].weight;
                    }

                    debug_assert!(children_weight <= MAX_CELL_DISTR_WEIGHT as u8);

                    let cell_info = &mut self.cells[i];
                    if children_weight <= cell_info.weight {
                        cell_info.weight = children_weight;
                    } else {
                        // Cell with zero weight will be stored with hashes
                        cell_info.weight = 0;
                        if flags.contains(BocFlags::IntHashes) {
                            self.stored_hashes += cell_info.hashes_count();
                        }
                    }

                    if i & CHECK_ABORT_EACH == 0 {
                        check_abort(self.abort)?;
                    }
                }

                for i in 0..self.roots_indexes_rev.len() {
                    self.budget_step()?;
                    let cell_info = &mut self.cells[self.roots_indexes_rev[i]];
                    cell_info.flags |= CellInfoFlags::IS_ROOT;
                    if flags.contains(BocFlags::TopHash) &&
                    (!flags.contains(BocFlags::IntHashes) || cell_info.weight != 0)
                    {
                        self.stored_hashes += cell_info.hashes_count();
                    }

                    check_abort(self.abort)?;
                }

                Ok(())
            }

            // Tree traversal where cells are arranged based on previously formed virtual subtrees
            // (see distribute_weights). As a result, all cells of one subtree will be located together.
            fn rearrange_cells(&mut self) -> Result<()> {

                // Most of the work is done in the first 'revisit' call.
                // The second and third calls are needed to complete the formation of subtrees
                // at the root of the whole tree,
                // these calls do not go deeper than the first special cells (cells with zero weight).

                let mut new_cells_index = 0;
                for i in 0..self.roots_indexes_rev.len() {
                    self.budget_step()?;
                    let root_index = self.roots_indexes_rev[i];
                    self.revisit(root_index, RevisitingMode::Previsit, &mut new_cells_index)?;
                    self.revisit(root_index, RevisitingMode::Visit, &mut new_cells_index)?;
                }

                if let Some(budget) = self.budget {
                    budget.workspace(self.roots_indexes_rev.len().checked_mul(std::mem::size_of::<usize>())
                        .ok_or_else(|| error!("BOC roots size overflow"))?)?;
                }
                let mut new_roots_indexes = Vec::with_capacity(self.roots_indexes_rev.len());
                for i in 0..self.roots_indexes_rev.len() {
                    self.budget_step()?;
                    let root_index = self.roots_indexes_rev[i];

                    let new_root_index = self.revisit(root_index, RevisitingMode::Arrange, &mut new_cells_index)?;
                    if <$cell_info_type>::is_arranged(new_root_index) {
                        new_roots_indexes.push(new_root_index as usize);
                    } else {
                        fail!("INTERNAL ERROR: root cell #{} is not arranged", root_index);
                    }
                }

                debug_assert!(new_cells_index == self.cells.len() as i32);

                self.roots_indexes_rev = new_roots_indexes;
                Ok(())
            }

            fn revisit(
                &mut self,
                cell_index: usize,
                mode: RevisitingMode,
                new_cells_index: &mut i32,
            ) -> Result<i32> {

                self.budget_step()?;
                debug_assert!(cell_index < self.cells.len());

                if cell_index & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }

                let rs = self.cells[cell_index].revisiting_status;

                if <$cell_info_type>::is_arranged(rs) {
                    return Ok(rs)
                }

                // 1) Previsit. Going down (from root to leaves)
                if mode == RevisitingMode::Previsit {
                    if rs != REVISITING_NEW {
                        return Ok(rs)
                    }

                    for i in (0..self.cells[cell_index].refs_count()).rev() {
                        self.budget_step()?;
                        let child_index = self.cells[cell_index].refs[i as usize] as usize;
                        let child_mode = if self.cells[child_index].weight == 0 {
                            // 2) Special processing for virtual trees leaves (cells with hashes)
                            RevisitingMode::Visit
                        } else {
                            RevisitingMode::Previsit
                        };
                        self.revisit(child_index, child_mode, new_cells_index)?;
                    }

                    self.cells[cell_index].revisiting_status = REVISITING_PREVISITED;
                    return Ok(REVISITING_PREVISITED);
                }

                // 7) Arrange
                if mode == RevisitingMode::Arrange {
                    self.cells[cell_index].revisiting_status = *new_cells_index;
                    self.cells[*new_cells_index as usize].new_cell_index = cell_index as i32;
                    *new_cells_index += 1;
                    return Ok(*new_cells_index - 1);
                }

                if self.cells[cell_index].revisiting_status == REVISITING_VISITED {
                    return Ok(REVISITING_VISITED);
                }

                // 3) Continue going down
                if self.cells[cell_index].weight == 0 {
                    self.revisit(cell_index, RevisitingMode::Previsit, new_cells_index)?;
                }

                // 4) Visit. Going down until
                //    - leaves
                //    - already visited cells
                //    - already arranged cells
                //    - cells with hashes
                for i in (0..self.cells[cell_index].refs_count()).rev() {
                    self.budget_step()?;
                    let child_index = self.cells[cell_index].refs[i as usize] as usize;
                    self.revisit(child_index, RevisitingMode::Visit, new_cells_index)?;
                }

                // 6) Arrange. From leaves to roots
                for i in (0..self.cells[cell_index].refs_count()).rev() {
                    self.budget_step()?;
                    let child_index = self.cells[cell_index].refs[i as usize] as usize;
                    let child_rs = self.revisit(child_index, RevisitingMode::Arrange, new_cells_index)?;

                    if <$cell_info_type>::is_arranged(child_rs) {
                        self.cells[cell_index].refs[i as usize] = child_rs as u32;
                    } else {
                        fail!("INTERNAL ERROR: child cell #{} is not arranged", i);
                    }
                }

                // 5) Leaf cell is achived
                self.cells[cell_index].revisiting_status = REVISITING_VISITED;

                Ok(REVISITING_VISITED)
            }

            #[inline(always)]
            fn update_counters(&mut self, cell: &Cell) -> Result<()> {
                // Do not count stored hashes here, it counted separately
                self.data_size += cell.data().len() + 2;
                self.references += cell.references_count();
                Ok(())
            }

            fn number_of_bytes_to_fit(l: usize) -> usize {
                let mut n = 0;
                let mut l1 = l;

                while l1 != 0 {
                    l1 >>= 8;
                    n += 1;
                }

                n
            }

            #[inline(always)]
            fn calc_cell_len(&self, cell: &$cell_info_type, ref_size: usize) -> usize {
                let mut len = 2 + cell.data_size as usize + ref_size * cell.refs_count() as usize;
                let needs_hashes =
                    self.flags.contains(BocFlags::IntHashes) && cell.weight == 0 ||
                    self.flags.contains(BocFlags::TopHash) && cell.flags.contains(CellInfoFlags::IS_ROOT);
                if needs_hashes {
                    len += (SHA256_SIZE + DEPTH_SIZE) * cell.hashes_count()
                }
                len
            }
        }
    }
}

macro_rules! define_BocWriter_cell_impl {
    ($writer:ident) => {
        impl $writer<'_> {
            pub fn with_root(root_cell: &Cell) -> Result<Self> {
                Self::with_roots([root_cell.clone()])
            }

            pub fn with_roots(root_cells: impl IntoIterator<Item = Cell>) -> Result<Self> {
                fn default_abort() -> bool {
                    false
                }
                Self::with_params(root_cells, MAX_SAFE_DEPTH, BocFlags::None, &default_abort)
            }

            pub fn with_flags(
                root_cells: impl IntoIterator<Item = Cell>,
                flags: BocFlags,
            ) -> Result<Self> {
                fn default_abort() -> bool {
                    false
                }
                Self::with_params(root_cells, MAX_SAFE_DEPTH, flags, &default_abort)
            }

            // Primary tree traversal where cells are arranged into a list (cells_list).
            // Duplicate cells are added to the list only once.
            // Child cells are always placed before their parents.
            // Cell weights are initialized by the total number of child cells (recursively) + 1,
            // but no more than 255.
            fn arrange_cells(&mut self, cell: Cell) -> Result<u32> {
                let repr_hash = cell.repr_hash().clone();

                if cell.virtualization() != 0 {
                    fail!("Virtual cells serialization is prohibited");
                }

                // TODO try to use cells_index.entry api
                if let Some(i) = self.cells_index.get(&repr_hash).cloned() {
                    self.cells[i as usize].flags |= CellInfoFlags::SHOULD_CACHE;
                    return Ok(i);
                }

                let mut weight = 1;
                let mut refs = [0; MAX_REFERENCES_COUNT];
                for (i, child_cell) in cell.clone_references()?.into_iter().enumerate() {
                    let child_rev_index = self.arrange_cells(child_cell)?;
                    refs[i] = child_rev_index;
                    weight += self.cells[child_rev_index as usize].weight as u32;
                }

                self.update_counters(&cell)?;

                let cell_info =
                    CellInfo::<Cell>::with_cell(cell, weight.min(MAX_CELL_WEIGHT) as u8, refs);

                let rev_index = self.cells.len();
                self.cells.push(cell_info);
                self.cells_index.insert(repr_hash, rev_index as u32);

                if rev_index & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }

                Ok(rev_index as u32)
            }

            fn write_cell_data<T: Write>(&self, cell: &CellInfo<Cell>, dest: &mut T) -> Result<()> {
                // Cell layout:
                // [D1] [D2] (hashes: 0..4 big endian u256) (depths: 0..4 big endian u16) [data: 0..128 bytes]

                let cell_raw_data = cell.cell.raw_data()?;
                let needs_hashes = self.flags.contains(BocFlags::IntHashes) && cell.weight == 0
                    || self.flags.contains(BocFlags::TopHash)
                        && cell.flags.contains(CellInfoFlags::IS_ROOT);
                let has_hashes = cell::store_hashes(cell_raw_data);
                match (needs_hashes, has_hashes) {
                    (true, true) | (false, false) => {
                        // write as is
                        dest.write_all(cell_raw_data)?;
                    }
                    (true, false) => {
                        // repack with hashes
                        let d1 = cell::calc_d1(
                            cell::level_mask(cell_raw_data),
                            true,
                            cell::cell_type(cell_raw_data),
                            cell::refs_count(cell_raw_data),
                        );
                        dest.write_all(&[d1])?;
                        dest.write_all(&cell_raw_data[1..2])?; // D2
                        for hash in cell.cell.hashes() {
                            dest.write_all(hash.as_slice())?;
                        }
                        for depth in cell.cell.depths() {
                            dest.write_all(&depth.to_be_bytes())?;
                        }
                        dest.write_all(&cell_raw_data[2..])?; // data
                    }
                    (false, true) => {
                        // repack without hashes
                        let d1 = cell::calc_d1(
                            cell::level_mask(cell_raw_data),
                            false,
                            cell::cell_type(cell_raw_data),
                            cell::refs_count(cell_raw_data),
                        );
                        dest.write_all(&[d1])?;
                        dest.write_all(&cell_raw_data[1..2])?; // D2
                        let hashes_len =
                            (SHA256_SIZE + DEPTH_SIZE) * cell::hashes_count(cell_raw_data);
                        dest.write_all(&cell_raw_data[2 + hashes_len..])?; // data
                    }
                }
                Ok(())
            }
        }
    };
}

define_BocWriter! {BocWriter, CellInfo<Cell>, Vec<CellInfo<Cell>>, }
define_BocWriter_cell_impl!(BocWriter);

// Adapter only forwards to the request budget; no independent allowance exists.
struct BocBudget<'a>(&'a dyn crate::config_read_budget::ConfigReadBudget);
impl crate::merkle_apply_budget::MerkleApplyBudget for BocBudget<'_> {
    fn step(&self) -> Result<()> {
        self.0.step()
    }
    fn workspace(&self, bytes: usize) -> Result<()> {
        self.0.workspace(bytes)
    }
    fn new_cell(&self, bytes: usize) -> Result<()> {
        self.0.workspace(bytes)
    }
    fn max_depth(&self) -> u16 {
        MAX_SAFE_DEPTH
    }
}

fn boc_reserve<T>(
    values: &mut Vec<T>,
    budget: &dyn crate::config_read_budget::ConfigReadBudget,
) -> Result<()> {
    if values.len() == values.capacity() {
        let capacity = values.capacity().checked_mul(2).unwrap_or(0).max(4);
        if capacity <= values.len() {
            fail!("BOC vector capacity overflow");
        }
        budget.workspace(
            capacity
                .checked_mul(std::mem::size_of::<T>())
                .ok_or_else(|| error!("BOC vector size overflow"))?,
        )?;
        values.try_reserve_exact(capacity - values.len())?;
    }
    Ok(())
}

impl<'a> BocWriter<'a> {
    pub fn with_root_bounded(
        root: &Cell,
        budget: &'a dyn crate::config_read_budget::ConfigReadBudget,
    ) -> Result<Self> {
        Self::with_flags_bounded([root.clone()], BocFlags::None, budget)
    }

    pub fn with_flags_bounded(
        roots: impl IntoIterator<Item = Cell>,
        mut flags: BocFlags,
        budget: &'a dyn crate::config_read_budget::ConfigReadBudget,
    ) -> Result<Self> {
        // Identical to with_params: TopHash is intentionally disabled.
        flags.remove(BocFlags::TopHash);
        let mut writer = Self {
            flags,
            roots_indexes_rev: Vec::new(),
            cells: Vec::new(),
            cells_index: ahash::AHashMap::new(),
            data_size: 0,
            references: 0,
            stored_hashes: 0,
            abort: &|| false,
            budget: Some(budget),
        };
        let mut index = crate::merkle_apply_budget::BudgetMap::new(i32::MAX as usize);
        for root in roots {
            budget.step()?;
            crate::merkle_apply_budget::require_materialized(&root)?;
            if root.repr_depth() > MAX_SAFE_DEPTH {
                fail!("BOC root depth exceeded");
            }
            let rev = writer.arrange_bounded(root, &mut index, budget)?;
            boc_reserve(&mut writer.roots_indexes_rev, budget)?;
            writer.roots_indexes_rev.push(rev as usize);
        }
        writer.distribute_weights()?;
        writer.rearrange_cells()?;
        Ok(writer)
    }

    fn arrange_bounded(
        &mut self,
        cell: Cell,
        index: &mut crate::merkle_apply_budget::BudgetMap<u32>,
        budget: &dyn crate::config_read_budget::ConfigReadBudget,
    ) -> Result<u32> {
        budget.step()?;
        crate::merkle_apply_budget::require_materialized(&cell)?;
        if cell.virtualization() != 0 {
            fail!("Virtual cells serialization is prohibited");
        }
        let hash = cell.repr_hash().clone();
        let adapter = BocBudget(budget);
        if let Some(i) = index.get(&hash, &adapter)?.copied() {
            self.cells[i as usize].flags |= CellInfoFlags::SHOULD_CACHE;
            return Ok(i);
        }
        let mut weight = 1;
        let mut refs = [0; MAX_REFERENCES_COUNT];
        for (i, slot) in refs.iter_mut().enumerate().take(cell.references_count()) {
            budget.step()?;
            let child = self.arrange_bounded(cell.reference(i)?, index, budget)?;
            *slot = child;
            weight += self.cells[child as usize].weight as u32;
        }
        self.update_counters(&cell)?;
        let rev = u32::try_from(self.cells.len())?;
        index.insert(hash, rev, &adapter)?;
        boc_reserve(&mut self.cells, budget)?;
        self.cells.push(CellInfo::<Cell>::with_cell(cell, weight.min(MAX_CELL_WEIGHT) as u8, refs));
        Ok(rev)
    }
}

// Chunk size for ChunkedBocWriter. CellInfo<Cell> is ~40 bytes, so one chunk is ~320 KB:
// large enough to keep per-chunk overhead and index arithmetic low, small enough to avoid
// the costly reallocations a single growing Vec would incur on the trees PSS produces.
const CHUNKED_BOC_WRITER_CHUNK_SIZE: usize = 8192;

// Chunk size for BigBocWriter, which streams trees from key-value storage and can hold
// millions of CellInfo<UInt256> (~64 bytes each). Smaller 1024-element chunks (~64 KB)
// trade a bit of indexing overhead for lower peak allocation pressure on huge trees.
const BIG_BOC_WRITER_CHUNK_SIZE: usize = 1024;

define_BocWriter! {ChunkedBocWriter, CellInfo<Cell>, ChunkedVec<CellInfo<Cell>, CHUNKED_BOC_WRITER_CHUNK_SIZE>, }
define_BocWriter_cell_impl!(ChunkedBocWriter);

// This implementation is optimised for working with big tree of cells stored in key-value.
define_BocWriter! {BigBocWriter, CellInfo<UInt256>, ChunkedVec<CellInfo<UInt256>, BIG_BOC_WRITER_CHUNK_SIZE>, cells_storage: Arc<dyn CellsStorage> }
impl BigBocWriter<'_> {
    // Primary tree traversal where cells are arranged into a list (cells_list).
    // Duplicate cells are added to the list only once.
    // Child cells are always placed before their parents.
    // Cell weights are initialized by the total number of child cells (recursively) + 1,
    // but no more than 255.
    fn arrange_cells(&mut self, cell: Cell) -> Result<u32> {
        let repr_hash = cell.repr_hash();
        let _ = cell;
        self.arrange_cells_(repr_hash)
    }

    fn arrange_cells_(&mut self, repr_hash: &UInt256) -> Result<u32> {
        //
        // TODO: use hash_raw_entry api.
        // It will be possible not to calculate the hash twice when hash_raw_entry becomes stable.
        //
        // let mut hasher = self.cells_index.hasher().build_hasher();
        // hasher.write(repr_hash.as_slice());
        // let short_hash = hasher.finish();

        // if let Some((_, i)) = self.cells_index.raw_entry().from_key_hashed_nocheck(short_hash, &repr_hash) {
        //     self.cells[i as usize].flags |= CellInfoFlags::SHOULD_CACHE;
        //     return Ok(i);
        // }

        check_abort(self.abort)?;

        if let Some(i) = self.cells_index.get(repr_hash).cloned() {
            self.cells[i as usize].flags |= CellInfoFlags::SHOULD_CACHE;
            return Ok(i);
        }

        let cell = self.cells_storage.load_cell(repr_hash)?;

        if cell.virtualization() != 0 {
            fail!("Virtual cells serialization is prohibited");
        }

        let mut cell_info = CellInfo::<UInt256>::with_hash(&cell);

        let mut refs = smallvec::SmallVec::<[UInt256; MAX_REFERENCES_COUNT]>::new();
        for i in 0..cell.references_count() {
            refs.push(cell.reference_repr_hash(i)?);
        }
        self.update_counters(&cell)?;

        let _ = cell;

        cell_info.weight = 1;
        for (i, child_hash) in refs.iter().enumerate() {
            let child_rev_index = self.arrange_cells_(child_hash)?;
            cell_info.refs[i] = child_rev_index;
            cell_info.weight =
                cell_info.weight.saturating_add(self.cells[child_rev_index as usize].weight);
        }

        let rev_index = self.cells.len() as u32;
        self.cells.push(cell_info);
        // self.cells_index.raw_entry_mut().from_key_hashed_nocheck(short_hash, &repr_hash) . . .
        //
        self.cells_index.insert(repr_hash.clone(), rev_index);

        Ok(rev_index)
    }

    fn write_cell_data<T: Write>(&self, cell: &CellInfo<UInt256>, dest: &mut T) -> Result<()> {
        let needs_hashes = self.flags.contains(BocFlags::IntHashes) && cell.weight == 0
            || self.flags.contains(BocFlags::TopHash)
                && cell.flags.contains(CellInfoFlags::IS_ROOT);
        self.cells_storage.load_cell_data(&cell.cell, needs_hashes, dest)
    }
}

#[inline(always)]
fn check_abort(abort: &dyn Fn() -> bool) -> Result<()> {
    if abort() {
        fail!("Operation was aborted");
    }
    Ok(())
}

/// Read a big-endian unsigned integer of `size` bytes from `data[offset..]`.
#[inline(always)]
fn read_be_uint_at(data: &[u8], offset: usize, size: usize) -> u64 {
    debug_assert!(size > 0 && size <= 8);
    debug_assert!(offset + size <= data.len());
    let slice = &data[offset..offset + size];
    let mut v = 0u64;
    for &b in slice {
        v = (v << 8) | b as u64;
    }
    v
}

#[derive(Clone)]
pub struct RawCell {
    pub data: Vec<u8>,
    pub refs: [u32; 4],
}

#[derive(Debug, Clone, Default)]
pub struct BocHeader {
    pub magic: u32,
    pub roots_count: usize,
    pub ref_size: usize,
    pub index_included: bool,
    pub cells_count: usize,
    pub offset_size: usize,
    pub has_crc: bool,
    pub has_cache_bits: bool,
    pub roots_indexes: Vec<u32>,
    pub tot_cells_size: usize,
}

pub struct BocReaderResult {
    pub roots: Vec<Cell>,
    pub header: BocHeader,
    pub flags: BocFlags,
    pub interrupted: bool,
}

impl BocReaderResult {
    pub fn withdraw_single_root(mut self) -> Result<Cell> {
        match self.roots.len() {
            0 => fail!("Error parsing cells tree: empty root"),
            1 => Ok(self.roots.remove(0)),
            r => fail!("Error parsing cells tree: too many roots {}", r),
        }
    }
}

pub trait CellsTempStorage {
    fn prepare_file_cells(&mut self, _count: usize) -> Result<()> {
        Ok(())
    }
    fn load_hash_and_depth(&self, index: u32) -> Result<(UInt256, u16)>;
    fn load_cell(&self, index: u32) -> Result<Cell>;
    fn store_cell(&mut self, index: u32, cell: &Cell) -> Result<()>;
    fn cleanup(&mut self) -> Result<()>;
    fn loader(&self) -> &CellLoader;
}

enum BocIndex<'a> {
    Own(Vec<u64>),
    Ref(&'a [u8], u64),
}

impl BocIndex<'_> {
    fn offset(&self, index: usize, header: &BocHeader) -> Result<usize> {
        match self {
            BocIndex::Ref(data, start) => {
                let mut offset = *start;
                if index != 0 {
                    let o = (index - 1) * header.offset_size;
                    let mut o2 = Cursor::new(&data[o..o + header.offset_size])
                        .read_be_uint(header.offset_size)?;
                    if header.has_cache_bits {
                        o2 >>= 1;
                    }
                    offset =
                        offset.checked_add(o2).ok_or_else(|| error!("cell offset overflow"))?;
                }
                Ok(offset as usize)
            }
            BocIndex::Own(i) => Ok(i[index] as usize),
        }
    }
}

/// How often the roots and the references of a bag name each cell, up to two.
/// The low bit of an index entry with cache bits must say whether a cell is
/// named more than once.
struct CellUses(Vec<u8>);

impl CellUses {
    fn new(header: &BocHeader) -> Result<Self> {
        let mut uses = Self(vec![0; header.cells_count]);
        for root in &header.roots_indexes {
            uses.add(*root as usize)?;
        }
        Ok(uses)
    }

    fn add(&mut self, index: usize) -> Result<()> {
        let count =
            self.0.get_mut(index).ok_or_else(|| error!("BOC cell {} is out of range", index))?;
        *count = count.saturating_add(1).min(2);
        Ok(())
    }

    fn check(&self, index: usize, entry: u64) -> Result<()> {
        if (entry & 1 == 1) != self.0.get(index).is_some_and(|count| *count > 1) {
            fail!("BOC cell {} has the wrong cache flag", index)
        }
        Ok(())
    }
}

/// Bag indexes of the cells a storage read has built with a nonzero level
/// mask. Such cells are rare, so the set stays empty for most bags and the
/// level-zero path pays one emptiness test per cell.
#[derive(Default)]
struct LeveledCells(HashSet<u32>);

impl LeveledCells {
    fn record(&mut self, index: u32, cell: &Cell) {
        if cell.level_mask().mask() != 0 {
            self.0.insert(index);
        }
    }

    fn any(&self, children: &[u32]) -> bool {
        !self.0.is_empty() && children.iter().any(|child| self.0.contains(child))
    }
}

pub struct BocReader<'a> {
    abort: &'a dyn Fn() -> bool,
    load_cell_callback: &'a dyn Fn(&Cell) -> bool,
    max_depth: u16,
    max_roots: usize,
    arena: Option<Arc<CellsArena>>,
}

impl Default for BocReader<'_> {
    fn default() -> Self {
        Self {
            abort: &|| false,
            load_cell_callback: &|_| true,
            max_depth: MAX_SAFE_DEPTH,
            max_roots: MAX_ROOTS_COUNT,
            arena: None,
        }
    }
}

pub fn read_boc(data: impl AsRef<[u8]>) -> Result<BocReaderResult> {
    BocReader::new().read(data.as_ref())
}

pub fn read_boc_file(path: &str) -> Result<BocReaderResult> {
    let mut file = File::open(path)?;
    BocReader::new().stream_read(&mut file)
}

pub fn read_single_root_boc(data: impl AsRef<[u8]>) -> Result<Cell> {
    read_boc(data)?.withdraw_single_root()
}

pub fn read_single_root_boc_file(path: &str) -> Result<Cell> {
    let mut file = File::open(path)?;
    BocReader::new().stream_read(&mut file)?.withdraw_single_root()
}

/// reads only single root cell from boc
pub fn read_boc_root(data: impl AsRef<[u8]>) -> Result<SliceData> {
    let (_header, slice) = BocReader::new().read_root(data.as_ref())?;
    if slice.remaining_references() != 0 {
        fail!("Boc root cell got references");
    }
    Ok(slice)
}

impl<'a> BocReader<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_abort(mut self, abort: &'a dyn Fn() -> bool) -> Self {
        self.abort = abort;
        self
    }

    pub fn set_load_cell_callback(mut self, load_cell_callback: &'a dyn Fn(&Cell) -> bool) -> Self {
        self.load_cell_callback = load_cell_callback;
        self
    }

    pub fn set_arena(mut self, arena: Arc<CellsArena>) -> Self {
        self.arena = Some(arena);
        self
    }

    pub fn set_max_cell_depth(mut self, max_depth: u16) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Refuse a BOC that declares more than `max_roots` roots while its
    /// header is read, before the root list or any cell is decoded. Values
    /// above the reader's global root limit leave that limit in force.
    pub fn set_max_roots(mut self, max_roots: usize) -> Self {
        self.max_roots = max_roots.min(MAX_ROOTS_COUNT);
        self
    }

    pub fn stream_read<T: Read + Seek>(&mut self, src: &mut T) -> Result<BocReaderResult> {
        let position = src.stream_position()?;
        let src_full_len = src.seek(SeekFrom::End(0))? - position;
        src.seek(SeekFrom::Start(position))?;

        let (header, flags) = self.read_header(src)?;
        let header_len = src.stream_position()? - position;

        check_abort(self.abort)?;

        Self::precheck_cells_tree_len(&header, header_len, src_full_len, true)?;

        let result = if header.has_crc {
            // Seek back and re-read header through CRC filter
            // so the header bytes are included in the hash
            src.seek(SeekFrom::Start(position))?;
            let mut crc_reader = IoCrcFilter::new_reader(src);
            const SKIP_BUF_LEN: usize = 256;
            let mut skip_buf = [0u8; SKIP_BUF_LEN];
            let mut remaining = header_len as usize;
            while remaining > 0 {
                let n = remaining.min(SKIP_BUF_LEN);
                crc_reader.read_exact(&mut skip_buf[..n])?;
                remaining -= n;
            }
            let result = self.stream_read_impl(&mut crc_reader, header, flags)?;
            if !result.interrupted {
                crc_reader.check_crc()?;
            }
            result
        } else {
            self.stream_read_impl(src, header, flags)?
        };

        // Reposition the underlying stream to the exact end of this BOC,
        // so the caller can read the next BOC from the same stream.
        let header = &result.header;
        let index_size =
            header.index_included as u64 * (header.cells_count as u64 * header.offset_size as u64);
        let boc_len =
            header_len + index_size + header.tot_cells_size as u64 + header.has_crc as u64 * 4;
        src.seek(SeekFrom::Start(position + boc_len))?;

        Ok(result)
    }

    fn stream_read_impl<T: Read + Seek>(
        &mut self,
        src: &mut T,
        header: BocHeader,
        mut flags: BocFlags,
    ) -> Result<BocReaderResult> {
        // Read the index: the native reader takes each cell from the span
        // between consecutive entries, so every entry must be the end offset
        // of its cell, and with cache bits the low bit of each entry must say
        // whether the cell is referenced more than once (roots included).
        let mut index = Vec::new();
        if header.index_included {
            index.try_reserve_exact(header.cells_count)?;
            for cell_index in 0..header.cells_count {
                if cell_index & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }
                index.push(src.read_be_uint(header.offset_size)?);
            }
        }

        let mut draft_cells: Vec<BocCellDraft> = Vec::with_capacity(header.cells_count);
        let mut done_cells: Vec<Cell> = Vec::with_capacity(header.cells_count);

        let read_ref: fn(&mut T, &mut [u8; 4]) -> std::io::Result<u32> = match header.ref_size {
            1 => |src, buf| {
                src.read_exact(&mut buf[..1])?;
                Ok(buf[0] as u32)
            },
            2 => |src, buf| {
                src.read_exact(&mut buf[..2])?;
                Ok(u16::from_be_bytes([buf[0], buf[1]]) as u32)
            },
            3 => |src, buf| {
                src.read_exact(&mut buf[..3])?;
                Ok(u32::from_be_bytes([0, buf[0], buf[1], buf[2]]))
            },
            4 => |src, buf| {
                src.read_exact(buf)?;
                Ok(u32::from_be_bytes(*buf))
            },
            _ => fail!("invalid ref_size {}", header.ref_size),
        };

        // Read cells into drafts
        let data_start = src.stream_position()?;
        for cell_index in 0..header.cells_count {
            if cell_index & CHECK_ABORT_EACH == 0 {
                check_abort(self.abort)?;
            }
            let draft_cell =
                Cell::read_boc_draft(src, cell_index, header.cells_count, &self.arena, &read_ref)?;
            draft_cells.push(draft_cell);
            if let Some(entry) = index.get(cell_index) {
                let end = src
                    .stream_position()?
                    .checked_sub(data_start)
                    .ok_or_else(|| error!("BOC cell {} ends before the cell data", cell_index))?;
                let stored = if header.has_cache_bits { entry >> 1 } else { *entry };
                if stored != end {
                    fail!(
                        "BOC index entry {} of cell {} is not its end offset {}",
                        stored,
                        cell_index,
                        end
                    )
                }
            }
        }
        let actual_data_size = src.stream_position()? - data_start;
        if actual_data_size as usize != header.tot_cells_size {
            fail!("actual data size disagrees with the size from header")
        }
        if header.has_cache_bits {
            let mut uses = CellUses::new(&header)?;
            for draft in &draft_cells {
                for i in 0..draft.refs_count() {
                    uses.add(draft.ref_index(i) as usize)?;
                }
            }
            for (cell_index, entry) in index.iter().enumerate() {
                uses.check(cell_index, *entry)?;
            }
        }
        let mut interrupted = false;
        for cell_index in (0..header.cells_count).rev() {
            if cell_index & CHECK_ABORT_EACH == 0 {
                check_abort(self.abort)?;
            }
            let draft =
                draft_cells.pop().ok_or_else(|| error!("Cell #{} was not found", cell_index))?;

            let rc = draft.refs_count();
            if draft.has_stored_hashes() && !header.roots_indexes.contains(&(cell_index as u32)) {
                flags |= BocFlags::IntHashes;
            }

            let mut refs = smallvec::SmallVec::<[Cell; 4]>::new();
            for i in 0..rc {
                let ref_idx = header.cells_count - 1 - draft.ref_index(i) as usize;
                refs.push(
                    done_cells
                        .get(ref_idx)
                        .ok_or_else(|| error!("Can't get ref {ref_idx}"))?
                        .clone(),
                );
            }

            let cell =
                Cell::from_boc_draft(draft, refs, Some(self.max_depth), self.arena.as_ref())?;
            Self::check_merkle_children(&cell, None)?;
            if !self.push_cell(cell, &mut done_cells) {
                interrupted = true;
                break;
            }
        }

        let roots = Self::collect_roots(&header, &done_cells, &mut flags, interrupted)?;

        Ok(BocReaderResult { roots, header, flags, interrupted })
    }

    /// Optimized in-memory BOC deserialization.
    pub fn read(&mut self, data: &[u8]) -> Result<BocReaderResult> {
        self.read_budgeted(data, None)
    }

    pub fn read_bounded(
        &mut self,
        data: &[u8],
        budget: &dyn crate::config_read_budget::ConfigReadBudget,
    ) -> Result<BocReaderResult> {
        if self.arena.is_some() {
            fail!("Bounded BOC reader requires direct cell allocations");
        }
        self.read_budgeted(data, Some(budget))
    }

    fn read_budgeted(
        &mut self,
        data: &[u8],
        budget: Option<&dyn crate::config_read_budget::ConfigReadBudget>,
    ) -> Result<BocReaderResult> {
        // Header
        let mut cursor = Cursor::new(data);
        let (header, mut flags) = self.read_header_budgeted(&mut cursor, budget)?;
        let header_len = cursor.position() as usize;

        check_abort(self.abort)?;

        Self::precheck_cells_tree_len(&header, header_len as u64, data.len() as u64, false)?;

        // CRC32-C: single call on the whole buffer
        if header.has_crc {
            if let Some(b) = budget {
                crate::config_read_budget::steps(b, data.len().div_ceil(64))?;
            }
            let crc = crc32_digest(&data[..data.len() - 4]);
            let stored = u32::from_le_bytes(
                data[data.len() - 4..].try_into().map_err(|_| error!("data too short for CRC"))?,
            );
            if crc != stored {
                fail!("crc not the same, values: {}, {}", stored, crc);
            }
        }

        // Build cell offsets
        let cells_data_start = if header.index_included {
            header_len
                .checked_add(
                    header
                        .cells_count
                        .checked_mul(header.offset_size)
                        .ok_or_else(|| error!("index size overflow"))?,
                )
                .ok_or_else(|| error!("cells_data_start overflow"))?
        } else {
            header_len
        };

        if let Some(b) = budget {
            b.workspace(
                header
                    .cells_count
                    .checked_mul(std::mem::size_of::<usize>())
                    .ok_or_else(|| error!("BOC offsets allocation overflow"))?,
            )?;
        }
        let offsets = if header.index_included {
            let mut v = Vec::with_capacity(header.cells_count);
            let idx_base = header_len;
            let mut prev: usize = 0;
            for i in 0..header.cells_count {
                if let Some(b) = budget {
                    b.step()?;
                }
                if i & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }

                let off = cells_data_start
                    .checked_add(prev)
                    .ok_or_else(|| error!("cell offset overflow at cell {}", i))?;
                if off > data.len() {
                    fail!("cell offset out of bounds at cell {}", i);
                }
                v.push(off);

                let mut entry =
                    read_be_uint_at(data, idx_base + i * header.offset_size, header.offset_size);
                if header.has_cache_bits {
                    entry >>= 1;
                }
                let entry = entry as usize;
                if entry > header.tot_cells_size {
                    fail!("cell index entry out of bounds at cell {}", i);
                }
                if entry < prev {
                    fail!("cell index entries are not monotonic at cell {}", i);
                }
                if entry - prev < 2 {
                    fail!("cell too small in index at cell {}", i);
                }
                prev = entry;
            }
            if prev != header.tot_cells_size {
                fail!("actual data size disagrees with the size from header");
            }
            v
        } else {
            let mut v = Vec::with_capacity(header.cells_count);
            let mut pos = cells_data_start;
            for i in 0..header.cells_count {
                if let Some(b) = budget {
                    b.step()?;
                }
                if i & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }
                if pos + 2 > data.len() {
                    fail!("data truncated at cell {}", i);
                }
                v.push(pos);
                let d = &data[pos..];
                pos += cell::wire_len(d) + cell::refs_count(d) * header.ref_size;
            }
            if pos - cells_data_start != header.tot_cells_size {
                fail!("actual data size disagrees with the size from header");
            }
            v
        };

        // Single-pass cell construction (reverse: leaves → roots)
        let cells_data_end = cells_data_start + header.tot_cells_size;
        if let Some(b) = budget {
            b.workspace(
                header
                    .cells_count
                    .checked_mul(std::mem::size_of::<Cell>())
                    .ok_or_else(|| error!("BOC cells allocation overflow"))?,
            )?;
        }
        let mut cells: Vec<Cell> = Vec::with_capacity(header.cells_count);
        let mut uses = if header.has_cache_bits {
            if let Some(b) = budget {
                b.workspace(header.cells_count)?;
                crate::config_read_budget::steps(b, header.cells_count)?;
            }
            Some(CellUses::new(&header)?)
        } else {
            None
        };
        let mut interrupted = false;

        for i in (0..header.cells_count).rev() {
            if let Some(b) = budget {
                b.step()?;
            }
            if i & CHECK_ABORT_EACH == 0 {
                check_abort(self.abort)?;
            }

            let off = offsets[i];
            let raw = &data[off..];

            let wire_len = cell::wire_len(raw);
            let rc = cell::refs_count(raw);
            if rc > MAX_REFERENCES_COUNT {
                fail!("cell reference count exceeds format limit");
            }
            let end = offsets.get(i + 1).copied().unwrap_or(cells_data_end);
            if off + wire_len + rc * header.ref_size != end {
                fail!("cell {} does not end where the next one starts", i);
            }

            // BOC-specific stricter tag-completion check
            if raw[1] & 1 != 0 && wire_len > 2 && raw[wire_len - 1] & 0x7f == 0 {
                fail!("overly long tag-completed encoding at cell {}", i);
            }

            // Track IntHashes flag
            if cell::store_hashes(raw)
                && !boc_root_contains(&header.roots_indexes, i as u32, budget)?
            {
                flags |= BocFlags::IntHashes;
            }

            // Resolve child references directly from already-built cells
            let refs_off = off + wire_len;
            let mut refs = smallvec::SmallVec::<[Cell; MAX_REFERENCES_COUNT]>::new();
            for k in 0..rc {
                if let Some(b) = budget {
                    b.step()?;
                }
                let ref_idx =
                    read_be_uint_at(data, refs_off + k * header.ref_size, header.ref_size) as usize;
                if ref_idx >= header.cells_count || ref_idx <= i {
                    fail!(
                        "reference out of range: cell {}, ref {}, cells_count {}",
                        i,
                        ref_idx,
                        header.cells_count
                    );
                }
                if let Some(uses) = &mut uses {
                    uses.add(ref_idx)?;
                }
                let rev = header.cells_count - 1 - ref_idx;
                refs.push(cells[rev].clone());
            }

            // Build cell (validates data, allocates, computes hashes, writes refs)
            if let Some(b) = budget {
                // Charge actual SHA256 compression blocks, including padding
                // and the 64-bit length suffix separately for each hash round.
                // Later level hashes consume the previous 32-byte digest.
                let rounds = cell::hashes_count(raw);
                let first = 2 + cell::cell_data_len(raw) + rc * (SHA256_SIZE + DEPTH_SIZE);
                let later = 2 + SHA256_SIZE + rc * (SHA256_SIZE + DEPTH_SIZE);
                let blocks = (first + 9).div_ceil(64) + (rounds - 1) * (later + 9).div_ceil(64);
                crate::config_read_budget::steps(b, blocks)?;
                // Copy and validation scans include any supplied stored hashes.
                crate::config_read_budget::steps(b, wire_len.div_ceil(64))?;
                b.workspace(crate::merkle_apply_budget::NEW_CELL_ALLOCATION)?;
            }
            let mut copy = [0; cell::MAX_WIRE_CELL_BYTES];
            let raw = cell::from_wire(&raw[..wire_len], &mut copy)?;
            Cell::check_wire_level_mask(raw, &refs)?;
            let cell = Cell::with_data_and_refs(
                raw,
                true,
                &refs,
                Some(self.max_depth),
                self.arena.clone(),
            )?;
            Self::check_merkle_children(&cell, None)?;
            if !self.push_cell(cell, &mut cells) {
                interrupted = true;
                break;
            }
        }

        if let (Some(uses), false) = (&uses, interrupted) {
            for i in 0..header.cells_count {
                let entry =
                    read_be_uint_at(data, header_len + i * header.offset_size, header.offset_size);
                uses.check(i, entry)?;
            }
        }

        // Collect roots
        if let Some(b) = budget {
            if !interrupted {
                b.workspace(
                    header
                        .roots_indexes
                        .len()
                        .checked_mul(std::mem::size_of::<Cell>())
                        .ok_or_else(|| error!("BOC roots allocation overflow"))?,
                )?;
                crate::config_read_budget::steps(b, header.roots_indexes.len())?;
            }
        }
        let roots = Self::collect_roots(&header, &cells, &mut flags, interrupted)?;

        Ok(BocReaderResult { roots, header, flags, interrupted })
    }

    pub fn read_to_storage(
        &mut self,
        data: &[u8],
        cells_storage: &mut dyn CellsTempStorage,
    ) -> Result<BocReaderResult> {
        #[cfg(not(target_family = "wasm"))]
        let now = std::time::Instant::now();
        let mut src = Cursor::new(data);

        let (header, mut flags) = self.read_header(&mut src)?;

        Self::precheck_cells_tree_len(&header, src.position(), data.len() as u64, false)?;

        // Index processing - read existing index or traverse all vector to create own index2
        #[cfg(not(target_family = "wasm"))]
        let now1 = std::time::Instant::now();
        let index_start = src.position() as usize;
        let index = self.read_index(data, &mut src, &header)?;
        let cells_end = data.len() - 4 * usize::from(header.has_crc);
        if index.offset(header.cells_count, &header)? != cells_end {
            fail!("BOC cells do not consume the declared data size");
        }
        let mut uses =
            if header.has_cache_bits { Some(CellUses::new(&header)?) } else { None };
        #[cfg(not(target_family = "wasm"))]
        let index_time = now1.elapsed().as_millis();

        // Resolving references & constructing cells from leaves to roots
        #[cfg(not(target_family = "wasm"))]
        let now1 = std::time::Instant::now();
        let mut interrupted = false;
        let mut leveled = LeveledCells::default();
        for cell_index in (0..header.cells_count).rev() {
            check_abort(self.abort)?;

            let offset = index.offset(cell_index, &header)?;
            let end = index.offset(cell_index + 1, &header)?;
            let span = data
                .get(offset..end)
                .ok_or_else(|| error!("BOC index entry of cell {} is invalid", cell_index))?;
            let (raw, refs_indexes) = Self::validate_file_cell(span, &header, cell_index)?;
            if let Some(uses) = &mut uses {
                for child in &refs_indexes {
                    uses.add(*child as usize)?;
                }
            }

            if !header.roots_indexes.contains(&(cell_index as u32)) && cell::store_hashes(raw) {
                flags |= BocFlags::IntHashes;
            }

            let cell = self.build_storage_cell(
                raw,
                cell_index as u32,
                &refs_indexes,
                cells_storage,
                &mut leveled,
                false,
            )?;
            cells_storage.store_cell(cell_index as u32, &cell)?;
            if !(self.load_cell_callback)(&cell) {
                interrupted = true;
                break;
            }
        }
        #[cfg(not(target_family = "wasm"))]
        let constructing_time = now1.elapsed().as_millis();

        if let (Some(uses), false) = (&uses, interrupted) {
            for i in 0..header.cells_count {
                let at = index_start + i * header.offset_size;
                uses.check(i, read_be_uint_at(data, at, header.offset_size))?;
            }
        }

        let roots = self.collect_storage_roots(&header, cells_storage, &mut flags, interrupted)?;

        #[cfg(not(target_family = "wasm"))]
        let now1 = std::time::Instant::now();
        if !interrupted && header.has_crc {
            let crc = crc32_digest(&data[..data.len() - 4]);
            src.set_position(data.len() as u64 - 4);
            let read_crc = src.read_le_u32()?;
            if read_crc != crc {
                fail!("crc not the same, values: {}, {}", read_crc, crc)
            }
        }
        #[cfg(not(target_family = "wasm"))]
        let crc_time = now1.elapsed().as_millis();

        #[cfg(not(target_family = "wasm"))]
        let now1 = std::time::Instant::now();
        cells_storage.cleanup()?;
        #[cfg(not(target_family = "wasm"))]
        let cleanup_time = now1.elapsed().as_millis();
        #[cfg(not(target_family = "wasm"))]
        {
            let total_time = now.elapsed().as_millis();
            log::trace!(
                "TIME read_inmem: {}ms (index: {}, creating cells: {}, crc: {}, cleanup: {})",
                total_time,
                index_time,
                constructing_time,
                crc_time,
                cleanup_time
            );
        }

        Ok(BocReaderResult { roots, header, flags, interrupted })
    }

    /// Read exactly one BOC from the current position through the end of an
    /// immutable seekable stream. Validate its wire structure and CRC before
    /// storing any cells, then reconstruct them in reverse with a fixed-size
    /// read window. The offset table uses eight bytes per cell, with at
    /// most 50 million cells and 16 GiB of serialized cell data. The caller
    /// owns its storage backend and any rollback.
    pub fn read_to_storage_from_reader<T: Read + Seek>(
        &mut self,
        src: &mut T,
        cells_storage: &mut dyn CellsTempStorage,
    ) -> Result<BocReaderResult> {
        check_abort(self.abort)?;
        let start = src.stream_position()?;
        let end = src.seek(SeekFrom::End(0))?;
        let len = end.checked_sub(start).ok_or_else(|| error!("BOC starts beyond end of input"))?;
        src.seek(SeekFrom::Start(start))?;
        let (header, mut flags, header_len) = {
            let mut buffered = BufReader::with_capacity(FILE_BOC_READ_WINDOW, &mut *src);
            let (header, flags) = self.read_header(&mut buffered)?;
            (header, flags, buffered.stream_position()? - start)
        };
        Self::precheck_cells_tree_len(&header, header_len, len, false)?;
        if header.cells_count > FILE_BOC_MAX_CELLS
            || header.tot_cells_size as u64 > FILE_BOC_MAX_CELL_BYTES
        {
            fail!("BOC file exceeds the cell count or serialized cell byte limit");
        }
        let index_size = if header.index_included {
            header.cells_count as u64 * header.offset_size as u64
        } else {
            0
        };
        let cells_start = start + header_len + index_size;

        // Read cells sequentially before opening the reverse window. For a
        // BOC with a CRC, the same pass covers the header and the index as well.
        let offsets = if header.has_crc {
            src.seek(SeekFrom::Start(start))?;
            let mut reader = IoCrcFilter::new_reader(&mut *src);
            let mut left = header_len;
            let mut skip = [0; 256];
            while left != 0 {
                check_abort(self.abort)?;
                let bytes = left.min(skip.len() as u64) as usize;
                reader.read_exact(&mut skip[..bytes])?;
                left -= bytes as u64;
            }
            let offsets = self.preflight_file_cells(&mut reader, &header)?;
            reader.check_crc()?;
            offsets
        } else {
            src.seek(SeekFrom::Start(start + header_len))?;
            let mut buffered = BufReader::with_capacity(FILE_BOC_READ_WINDOW, &mut *src);
            self.preflight_file_cells(&mut buffered, &header)?
        };

        cells_storage.prepare_file_cells(header.cells_count)?;
        let root_indices: HashSet<_> = header.roots_indexes.iter().copied().collect();
        let mut window = vec![0; FILE_BOC_READ_WINDOW];
        let mut window_start = 0;
        let mut window_end = 0;
        let mut interrupted = false;
        let mut leveled = LeveledCells::default();

        for index in (0..header.cells_count).rev() {
            check_abort(self.abort)?;
            let cell_start = cells_start + if index == 0 { 0 } else { offsets[index - 1] };
            let cell_end = cells_start + offsets[index];
            if cell_start < window_start || cell_end > window_end {
                window_start = cell_end.saturating_sub(window.len() as u64).max(cells_start);
                window_end = cell_end;
                src.seek(SeekFrom::Start(window_start))?;
                src.read_exact(&mut window[..(window_end - window_start) as usize])?;
            }
            let span =
                &window[(cell_start - window_start) as usize..(cell_end - window_start) as usize];
            let (raw, refs) = Self::validate_file_cell(span, &header, index)?;
            if !root_indices.contains(&(index as u32)) && cell::store_hashes(raw) {
                flags |= BocFlags::IntHashes;
            }
            let cell = self.build_storage_cell(
                raw,
                index as u32,
                &refs,
                cells_storage,
                &mut leveled,
                true,
            )?;
            cells_storage.store_cell(index as u32, &cell)?;
            if !(self.load_cell_callback)(&cell) {
                interrupted = true;
                break;
            }
        }
        let roots = self.collect_storage_roots(&header, cells_storage, &mut flags, interrupted)?;
        cells_storage.cleanup()?;
        src.seek(SeekFrom::Start(end))?;

        Ok(BocReaderResult { roots, header, flags, interrupted })
    }

    fn preflight_file_cells(&self, src: &mut impl Read, header: &BocHeader) -> Result<Vec<u64>> {
        let mut ends = Vec::new();
        ends.try_reserve_exact(header.cells_count)?;
        let data_len = header.tot_cells_size as u64;
        if header.index_included {
            let mut previous = 0;
            for index in 0..header.cells_count {
                if index & CHECK_ABORT_EACH == 0 {
                    check_abort(self.abort)?;
                }
                let mut offset = src.read_be_uint(header.offset_size)?;
                if header.has_cache_bits {
                    offset >>= 1;
                }
                if offset <= previous || offset > data_len {
                    fail!("Invalid indexed BOC cell end {offset} at cell {index}");
                }
                ends.push(offset);
                previous = offset;
            }
            if previous != data_len {
                fail!("Indexed BOC last cell does not end at the declared data size");
            }
        }

        // References only point to higher indices, so a single forward pass
        // finds every cell that no root reaches. Such a cell is outside the
        // authenticated tree and must never reach the storage.
        let mut reached = Vec::new();
        reached.try_reserve_exact(header.cells_count.div_ceil(64))?;
        reached.resize(header.cells_count.div_ceil(64), 0u64);
        fn mark(reached: &mut [u64], index: usize) -> Result<()> {
            let word = reached
                .get_mut(index / 64)
                .ok_or_else(|| error!("BOC cell {index} is out of range"))?;
            *word |= 1 << (index % 64);
            Ok(())
        }
        for &root in &header.roots_indexes {
            mark(&mut reached, root as usize)?;
        }

        let mut offset = 0;
        let mut wire = [0; cell::MAX_WIRE_CELL_BYTES + MAX_REFERENCES_COUNT * 4];
        for index in 0..header.cells_count {
            if index & CHECK_ABORT_EACH == 0 {
                check_abort(self.abort)?;
            }
            let limit = if header.index_included { ends[index] } else { data_len };
            if limit - offset < 2 {
                fail!("BOC cell {index} descriptor exceeds its span");
            }
            src.read_exact(&mut wire[..2])?;
            let size = Self::file_cell_span(&wire[..2], header, index)?;
            let next = offset + size as u64;
            if next > limit || (header.index_included && next != limit) {
                fail!("BOC cell {index} length does not match its span");
            }
            src.read_exact(&mut wire[2..size])?;
            let (_, children) = Self::validate_file_cell(&wire[..size], header, index)?;
            if reached.get(index / 64).is_none_or(|word| word & (1 << (index % 64)) == 0) {
                fail!("BOC cell {index} is not reachable from a root");
            }
            for child in children {
                mark(&mut reached, child as usize)?;
            }
            if !header.index_included {
                ends.push(next);
            }
            offset = next;
        }
        if offset != data_len {
            fail!("BOC cells do not consume the declared data size");
        }
        Ok(ends)
    }

    fn file_cell_span(raw: &[u8], header: &BocHeader, index: usize) -> Result<usize> {
        if raw.len() < 2 {
            fail!("Missing descriptor for BOC cell {index}");
        }
        let refs = cell::refs_count(raw);
        if refs > MAX_REFERENCES_COUNT {
            fail!("BOC cell {index} has too many references");
        }
        let len = cell::wire_len(raw);
        if len > cell::MAX_WIRE_CELL_BYTES {
            fail!("BOC cell {index} is too large");
        }
        Ok(len + refs * header.ref_size)
    }

    fn validate_file_cell<'b>(
        span: &'b [u8],
        header: &BocHeader,
        index: usize,
    ) -> Result<(&'b [u8], smallvec::SmallVec<[u32; MAX_REFERENCES_COUNT]>)> {
        if Self::file_cell_span(span, header, index)? != span.len() {
            fail!("BOC cell {index} length does not match its span");
        }
        let (raw, refs) = span.split_at(cell::wire_len(span));
        if raw[1] & 1 != 0 && raw.len() > 2 && raw[raw.len() - 1] & 0x7f == 0 {
            fail!("Overly long tag-completed encoding at BOC cell {index}");
        }
        let mut copy = [0; cell::MAX_WIRE_CELL_BYTES];
        Cell::check_data(cell::from_wire(raw, &mut copy)?, false)?;
        let mut children = smallvec::SmallVec::new();
        for bytes in refs.chunks_exact(header.ref_size) {
            let child = read_be_uint_at(bytes, 0, header.ref_size) as usize;
            if child <= index || child >= header.cells_count {
                fail!("Reference {child} out of range at BOC cell {index}");
            }
            children.push(child as u32);
        }
        Ok((raw, children))
    }

    // Merkle payloads bind each child's level-zero hash and depth. These
    // differ from representation values for a leveled child. Only the
    // all-level-zero storage path can use its already fetched observations.
    fn check_merkle_children(
        cell: &Cell,
        observations: Option<(&[UInt256], &[u16])>,
    ) -> Result<()> {
        let count = match cell.cell_type() {
            cell::CellType::MerkleProof => 1,
            cell::CellType::MerkleUpdate => 2,
            _ => return Ok(()),
        };
        // Cell construction checked the exact payload size and arity.
        let data = cell.data();
        for i in 0..count {
            let child;
            let (hash, depth) = if let Some((hashes, depths)) = observations {
                (&hashes[i], depths[i])
            } else {
                child = cell.reference(i)?;
                child.hash_depth(0)
            };
            let h = 1 + i * SHA256_SIZE;
            let d = 1 + count * SHA256_SIZE + i * DEPTH_SIZE;
            if &data[h..h + SHA256_SIZE] != hash.as_slice() {
                fail!("Merkle child {} hash mismatch", i);
            }
            if data[d..d + DEPTH_SIZE] != depth.to_be_bytes() {
                fail!("Merkle child {} depth mismatch", i);
            }
        }
        Ok(())
    }

    fn build_storage_cell(
        &self,
        raw: &[u8],
        index: u32,
        children: &[u32],
        cells_storage: &dyn CellsTempStorage,
        leveled: &mut LeveledCells,
        validate_wire_hashes: bool,
    ) -> Result<Cell> {
        let mut copy = [0; cell::MAX_WIRE_CELL_BYTES];
        let raw = cell::from_wire(raw, &mut copy)?;
        // A cell is built from its loaded children when its serialized mask
        // is nonzero, or when a child has a level: the serialized mask must
        // then be checked against the children's masks, as the other readers
        // do. Level-zero trees, the common case, keep the lazy path.
        if level_mask(raw).mask() != 0 || leveled.any(children) {
            let mut refs = smallvec::SmallVec::<[Cell; MAX_REFERENCES_COUNT]>::new();
            for &child in children {
                refs.push(cells_storage.load_cell(child)?);
            }
            Cell::check_wire_level_mask(raw, &refs)?;
            let cell = Cell::with_data_and_refs(raw, true, &refs, Some(self.max_depth), None)?;
            Self::check_merkle_children(&cell, None)?;
            leveled.record(index, &cell);
            return Ok(cell);
        }

        // At level zero, only the representation hash and depth of each
        // child are needed; the backend may load the children lazily.
        let mut hashes = smallvec::SmallVec::<[UInt256; MAX_REFERENCES_COUNT]>::new();
        let mut depths = smallvec::SmallVec::<[u16; MAX_REFERENCES_COUNT]>::new();
        for &index in children {
            let (hash, depth) = cells_storage.load_hash_and_depth(index)?;
            hashes.push(hash);
            depths.push(depth);
        }
        let mut unhashed = [0; 2 + MAX_DATA_BYTES];
        let data = if validate_wire_hashes && cell::store_hashes(raw) {
            let data = cell::cell_data(raw);
            unhashed[0] =
                cell::calc_d1(level_mask(raw), false, cell::cell_type(raw), children.len());
            unhashed[1] = raw[1];
            unhashed[2..2 + data.len()].copy_from_slice(data);
            &unhashed[..2 + data.len()]
        } else {
            raw
        };
        let cell =
            Cell::with_data_and_loader(data, true, &hashes, &depths, cells_storage.loader(), None)?;
        Self::check_merkle_children(&cell, Some((&hashes, &depths)))?;
        if validate_wire_hashes {
            if cell.repr_depth() > self.max_depth {
                fail!("BOC cell depth exceeds the reader limit");
            }
            if cell::store_hashes(raw)
                && (cell.repr_hash().as_slice() != cell::hash(raw, 0)
                    || cell.repr_depth() != cell::depth(raw, 0))
            {
                fail!("Stored BOC cell hash or depth does not match the reconstructed cell");
            }
        }
        Ok(cell)
    }

    fn collect_storage_roots(
        &self,
        header: &BocHeader,
        cells_storage: &dyn CellsTempStorage,
        flags: &mut BocFlags,
        interrupted: bool,
    ) -> Result<Vec<Cell>> {
        let mut roots = Vec::new();
        if !interrupted {
            let mut all_roots_with_hashes = true;
            for &index in &header.roots_indexes {
                check_abort(self.abort)?;
                let root = cells_storage.load_cell(index)?;
                all_roots_with_hashes &= root.store_hashes();
                roots.push(root);
            }
            if all_roots_with_hashes {
                *flags |= BocFlags::TopHash;
            }
        }
        Ok(roots)
    }

    fn collect_roots(
        header: &BocHeader,
        cells: &[Cell],
        flags: &mut BocFlags,
        interrupted: bool,
    ) -> Result<Vec<Cell>> {
        if interrupted {
            return Ok(Vec::new());
        }
        let mut roots = Vec::with_capacity(header.roots_indexes.len());
        let mut all_roots_with_hashes = true;
        for &idx in &header.roots_indexes {
            let rev = header.cells_count - 1 - idx as usize;
            let root = cells.get(rev).ok_or_else(|| error!("Cell #{} was not found", rev))?;
            if !root.store_hashes() {
                all_roots_with_hashes = false;
            }
            roots.push(root.clone());
        }
        if all_roots_with_hashes {
            *flags |= BocFlags::TopHash;
        }
        Ok(roots)
    }

    fn read_index(
        &self,
        data: &'a [u8],
        cursor: &mut Cursor<&[u8]>,
        header: &BocHeader,
    ) -> Result<BocIndex<'a>> {
        if !header.index_included {
            let mut index = Vec::with_capacity(header.cells_count + 1);
            for _ in 0_usize..header.cells_count {
                check_abort(self.abort)?;
                index.push(cursor.position());
                Self::skip_cell(cursor, header.ref_size)?;
            }
            index.push(cursor.position());
            Ok(BocIndex::Own(index))
        } else {
            let index = cursor.position();
            let cells_start = index + header.cells_count as u64 * header.offset_size as u64;
            Ok(BocIndex::Ref(&data[index as usize..], cells_start))
        }
    }

    // Reads only boc header and root cell data, without references and root hashes resolving.
    // The function doesn't check boc correctness and integrity!
    pub fn read_root(&mut self, data: &[u8]) -> Result<(BocHeader, SliceData)> {
        let mut src = Cursor::new(data);

        // Read header
        let (header, _) = self.read_header(&mut src)?;
        Self::precheck_cells_tree_len(&header, src.position(), data.len() as u64, false)?;
        if header.roots_count != 1 {
            fail!("Invalid boc: expected 1 root, found {}", header.roots_count);
        }

        // Deteremine root index
        let root_index = if header.magic == BOC_GENERIC_TAG {
            header.roots_indexes[0] as usize
        } else {
            0_usize
        };

        // Determine root cell offset
        let mut offset = 0;
        if header.index_included {
            let index = &data[src.position() as usize..];
            let index_size = header
                .cells_count
                .checked_mul(header.offset_size)
                .ok_or_else(|| error!("index size overflow"))?;
            if index.len() < index_size {
                fail!("Invalid data: too small to fit index");
            }
            offset = src.position() as usize
                + header
                    .cells_count
                    .checked_mul(header.offset_size)
                    .ok_or_else(|| error!("index size overflow"))?;
            if root_index > 0 {
                let o = (root_index - 1) * header.offset_size;
                let mut o2 = Cursor::new(&index[o..o + header.offset_size])
                    .read_be_uint(header.offset_size)? as usize;
                if header.has_cache_bits {
                    o2 >>= 1;
                }
                offset = offset.checked_add(o2).ok_or_else(|| error!("cell offset overflow"))?;
            }
        } else {
            for cell_index in 0_usize..header.cells_count {
                if cell_index == root_index {
                    offset = src.position() as usize;
                    break;
                }
                Self::skip_cell(&mut src, header.ref_size)?;
            }
        }
        if offset == 0 {
            fail!("Can't found root cell offset");
        } else if offset >= data.len() {
            fail!("Data is too short or index {} is invalid", root_index);
        }

        // Read root cell data
        let raw = &data[offset..];
        if raw.len() < 2 || raw.len() < cell::wire_len(raw) {
            fail!("Data is too short for the root cell");
        }
        let mut copy = [0; cell::MAX_WIRE_CELL_BYTES];
        let raw = &raw[..cell::wire_len(raw)];
        if raw.len() > copy.len() {
            fail!("The root cell is too large");
        }
        let cell_data = Cell::check_data(cell::from_wire(raw, &mut copy)?, true)?;
        let slice = SliceData::with_bitstring(cell_data.data, cell_data.bit_len);

        Ok((header, slice))
    }

    pub fn read_header<T: Read>(&self, src: &mut T) -> Result<(BocHeader, BocFlags)> {
        self.read_header_budgeted(src, None)
    }

    pub fn read_header_bounded<T: Read>(
        &self,
        src: &mut T,
        budget: &dyn crate::config_read_budget::ConfigReadBudget,
    ) -> Result<(BocHeader, BocFlags)> {
        self.read_header_budgeted(src, Some(budget))
    }

    fn read_header_budgeted<T: Read>(
        &self,
        src: &mut T,
        budget: Option<&dyn crate::config_read_budget::ConfigReadBudget>,
    ) -> Result<(BocHeader, BocFlags)> {
        if let Some(b) = budget {
            b.step()?;
        }
        let magic = src.read_be_u32()?;
        let first_byte = src.read_byte()?;
        let index_included;
        let mut has_crc = false;
        // The native reader takes the low three bits for every magic.
        // Only the generic header assigns flags to the upper bits.
        let ref_size = (first_byte & 7) as usize;
        let mut has_cache_bits = false;

        match magic {
            BOC_INDEXED_TAG => {
                index_included = true;
            }
            BOC_INDEXED_CRC32_TAG => {
                index_included = true;
                has_crc = true;
            }
            BOC_GENERIC_TAG => {
                index_included = first_byte & 0b1000_0000 != 0;
                has_crc = first_byte & 0b0100_0000 != 0;
                has_cache_bits = first_byte & 0b0010_0000 != 0;
            }
            _ => fail!("unknown BOC_TAG: {}", magic),
        };

        if has_cache_bits && !index_included {
            fail!("invalid header")
        }

        if ref_size == 0 || ref_size > 4 {
            fail!("ref size has to be more than 0 and less or equal 4, actual value: {}", ref_size)
        }

        let offset_size = src.read_byte()? as usize;
        if offset_size == 0 || offset_size > 8 {
            fail!("offset size has to be less or equal 8, actual value: {}", offset_size)
        }

        let cells_count = src.read_be_uint(ref_size)? as usize; // cells:(##(size * 8))
        let roots_count = src.read_be_uint(ref_size)? as usize; // roots:(##(size * 8))
        let absent_count = src.read_be_uint(ref_size)? as usize; // absent:(##(size * 8)) { roots + absent <= cells }

        if cells_count == 0 {
            fail!("cell count is zero")
        }
        if roots_count == 0 {
            fail!("root cell count is zero")
        }
        if roots_count > MAX_ROOTS_COUNT {
            fail!("too many roots")
        }
        if roots_count > self.max_roots {
            fail!("BOC declares {} roots, at most {} allowed", roots_count, self.max_roots)
        }
        if (magic == BOC_INDEXED_TAG || magic == BOC_INDEXED_CRC32_TAG) && roots_count > 1 {
            fail!(
                "roots count has to be less or equal 1 for TAG: {}, value: {}",
                magic,
                offset_size
            )
        }
        // The native reader accepts any absent count up to the cell count
        // and never reads an absent cell; a cell that claims to be absent is
        // refused where its descriptor is read.
        if absent_count > cells_count {
            fail!("absent count {} exceeds cell count {}", absent_count, cells_count)
        }

        let tot_cells_size = usize::try_from(src.read_be_uint(offset_size)?)?; // tot_cells_size:(##(off_bytes * 8))
        let max_cell_size = 2 + // descr bytes
            4 * (DEPTH_SIZE + SHA256_SIZE) + // stored hashe & depths
            MAX_DATA_BYTES +
            MAX_REFERENCES_COUNT * ref_size;
        if tot_cells_size > max_cell_size.saturating_mul(cells_count) {
            fail!("tot_cells_size is too big with respect to cells_count");
        }

        if let Some(b) = budget {
            b.workspace(
                roots_count
                    .checked_mul(std::mem::size_of::<u32>())
                    .ok_or_else(|| error!("BOC header roots allocation overflow"))?,
            )?;
        }
        let roots_indexes = if magic == BOC_GENERIC_TAG {
            // root_list:(roots * ##(size * 8))
            let mut roots_indexes = Vec::with_capacity(roots_count);
            for _ in 0..roots_count {
                if let Some(b) = budget {
                    b.step()?;
                }
                let index = src.read_be_uint(ref_size)? as u32;
                if index as usize >= cells_count {
                    fail!(
                        "Invalid root index {} (greater than cells count {})",
                        index,
                        cells_count
                    );
                }
                roots_indexes.push(index); // cells:(##(size * 8))
            }
            roots_indexes
        } else {
            vec![0]
        };

        // The reference asks for the descriptors of every cell and for a
        // reference to all of them but one, however many roots there are.
        let tot_cells_size_minimal = cells_count
            .checked_mul(2 + ref_size)
            .and_then(|size| size.checked_sub(ref_size))
            .ok_or_else(|| error!("BOC minimum cell size overflow"))?;
        if tot_cells_size < tot_cells_size_minimal {
            fail!("tot_cells_size is too small with respect to cells_count");
        }

        let header = BocHeader {
            magic,
            roots_count,
            ref_size,
            index_included,
            cells_count,
            offset_size,
            has_crc,
            has_cache_bits,
            roots_indexes,
            tot_cells_size,
        };
        let mut flags = BocFlags::None;
        if header.index_included {
            flags |= BocFlags::Index;
        }
        if header.has_crc {
            flags |= BocFlags::Crc32;
        }
        if header.has_cache_bits {
            flags |= BocFlags::CacheBits;
        }

        Ok((header, flags))
    }

    /// Pushes cell to the list and calls the load callback.
    /// Returns `false` if loading was interrupted by the callback.
    fn push_cell(&self, cell: Cell, cells: &mut Vec<Cell>) -> bool {
        let should_continue = (self.load_cell_callback)(&cell);
        cells.push(cell);
        should_continue
    }

    fn precheck_cells_tree_len(
        header: &BocHeader,
        header_len: u64,
        actual_len: u64,
        unbounded: bool,
    ) -> Result<()> {
        // calculate boc len
        let index_size =
            header.index_included as u64 * (header.cells_count as u64 * header.offset_size as u64);
        let len = header_len
            .checked_add(index_size)
            .and_then(|len| len.checked_add(header.tot_cells_size as u64))
            .and_then(|len| len.checked_add(u64::from(header.has_crc) * 4))
            .ok_or_else(|| error!("BOC length overflow"))?;
        if unbounded {
            if actual_len < len {
                fail!("Actual boc length {} is smaller than calculated one {}", actual_len, len);
            }
        } else if actual_len != len {
            fail!("Actual boc length {} in not equal calculated one {}", actual_len, len);
        }
        Ok(())
    }

    fn skip_cell<T>(src: &mut T, ref_size: usize) -> Result<()>
    where
        T: Read + Seek,
    {
        let mut d1d2 = [0_u8; 2];
        src.read_exact(&mut d1d2[0..2])?;
        let rest_size = cell::wire_len(&d1d2) + ref_size * cell::refs_count(&d1d2) - 2;
        src.seek(SeekFrom::Current(rest_size as i64))?;
        Ok(())
    }
}

/// Wraps I/O operations and computes CRC32-C of the data being processed.
/// Both reader and writer paths buffer data internally so that CRC is computed
/// in large chunks instead of on every tiny read/write call.
/// A single instance is used either for reading or for writing, never both.
const CRC_BUF_SIZE: usize = 32 * 1024;

struct IoCrcFilter<'a, T> {
    io_object: &'a mut T,
    hasher: Crc32,
    buf: Vec<u8>,
    buf_pos: usize,
}

impl<'a, T: Write> IoCrcFilter<'a, T> {
    pub fn new_writer(io_object: &'a mut T) -> Self {
        IoCrcFilter {
            io_object,
            hasher: Crc32::new(),
            buf: Vec::with_capacity(CRC_BUF_SIZE),
            buf_pos: 0,
        }
    }

    fn flush_buf(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            self.hasher.update(&self.buf);
            self.io_object.write_all(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }

    pub fn finalize(mut self) -> Result<()> {
        self.flush_buf()?;
        let crc = self.hasher.finalize();
        self.io_object.write_all(&crc.to_le_bytes())?;
        Ok(())
    }
}

impl<'a, T: Read> IoCrcFilter<'a, T> {
    pub fn new_reader(io_object: &'a mut T) -> Self {
        IoCrcFilter { io_object, hasher: Crc32::new(), buf: Vec::new(), buf_pos: 0 }
    }

    pub fn check_crc(mut self) -> Result<()> {
        // Hash the consumed portion of the current buffer
        if self.buf_pos > 0 {
            self.hasher.update(&self.buf[..self.buf_pos]);
        }
        let crc = self.hasher.finalize();

        // Read stored CRC — it may be partially or fully in the read-ahead buffer
        let remaining = self.buf.len() - self.buf_pos;
        let mut crc_bytes = [0u8; 4];
        let from_buf = remaining.min(4);
        crc_bytes[..from_buf].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + from_buf]);
        if from_buf < 4 {
            self.io_object.read_exact(&mut crc_bytes[from_buf..])?;
        }
        let read_crc = u32::from_le_bytes(crc_bytes);

        if read_crc != crc {
            fail!("crc not the same, values: {}, {}", read_crc, crc)
        }
        Ok(())
    }
}

impl<T: Seek> Seek for IoCrcFilter<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Current(0) => {
                let p = self.io_object.stream_position()?;
                let buffered = (self.buf.len() - self.buf_pos) as u64;
                Ok(p - buffered)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "IoCrcFilter does not support seeking",
            )),
        }
    }
}

impl<T> Write for IoCrcFilter<'_, T>
where
    T: Write,
{
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        if self.buf.len() >= CRC_BUF_SIZE {
            self.flush_buf()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_buf()?;
        self.io_object.flush()
    }
}

impl<T> Read for IoCrcFilter<'_, T>
where
    T: Read,
{
    fn read(&mut self, dest: &mut [u8]) -> std::io::Result<usize> {
        if self.buf_pos >= self.buf.len() {
            // Hash the fully consumed buffer before refilling
            if !self.buf.is_empty() {
                self.hasher.update(&self.buf);
            }
            self.buf.resize(CRC_BUF_SIZE, 0);
            let n = self.io_object.read(&mut self.buf)?;
            self.buf.truncate(n);
            self.buf_pos = 0;
            if n == 0 {
                return Ok(0);
            }
        }
        let available = self.buf.len() - self.buf_pos;
        let n = dest.len().min(available);
        dest[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        Ok(n)
    }
}

#[cfg(test)]
#[path = "tests/test_boc.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/test_bounded_boc_writer.rs"]
mod bounded_writer_tests;

fn boc_root_contains(
    roots: &[u32],
    index: u32,
    budget: Option<&dyn crate::config_read_budget::ConfigReadBudget>,
) -> Result<bool> {
    for root in roots {
        if let Some(b) = budget {
            b.step()?;
        }
        if *root == index {
            return Ok(true);
        }
    }
    Ok(false)
}
