// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

use crate::{
    db::rocksdb::RocksDb,
    dynamic_boc_rc_db::{DynamicBocDb, MAX_REFCNT},
    types::{deserialize_stored_cell, serialize_stored_cell, validate_stored_cell_layout},
};
use rocksdb::{BoundColumnFamily, Direction, IteratorMode, WriteBatch};
use rtos_block::{error, fail, Cell, CellLoader, Result, UInt256};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

const HEAD: &[u8] = b"rtos-pss-pin-v1/head";
const ENTRIES: &[u8; 22] = b"rtos-pss-pin-v1/entry/";
const BATCH_CELLS: usize = 4_096;

#[derive(Debug)]
pub(crate) struct PssWriteFailure(pub(crate) rtos_block::Error);

impl std::fmt::Display for PssWriteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PSS pin transaction requires reopen: {}", self.0)
    }
}

impl std::error::Error for PssWriteFailure {}

struct CellRecord {
    bytes: Vec<u8>,
    refs: u32,
    new: bool,
}

struct Journal<'a> {
    db: &'a RocksDb,
    cells: Arc<BoundColumnFamily<'a>>,
    counters: Arc<BoundColumnFamily<'a>>,
}

fn entry_key(index: u64) -> [u8; ENTRIES.len() + 8] {
    let mut key = [0; ENTRIES.len() + 8];
    key[..ENTRIES.len()].copy_from_slice(ENTRIES);
    key[ENTRIES.len()..].copy_from_slice(&index.to_be_bytes());
    key
}

fn head(db: &RocksDb) -> Result<u64> {
    match db.db().get_pinned(HEAD)? {
        None => Ok(0),
        Some(raw) => {
            let count = u64::from_le_bytes(
                raw.as_ref().try_into().map_err(|_| error!("Malformed PSS pin journal head"))?,
            );
            if count == 0 {
                fail!("Invalid empty PSS pin journal head");
            }
            Ok(count)
        }
    }
}

fn check_empty_head(db: &RocksDb) -> Result<()> {
    if let Some(row) = db.db().iterator(IteratorMode::From(ENTRIES, Direction::Forward)).next() {
        let (key, _) = row?;
        if key.starts_with(ENTRIES) {
            fail!("Orphan PSS pin journal entry");
        }
    }
    Ok(())
}

pub(crate) fn ensure_clean(db: &RocksDb) -> Result<()> {
    if head(db)? != 0 {
        fail!("Pending PSS pin journal requires writable recovery");
    }
    check_empty_head(db)
}

pub(crate) fn recover(db: &RocksDb, cell_cf: &str, counter_cf: &str, writable: bool) -> Result<()> {
    let mut count = head(db)?;
    if count != 0 {
        if !writable {
            fail!("Pending PSS pin journal requires writable recovery");
        }
        let journal = Journal::new(db, cell_cf, counter_cf)?;
        while count != 0 {
            count = journal.release_batch(count, BATCH_CELLS)?.0;
        }
    }
    check_empty_head(db)
}

#[cfg(test)]
pub(crate) fn release_one_for_test(db: &RocksDb, cells: &str, counters: &str) -> Result<u64> {
    let count = head(db)?;
    if count == 0 {
        fail!("Expected a staged PSS pin journal");
    }
    Ok(Journal::new(db, cells, counters)?.release_batch(count, 1)?.0)
}

fn put_head(batch: &mut WriteBatch, count: u64) {
    if count == 0 {
        batch.delete(HEAD);
    } else {
        batch.put(HEAD, count.to_le_bytes());
    }
}

fn push(batch: &mut WriteBatch, count: &mut u64, hash: &UInt256) -> Result<()> {
    let key = entry_key(*count);
    *count = count.checked_add(1).ok_or_else(|| error!("PSS pin journal exhausted"))?;
    batch.put(key, hash.as_slice());
    Ok(())
}

fn increment(record: &mut CellRecord) -> Result<()> {
    if record.refs >= MAX_REFCNT {
        fail!("PSS cell reference count overflow");
    }
    record.refs += 1;
    Ok(())
}

fn decode_record(hash: &UInt256, bytes: &[u8]) -> Result<Cell> {
    validate_stored_cell_layout(bytes)?;
    let loader: CellLoader = Arc::new(|_| fail!("Cannot load descendants during PSS pin update"));
    let cell = deserialize_stored_cell(hash, bytes, &loader)?;
    if cell.repr_hash() != hash {
        fail!("PSS cell hash mismatch");
    }
    Ok(cell)
}

impl<'a> Journal<'a> {
    fn new(db: &'a RocksDb, cells: &str, counters: &str) -> Result<Self> {
        let cells = db.cf_handle(cells).ok_or_else(|| error!("Missing PSS cell table"))?;
        let counters = db.cf_handle(counters).ok_or_else(|| error!("Missing PSS counter table"))?;
        Ok(Self { db, cells, counters })
    }

    fn read_cell(&self, hash: &UInt256) -> Result<Option<CellRecord>> {
        let raw = self.db.db().get_pinned_cf(&self.cells, hash.as_slice())?;
        let counter = self.db.db().get_pinned_cf(&self.counters, hash.as_slice())?;
        match (raw, counter) {
            (None, None) => Ok(None),
            (Some(raw), Some(counter)) => {
                validate_stored_cell_layout(&raw)?;
                let refs = u32::from_le_bytes(
                    counter
                        .as_ref()
                        .try_into()
                        .map_err(|_| error!("Malformed PSS cell counter"))?,
                );
                if refs == 0 || refs > MAX_REFCNT {
                    fail!("Invalid PSS cell counter for {hash:x}");
                }
                Ok(Some(CellRecord { bytes: raw.to_vec(), refs, new: false }))
            }
            _ => fail!("Incomplete PSS cell record for {hash:x}"),
        }
    }

    fn existing<'b>(
        &self,
        rows: &'b mut HashMap<UInt256, CellRecord>,
        hash: &UInt256,
    ) -> Result<&'b mut CellRecord> {
        use std::collections::hash_map::Entry;
        match rows.entry(hash.clone()) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                let data =
                    self.read_cell(hash)?.ok_or_else(|| error!("Missing PSS cell {hash:x}"))?;
                Ok(entry.insert(data))
            }
        }
    }

    fn commit(
        &self,
        mut batch: WriteBatch,
        rows: HashMap<UInt256, CellRecord>,
    ) -> Result<Vec<UInt256>> {
        for (hash, cell) in &rows {
            if cell.refs == 0 {
                batch.delete_cf(&self.cells, hash.as_slice());
                batch.delete_cf(&self.counters, hash.as_slice());
            } else {
                if cell.new {
                    batch.put_cf(&self.cells, hash.as_slice(), &cell.bytes);
                }
                batch.put_cf(&self.counters, hash.as_slice(), cell.refs.to_le_bytes());
            }
        }
        self.db.write_batch_synced(batch).map_err(PssWriteFailure)?;
        Ok(rows.into_keys().collect())
    }

    fn stage(&self, cells: &[Cell], mut count: u64) -> Result<(u64, Vec<UInt256>)> {
        let mut batch = WriteBatch::default();
        let mut rows: HashMap<UInt256, CellRecord> = HashMap::new();
        for cell in cells {
            let hash = cell.repr_hash();
            let bytes = serialize_stored_cell(cell)?;
            match rows.get_mut(hash) {
                Some(row) => {
                    Self::check_same(hash, row, &bytes)?;
                    increment(row)?;
                }
                None => {
                    let row = match self.read_cell(hash)? {
                        Some(mut row) => {
                            Self::check_same(hash, &row, &bytes)?;
                            increment(&mut row)?;
                            row
                        }
                        None => {
                            // Only a new cell creates structural child edges.
                            for i in 0..cell.references_count() {
                                let child = cell.reference_repr_hash(i)?;
                                increment(self.existing(&mut rows, &child)?)?;
                            }
                            CellRecord { bytes: bytes.into_vec(), refs: 1, new: true }
                        }
                    };
                    rows.insert(hash.clone(), row);
                }
            }
            // Every accepted record owns one temporary reference, even if the
            // same hash appears in another part or was already canonical.
            push(&mut batch, &mut count, hash)?;
        }
        put_head(&mut batch, count);
        Ok((count, self.commit(batch, rows)?))
    }

    fn check_same(hash: &UInt256, row: &CellRecord, bytes: &[u8]) -> Result<()> {
        // Older records can store hashes inline, so compare their canonical
        // encoding rather than replacing the original stored bytes.
        if row.bytes != bytes
            && serialize_stored_cell(&decode_record(hash, &row.bytes)?)?.as_slice() != bytes
        {
            fail!("Existing PSS cell differs for {hash:x}");
        }
        Ok(())
    }

    fn release_batch(&self, mut count: u64, limit: usize) -> Result<(u64, Vec<UInt256>)> {
        let mut batch = WriteBatch::default();
        let mut rows = HashMap::new();
        let mut queued = Vec::new();
        for _ in 0..limit {
            let hash = if let Some(hash) = queued.pop() {
                hash
            } else if count != 0 {
                count -= 1;
                let key = entry_key(count);
                let raw = self
                    .db
                    .db()
                    .get_pinned(key)?
                    .ok_or_else(|| error!("Missing PSS pin journal entry {count}"))?;
                if raw.len() != 32 {
                    fail!("Malformed PSS pin journal entry {count}");
                }
                batch.delete(key);
                UInt256::from(raw.as_ref())
            } else {
                break;
            };
            let row = self.existing(&mut rows, &hash)?;
            row.refs =
                row.refs.checked_sub(1).ok_or_else(|| error!("PSS pin reference underflow"))?;
            if row.refs == 0 {
                let cell = decode_record(&hash, &row.bytes)?;
                for i in 0..cell.references_count() {
                    queued.push(cell.reference_repr_hash(i)?);
                }
            }
        }
        // The next durable batch can resume a cascade without repeating any
        // decrement already made visible with the old work item's removal.
        for hash in queued {
            push(&mut batch, &mut count, &hash)?;
        }
        put_head(&mut batch, count);
        Ok((count, self.commit(batch, rows)?))
    }
}

/// Bounded, child-first admission owned by one state DB worker command.
pub struct PssCellImport<'a> {
    boc: &'a DynamicBocDb,
    journal: Journal<'a>,
    count: u64,
    cancelled: &'a dyn Fn() -> bool,
    ambiguous: bool,
}

impl<'a> PssCellImport<'a> {
    pub(crate) fn new(boc: &'a DynamicBocDb, cancelled: &'a dyn Fn() -> bool) -> Result<Self> {
        let db = boc.cell_db().db();
        ensure_clean(db)?;
        let journal =
            Journal { db, cells: boc.cell_db().cells_cf()?, counters: boc.counters_cf()? };
        Ok(Self { boc, journal, count: 0, cancelled, ambiguous: false })
    }

    /// Stage authenticated cells in dependency order. Stage does not publish
    /// state or a canonical reference to any intermediate root.
    pub fn stage(&mut self, cells: &[Cell]) -> Result<()> {
        if self.ambiguous {
            fail!("PSS pin transaction requires reopen");
        }
        for chunk in cells.chunks(BATCH_CELLS) {
            if (self.cancelled)() {
                fail!("PSS cell import cancelled");
            }
            let result = self.journal.stage(chunk, self.count);
            if let Err(error) = &result {
                self.ambiguous = error.downcast_ref::<PssWriteFailure>().is_some();
            }
            let (count, updated) = result?;
            self.count = count;
            self.boc.invalidate_pss_cells(updated);
        }
        Ok(())
    }

    /// Load a staged part for assembly while this import owns its temporary
    /// references. The returned cell must not escape a failed import.
    pub fn load_cell(&self, hash: &UInt256) -> Result<Cell> {
        self.validate_root(hash)?;
        self.boc.load_cell(hash)
    }

    /// A split state's assembled root can contain new wrappers above the
    /// staged parts. Walk only those wrappers and stream them in child order.
    pub(crate) fn stage_root(&mut self, root: Cell) -> Result<()> {
        if self.journal.read_cell(root.repr_hash())?.is_some() {
            return Ok(());
        }
        let mut stack = vec![(root, 0)];
        let mut pending = Vec::new();
        let mut hashes = HashSet::new();
        while let Some((cell, next)) = stack.last_mut() {
            if (self.cancelled)() {
                fail!("PSS cell import cancelled");
            }
            if *next < cell.references_count() {
                let index = *next;
                *next += 1;
                let hash = cell.reference_repr_hash(index)?;
                if !hashes.contains(&hash) && self.journal.read_cell(&hash)?.is_none() {
                    let child = cell.reference(index)?;
                    if child.repr_hash() != &hash {
                        fail!("Invalid PSS state reference");
                    }
                    if stack.len() > usize::from(rtos_block::MAX_DEPTH) {
                        fail!("PSS state exceeds the maximum cell depth");
                    }
                    stack.push((child, 0));
                }
            } else {
                let Some((cell, _)) = stack.pop() else {
                    fail!("PSS state walk lost its current cell");
                };
                hashes.insert(cell.repr_hash().clone());
                pending.push(cell);
                if pending.len() == BATCH_CELLS {
                    self.stage(&pending)?;
                    pending.clear();
                    hashes.clear();
                }
            }
        }
        self.stage(&pending)
    }

    pub(crate) fn requires_reopen(&self) -> bool {
        self.ambiguous
    }

    pub(crate) fn validate_root(&self, root: &UInt256) -> Result<()> {
        if self.journal.read_cell(root)?.is_none() {
            fail!("Missing canonical PSS root {root:x}");
        }
        Ok(())
    }

    pub(crate) fn publish(
        &self,
        root: &UInt256,
        extra: impl FnOnce(&mut WriteBatch) -> Result<()>,
    ) -> Result<()> {
        let mut rows = HashMap::new();
        increment(self.journal.existing(&mut rows, root)?)?;
        let mut batch = WriteBatch::default();
        extra(&mut batch)?;
        self.boc.invalidate_pss_cells(self.journal.commit(batch, rows)?);
        Ok(())
    }

    pub(crate) fn release(mut self) -> Result<()> {
        while self.count != 0 {
            let (count, updated) = self.journal.release_batch(self.count, BATCH_CELLS)?;
            self.count = count;
            self.boc.invalidate_pss_cells(updated);
        }
        ensure_clean(self.journal.db)
    }
}
