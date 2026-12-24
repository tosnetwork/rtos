/*
 * RTOS modification (2026-10-10): preserve root multiplicity and reject unavailable pruned removals.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    define_HashmapE, dictionary::FixedBitsKey, error, fail, AccountStorage, BuilderData, Cell,
    CellHashSet, Deserializable, HashmapType, IBitstring, Result, Serializable, SliceData,
    StateInit, StorageUsed, UInt256,
};
use smallvec::SmallVec;
use std::sync::Arc;

#[cfg(test)]
#[path = "tests/test_storage_stat.rs"]
mod tests;

/// One above the deepest nesting an account may have. The dictionary keeps the
/// depth in two bits, so nothing deeper is told apart.
const MERKLE_DEPTH_LIMIT: u8 = 3;

const DICT_PROOF_TAG: u32 = 0x37c1e3fc;
const CONSENSUS_EXTRA_DATA_TAG: u32 = 0x638eb292;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct StorageStatCellInfo {
    // `None` = cell exists but refcount unknown here (hint entry, pruned dict path). Never flushed
    // to the dict (net diff is always 0); serializing None is rejected.
    pub ref_count: Option<u32>,
    pub max_merkle_depth: u8,
    // not serialized
    pub ref_count_diff: i32,
}

impl Serializable for StorageStatCellInfo {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        let ref_count = self
            .ref_count
            .ok_or_else(|| error!("cannot serialize StorageStatCellInfo with unknown ref_count"))?;
        cell.append_u32(ref_count)?;
        cell.append_bits(self.max_merkle_depth as usize, 2)?;
        Ok(())
    }
}
impl Deserializable for StorageStatCellInfo {
    fn read_from(&mut self, cell: &mut SliceData) -> Result<()> {
        self.ref_count = Some(cell.get_next_u32()?);
        self.max_merkle_depth = cell.get_next_int(2)? as u8;
        self.ref_count_diff = 0;
        Ok(())
    }
}

define_HashmapE!(StorageStatDict, 256, StorageStatCellInfo);
pub type StorageRoots = SmallVec<[Cell; 4]>;

#[derive(Clone, Debug, PartialEq)]
struct SeededStorageUsage {
    roots: StorageRoots,
    extra_currency_root: Option<Cell>,
    used: StorageUsed,
    root_bits: u64,
}

/// Per-account storage statistics over the `code`/`data`/`library` subtrees of `StateInit`.
/// Counts total cells/bits (excluding the `AccountStorage` root itself) and tracks per-cell
/// refcount + merkle depth. The dictionary form is serializable, its repr_hash lands in
/// `StorageInfo.storage_extra.dict_hash` and is used by other nodes to skip a full rebuild.
///
/// Two storage layers for the same data: `cache` is a fast in-memory AHashMap (L1, holds pending
/// diffs and acts as a hot cache over the dict); `dict` is the slow but serializable HashmapE
/// (L2, the committed state). Reads consult `cache` first, fall back to `dict`. Writes
/// (`add_cell`/`remove_cell`) only touch `cache`; `calc_dict()` is the single point that flushes
/// `cache` into `dict` via hashmap_multiset. After a flush `cache` is NOT cleared — the entries
/// are kept (with `ref_count_diff = 0`) as a hot L1 over `dict` for subsequent operations.
///
/// Input transaction snapshots carry supplied usage independently of subtree totals.
/// They survive previews/view switches and are replaced after finalization. Decoder-only
/// malformed-usage seeds retain the same carry behavior outside transaction execution.
///
/// Three meaningful initial states from constructors:
/// - empty: `Default` / `empty()` / `new(_, used)` with `used.cells == 0` — everything zero.
/// - seeded: `new(storage, used)` with non-empty used — totals trusted from `used`, but `dict`
///   and `cache` are empty. Per-cell data must be rebuilt on first `calc_dict()` via
///   `fill_cache_from_roots()` (O(N) walk), unless the dict is imported externally first.
/// - stored: `try_from_dict(dict, ...)` — `dict` is populated from a known dict-cell, `cache`
///   is empty. This is the cheap path; used by `Account::import_storage_stat_dict` when the
///   engine-level LRU (`Engine::storage_dicts_cache`) has the dict for this `dict_hash`.
///
/// Invariants: `roots` mirrors the selected accounting view (code/data/library,
/// plus the currency root only for pre10 serialization); root changes go through
/// `replace_roots`, which produces an incremental diff via `add_cell`/`remove_cell`. The
/// `(dict empty && cache empty)` combination is treated as "seeded or freshly empty" and lets
/// `replace_roots` reset roots/totals before rebuilding incrementally.
#[derive(Default, Clone, PartialEq)]
pub struct AccountStorageStat {
    // Legacy (<10) serialization includes the currency root. Size-limit
    // checks use the code/data/library view even for those versions.
    include_extra_currencies: bool,
    dict: StorageStatDict,
    roots: StorageRoots,
    total_cells: u64,
    total_bits: u64,
    cache: ahash::AHashMap<UInt256, StorageStatCellInfo>,
    dict_updated: bool,
    seeded_usage: Option<SeededStorageUsage>,
    // Hashes of cells that existed in the previous state — lets the incremental recalc survive a
    // pruned (collated-data) proof of that state.
    //
    // A subtree may be full in the new state but a pruned stub in the old: `add_cell` would walk
    // the new one and count its cells as new, while `remove_cell` can't recurse the old stub to
    // cancel them (double-count), and the changed keys then hit a pruned dict branch (CellUnderflow).
    //
    // `add_hint(vm_loaded_cells)` (called before the recalc) keeps the loaded cells. The next
    // `replace_roots` takes them; if the roots change, it walks the OLD roots, recursing only into
    // VM-loaded cells, for the hint of this one diff. Until then nothing is marked: a mark that
    // outlived a transaction without a change would hide a read that the reference makes.
    // In `add_cell` a hinted cell that misses both cache and dict is pre-existing → inserted
    // with `ref_count = None`, not recursed, totals untouched; `remove_cell` keeps it `None`.
    //
    // Such a cell never changed refcount (else its dict path wouldn't be pruned), so its net diff
    // is 0 → filtered from the multiset, never serialized (`write_to` rejects `None`). Applies only
    // with a non-empty (proof) dict; otherwise the stat is rebuilt from scratch and the hint is off.
    loaded: Option<Arc<CellHashSet>>,
    // A new account in the place of a deleted one is in its first transaction: its
    // state is a change, also when it is the state that was deleted.
    renewed: bool,
}

impl std::fmt::Debug for AccountStorageStat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("AccountStorageStat");
        builder.field("dict", &self.dict);
        builder.field("total_cells", &self.total_cells);
        builder.field("total_bits", &self.total_bits);
        builder.field("dict_updated", &self.dict_updated);
        builder.finish()
    }
}

impl AccountStorageStat {
    pub fn new(storage: &AccountStorage, used: &StorageUsed) -> Self {
        if used.cells() == 0 {
            return Self::empty();
        }
        let Ok(storage_cell) = storage.write_to_new_cell() else {
            return Self::empty();
        };
        let storage_root_bits = storage_cell.length_in_bits() as u64;
        let (Some(total_cells), Some(total_bits)) =
            (used.cells().checked_sub(1), used.bits().checked_sub(storage_root_bits))
        else {
            return Self::empty();
        };
        Self {
            include_extra_currencies: false,
            dict: StorageStatDict::new(),
            roots: Self::get_roots(storage.state_init()),
            total_cells,
            total_bits,
            cache: Default::default(),
            dict_updated: false,
            seeded_usage: None,
            loaded: None,
            renewed: false,
        }
    }

    /// Only a decoded original account may carry supplied usage. Fresh
    /// constructors must count their new storage, even when initialized to zero.
    pub(crate) fn from_account_usage(storage: &AccountStorage, used: &StorageUsed) -> Self {
        let mut stat = Self::new(storage, used);
        if let Ok(cell) = storage.write_to_new_cell() {
            let root_bits = cell.length_in_bits() as u64;
            if used.cells() == 0 || used.bits() < root_bits {
                stat.seeded_usage = Some(SeededStorageUsage {
                    roots: Self::get_roots(storage.state_init()),
                    extra_currency_root: storage.balance().other.root().cloned(),
                    used: used.clone(),
                    root_bits,
                });
            }
        }
        stat
    }

    pub(crate) fn clear_usage_seed(&mut self) {
        self.seeded_usage = None;
    }

    pub(crate) fn finish_usage_update(&mut self) {
        if self.seeded_usage.as_ref().is_some_and(|seed| self.seed_roots(seed) != self.roots) {
            self.seeded_usage = None;
        }
    }

    fn empty() -> Self {
        Self {
            include_extra_currencies: false,
            dict: StorageStatDict::new(),
            roots: StorageRoots::new(),
            total_cells: 0,
            total_bits: 0,
            cache: Default::default(),
            dict_updated: true,
            seeded_usage: None,
            loaded: None,
            renewed: false,
        }
    }

    pub fn try_from_dict(dict: Cell, storage: &AccountStorage, used: &StorageUsed) -> Result<Self> {
        let storage_cell = storage.write_to_new_cell()?;
        let total_bits = used.bits().checked_sub(storage_cell.length_in_bits() as u64);
        let total_cells = used.cells().checked_sub(1);
        let (Some(total_cells), Some(total_bits)) = (total_cells, total_bits) else {
            fail!(
                "StorageUsed is too small (cells {}, bits {}, storage root bits {}), \
                cannot create AccountStorageStat",
                used.cells(),
                used.bits(),
                storage_cell.length_in_bits()
            )
        };
        Ok(Self {
            include_extra_currencies: false,
            dict: StorageStatDict::with_hashmap(Some(dict)),
            roots: Self::get_roots(storage.state_init()),
            total_cells,
            total_bits,
            cache: Default::default(),
            dict_updated: false,
            seeded_usage: None,
            loaded: None,
            renewed: false,
        })
    }

    /// Keeps the cells that the VM loaded for the next `replace_roots`. See the `loaded` field.
    pub fn add_hint(&mut self, loaded: CellHashSet) {
        self.loaded = Some(Arc::new(loaded));
    }

    /// The reference reads the count of a root, also of one that was met below
    /// another root before, and needs it in the proof of a block.
    fn read_root_counts(&mut self) {
        for root in &self.roots {
            let hash = root.repr_hash();
            if self.cache.get(hash).is_none_or(|data| data.ref_count.is_none()) {
                if let Ok(Some(data)) = self.dict.get(hash) {
                    self.cache.insert(hash.clone(), data);
                }
            }
        }
    }

    /// The cells known to be in the previous state: its roots and all that is below
    /// its loaded cells.
    fn hint(&mut self, loaded: &CellHashSet) -> ahash::AHashSet<UInt256> {
        fn dfs(
            stat: &mut AccountStorageStat,
            cell: &Cell,
            loaded: &CellHashSet,
            hint: &mut ahash::AHashSet<UInt256>,
            is_root: bool,
        ) {
            let hash = cell.repr_hash().clone();
            if !hint.insert(hash.clone()) {
                return;
            }
            if is_root && stat.cache.get(&hash).is_some_and(|data| data.max_merkle_depth != 0) {
                return;
            }
            // Existence is known before a later dictionary lookup can encounter an
            // intentionally pruned, unchanged entry.
            stat.cache.entry(hash.clone()).or_insert(StorageStatCellInfo {
                ref_count: None,
                max_merkle_depth: 0,
                ref_count_diff: 0,
            });
            if loaded.contains(&hash) {
                for i in 0..cell.references_count() {
                    if let Ok(child) = cell.reference_without_usage(i) {
                        dfs(stat, &child, loaded, hint, false);
                    }
                }
            }
        }
        let mut hint = ahash::AHashSet::new();
        self.read_root_counts();
        for root in &self.roots.clone() {
            dfs(self, root, loaded, &mut hint, true);
        }
        hint
    }

    fn fill_cache_from_roots(&mut self) -> Result<()> {
        let saved_cells = std::mem::replace(&mut self.total_cells, 0);
        let saved_bits = std::mem::replace(&mut self.total_bits, 0);
        let no_hint = ahash::AHashSet::new();
        for root in self.roots.clone() {
            self.add_cell(&root, &no_hint)?;
        }
        self.total_cells = saved_cells;
        self.total_bits = saved_bits;
        Ok(())
    }

    pub fn calc_dict(&mut self) -> Result<Option<&Cell>> {
        if !self.dict_updated {
            // Need to fill cache if we only have initial data - no roots changed
            if self.cache.is_empty() && self.dict.is_empty() && !self.roots.is_empty() {
                self.fill_cache_from_roots()?;
            }

            fn map_entry<'a>(
                (hash, data): (&'a UInt256, &mut StorageStatCellInfo),
            ) -> Result<(FixedBitsKey<'a>, Option<SliceData>)> {
                let key = FixedBitsKey::new(hash.as_slice());
                let value =
                    if data.ref_count == Some(0) { None } else { Some(data.write_to_bitstring()?) };
                data.ref_count_diff = 0;
                Ok((key, value))
            }

            if self.dict.is_empty() {
                // no filter when dict is filled from scratch - `collect` will use size hint for allocation
                let entries = self.cache.iter_mut().map(map_entry).collect::<Result<Vec<_>>>()?;
                self.dict.0.hashmap_multiset(entries)?;
            } else {
                let entries = self
                    .cache
                    .iter_mut()
                    .filter(|(_, data)| data.ref_count_diff != 0)
                    .map(map_entry)
                    .collect::<Result<Vec<_>>>()?;
                self.dict.0.hashmap_multiset(entries)?;
            }

            self.dict_updated = true;
        }

        Ok(self.dict.root())
    }

    /// Counts the new state and says whether it nests its proofs no deeper than
    /// `most`. If not, the account it belongs to is not to be used any more.
    pub(crate) fn nests_within(&mut self, storage: &AccountStorage, most: u8) -> Result<bool> {
        self.replace_roots_within(self.roots_for_storage(storage), Some(most))
    }

    pub fn calc_stat(&mut self, storage: &AccountStorage) -> Result<StorageUsed> {
        let roots = self.roots_for_storage(storage);
        self.replace_roots(roots.clone())?;

        let cell = storage.serialize()?;
        if let Some(seed) = &self.seeded_usage {
            if roots == self.seed_roots(seed) {
                let root_bits = cell.bit_length() as u64;
                let bits = if root_bits >= seed.root_bits {
                    seed.used.bits().checked_add(root_bits - seed.root_bits)
                } else {
                    seed.used.bits().checked_sub(seed.root_bits - root_bits)
                }
                .ok_or_else(|| error!("storage usage bit count out of range"))?;
                return StorageUsed::with_values_checked(seed.used.cells(), bits);
            }
        }
        StorageUsed::with_values_checked(
            self.total_cells + 1,
            self.total_bits + cell.bit_length() as u64,
        )
    }

    pub(crate) fn configure_version(&mut self, version: i32) {
        let legacy = version < 10;
        if self.include_extra_currencies != legacy {
            let seed = self.seeded_usage.take();
            *self = Self::empty();
            self.include_extra_currencies = legacy;
            self.seeded_usage = seed;
        }
    }

    pub(crate) fn prepare_transaction(
        &mut self,
        storage: &AccountStorage,
        used: &StorageUsed,
    ) -> Result<()> {
        self.renewed = false;
        self.seeded_usage = Some(SeededStorageUsage {
            roots: Self::get_roots(storage.state_init()),
            extra_currency_root: storage.balance().other.root().cloned(),
            used: used.clone(),
            root_bits: storage.serialize()?.bit_length() as u64,
        });
        Ok(())
    }

    fn seed_roots(&self, seed: &SeededStorageUsage) -> StorageRoots {
        let mut roots = StorageRoots::new();
        if self.include_extra_currencies {
            roots.extend(seed.extra_currency_root.iter().cloned());
        }
        roots.extend(seed.roots.iter().cloned());
        roots
    }

    pub(crate) fn input_usage(&self) -> Option<&StorageUsed> {
        self.seeded_usage.as_ref().map(|seed| &seed.used)
    }

    pub(crate) fn roots_changed(&self, storage: &AccountStorage) -> bool {
        self.seeded_usage
            .as_ref()
            .is_none_or(|seed| self.seed_roots(seed) != self.roots_for_storage(storage))
    }

    pub(crate) fn recount(&mut self) {
        let legacy = self.include_extra_currencies;
        *self = Self::empty();
        self.include_extra_currencies = legacy;
    }

    /// This count for a new account in the place of a deleted one: what belongs to
    /// a transaction is dropped. Any state of the new account is a change, also the
    /// one that was deleted.
    pub(crate) fn inherited(mut self) -> Self {
        self.seeded_usage = None;
        self.loaded = None;
        if self.dict.is_empty() && self.cache.is_empty() {
            // These totals were read with the account and never counted.
            self.recount();
        }
        self.renewed = true;
        self
    }

    pub(crate) fn dict_root(&self) -> Option<&Cell> {
        self.dict.root()
    }

    pub(crate) fn roots_for_storage(&self, storage: &AccountStorage) -> StorageRoots {
        let mut roots = StorageRoots::new();
        if self.include_extra_currencies {
            if let Some(root) = storage.balance().other.root() {
                roots.push(root.clone());
            }
        }
        roots.extend(Self::get_roots(storage.state_init()));
        roots
    }

    pub fn get_roots(storage: Option<&StateInit>) -> StorageRoots {
        match storage {
            Some(state_init) => {
                // storage root and currency collection are not counted in stats
                let mut roots = StorageRoots::new();
                if let Some(code) = state_init.code() {
                    roots.push(code.clone());
                }
                if let Some(data) = state_init.data() {
                    roots.push(data.clone());
                }
                if let Some(lib) = state_init.library.root() {
                    roots.push(lib.clone());
                }
                roots
            }
            None => StorageRoots::new(),
        }
    }

    fn replace_roots(&mut self, roots: StorageRoots) -> Result<()> {
        self.replace_roots_within(roots, None).map(|_| ())
    }

    /// Whether every root that is new nests its proofs no deeper than `most`. If
    /// not, the count stopped there and is not to be used any more.
    ///
    /// Such a state is refused before the old one is looked at, and a state
    /// without cells does not look at the old one at all: in the proof of a block
    /// the old cells may be pruned.
    fn replace_roots_within(&mut self, roots: StorageRoots, most: Option<u8>) -> Result<bool> {
        // valid for this one diff only (see the `loaded` field)
        let loaded = self.loaded.take();
        // hint applies only with a (proof) dict; empty dict → rebuilt from scratch, count everything.
        // The reference reads the counts of the old roots also when nothing was loaded, and for a
        // state that is given up.
        let hint = if (roots != self.roots || self.renewed) && !self.dict.is_empty() {
            self.hint(&loaded.unwrap_or_default())
        } else {
            Default::default()
        };
        if roots.is_empty() {
            self.dict = StorageStatDict::new();
            self.roots.clear();
            self.total_cells = 0;
            self.total_bits = 0;
            self.cache.clear();
            self.dict_updated = true;
            return Ok(true);
        }
        if roots == self.roots {
            return Ok(true);
        }

        // Seeded/empty stat: no per-cell info to update incrementally, and a partial add can't
        // dedup against the uncounted seeded cells (would double-count shared ones). Rebuild fully
        // from the new roots. Invariant: with an empty dict a non-empty cache is therefore always
        // complete, so removals resolve from it without a dict (dict-less accounts stay incremental).
        if self.dict.is_empty() && self.cache.is_empty() {
            self.roots.clear();
            self.total_cells = 0;
            self.total_bits = 0;
        }

        self.dict_updated = false;
        // Each root contributes a reference, even when code and data are identical.
        // Match occurrences one at a time: set membership loses multiplicity and
        // leaves incorrect refcounts in the committed storage dictionary.
        let mut to_remove = self.roots.clone();
        let mut to_add = StorageRoots::new();
        for root in &roots {
            if let Some(index) = to_remove.iter().position(|old| old == root) {
                to_remove.remove(index);
            } else {
                to_add.push(root.clone());
            }
        }
        // By hash, as the reference does: a refusal ends the count, and what was read
        // of the dictionary by then is all that the proof of a block has to hold.
        to_add.sort_by(|a, b| a.repr_hash().cmp(b.repr_hash()));
        for root in &to_add {
            let depth = self.add_cell(root, &hint)?;
            if most.is_some_and(|most| depth > most) {
                return Ok(false);
            }
        }
        // Add first so shared descendants remain available throughout the update.
        for root in &to_remove {
            self.remove_cell(root)?;
        }
        // Like native finalize_entry, only a zero net change may retain an
        // unknown hinted count. Changed entries require the actual dictionary.
        for (hash, data) in &mut self.cache {
            Self::resolve_hint_count(&self.dict, hash, data)?;
        }
        self.roots = roots;
        Ok(true)
    }

    fn resolve_hint_count(
        dict: &StorageStatDict,
        hash: &UInt256,
        data: &mut StorageStatCellInfo,
    ) -> Result<()> {
        if data.ref_count.is_none() && data.ref_count_diff != 0 {
            let previous = dict.get(hash)?.ok_or_else(|| {
                error!("Hinted cell with hash {} not found in storage stat dictionary", hash)
            })?;
            let count = previous.ref_count.ok_or_else(|| error!("Unknown stored ref_count"))?;
            data.ref_count = Some(
                u32::try_from(i64::from(count) + i64::from(data.ref_count_diff))
                    .map_err(|_| error!("Storage stat reference count out of range"))?,
            );
            data.max_merkle_depth = previous.max_merkle_depth;
        }
        Ok(())
    }

    fn add_cell(&mut self, cell: &Cell, hint: &ahash::AHashSet<UInt256>) -> Result<u8> {
        let hash = cell.repr_hash().clone();
        let mut max_merkle_depth = 0;
        if let Some(data) = self.cache.get_mut(&hash) {
            // known count +1; unknown (hint) stays unknown
            data.ref_count = data.ref_count.map(|c| c + 1);
            data.ref_count_diff += 1;
            max_merkle_depth = data.max_merkle_depth;

            if data.ref_count == Some(1) {
                for i in 0..cell.references_count() {
                    self.add_cell(&cell.reference_without_usage(i)?, hint)?;
                }
                self.total_cells += 1;
                self.total_bits += cell.bit_length() as u64;
            }
        } else if let Some(data) = self.dict.get(&hash)? {
            max_merkle_depth = data.max_merkle_depth;
            self.cache.insert(
                hash,
                StorageStatCellInfo {
                    ref_count: data.ref_count.map(|c| c + 1),
                    max_merkle_depth,
                    ref_count_diff: 1,
                },
            );
        } else if hint.contains(&hash) {
            // pre-existing cell, pruned dict path: count unknown (`None`), don't recurse, don't
            // touch totals (see the `loaded` field)
            self.cache.insert(
                hash,
                StorageStatCellInfo { ref_count: None, max_merkle_depth: 0, ref_count_diff: 1 },
            );
        } else {
            for i in 0..cell.references_count() {
                let child_depth = self.add_cell(&cell.reference_without_usage(i)?, hint)?;
                max_merkle_depth = max_merkle_depth.max(child_depth);
            }
            if cell.is_merkle() {
                max_merkle_depth = max_merkle_depth.saturating_add(1).min(MERKLE_DEPTH_LIMIT);
            }
            self.total_cells += 1;
            self.total_bits += cell.bit_length() as u64;
            let data =
                StorageStatCellInfo { ref_count: Some(1), max_merkle_depth, ref_count_diff: 1 };
            self.cache.insert(hash, data);
        }
        Ok(max_merkle_depth)
    }

    fn remove_cell(&mut self, cell: &Cell) -> Result<()> {
        let hash = cell.repr_hash().clone();
        let removed = if let Some(data) = self.cache.get_mut(&hash) {
            // known count decreased; unknown (hint) stays unknown, never "removed" → no double-count
            data.ref_count = data.ref_count.map(|c| c - 1);
            data.ref_count_diff -= 1;
            if data.ref_count.is_none() && data.ref_count_diff < 0 {
                Self::resolve_hint_count(&self.dict, &hash, data)?;
            }
            data.ref_count == Some(0)
        } else {
            let data = self.dict.get(&hash)?.ok_or_else(|| {
                error!("Cell with hash {} not found in storage stat dictionary", hash)
            })?;
            self.cache.insert(
                hash,
                StorageStatCellInfo {
                    ref_count: data.ref_count.map(|c| c - 1),
                    max_merkle_depth: data.max_merkle_depth,
                    ref_count_diff: -1,
                },
            );
            data.ref_count == Some(1)
        };

        if removed {
            if cell.is_pruned() {
                fail!("Cannot remove a pruned cell from storage statistics: incomplete old-state proof");
            }
            // Use `reference` (not `reference_without_usage`) so that removed cells are marked as
            // visited in the `UsageTree` and therefore included in the resulting proof.
            // This path is only hit for incremental removals (the initial full dict build uses
            // `add_cell`), so we avoid traversing the full build with usage tracking.
            for i in 0..cell.references_count() {
                self.remove_cell(&cell.reference(i)?)?;
            }
            self.total_cells -= 1;
            self.total_bits -= cell.bit_length() as u64;
        }

        Ok(())
    }

    pub fn total_cells(&self) -> u64 {
        self.total_cells
    }

    pub fn total_bits(&self) -> u64 {
        self.total_bits
    }

    pub fn is_changed(&self) -> bool {
        !self.cache.is_empty()
    }
}

#[derive(Debug, Default, Clone)]
pub struct AccountStorageDictProof {
    pub proof: Cell,
}

impl Serializable for AccountStorageDictProof {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.append_u32(DICT_PROOF_TAG)?;
        cell.checked_append_reference(self.proof.clone())?;
        Ok(())
    }
}

impl Deserializable for AccountStorageDictProof {
    fn read_from(&mut self, cell: &mut SliceData) -> Result<()> {
        let tag = cell.get_next_u32()?;
        if tag != DICT_PROOF_TAG {
            fail!(
                "Invalid AccountStorageDictProof tag: expected {:#x}, found {:#x}",
                DICT_PROOF_TAG,
                tag
            );
        }
        self.proof = cell.checked_drain_reference()?;
        Ok(())
    }
}

/// consensus_extra_data#638eb292 flags:# gen_utime_ms:uint64 = ConsensusExtraData;
#[derive(Debug, Default, Clone)]
pub struct ConsensusExtraData {
    pub flags: u32,
    pub gen_utime_ms: u64,
}

impl ConsensusExtraData {
    pub const TAG: u32 = CONSENSUS_EXTRA_DATA_TAG;
}

impl Serializable for ConsensusExtraData {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        cell.append_u32(CONSENSUS_EXTRA_DATA_TAG)?;
        cell.append_u32(self.flags)?;
        cell.append_u64(self.gen_utime_ms)?;
        Ok(())
    }
}

impl Deserializable for ConsensusExtraData {
    fn read_from(&mut self, cell: &mut SliceData) -> Result<()> {
        let tag = cell.get_next_u32()?;
        if tag != CONSENSUS_EXTRA_DATA_TAG {
            fail!(
                "Invalid ConsensusExtraData tag: expected {:#x}, found {:#x}",
                CONSENSUS_EXTRA_DATA_TAG,
                tag
            );
        }
        self.flags = cell.get_next_u32()?;
        self.gen_utime_ms = cell.get_next_u64()?;
        Ok(())
    }
}
