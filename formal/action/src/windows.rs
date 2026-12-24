// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Slice boundaries and child order around the two rewritten send fields.
use kani::any;
use std::ops::Range;

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}

// Observe child identity, including equal children at different indices.
// Cell contents and the storage failure of each lookup are inputs.
#[derive(Clone, Copy, Default)]
struct Cell {
    token: u8,
    kind: u8,
    bits: u16,
    count: u8,
    children: [u8; 4],
    unavailable: u8,
}
impl Cell {
    fn cell_type(&self) -> CellType {
        self.kind
    }
    fn references_count(&self) -> usize {
        self.count as usize
    }
    fn bit_length(&self) -> usize {
        self.bits as usize
    }
    fn reference(&self, index: usize) -> Result<Cell> {
        if index >= self.count as usize || self.unavailable & (1 << index) != 0 {
            return Err(());
        }
        Ok(Cell { token: self.children[index], ..Cell::default() })
    }
}

type CellType = u8;
#[derive(Clone)]
enum InternalData {
    Cell(Cell),
    #[allow(dead_code)]
    Data,
}
#[derive(Clone)]
struct SliceData {
    data: InternalData,
    data_window: Range<usize>,
    references_window: Range<usize>,
}

// The recording builder sees the original bit interval and four child slots.
// It does not implement byte realignment or cell allocation.
struct BuilderData {
    bits: Range<usize>,
    references: smallvec::SmallVec,
    cell_type: CellType,
}
mod smallvec {
    use super::Cell;
    #[derive(Default)]
    pub(super) struct SmallVec {
        pub(super) slots: [u8; 4],
        pub(super) len: usize,
    }
    impl SmallVec {
        pub(super) fn new() -> Self {
            Self::default()
        }
        pub(super) fn push(&mut self, cell: Cell) {
            self.slots[self.len] = cell.token;
            self.len += 1;
        }
    }
}
impl SliceData {
    fn remaining_data(self) -> Result<BuilderData> {
        Ok(BuilderData {
            bits: self.data_window,
            references: smallvec::SmallVec::new(),
            cell_type: 0,
        })
    }
}
include!(concat!(env!("OUT_DIR"), "/windows.rs"));

fn check(slice: &SliceData, input: &Cell, bits: Range<usize>, refs: Range<usize>) -> bool {
    assert!(slice.data_window == bits);
    assert!(slice.references_window == refs);
    assert!(slice.remaining_bits() == bits.end - bits.start);
    assert!(slice.remaining_references() == refs.end - refs.start);
    assert!(slice.is_empty_cell() == (bits.start == bits.end && refs.start == refs.end));
    let built = slice.as_builder();
    let mask = (1u8 << refs.end) - (1u8 << refs.start);
    assert!(built.is_ok() == (input.unavailable & mask == 0));
    if let Ok(builder) = built {
        assert!(builder.cell_type == input.kind);
        assert!(builder.bits == bits);
        let out = builder.references;
        assert!(out.len == refs.end - refs.start);
        for i in 0..out.len {
            assert!(out.slots[i] == input.children[refs.start + i]);
        }
        true
    } else {
        false
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn send_windows() {
    let input = Cell {
        token: 0,
        kind: any(),
        bits: any(),
        count: any(),
        children: any(),
        unavailable: any(),
    };
    let bits = input.bits as usize;
    let refs = input.count as usize;
    kani::assume(bits <= 1023 && refs <= 4);
    let original = SliceData::load_cell(input).unwrap();
    assert!(original.data_window == (0..bits));
    assert!(original.references_window == (0..refs));

    // Model the cursor after parsing addresses and currency. Its position
    // is independent of the two length nibbles and all child identities.
    let pos = any::<u16>() as usize;
    let cut = any::<u8>() as usize;
    kani::assume(pos <= bits && cut <= refs);
    let mut rest = original.clone();
    rest.move_by(pos).unwrap();
    rest.references_window.start = cut;

    // Draining a clone must consume one slot even on a storage error.
    // Underflow at the end of the window consumes nothing.
    let mut header = rest.clone();
    let child = header.checked_drain_reference();
    let present = cut < refs;
    let readable = present && input.unavailable & (1 << cut) == 0;
    assert!(child.is_ok() == readable);
    if let Ok(c) = child {
        assert!(c.token == input.children[cut]);
    }
    assert!(header.references_window.start == cut + present as usize);
    assert!(header.references_window.end == refs && header.data_window == (pos..bits));

    let mut prefix = original;
    prefix.shrink_by_remainder(&rest);
    let front = check(&prefix, &input, 0..pos, 0..cut);
    let flags = any::<u8>() as usize;
    let fee = any::<u8>() as usize;
    kani::assume(flags < 16 && fee < 16);
    let span = 8 + 8 * (flags + fee);
    let fits = pos + span <= bits;
    let moved = rest.move_by(span);
    assert!(moved.is_ok() == fits);
    let start = if fits { pos + span } else { pos };
    let back = check(&rest, &input, start..bits, cut..refs);

    kani::cover!(bits == 0 && refs == 0 && !fits);
    kani::cover!(bits == 1023 && refs == 4 && cut == 2 && fits && front && back);
    kani::cover!(cut == 0 && refs == 4 && back && fits);
    kani::cover!(cut == 4 && front && fits);
    kani::cover!(cut == 3 && readable && child.is_ok());
    kani::cover!(cut == 4 && child.is_err());
    kani::cover!(present && !readable && !back && front && fits);
    kani::cover!(!front && back && fits);
    kani::cover!(pos % 8 == 7 && span == 248 && start == bits && fits);
    kani::cover!(pos != 0 && span == 8 && pos + span == bits && fits);
    kani::cover!(pos + span == bits + 1 && !fits);
    kani::cover!(
        refs == 2 && cut == 1 && input.children[0] == input.children[1] && fits && front && back
    );
}
