// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Storage and observation for the send decoder's bit-window copy.
use kani::any;
use std::ops::{Deref, DerefMut, Range};

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}

type SmallData = smallvec::SmallVec;
mod smallvec {
    use super::*;
    #[derive(Clone)]
    pub(super) struct SmallVec {
        pub(super) bytes: [u8; EXACT_CAPACITY],
        pub(super) len: usize,
    }
    impl SmallVec {
        pub(super) const fn new_const() -> Self {
            Self { bytes: [0; EXACT_CAPACITY], len: 0 }
        }
        pub(super) fn new() -> Self {
            Self::new_const()
        }
        pub(super) fn from_slice(slice: &[u8]) -> Self {
            let mut out = Self::new();
            out.bytes[..slice.len()].copy_from_slice(slice);
            out.len = slice.len();
            out
        }
        pub(super) fn truncate(&mut self, len: usize) {
            self.len = len.min(self.len);
        }
        pub(super) fn reserve_exact(&self, extra: usize) {
            assert!(self.len + extra <= EXACT_CAPACITY);
        }
    }
    impl Deref for SmallVec {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
    }
    impl DerefMut for SmallVec {
        fn deref_mut(&mut self) -> &mut [u8] {
            &mut self.bytes[..self.len]
        }
    }
}
struct Cell(SmallData);
impl Cell {
    fn data(&self) -> &[u8] {
        &self.0
    }
}
enum CellType {
    Ordinary,
}
enum InternalData {
    Cell(Cell),
    Data(SmallData, usize),
}
struct BuilderData {
    data: SmallData,
    length_in_bits: usize,
    references: SmallData,
    cell_type: CellType,
}
struct SliceData {
    data: InternalData,
    data_window: Range<usize>,
}
include!(concat!(env!("OUT_DIR"), "/copy.rs"));

// Observe a single bit throughout the append contract, including padding.
thread_local! {
    static PROBE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static APPEND: std::cell::Cell<Option<(usize, bool)>> = const { std::cell::Cell::new(None) };
}
impl BuilderData {
    fn append_raw(&mut self, tail: &[u8], bits: usize) -> Result<&mut Self> {
        // Discharge the input conditions of append::send_append.
        assert!((1..8).contains(&self.length_in_bits));
        assert!(self.data.len() == 1 && self.data[0] << self.length_in_bits == 0);
        assert!(tail.len() <= EXACT_CAPACITY);
        assert!(bits <= tail.len() * 8);
        assert!(self.length_in_bits + bits <= Self::bits_capacity());
        let pos = PROBE.get();
        let j = pos.saturating_sub(self.length_in_bits);
        let bit = j < bits && tail[j / 8] & (128 >> (j % 8)) != 0;
        assert!(APPEND.replace(Some((bits, bit))).is_none());
        Ok(self)
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn send_copy() {
    let bytes: [u8; 128] = any();
    let size = any::<u16>() as usize;
    let start = any::<u16>() as usize;
    let end = any::<u16>() as usize;
    kani::assume(start <= end && end <= size && size <= 1023);
    let len = size.div_ceil(8);
    let input = SmallData { bytes, len };
    let data = InternalData::Cell(Cell(input));
    let i = any::<u16>() as usize;
    PROBE.set(i);
    let output = SliceData { data, data_window: start..end }.remaining_data().unwrap();
    let width = end - start;
    // with_raw must clear unused low bits before even a zero-bit append.
    if output.length_in_bits % 8 != 0 {
        let used = output.length_in_bits % 8;
        let last = output.data[output.length_in_bits / 8];
        assert!(last << used == 0);
    }
    let (extra, appended) = APPEND.get().unwrap_or_default();
    assert!(output.length_in_bits + extra == width);
    assert!(output.data.len() == output.length_in_bits.div_ceil(8));
    if i < width.div_ceil(8) * 8 {
        let bit = if i < output.length_in_bits || APPEND.get().is_none() {
            output.data[i / 8] & (128 >> (i % 8)) != 0
        } else {
            appended
        };
        let k = start + i;
        let expected = i < width && bytes[k / 8] & (128 >> (k % 8)) != 0;
        assert!(bit == expected);
    }
    kani::cover!(size == 0, "empty");
    kani::cover!(start == 1023 && end == start, "empty suffix");
    kani::cover!(start == 1022 && end == 1023 && i == 0, "final bit");
    kani::cover!(width == 1023 && i == 1023, "final padding");
    kani::cover!(start == 1 && end == 9 && i == 7, "first appended bit");
    kani::cover!(start == 7 && end == 1023 && i == 1015, "last appended bit");
    kani::cover!(start == 7 && end == 10 && i == 6, "appended padding");
    kani::cover!(start == 3 && end == 8 && extra == 0 && APPEND.get().is_some(), "empty append");
    kani::cover!(width == 1023, "full");
    kani::cover!(start == 13 && end == 15, "sub-byte");
    kani::cover!(start == 8 && width == 17, "aligned");
    kani::cover!(start == 5 && end == 16 && i == 2, "last prefix bit");
    kani::cover!(start == 1 && end == 1023, "long unaligned");
}
