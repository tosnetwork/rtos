// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Ordinary send builder finalization through the raw cell constructor boundary.
use kani::any;
use std::cmp::min;
use std::ops::{BitOr, BitOrAssign};

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
mod log {
    pub(super) fn invalid_mask() {
        panic!("unreachable level-mask error")
    }
    macro_rules! error {
        ($($t:tt)*) => {
            log::invalid_mask()
        };
    }
    pub(super) use error;
}

mod smallvec {
    pub(super) struct SmallVec<T> {
        pub bytes: T,
        pub len: usize,
    }
    impl<const N: usize> SmallVec<[u8; N]> {
        pub fn new() -> Self {
            Self { bytes: [0; N], len: 0 }
        }
        pub fn push(&mut self, byte: u8) {
            self.bytes[self.len] = byte;
            self.len += 1;
        }
        pub fn pop(&mut self) -> Option<u8> {
            self.len = self.len.checked_sub(1)?;
            Some(self.bytes[self.len])
        }
        pub fn truncate(&mut self, n: usize) {
            self.len = self.len.min(n);
        }
        pub fn extend_from_slice(&mut self, src: &[u8]) {
            self.bytes[self.len..self.len + src.len()].copy_from_slice(src);
            self.len += src.len();
        }
    }
    impl<const N: usize> std::ops::Deref for SmallVec<[u8; N]> {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            &self.bytes[..self.len]
        }
    }
}

#[derive(Copy, Clone, PartialEq)]
enum CellType {
    Unknown,
    Ordinary,
    PrunedBranch,
    LibraryReference,
    MerkleProof,
    MerkleUpdate,
}

#[derive(Copy, Clone, PartialEq)]
struct Child {
    token: u8,
    mask: u8,
}
impl Child {
    fn level_mask(&self) -> LevelMask {
        LevelMask::with_mask(self.mask)
    }
    fn hash(&self, _: usize) -> [u8; 32] {
        panic!("ordinary builder requested a special-cell digest")
    }
}
struct Links {
    children: [Child; 4],
    used: usize,
}
impl Links {
    fn as_slice(&self) -> &[Child] {
        &self.children[..self.used]
    }
    fn iter(&self) -> std::slice::Iter<'_, Child> {
        self.as_slice().iter()
    }
    fn len(&self) -> usize {
        self.used
    }
}
struct BuilderData {
    data: smallvec::SmallVec<[u8; 128]>,
    length_in_bits: usize,
    references: Links,
    cell_type: CellType,
}
impl BuilderData {
    // Newer finalize implementations delegate the two exotic branches.
    fn check_merkle_children(&self) -> Result<()> {
        panic!("ordinary builder requested Merkle checks")
    }
    fn references(&self) -> &[Child] {
        self.references.as_slice()
    }
    fn bits_used(&self) -> usize {
        self.length_in_bits
    }
}
// Neither optional stored depths nor exotic decoding is reachable for
// the ordinary, unpacked constructor input under test.
struct CellDepthLimitExceeded {
    depth: u16,
    limit: u16,
}
impl From<CellDepthLimitExceeded> for () {
    fn from(_: CellDepthLimitExceeded) {
        panic!("unexpected stored depth")
    }
}
fn depth(_: &[u8], _: usize) -> u16 {
    panic!("unexpected depth read")
}
impl TryFrom<u8> for CellType {
    type Error = ();
    fn try_from(_: u8) -> Result<Self> {
        panic!("unexpected exotic cell")
    }
}

struct Cell {
    raw: smallvec::SmallVec<[u8; 268]>,
    links: Links,
}
impl Cell {
    fn with_data_and_refs(
        buf: &[u8],
        unbounded: bool,
        refs: &[Child],
        bound: Option<u16>,
        extra: Option<()>,
    ) -> Result<Self> {
        assert!(!unbounded && bound == Some(1024) && extra.is_none());
        let info = Self::check_data(buf, unbounded)?;
        assert!(refs_count(buf) == refs.len());
        assert!(info.d1 == buf[0] && info.d2 == buf[1]);
        assert!(info.data.len() == buf.len() - 2 && info.data.as_ptr() == buf[2..].as_ptr());
        assert!(info.bit_len == bit_len(buf));
        let mut raw = smallvec::SmallVec::new();
        raw.extend_from_slice(buf);
        let mut links = Links { children: [Child { token: 0, mask: 0 }; 4], used: refs.len() };
        links.children[..refs.len()].copy_from_slice(refs);
        Ok(Self { raw, links })
    }
}

include!(concat!(env!("OUT_DIR"), "/image.rs"));

#[kani::proof]
#[kani::unwind(6)]
fn send_image() {
    let n = any::<u16>() as usize;
    let count = any::<u8>() as usize;
    kani::assume(n <= 1023 && count <= 4);
    let children = std::array::from_fn(|_| Child { token: any(), mask: any::<u8>() & 7 });
    let bytes: [u8; 128] = any();
    let i = any::<u16>() as usize;
    let mask = observe(n, count, children, bytes, i);
    kani::cover!(n == 0 && count == 0);
    kani::cover!(n == 0 && count == 4 && mask == 7);
    kani::cover!(n == 1 && i == 0 && bytes[0] == 255);
    kani::cover!(n == 1 && i == 1 && bytes[0] == 0);
    kani::cover!(n == 1 && i == 7 && bytes[0] == 255);
    kani::cover!(n == 7 && i == 7 && bytes[0] == 0);
    kani::cover!(n == 8 && bytes[0] == 0 && i == 7);
    kani::cover!(n == 9 && i == 8 && bytes[1] == 128);
    kani::cover!(
        count == 4
            && mask == 7
            && children[0].mask == 1
            && children[1].mask == 2
            && children[2].mask == 4
    );
    kani::cover!(count == 4 && children[0] == children[3] && children[0] != children[2]);
    kani::cover!(n == 1016 && count == 4 && i == 1015);
    kani::cover!(n == 1017 && i == 1023 && bytes[127] == 255);
    kani::cover!(n == 1022 && i == 1022 && bytes[127] == 0);
    kani::cover!(n == 1023 && count == 0 && i == 1022 && mask == 0);
    kani::cover!(n == 1023 && count == 4 && i == 1023 && mask == 7);
}

// Two fixed inputs exercise all eight injected faults. The full proof
// above quantifies over the lengths, contents, children and observed bit.
#[kani::proof]
#[kani::unwind(6)]
fn short_image() {
    let children = [1, 2, 4, 0].map(|mask| Child { token: mask, mask });
    if any::<bool>() {
        let mask = observe(8, 4, children, [0; 128], 7);
        kani::cover!(mask == 7);
    } else {
        let mask = observe(15, 0, children, [0; 128], 14);
        kani::cover!(mask == 0);
    }
}

fn observe(n: usize, count: usize, children: [Child; 4], bytes: [u8; 128], i: usize) -> u8 {
    let len = n.div_ceil(8);
    let cell = BuilderData {
        data: smallvec::SmallVec { bytes, len },
        length_in_bits: n,
        references: Links { children, used: count },
        cell_type: CellType::Ordinary,
    }
    .into_cell()
    .unwrap();
    let buf = &cell.raw[..];
    let mut mask = 0;
    assert!(cell.links.used == count);
    for i in 0..count {
        assert!(cell.links.children[i] == children[i]);
        mask |= children[i].mask;
    }
    assert!(buf.len() == len + 2);
    assert!(buf[0] as usize == 32 * mask as usize + count);
    assert!(buf[1] as usize == len + n / 8);
    assert!(refs_count(buf) == count && level_mask(buf).mask() == mask);
    assert!(!store_hashes(buf) && !exotic(buf));
    assert!(bit_len(buf) == n && full_len(buf) == buf.len());
    if i < len * 8 {
        let actual = cell_data(buf)[i / 8] & (128 >> (i % 8)) != 0;
        let expected = if i < n { bytes[i / 8] & (128 >> (i % 8)) != 0 } else { i == n };
        assert!(actual == expected);
    }
    mask
}
