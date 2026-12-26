// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What a cell is hashed as. The hasher keeps where each piece of the text comes from.
use crate::{fail, Error, Result};
use std::cmp::max;

mod log {
    macro_rules! error {
        ($($any:tt)*) => {
            assert!(false, "an impossible level")
        };
    }
    pub(crate) use error;
}

/// A list with room for all that is ever put into it. What is copied behind its items is kept as where it comes from,
/// so that no copy of a length that is not known is left to the verifier.
mod smallvec {
    pub(crate) trait Array {
        type Item;
        const ROOM: usize;
    }
    impl<T, const N: usize> Array for [T; N] {
        type Item = T;
        const ROOM: usize = N;
    }
    pub(crate) struct SmallVec<A: Array>(Vec<A::Item>, pub(super) Option<(*const A::Item, usize)>);
    impl<A: Array> SmallVec<A> {
        pub(crate) fn new() -> Self {
            Self(Vec::with_capacity(A::ROOM), None)
        }
        pub(crate) fn of(items: Vec<A::Item>) -> Self {
            assert!(items.len() <= A::ROOM);
            Self(items, None)
        }
        pub(crate) fn push(&mut self, item: A::Item) {
            assert!(self.0.len() < A::ROOM && self.1.is_none());
            self.0.push(item)
        }
        pub(crate) fn pop(&mut self) -> Option<A::Item> {
            self.0.pop()
        }
        pub(crate) fn truncate(&mut self, len: usize) {
            self.0.truncate(len)
        }
        pub(crate) fn extend_from_slice(&mut self, items: &[A::Item])
        where
            A::Item: Copy,
        {
            assert!(self.0.len() + items.len() <= A::ROOM && self.1.is_none());
            self.1 = Some((items.as_ptr(), items.len()));
        }
    }
    impl<A: Array> std::ops::Deref for SmallVec<A> {
        type Target = [A::Item];
        fn deref(&self) -> &[A::Item] {
            &self.0
        }
    }
    impl<A: Array> IntoIterator for SmallVec<A> {
        type Item = A::Item;
        type IntoIter = std::vec::IntoIter<A::Item>;
        fn into_iter(self) -> Self::IntoIter {
            self.0.into_iter()
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum CellType {
    Unknown,
    Ordinary,
    PrunedBranch,
    LibraryReference,
    MerkleProof,
    MerkleUpdate,
}
#[derive(Clone, Copy)]
pub struct LevelMask(u8);
pub struct UInt256([u8; 32]);
impl UInt256 {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
pub struct CellDepthLimitExceeded {
    pub depth: u16,
    pub limit: u16,
}
impl From<CellDepthLimitExceeded> for Error {
    fn from(_: CellDepthLimitExceeded) -> Self {
        Self
    }
}
pub struct Cell;

/// A piece of the text: where it was, how long it is, and its bytes if there are two.
#[derive(Clone, Copy)]
struct Piece {
    at: *const u8,
    len: usize,
    two: [u8; 2],
}
const PIECES: usize = 2 + 2 * 4;
static mut TEXT: [Piece; PIECES] = [Piece { at: std::ptr::null(), len: 0, two: [0; 2] }; PIECES];
static mut PUT: usize = 0;
static mut HASHED: usize = 0;
struct Sha256;
struct Digest([u8; 32]);
impl Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }
}
impl Sha256 {
    fn new() -> Self {
        Self
    }
    fn update(&mut self, bytes: impl AsRef<[u8]>) {
        let bytes = bytes.as_ref();
        let two = if bytes.len() == 2 { [bytes[0], bytes[1]] } else { [0; 2] };
        // SAFETY: there is one thread.
        unsafe {
            assert!(PUT < PIECES && HASHED == 0);
            TEXT[PUT] = Piece { at: bytes.as_ptr(), len: bytes.len(), two };
            PUT += 1;
        }
    }
    fn finalize(self) -> Digest {
        // SAFETY: there is one thread.
        unsafe { HASHED += 1 };
        Digest([0; 32])
    }
}
include!(concat!(env!("OUT_DIR"), "/cell.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::rules;

    struct Refs {
        hashes: [UInt256; 4],
        depths: [u16; 4],
    }
    impl RefsHashes for Refs {
        fn hash(&self, at: usize, _: usize) -> &UInt256 {
            &self.hashes[at]
        }
        fn depth(&self, at: usize, _: usize) -> u16 {
            self.depths[at]
        }
    }

    /// The last byte of `bits` bits: those that are left, a one, and noughts.
    fn filled(last: u8, over: usize) -> u8 {
        ((last as u16 >> (8 - over) << 1 | 1) << (7 - over)) as u8
    }

    /// A cell of bits becomes its two first bytes and its data, filled up to whole bytes.
    #[kani::proof]
    #[kani::unwind(130)]
    fn a_cell() {
        let bits: usize = kani::any();
        kani::assume(bits <= 1023);
        let (whole, over) = (bits / 8, bits % 8);
        let bytes: [u8; 128] = kani::any();
        let mut data = smallvec::SmallVec::<[u8; 128]>::of(bytes.to_vec());
        data.truncate(whole + (over != 0) as usize);
        let library: bool = kani::any();
        let kind = if library { CellType::LibraryReference } else { CellType::Ordinary };
        let cells: usize = kani::any();
        kani::assume(cells <= 4);
        append_tag(&mut data, bits);
        let raw = Cell::build_data(&data, kind, 0, cells, None).unwrap();
        kani::cover!(cells == 4 && over == 3 && whole == 127, "a full cell");
        assert_eq!(raw[0] as u128, rules::first(cells as u128, library as u128), "the first byte");
        assert_eq!(raw[1] as u128, rules::second(bits as u128), "the second byte");
        assert!(
            raw.len() == 2 && raw.1 == Some((data.as_ptr(), whole + (over != 0) as usize)),
            "as many bytes of the data as hold the bits"
        );
        let any: usize = kani::any();
        kani::assume(any < whole);
        assert_eq!(data[any], bytes[any], "the whole bytes of the data");
    }

    /// The last byte on its own, where there may be no whole one.
    #[kani::proof]
    #[kani::unwind(130)]
    fn a_last_byte() {
        let bits: usize = kani::any();
        kani::assume(bits <= 1023 && bits % 8 != 0);
        let bytes: [u8; 128] = kani::any();
        let mut data = smallvec::SmallVec::<[u8; 128]>::of(bytes.to_vec());
        data.truncate(bits / 8 + 1);
        append_tag(&mut data, bits);
        kani::cover!(bits == 1023, "one bit is free");
        assert_eq!(data.len(), bits / 8 + 1, "no byte more");
        assert_eq!(data[bits / 8], filled(bytes[bits / 8], bits % 8), "the last bits are filled up");
    }

    /// The text of a cell that holds no pruned one: the first two bytes, the data, how deep the cells in it are, and
    /// their hashes.
    #[kani::proof]
    #[kani::unwind(130)]
    fn a_text() {
        let bits: usize = kani::any();
        kani::assume(bits <= 1023);
        let (whole, over) = (bits / 8, bits % 8);
        let library: bool = kani::any();
        let cells: usize = kani::any();
        kani::assume(cells <= 4 && (!library || bits >= 8));
        const HEAD: usize = 2 + SHA256_SIZE + DEPTH_SIZE;
        let mut content: [u8; HEAD + 128] = kani::any();
        content[0] = rules::first(cells as u128, library as u128) as u8;
        content[1] = rules::second(bits as u128) as u8;
        if library {
            kani::assume(content[HEAD] == 2);
        }
        if over != 0 {
            // `a_last_byte`.
            let last = content[HEAD + whole];
            kani::assume(last == filled(last, over));
        }
        let depths: [u16; 4] = kani::any();
        let refs = Refs { hashes: [const { UInt256([0; 32]) }; 4], depths };
        let (first, second) = (content[0], content[1]);
        let at = content.as_mut_ptr();
        // SAFETY: there is room for one hash, one depth and the data.
        let taken = unsafe { Cell::compute_hashes(at, &refs, cells, MAX_DEPTH) }.is_ok();
        let shallow = depths.iter().take(cells).all(|depth| *depth < 1024);
        assert_eq!(taken, shallow, "only a cell that is too deep is refused");
        kani::cover!(taken && cells == 4 && over == 3, "a cell with four in it");
        if taken {
            // SAFETY: there is one thread.
            let (text, put, hashed) = unsafe { (TEXT, PUT, HASHED) };
            assert!(hashed == 1 && put == 2 + 2 * cells, "one text of so many pieces");
            assert!(text[0].len == 2 && text[0].two == [first, second], "the first two bytes");
            assert!(
                text[1].at == unsafe { at.add(HEAD) } as *const u8
                    && text[1].len == whole + (over != 0) as usize,
                "the data"
            );
            for i in 0..cells {
                let (depth, hash) = (text[2 + i], text[2 + cells + i]);
                assert!(
                    depth.len == 2 && depth.two == [(depths[i] >> 8) as u8, depths[i] as u8],
                    "how deep the cells in it are"
                );
                assert!(hash.len == 32 && hash.at == refs.hashes[i].0.as_ptr(), "the hashes of the cells in it");
            }
        }
    }
}
