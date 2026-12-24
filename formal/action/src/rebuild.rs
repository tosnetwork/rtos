// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Serialization of the replacement fields and reattachment of the suffix.
use kani::any;
type Result<T> = std::result::Result<T, ()>;
type Cell = u8;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
trait Serializable {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()>;
}

#[derive(Clone)]
struct Refs {
    slots: [Cell; 4],
    len: usize,
}
impl Refs {
    fn as_slice(&self) -> &[Cell] {
        &self.slots[..self.len]
    }
    fn push(&mut self, id: Cell) {
        self.slots[self.len] = id;
        self.len += 1;
    }
}
#[derive(Clone)]
struct Bytes {
    storage: [u8; 128],
    occupied: Option<usize>,
}
impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.storage[..self.occupied.unwrap()]
    }
}
#[derive(Clone)]
struct BuilderData {
    data: Bytes,
    length_in_bits: usize,
    references: Refs,
    probe: usize,
    observed: bool,
}
struct SliceData(BuilderData);
impl SliceData {
    fn as_builder(&self) -> Result<BuilderData> {
        Ok(self.0.clone())
    }
}
impl BuilderData {
    // The post-write byte array is never read. Only the immutable suffix
    // supplies data(). Track an arbitrary destination bit across appends.
    fn append_raw(&mut self, src: &[u8], bits: usize) -> Result<&mut Self> {
        assert!(bits <= src.len() * 8);
        let end = self.length_in_bits + bits;
        if end > 1023 {
            return Err(());
        }
        if self.length_in_bits <= self.probe && self.probe < end {
            let j = self.probe - self.length_in_bits;
            self.observed = src[j / 8] & (128 >> (j % 8)) != 0;
        }
        // Reject reads that would require materializing a previously written bit.
        self.data.occupied = None;
        self.length_in_bits = end;
        Ok(self)
    }
}
include!(concat!(env!("OUT_DIR"), "/rebuild.rs"));

fn window(probe: usize) -> SliceData {
    let length_in_bits = any::<u16>() as usize;
    let len = any::<u8>() as usize;
    kani::assume(length_in_bits <= 1023 && len <= 4);
    let data: [u8; 128] = any();
    let observed = probe < length_in_bits && data[probe / 8] & (128 >> (probe % 8)) != 0;
    SliceData(BuilderData {
        data: Bytes { storage: data, occupied: Some(length_in_bits.div_ceil(8)) },
        length_in_bits,
        references: Refs { slots: any(), len },
        probe,
        observed,
    })
}

#[kani::proof]
#[kani::unwind(16)]
fn send_rebuild() {
    let i = any::<u16>() as usize;
    let prefix = window(i);
    let rest = window(i);
    let value = any::<u128>();
    let p = prefix.0.length_in_bits;
    let q = rest.0.length_in_bits;
    let a = prefix.0.references.len;
    let b = rest.0.references.len;
    let result = write(&prefix, value, &rest);
    if value >= 1u128 << 120 {
        assert!(result.is_err());
        kani::cover!(value == 1u128 << 120 && p + q == 0 && a + b == 0, "first invalid value");
        return;
    }
    // Count powers of 256 reached by the value, independently of leading_zeros.
    let mut n = 0usize;
    for j in 0..15 {
        n += (value >= 1u128 << (8 * j)) as usize;
    }
    let start = p + 8 + 8 * n;
    let end = start + q;
    let fits = end <= 1023 && a + b <= 4;
    assert!(result.is_ok() == fits);
    kani::cover!(p == 1020 && n == 0 && q == 0 && a + b == 0, "length overflow");
    kani::cover!(p == 1019 && n == 1 && q == 0 && a + b == 0, "payload overflow");
    kani::cover!(p == 1016 && n == 0 && q == 0 && a + b == 0, "fee overflow");
    kani::cover!(start <= 1023 && end == 1024 && a + b == 0, "suffix overflow");
    kani::cover!(end <= 1023 && a + b == 5, "reference overflow");
    if let Ok(out) = result {
        assert!(out.length_in_bits == end);
        assert!(out.references.len == a + b);
        for j in 0..a + b {
            let id =
                if j < a { prefix.0.references.slots[j] } else { rest.0.references.slots[j - a] };
            assert!(out.references.slots[j] == id);
        }
        if i < end {
            let want = if i < p {
                prefix.0.observed
            } else if i < p + 4 {
                n & (8 >> (i - p)) != 0
            } else if i < start - 4 {
                value & (1u128 << (start - 5 - i)) != 0
            } else if i < start {
                false
            } else {
                let k = i - start;
                (rest.0.data[k / 8] >> (7 - k % 8)) & 1 == 1
            };
            assert!(out.observed == want);
        }
        kani::cover!(i < p && prefix.0.observed, "prefix");
        kani::cover!(n == 0 && i == p, "empty flags");
        kani::cover!(n == 1 && i == p + 3 && value == 4, "sentinel length");
        kani::cover!(n == 15 && i == p + 4 && value == 1u128 << 112, "first payload bit");
        kani::cover!(n == 15 && i == start - 5 && value == (1u128 << 120) - 1, "last payload bit");
        kani::cover!(i == start - 1 && p % 8 == 7, "unaligned fee");
        kani::cover!(i == 1022 && end == 1023 && q > 0, "last suffix bit");
        kani::cover!(
            a == 2 && b == 2 && out.references.slots[1] == out.references.slots[2],
            "duplicate references"
        );
    }
}
