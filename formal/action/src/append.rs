// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Verify the append contract used for unaligned cell windows.
use kani::any;

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
struct SmallData {
    data: [u8; EXACT_CAPACITY],
    len: usize,
    source: *const u8,
    pushed: bool,
}
impl SmallData {
    fn len(&self) -> usize {
        self.len
    }
    fn truncate(&mut self, n: usize) {
        self.len = self.len.min(n);
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        let next = self.len + bytes.len();
        assert!(next <= EXACT_CAPACITY);
        if self.pushed {
            assert!(bytes.len() == 1);
            self.data[self.len] = bytes[0];
        } else {
            // The hidden tail is pre-filled with the source. Expose only
            // the requested prefix after checking its identity and offset.
            assert!(self.len == 1 && bytes.as_ptr() == self.source);
            self.pushed = true;
        }
        self.len = next;
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..self.len]
    }
}

struct BuilderData {
    length_in_bits: usize,
    data: SmallData,
}
include!(concat!(env!("OUT_DIR"), "/append.rs"));

#[kani::proof]
#[kani::unwind(130)]
fn send_append() {
    let (prefix, count, n, pos) = observe(false);
    kani::cover!(count == 0 && n == 0, "no append");
    kani::cover!(prefix == 1 && count == 1022 && pos == 1022, "last bit");
    kani::cover!(prefix == 7 && count == 1016 && pos == 1023, "last padding");
}

// Use a second proof for fast fault injection. The unrestricted proof
// above checks all legal sizes, including the last byte of a full cell.
#[kani::proof]
#[kani::unwind(4)]
fn short_append() {
    let (prefix, count, _, pos) = observe(true);
    kani::cover!(prefix == 3 && count == 20 && pos == 23, "masked last bit");
    kani::cover!(prefix == 7 && count == 23 && pos == 24, "spill byte");
}

fn observe(short: bool) -> (usize, usize, usize, usize) {
    let prefix = (any::<u8>() & 7) as usize;
    kani::assume(prefix != 0);
    let first = any::<u8>() & (0xff << (8 - prefix));
    let mut bytes = [0u8; 128];
    let input: [u8; 128] = any();
    bytes[0] = first;
    bytes[1..].copy_from_slice(&input[..127]);
    let mut b = BuilderData {
        length_in_bits: prefix,
        data: SmallData { data: bytes, len: 1, source: input.as_ptr(), pushed: false },
    };
    let n = any::<u8>() as usize;
    let count = if short { 16 + (any::<u8>() & 7) as usize } else { any::<u16>() as usize };
    kani::assume(n <= 128 && count <= n * 8 && prefix + count <= 1023);
    let result = b.append_raw(&input[..n], count);
    assert!(result.is_ok());
    let size = prefix + count;
    assert!(b.length_in_bits == size);
    assert!(b.data.len == size.div_ceil(8));
    let pos = any::<u16>() as usize;
    if pos < b.data.len * 8 {
        let actual = b.data.data[pos / 8] & (128 >> (pos % 8)) != 0;
        let expected = if pos < prefix {
            first & (128 >> pos) != 0
        } else if pos < size {
            let j = pos - prefix;
            input[j / 8] & (128 >> (j % 8)) != 0
        } else {
            false
        };
        assert!(actual == expected);
    }
    (prefix, count, n, pos)
}
