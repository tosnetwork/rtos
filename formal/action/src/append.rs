// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Verify the append contract used for replacement fields and suffixes.
use kani::any;

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
struct SmallData {
    data: [u8; 256],
    base: usize,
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
            self.data[self.base + self.len] = bytes[0];
        } else {
            // The hidden tail is pre-filled with the source. Expose only
            // the requested prefix after checking its identity and offset.
            assert!(self.base + self.len == 128 && bytes.as_ptr() == self.source);
            self.pushed = true;
        }
        self.len = next;
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[self.base..self.base + self.len]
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
    let (ok, prefix, count, n, i) = observe(false);
    kani::cover!(ok && count == 0 && n == 0 && prefix == 1, "no append");
    kani::cover!(ok && prefix == 1 && count == 1022 && i == 1022, "last bit");
    kani::cover!(ok && prefix == 7 && count == 1016 && i == 1023, "last suffix padding");
    kani::cover!(ok && prefix == 0 && count == 1023 && i == 1023, "full aligned padding");
    kani::cover!(ok && prefix == 1016 && count == 7 && i == 1022, "last partial byte");
    kani::cover!(ok && prefix == 1019 && count == 4 && i == 1022, "last length nibble");
    kani::cover!(ok && prefix == 15 && count == 120 && i == 134, "maximal flags");
    kani::cover!(ok && prefix == 15 && count == 119 && i == 133, "suffix spill");
    kani::cover!(ok && prefix == 17 && count == 1006 && i == 1023, "last padding");
    kani::cover!(ok && prefix == 1023 && count == 0 && n == 0, "empty at capacity");
    kani::cover!(!ok && prefix == 1023 && count == 1 && n == 1, "over capacity");
    kani::cover!(!ok && prefix == 0 && count == 9 && n == 1, "short source");
    kani::cover!(!ok && prefix == 500 && count == 65535 && n == 128, "both limits exceeded");
    kani::cover!(!ok && prefix == 1020 && count == 4 && n == 1, "nibble overrun");
    kani::cover!(ok && prefix == 8 && count == 8 && n == 128 && i == 15, "unused tail");
    kani::cover!(ok && prefix == 33 && count == 8 && i == 0, "earliest prefix bit");
    kani::cover!(ok && prefix == 511 && count == 1 && i == 510, "boundary prefix bit");
    kani::cover!(ok && prefix == 513 && count == 1 && i == 513, "boundary output bit");
}

// Keep two iterations for the faster fault-injection checks.
#[kani::proof]
#[kani::unwind(4)]
fn short_append() {
    let (ok, prefix, count, _, pos) = observe(true);
    kani::cover!(ok && prefix == 3 && count == 20 && pos == 23, "masked last bit");
    kani::cover!(ok && prefix == 7 && count == 23 && pos == 24, "spill byte");
    kani::cover!(ok && prefix == 1000 && count == 23 && pos == 1023, "aligned padding");
}

fn observe(short: bool) -> (bool, usize, usize, usize, usize) {
    let prefix = any::<u16>() as usize;
    let n = any::<u8>() as usize;
    let count = any::<u16>() as usize;
    kani::assume(prefix <= 1023 && n <= 128);
    if short {
        kani::assume((16..=23).contains(&count));
    }
    let len = prefix.div_ceil(8);
    let base = 128 - len;
    let mut prior: [u8; 128] = any();
    if prefix % 8 != 0 {
        prior[127] &= 0xff << (8 - prefix % 8);
    }
    let input: [u8; 128] = any();
    let mut bytes = [0u8; 256];
    bytes[..128].copy_from_slice(&prior);
    bytes[128..].copy_from_slice(&input);
    let mut b = BuilderData {
        length_in_bits: prefix,
        data: SmallData { data: bytes, base, len, source: input.as_ptr(), pushed: false },
    };
    let ok = b.append_raw(&input[..n], count).is_ok();
    assert!(ok == (count <= n * 8 && count <= 1023 - prefix));
    let size = if ok { prefix + count } else { prefix };
    assert!(b.length_in_bits == size);
    assert!(b.data.len == size.div_ceil(8));
    let i = any::<u16>() as usize;
    if i < b.data.len * 8 {
        let actual = b.data.data[base + i / 8] & (128 >> (i % 8)) != 0;
        let expected = if i < prefix {
            (prior[base + i / 8] >> (7 - i % 8)) & 1 == 1
        } else if i < size {
            let j = i - prefix;
            (input[j / 8] >> (7 - j % 8)) & 1 == 1
        } else {
            false
        };
        assert!(actual == expected);
    }
    (ok, prefix, count, n, i)
}
