// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Bit-level contract of the production SliceData readers used for send fields.
use kani::any;
use std::{mem, ops::Range};

type Result<T> = std::result::Result<T, ()>;
macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
macro_rules! error {
    ($($t:tt)*) => {
        ()
    };
}

struct SliceData {
    bytes: [u8; 128],
    size: usize,
    data_window: Range<usize>,
}
impl SliceData {
    fn storage(&self) -> &[u8] {
        &self.bytes[..self.size]
    }
}

include!(concat!(env!("OUT_DIR"), "/wire.rs"));
include!(concat!(env!("OUT_DIR"), "/send_tag.rs"));

// A universally chosen bit of the result must equal the corresponding
// big-endian input bit. Use a single bit instead of a second byte decoder.
fn field(input: &[u8; 128], pos: usize, width: usize, value: u64) -> bool {
    if width < 64 && value >> width != 0 {
        return false;
    }
    let j = any::<u8>() as usize;
    if j >= width {
        return true;
    }
    let source = pos + j;
    let high = input[source / 8] & (0x80 >> (source % 8)) != 0;
    high == (value & (1u64 << (width - 1 - j)) != 0)
}

#[kani::proof]
#[kani::unwind(10)]
fn send_fields() {
    let size = any::<u8>() as usize;
    let start = any::<u16>() as usize;
    let end = any::<u16>() as usize;
    kani::assume(size <= 128 && start <= end && end <= 1023 && end <= 8 * size);
    let input = any();
    let mut slice = SliceData { bytes: input, size, data_window: start..end };
    let left = end - start;
    let kind: u8 = any();
    kani::assume(kind <= 3);
    let width = any::<u8>() as usize;
    let shifted = start % 8 != 0;
    let consumed = match kind {
        0 => {
            let tag = slice.get_next_u32();
            assert!(tag.is_ok() == (left >= 32));
            if let Ok(tag) = tag {
                assert!(field(&input, start, 32, tag as u64));
                assert!(slice.data_window.start == start + 32);
                let mode = slice.get_next_byte();
                assert!(mode.is_ok() == (left >= 40));
                kani::cover!(tag == ACTION_SEND_MSG && mode == Ok(3) && shifted && left == 40);
                kani::cover!(tag == ACTION_SEND_MSG && left == 39 && mode.is_err());
                if let Ok(mode) = mode {
                    assert!(field(&input, start + 32, 8, mode as u64));
                    40
                } else {
                    32
                }
            } else {
                0
            }
        }
        1 => {
            let bit = slice.get_next_bit();
            assert!(bit.is_ok() == (left > 0));
            if let Ok(bit) = bit {
                assert!(field(&input, start, 1, bit as u64));
                1
            } else {
                0
            }
        }
        2 => {
            let byte = slice.get_next_byte();
            assert!(byte.is_ok() == (left >= 8));
            if let Ok(byte) = byte {
                assert!(field(&input, start, 8, byte as u64));
                8
            } else {
                0
            }
        }
        _ => {
            let number = slice.get_next_int(width);
            assert!(number.is_ok() == (width <= 64 && width <= left));
            if let Ok(number) = number {
                assert!(field(&input, start, width, number));
                width
            } else {
                0
            }
        }
    };
    assert!(slice.data_window.start == start + consumed);
    assert!(slice.data_window.end == end && slice.remaining_bits() == left - consumed);
    kani::cover!(kind == 0 && left == 31);
    kani::cover!(kind == 1 && start == 1022 && consumed == 1);
    kani::cover!(kind == 2 && start == 7 && left == 8);
    kani::cover!(kind == 2 && shifted && left == 7);
    kani::cover!(kind == 3 && width == 0 && size == 0);
    kani::cover!(kind == 3 && width == 3 && start == 1 && size == 1 && left == 3);
    kani::cover!(kind == 3 && width == 4 && start == 6 && left == 4);
    kani::cover!(kind == 3 && width == 64 && shifted && left == 64);
    kani::cover!(kind == 3 && width == 65 && left > 65);
}
