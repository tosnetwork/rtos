// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! How a state is written: the label of an edge of a dictionary, an amount, and the text that a cell is hashed as.
#![allow(dead_code)]
mod cell;
#[allow(unused_parens)]
#[path = "../../rules/encoding.rs"]
mod rules;

/// Why something is refused is not told.
#[derive(Debug)]
pub struct Error;
pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

macro_rules! fail {
    ($($any:tt)*) => {
        return Err(crate::Error)
    };
}
pub(crate) use fail;

/// The bits that were written so far as one number, and the label where it was copied whole.
pub(crate) struct BuilderData {
    number: u128,
    width: usize,
    label: Option<usize>,
}
/// A label: how many bits it has, how many from the first one on are the same, and the first one.
pub(crate) struct SliceData {
    len: usize,
    run: usize,
    bit: bool,
}
impl SliceData {
    fn remaining_bits(&self) -> usize {
        self.len
    }
    fn get_bit(&self, at: usize) -> Result<bool> {
        assert!(at == 0 && self.len > 0);
        Ok(self.bit)
    }
    fn are_bits_same(&self, bit: bool, offset: usize, len: usize) -> bool {
        assert!(bit == self.bit && offset == 0 && len == self.len);
        len != 0 && self.run == len
    }
}
impl BuilderData {
    fn new() -> Self {
        Self { number: 0, width: 0, label: None }
    }
    /// The first `bits` bits of the bytes. More than 128 in all are not needed here.
    fn append_raw(&mut self, bytes: &[u8], bits: usize) -> Result<&mut Self> {
        assert!(self.label.is_none() && bits <= bytes.len() * 8 && self.width + bits <= 128);
        for (i, byte) in bytes.iter().enumerate() {
            let from_it = bits.saturating_sub(8 * i).min(8);
            if from_it > 0 {
                self.number = self.number << from_it | (*byte >> (8 - from_it)) as u128;
            }
        }
        self.width += bits;
        Ok(self)
    }
    fn append_bit_zero(&mut self) -> Result<&mut Self> {
        self.append_raw(&[0], 1)
    }
    fn append_bytestring(&mut self, label: &SliceData) -> Result<&mut Self> {
        assert!(self.label.is_none());
        self.label = Some(label.len);
        Ok(self)
    }
}
struct Coins(u128);
include!(concat!(env!("OUT_DIR"), "/written.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;

    fn ones(bits: usize) -> u128 {
        (1 << bits) - 1
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn a_label() {
        let most: usize = kani::any();
        kani::assume(most <= 1023);
        let key = SliceData { len: kani::any(), run: kani::any(), bit: kani::any() };
        kani::assume(key.len <= most && key.run <= key.len && (key.len == 0 || key.run > 0));
        // The number of bits that say any length up to `most`.
        let width: usize = kani::any();
        kani::assume(width <= 10 && most < 1 << width && (width == 0 || most >= 1 << (width - 1)));
        let written = hm_label(&key, most).unwrap();

        let same = key.run == key.len;
        let way = rules::label(same as u128, key.len as u128, width as u128);
        let len = key.len as u128;
        kani::cover!(way == 1 && most == 256, "a length as a number");
        if way == 2 {
            assert!(
                written.width == 3 + width
                    && written.number == (6 + key.bit as u128) << width | len
                    && written.label.is_none(),
                "one bit and how many of it"
            );
        } else {
            let (head, size) =
                if way == 1 { (2 << width | len, 2 + width) } else { (ones(key.len) << 1, key.len + 2) };
            // The bits themselves, copied or as one bit repeated.
            let copied = written.label == Some(key.len) && written.width == size && written.number == head;
            let repeated = same
                && written.label.is_none()
                && written.width == size + key.len
                && written.number == head << key.len | if key.bit { ones(key.len) } else { 0 };
            assert!(copied || repeated, "the length and the label");
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn an_amount() {
        let n: u128 = kani::any();
        let mut cell = BuilderData::new();
        let taken = Coins(n).write_to(&mut cell).is_ok();
        let bytes = rules::bytes((128 - n.leading_zeros()).into()) as usize;
        kani::cover!(taken && bytes == 15, "a long amount");
        assert_eq!(taken, bytes < 16, "which amounts are written");
        if taken {
            assert!(
                cell.width == 4 + 8 * bytes && cell.number == (bytes as u128) << (8 * bytes) | n,
                "the length in bytes, and the bytes"
            );
        }
    }
}
