// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Extra currency value admission given the result of the dictionary walk.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Leaf {
    // First 13 bits, left aligned. Only available bits may be observed.
    prefix: u16,
    bits: usize,
    refs: u8,
}
impl Leaf {
    fn get_next_int(&mut self, width: usize) -> Result<u64, ()> {
        assert_eq!(width, 5);
        self.bits = self.bits.checked_sub(width).ok_or(())?;
        let result = self.prefix >> 11;
        self.prefix <<= 5;
        Ok(result.into())
    }

    fn get_int(&self, width: usize) -> Result<u64, ()> {
        assert_eq!(width, 8);
        if self.bits < width {
            return Err(());
        }
        Ok((self.prefix >> 8).into())
    }

    fn move_by(&mut self, offset: usize) -> Result<(), ()> {
        self.bits = self.bits.checked_sub(offset).ok_or(())?;
        Ok(())
    }

    fn is_empty_cell(&self) -> bool {
        self.bits == 0 && self.refs == 0
    }
}

type Walk<'a> = Option<&'a [(u64, Leaf)]>;
struct ExtraCurrencyCollection<'a>(Option<Walk<'a>>);
impl<'a> ExtraCurrencyCollection<'a> {
    fn root(&self) -> Option<&Walk<'a>> {
        self.0.as_ref()
    }
}

pub(super) mod config_param_schema {
    use super::Walk;
    /// The walk ends without a result when it has to visit more nodes than the budget. One with n
    /// leaves has 2n - 1 nodes.
    pub(super) fn dictionary_leaves_within(
        rows: Walk<'_>,
        key_bits: usize,
        budget: usize,
    ) -> Walk<'_> {
        assert_eq!(key_bits, 32);
        rows.filter(|rows| rows.len() * 2 - 1 <= budget)
    }
}

include!(concat!(env!("OUT_DIR"), "/extras.rs"));

#[cfg(kani)]
fn acceptable(leaf: Leaf, strict: bool) -> bool {
    let length = usize::from(leaf.prefix) / 2048;
    let minimal = length != 0 && leaf.prefix & 0x07f8 != 0;
    leaf.bits == 5 + 8 * length && leaf.refs == 0 && (!strict || minimal)
}

#[cfg(kani)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Amounts {
    kind: u8,
    first: Leaf,
    last: Leaf,
}

#[cfg(kani)]
impl kani::Arbitrary for Amounts {
    fn any() -> Self {
        let leaf = || Leaf {
            prefix: kani::any(),
            bits: usize::from(kani::any::<u16>() & 1023),
            refs: kani::any::<u8>() % 5,
        };
        Self { kind: kani::any::<u8>() % 4, first: leaf(), last: leaf() }
    }
}

#[cfg(kani)]
impl Amounts {
    pub(super) fn validate(self, mode: ExtraCurrencyEncoding, budget: usize) -> bool {
        let rows = [(0, self.first), (u32::MAX as u64, self.last)];
        let root = match self.kind {
            0 => None,
            1 => Some(None),
            2 => Some(Some(&rows[..1])),
            _ => Some(Some(&rows[..])),
        };
        ExtraCurrencyCollection(root).values_are_valid(mode, budget)
    }

    // A strict, nonempty dictionary cannot lose a zero entry during normalization.
    pub(super) fn nonempty(self) -> bool {
        self.kind != 0
    }

    pub(super) fn walk_len(self) -> Result<usize, ()> {
        match self.kind {
            0 => Ok(0),
            1 => Err(()),
            2 => Ok(1),
            _ => Ok(2),
        }
    }

    pub(super) fn expected_count(self) -> Option<usize> {
        match self.kind {
            0 => Some(0),
            2 if acceptable(self.first, true) => Some(1),
            3 if acceptable(self.first, true) && acceptable(self.last, true) => Some(2),
            _ => None,
        }
    }

    pub(super) fn bad_second(self) -> bool {
        self.kind == 3 && acceptable(self.first, true) && !acceptable(self.last, true)
    }

    pub(super) fn nonminimal(self) -> bool {
        self.kind == 2 && acceptable(self.first, false) && !acceptable(self.first, true)
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn extra_values() {
    use ExtraCurrencyEncoding::{Strict, Structural};
    let amounts: Amounts = kani::any();
    let Amounts { kind, first: a, last: b } = amounts;
    let budget: usize = kani::any();
    let strict: bool = kani::any();
    let actual = amounts.validate(if strict { Strict } else { Structural }, budget);
    let expected = match kind {
        0 => true,
        1 => false,
        2 => budget >= 1 && acceptable(a, strict),
        _ => budget >= 3 && acceptable(a, strict) && acceptable(b, strict),
    };
    assert!(actual == expected);
    kani::cover!(kind == 0 && budget == 0 && actual);
    kani::cover!(kind == 1 && !actual);
    kani::cover!(kind == 2 && budget == 0 && acceptable(a, strict) && !actual);
    kani::cover!(kind == 2 && budget == 1 && strict && actual);
    kani::cover!(
        kind == 3 && budget == 2 && acceptable(a, strict) && acceptable(b, strict) && !actual
    );
    kani::cover!(kind == 3 && budget == 3 && strict && actual);
    kani::cover!(
        kind == 3 && budget == 1024 && acceptable(a, strict) && !acceptable(b, strict) && !actual
    );
    kani::cover!(kind == 2 && budget == 1 && a.bits == 4 && !actual);
    kani::cover!(kind == 2 && !strict && a.bits == 5 && actual);
    kani::cover!(
        kind == 2 && strict && acceptable(a, false) && a.bits == 5 && budget == 1 && !actual
    );
    kani::cover!(
        kind == 2 && strict && acceptable(a, false) && a.bits == 13 && budget == 1 && !actual
    );
    kani::cover!(kind == 2 && !strict && a.bits == 13 && a.prefix & 0x07f8 == 0 && actual);
    kani::cover!(kind == 2 && strict && a.bits == 253 && actual);
    kani::cover!(
        kind == 2
            && strict
            && a.bits == 252
            && a.prefix == 65535
            && a.refs == 0
            && budget == 1
            && !actual
    );
    kani::cover!(
        kind == 2
            && !strict
            && a.bits == 254
            && a.prefix == 65535
            && a.refs == 0
            && budget == 1
            && !actual
    );
    kani::cover!(
        kind == 2 && a.bits == 253 && a.prefix == 65535 && a.refs == 1 && budget == 1 && !actual
    );
    kani::cover!(kind == 3 && !strict && budget == usize::MAX && actual);
    kani::cover!(kind == 3 && strict && budget == 1024 && actual);
    kani::cover!(
        kind == 3
            && strict
            && !acceptable(a, true)
            && acceptable(b, true)
            && budget == 3
            && !actual
    );
    kani::cover!(kind == 2 && strict && a.bits == 13 && a.prefix == 0x808 && actual);
    kani::cover!(kind == 2 && strict && a.bits == 13 && a.prefix == 0xfff && actual);
    kani::cover!(kind == 2 && !strict && a.bits == 1023 && budget == usize::MAX && !actual);
}

#[cfg(all(test, not(kani)))]
mod tests {
    use super::{ExtraCurrencyCollection, ExtraCurrencyEncoding::*, Leaf};

    #[test]
    fn amount_encodings() {
        for bytes in 0..32 {
            let exact = 5 + 8 * bytes;
            for first in 0..=255 {
                let prefix = (bytes as u16) << 11 | first << 3;
                for bits in [exact - 1, exact, exact + 1] {
                    for refs in [0, 1] {
                        let rows = [(42, Leaf { prefix, bits, refs })];
                        let dict = ExtraCurrencyCollection(Some(Some(&rows)));
                        let fits = bits == exact && refs == 0;
                        assert_eq!(dict.values_are_valid(Structural, 1), fits);
                        assert_eq!(
                            dict.values_are_valid(Strict, 1),
                            fits && bytes > 0 && first > 0
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn currency_budget() {
        for n in 511..=514 {
            let valid = Leaf { prefix: 0x808, bits: 13, refs: 0 };
            let mut rows = (0..n).map(|key| (key as u64, valid)).collect::<Vec<_>>();
            let dict = ExtraCurrencyCollection(Some(Some(&rows)));
            for budget in [2 * n - 2, 2 * n - 1, 1024, usize::MAX] {
                assert_eq!(dict.values_are_valid(Strict, budget), budget >= n + (n - 1));
            }
            for i in [0, n / 2, n - 1] {
                rows[i].1.prefix = 0x800;
                let dict = ExtraCurrencyCollection(Some(Some(&rows)));
                assert!(!dict.values_are_valid(Strict, usize::MAX));
                assert!(dict.values_are_valid(Structural, usize::MAX));
                rows[i].1 = valid;
            }
        }
    }
}
