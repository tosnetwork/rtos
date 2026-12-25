// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The records of a shard together: which of them are left out, and the update of them by a block. That one covers
//! another is any relation here that has the two properties which the reference repository proves of the rule:
//! a record covers itself, and all that is covered by one that it covers. `records` proves that the node has that rule.
use crate::{log, Result};

/// A record by its number, and the set of those that it covers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct ProcessedUptoStuff {
    number: u8,
    covered: u8,
}
impl ProcessedUptoStuff {
    fn contains(&self, other: &Self) -> bool {
        self.covered >> other.number & 1 == 1
    }
}

const MOST: usize = 3;
/// Never more than three items. In place of the list of the standard library, whose moves of memory are what the
/// verifier cannot afford here.
#[derive(Clone, Copy)]
struct Vec<T>([T; MOST], usize);
impl<T: Copy + Default> Vec<T> {
    fn new() -> Self {
        Self([T::default(); MOST], 0)
    }
    fn resize(&mut self, len: usize, item: T) {
        assert!(self.1 == 0 && len <= MOST);
        *self = Self([item; MOST], len);
    }
    fn remove(&mut self, index: usize) -> T {
        let gone = self[index];
        for i in index + 1..MOST {
            self.0[i - 1] = self.0[i];
        }
        self.1 -= 1;
        gone
    }
}
impl<T> std::ops::Deref for Vec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0[..self.1]
    }
}
impl<T> std::ops::DerefMut for Vec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0[..self.1]
    }
}
impl<'a, T> IntoIterator for &'a Vec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[derive(Clone)]
struct OutMsgQueueInfoStuff {
    entries: Vec<ProcessedUptoStuff>,
}
include!(concat!(env!("OUT_DIR"), "/lists.rs"));

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Any relation of covering between up to three records before a block and up to three after it.
    fn covering() -> [u8; 2 * MOST] {
        let covered: [u8; 2 * MOST] = kani::any();
        for i in 0..2 * MOST {
            kani::assume(covered[i] >> i & 1 == 1);
            for j in 0..2 * MOST {
                kani::assume(covered[i] >> j & 1 == 0 || covered[j] & !covered[i] == 0);
            }
        }
        covered
    }
    fn list(covered: &[u8; 2 * MOST], from: usize, count: usize) -> OutMsgQueueInfoStuff {
        let entry = |i| ProcessedUptoStuff { number: (from + i) as u8, covered: covered[from + i] };
        OutMsgQueueInfoStuff { entries: Vec([0, 1, 2].map(entry), count) }
    }
    /// One after the other every length, so that the verifier knows how often each loop turns.
    fn for_each_length(mut check: impl FnMut(OutMsgQueueInfoStuff)) {
        let (covered, any) = (covering(), kani::any::<usize>());
        for count in 0..=MOST {
            if any == count {
                check(list(&covered, 0, count));
            }
        }
    }

    /// Whether the new records are the old ones with at most one more, and which it is.
    #[kani::proof]
    #[kani::unwind(8)]
    fn update() {
        let (covered, any) = (covering(), kani::any::<(usize, usize)>());
        for b in 0..=MOST {
            for a in 0..=MOST {
                if any == (b, a) {
                    updated(&list(&covered, 0, b), &list(&covered, MOST, a));
                }
            }
        }
    }
    fn updated(before: &OutMsgQueueInfoStuff, after: &OutMsgQueueInfoStuff) {
        let (ok, found) = after.is_simple_update_of(before);
        let covered =
            |by: &OutMsgQueueInfoStuff, r| by.entries.iter().any(|b| b.contains(r));
        let all = before.entries.iter().all(|r| covered(after, r));
        let mut new = after.entries.iter().filter(|r| !covered(before, r));
        let (first, second) = (new.next(), new.next());
        assert_eq!(ok, all && second.is_none(), "which update is taken");
        assert!(!ok || found.as_ref() == first, "which record is new");
        kani::cover!(ok && found.is_some() && before.entries.len() == MOST, "one more record");
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn reduced() {
        for_each_length(|l| {
            let mut none = true;
            for (i, r) in l.entries.iter().enumerate() {
                for (j, s) in l.entries.iter().enumerate() {
                    none &= i == j || !r.contains(s);
                }
            }
            assert_eq!(l.is_reduced(), none, "whether one record covers another");
            kani::cover!(none && l.entries.len() == MOST, "three records");
        });
    }

    /// What is left are some of the records, and they cover all of them.
    #[kani::proof]
    #[kani::unwind(8)]
    fn compacted() {
        for_each_length(|mut l| {
            let before = l.entries;
            l.compactify().unwrap();
            for r in &before {
                let covered = l.entries.iter().any(|s| s.contains(r));
                assert!(covered, "what is left covers every record");
            }
            for r in &l.entries {
                assert!(before.iter().any(|s| s == r), "what is left was there");
            }
            kani::cover!(before.len() == MOST && l.entries.len() == 1, "two records less");
        });
    }
}
