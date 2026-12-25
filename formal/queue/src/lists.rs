// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The records of a shard together: which of them are left out, and the update of them by a block. That one covers
//! another is any relation here that has the two properties which the reference repository proves of the rule:
//! a record covers itself, and all that is covered by one that it covers. `records` proves that the node has that rule.
use crate::{log, Result};

/// A record by its number, and the set of those that it covers.
#[derive(Clone, Copy, Debug, PartialEq)]
struct ProcessedUptoStuff {
    number: u8,
    covered: u8,
}
impl ProcessedUptoStuff {
    fn contains(&self, other: &Self) -> bool {
        self.covered >> other.number & 1 == 1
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

    const MOST: usize = 3;

    /// Up to three records before a block, and up to three after it.
    fn states() -> (OutMsgQueueInfoStuff, OutMsgQueueInfoStuff) {
        let covered: [u8; 2 * MOST] = kani::any();
        for i in 0..2 * MOST {
            kani::assume(covered[i] >> i & 1 == 1);
            for j in 0..2 * MOST {
                kani::assume(covered[i] >> j & 1 == 0 || covered[j] & !covered[i] == 0);
            }
        }
        let list = |from: usize| {
            let count: usize = kani::any();
            kani::assume(count <= MOST);
            let mut entries = Vec::with_capacity(MOST);
            for i in from..from + MOST {
                if i < from + count {
                    entries.push(ProcessedUptoStuff { number: i as u8, covered: covered[i] });
                }
            }
            OutMsgQueueInfoStuff { entries }
        };
        (list(0), list(MOST))
    }

    /// Whether the new records are the old ones with at most one more, and which it is.
    #[kani::proof]
    #[kani::unwind(8)]
    fn update() {
        let (before, after) = states();
        let (ok, found) = after.is_simple_update_of(&before);
        let covered = |by: &OutMsgQueueInfoStuff, r| by.entries.iter().any(|b| b.contains(r));
        let all = before.entries.iter().all(|r| covered(&after, r));
        let mut new = after.entries.iter().filter(|r| !covered(&before, r));
        let (first, second) = (new.next(), new.next());
        assert_eq!(ok, all && second.is_none(), "which update is taken");
        assert!(!ok || found.as_ref() == first, "which record is new");
        kani::cover!(ok && found.is_some() && before.entries.len() == MOST, "one more record");
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn reduced() {
        let (l, _) = states();
        let mut none = true;
        for (i, r) in l.entries.iter().enumerate() {
            for (j, s) in l.entries.iter().enumerate() {
                none &= i == j || !r.contains(s);
            }
        }
        assert_eq!(l.is_reduced(), none, "whether one record covers another");
        kani::cover!(none && l.entries.len() == MOST, "three records");
    }

    /// What is left are some of the records, and they cover all of them.
    #[kani::proof]
    #[kani::unwind(8)]
    fn compacted() {
        let (mut l, _) = states();
        let before = l.entries.clone();
        l.compactify().unwrap();
        for r in &before {
            assert!(l.entries.iter().any(|s| s.contains(r)), "what is left covers every record");
        }
        for r in &l.entries {
            assert!(before.contains(r), "what is left was there");
        }
        kani::cover!(before.len() == MOST && l.entries.len() == 1, "two records less");
    }
}
