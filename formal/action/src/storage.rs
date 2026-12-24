// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Outgoing message storage accounting over shared subtrees.
type Result<T> = ::std::result::Result<T, ()>;

mod rtos_block {
    pub type UInt256 = u8;
}
#[cfg(kani)]
mod std {
    pub mod collections {
        #[derive(Default)]
        pub struct HashMap<K, V> {
            entries: [Option<V>; 3],
            key: ::std::marker::PhantomData<K>,
        }
        impl HashMap<u8, u32> {
            pub fn get(&self, k: &u8) -> Option<&u32> {
                self.entries[*k as usize].as_ref()
            }
            pub fn insert(&mut self, k: u8, depth: u32) {
                self.entries[k as usize] = Some(depth);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Graph {
    bits: [u16; 3],
    merkle: u8,
    unreadable: u8,
    reverse: bool,
}
#[derive(Clone)]
struct Cell {
    id: u8,
    graph: Graph,
}
impl Cell {
    fn repr_hash(&self) -> &u8 {
        &self.id
    }
    fn bit_length(&self) -> usize {
        self.graph.bits[self.id as usize] as usize
    }
    fn is_merkle(&self) -> bool {
        self.graph.merkle & (1 << self.id) != 0
    }
}
struct SliceData(Cell);
impl SliceData {
    fn load_cell(cell: Cell) -> Result<Self> {
        if cell.graph.unreadable & (1 << cell.id) != 0 {
            Err(())
        } else {
            Ok(Self(cell))
        }
    }
    fn remaining_references(&self) -> usize {
        self.0.id as usize
    }
    fn reference(&self, i: usize) -> Result<Cell> {
        assert!(i < self.remaining_references());
        Ok(Cell {
            id: if self.0.graph.reverse { i as u8 } else { self.0.id - 1 - i as u8 },
            graph: self.0.graph,
        })
    }
}

// Kani uses a four-slot stack. Overflow fails the proof.
// The native regression uses the standard Vec and HashMap.
#[cfg(kani)]
struct Vec<T> {
    slots: [Option<T>; 4],
    used: usize,
}
#[cfg(kani)]
impl<T> Vec<T> {
    fn new() -> Self {
        Self { slots: [None, None, None, None], used: 0 }
    }
    fn push(&mut self, x: T) {
        assert!(self.used < 4);
        self.slots[self.used] = Some(x);
        self.used += 1;
    }
    fn pop(&mut self) -> Option<T> {
        if self.used == 0 {
            return None;
        }
        self.used -= 1;
        Some(self.slots[self.used].take().unwrap())
    }
    fn len(&self) -> usize {
        self.used
    }
}
#[cfg(kani)]
impl Vec<u32> {
    fn drain(&mut self, tail: ::std::ops::RangeFrom<usize>) -> impl Iterator<Item = u32> {
        let n = self.used - tail.start;
        assert!(n <= 2);
        let last = if n > 0 { self.pop() } else { None };
        let first = if n > 1 { self.pop() } else { None };
        [first, last].into_iter().flatten()
    }
}
#[cfg(kani)]
macro_rules! vec {
    ($x:expr) => {{
        let mut values = Vec::new();
        values.push($x);
        values
    }};
}

include!(concat!(env!("OUT_DIR"), "/storage.rs"));

#[derive(Default)]
struct Spec {
    cells: u64,
    bits: u64,
    depth: u32,
    memo: [Option<u32>; 3],
}
enum Step {
    Known(u32),
    Fresh,
    Limit,
}
impl Spec {
    // Closed form for a root, its single parent edge and the shared leaf.
    // Each step either returns a known depth or a request to continue.
    fn start(&mut self, graph: Graph, limit: u64, j: usize, counted: bool) -> Result<Step> {
        if counted {
            if let Some(depth) = self.memo[j] {
                return Ok(Step::Known(depth));
            }
            self.cells += 1;
            self.memo[j] = Some(0);
            if self.cells > limit {
                return Ok(Step::Limit);
            }
            self.bits += u64::from(graph.bits[j]);
        }
        if graph.unreadable & (1 << j) != 0 {
            return Err(());
        }
        Ok(Step::Fresh)
    }
    fn finish(&mut self, graph: Graph, j: usize, counted: bool, sub: u32) -> u32 {
        let depth = sub + u32::from((graph.merkle >> j) & 1);
        if counted {
            self.memo[j] = Some(depth);
        }
        depth
    }
    fn leaf(&mut self, graph: Graph, limit: u64) -> Result<Option<u32>> {
        match self.start(graph, limit, 0, true)? {
            Step::Limit => Ok(None),
            Step::Known(depth) => Ok(Some(depth)),
            Step::Fresh => Ok(Some(self.finish(graph, 0, true, 0))),
        }
    }
    fn middle(&mut self, graph: Graph, limit: u64, counted: bool) -> Result<Option<u32>> {
        match self.start(graph, limit, 1, counted)? {
            Step::Limit => Ok(None),
            Step::Known(depth) => Ok(Some(depth)),
            Step::Fresh => {
                let Some(leaf) = self.leaf(graph, limit)? else { return Ok(None) };
                Ok(Some(self.finish(graph, 1, counted, leaf)))
            }
        }
    }
    fn walk(&mut self, graph: Graph, limit: u64, id: u8, counted: bool) -> Result<Option<u32>> {
        if id == 1 {
            return self.middle(graph, limit, counted);
        }
        assert!(id == 2);
        match self.start(graph, limit, 2, counted)? {
            Step::Limit => Ok(None),
            Step::Known(depth) => Ok(Some(depth)),
            Step::Fresh => {
                let (left, right) = if graph.reverse {
                    let Some(leaf) = self.leaf(graph, limit)? else { return Ok(None) };
                    let Some(middle) = self.middle(graph, limit, true)? else { return Ok(None) };
                    (leaf, middle)
                } else {
                    let Some(middle) = self.middle(graph, limit, true)? else { return Ok(None) };
                    let Some(leaf) = self.leaf(graph, limit)? else { return Ok(None) };
                    (middle, leaf)
                };
                Ok(Some(self.finish(graph, 2, counted, left.max(right))))
            }
        }
    }
}
fn check(
    stat: &mut ActionMessageStorage,
    spec: &mut Spec,
    graph: Graph,
    id: u8,
    flag: bool,
    limit: u64,
) -> bool {
    let actual = stat.append_cell(&Cell { id, graph }, flag);
    let expected = spec.walk(graph, limit, id, flag);
    if let Ok(Some(d)) = expected {
        spec.depth = spec.depth.max(d);
    }
    assert!(actual.is_ok() == expected.is_ok());
    assert!(stat.cells() == spec.cells);
    assert!(stat.bits() == spec.bits);
    assert!(stat.max_merkle_depth() == spec.depth);
    assert!(stat.limit == limit);
    for i in 0..3 {
        assert!(stat.seen.get(&(i as u8)).copied() == spec.memo[i]);
    }
    actual.is_ok()
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
fn send_storage() {
    let graph = Graph {
        bits: kani::any::<[u16; 3]>().map(|n| n & 1023),
        merkle: kani::any(),
        unreadable: kani::any(),
        reverse: kani::any(),
    };
    let limit = kani::any();
    let init = kani::any();
    let body = kani::any();
    let mut stat = ActionMessageStorage::new(limit);
    let mut spec = Spec::default();
    let has_init = kani::any::<bool>();
    let a = !has_init || check(&mut stat, &mut spec, graph, 1, init, limit);
    let b = a && check(&mut stat, &mut spec, graph, 2, body, limit);
    kani::cover!(has_init && !a);
    kani::cover!(b && !has_init && limit == 1 && !body && graph.reverse && stat.bits() == 1023);
    kani::cover!(b && !has_init && limit == 1 && !body && !graph.reverse && stat.bits() == 1023);
    kani::cover!(b && !has_init && body && limit == 3 && stat.bits() == 3069);
    kani::cover!(b && has_init && init && !body && limit == 2 && stat.max_merkle_depth() == 3);
    kani::cover!(b && has_init && !init && body && limit == 0 && stat.bits() == 0);
    kani::cover!(b && has_init && init && body && limit == u64::MAX && stat.bits() == 0);
    kani::cover!(b && has_init && !init && !body && limit == 1 && stat.cells() == 2);
    kani::cover!(a && !b);
    kani::cover!(b && limit == 0 && stat.cells() == 2);
    kani::cover!(b && !init && !body && stat.cells() == 2 && stat.bits() == 2046);
    kani::cover!(b && init && body && stat.cells() == 3 && stat.max_merkle_depth() == 3);
    kani::cover!(has_init && !a && stat.cells() == 1 && stat.bits() == 1023);
    kani::cover!(has_init && a && !b && stat.max_merkle_depth() == 2);
    kani::cover!(b && !has_init && body && limit == 2 && stat.cells() == 3 && stat.bits() == 2046);
    kani::cover!(
        b && has_init
            && init
            && body
            && limit == 2
            && stat.cells() == 3
            && stat.max_merkle_depth() == 2
    );
}

// Run the same observer on the production collections with fixed boundary
// lengths and every combination of the three loader and Merkle flags.
#[cfg(not(kani))]
#[test]
fn concrete_storage() {
    let mut samples = 0;
    for bits in [
        [0, 0, 0],
        [1, 1016, 1022],
        [1023, 1023, 1023],
        [1023, 0, 0],
        [0, 1023, 0],
        [0, 0, 1023],
        [33, 67, 177],
    ] {
        for merkle in 0..8 {
            for unreadable in 0..8 {
                for reverse in [false, true] {
                    let graph = Graph { bits, merkle, unreadable, reverse };
                    for limit in [0, 1, 2, 3, 4, u64::MAX] {
                        for flags in 0..8 {
                            let init = flags & 1 != 0;
                            let body = flags & 2 != 0;
                            let has_init = flags & 4 != 0;
                            let mut stat = ActionMessageStorage::new(limit);
                            let mut spec = Spec::default();
                            if !has_init || check(&mut stat, &mut spec, graph, 1, init, limit) {
                                check(&mut stat, &mut spec, graph, 2, body, limit);
                            }
                            samples += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(samples, 43008);
}
