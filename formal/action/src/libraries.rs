// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! StateInitWithLibs validation at the send entry.
type Result<T> = std::result::Result<T, ()>;

#[derive(Clone, Copy)]
struct Node {
    // 0 short, 1 long, 2 same. The size is truncated to the encoded field.
    form: u8,
    length: u16,
    bits: u16,
    refs: u8,
    exotic: bool,
    unreadable: bool,
    children: [usize; 2],
}

#[derive(Clone, Copy)]
struct Cell<'a>(&'a [Node], usize);
impl Cell<'_> {
    fn node(&self) -> Node {
        self.0[self.1]
    }
    fn bit_length(&self) -> usize {
        self.node().bits as usize
    }
    fn cell_type(&self) -> rtos_block::CellType {
        if self.node().exotic {
            rtos_block::CellType::Other
        } else {
            rtos_block::CellType::Ordinary
        }
    }
}

struct Message<'a> {
    state: Option<Init<'a>>,
    flags: (Option<bool>, Option<bool>),
}
struct Init<'a>(Option<Cell<'a>>);
impl<'a> Init<'a> {
    fn libraries(&self) -> &Self {
        self
    }
    fn root(&self) -> Option<&Cell<'a>> {
        self.0.as_ref()
    }
}
impl<'a> Message<'a> {
    fn state_init(&self) -> Option<&Init<'a>> {
        self.state.as_ref()
    }
    fn serialization_params(&self) -> (Option<bool>, Option<bool>) {
        self.flags
    }
}

mod rtos_block {
    pub(super) use super::LabelReader;
    #[derive(PartialEq, Eq)]
    pub enum CellType {
        Ordinary,
        Other,
    }
}

struct Cursor<'a> {
    cell: Cell<'a>,
    at: usize,
}
impl<'a> Cursor<'a> {
    fn remaining_bits(&self) -> usize {
        self.cell.bit_length() - self.at
    }
    fn remaining_references(&self) -> usize {
        self.cell.node().refs as usize
    }
    fn reference(&self, i: usize) -> Result<Cell<'a>> {
        assert!(i < self.remaining_references());
        Ok(Cell(self.cell.0, self.cell.node().children[i]))
    }
    fn move_by(&mut self, n: usize) -> Result<()> {
        if n > self.remaining_bits() {
            return Err(());
        }
        self.at += n;
        Ok(())
    }
    fn get_next_bit(&mut self) -> Result<bool> {
        let n = self.cell.node();
        let i = self.at;
        self.move_by(1)?;
        Ok(match i {
            0 => n.form != 0,
            _ if n.form == 0 => i <= n.length as usize,
            1 => n.form == 2,
            2 => false, // same label's repeated bit has no effect on the size
            _ => unreachable!(),
        })
    }
    fn get_next_int(&mut self, bits: usize) -> Result<u64> {
        self.move_by(bits)?;
        Ok(u64::from(self.cell.node().length) & ((1 << bits) - 1))
    }
}
struct LabelReader<'a> {
    cursor: Cursor<'a>,
    already_read: bool,
}
impl<'a> LabelReader<'a> {
    fn with_cell(cell: &Cell<'a>) -> Result<Self> {
        if cell.node().unreadable {
            return Err(());
        }
        Ok(Self { cursor: Cursor { cell: *cell, at: 0 }, already_read: false })
    }
    fn remainder(self) -> Result<Cursor<'a>> {
        assert!(self.already_read);
        Ok(self.cursor)
    }
}
#[allow(non_snake_case, non_upper_case_globals)]
mod ExceptionCode {
    pub const CellUnderflow: () = ();
}
macro_rules! fail {
    ($msg:literal) => {
        return Err(())
    };
}

#[cfg(kani)]
struct Stack<T>([Option<T>; 2], usize);
#[cfg(kani)]
impl<T> Stack<T> {
    fn push(&mut self, x: T) {
        assert!(self.1 < 2);
        self.0[self.1] = Some(x);
        self.1 += 1;
    }
    fn pop(&mut self) -> Option<T> {
        if self.1 == 0 {
            return None;
        }
        self.1 -= 1;
        Some(self.0[self.1].take().unwrap())
    }
}
#[cfg(kani)]
macro_rules! vec {
    ($x:expr) => {
        Stack([Some($x), None], 1)
    };
}

include!(concat!(env!("OUT_DIR"), "/libraries.rs"));

// Closed-form lengths for the three HmLabel encodings.
fn shape(n: Node, key: usize) -> Result<(usize, usize)> {
    if n.unreadable {
        return Err(());
    }
    let width = match key {
        0 => 0,
        1 => 1,
        2..=3 => 2,
        4..=7 => 3,
        8..=15 => 4,
        16..=31 => 5,
        32..=63 => 6,
        64..=127 => 7,
        128..=255 => 8,
        256 => 9,
        _ => unreachable!(),
    };
    let len = n.length as usize;
    let encoded = len % (1usize << width);
    let (consumed, label) = match n.form {
        0 => (2 + 2 * len, len),
        1 => (2 + width + encoded, encoded),
        2 => (3 + width, encoded),
        _ => unreachable!(),
    };
    if consumed > n.bits as usize || label > key {
        return Err(());
    }
    Ok((key - label, n.bits as usize - consumed))
}
fn expected(nodes: &[Node; 3]) -> Result<bool> {
    let root = nodes[0];
    if root.exotic || root.bits == 0 {
        return Ok(false);
    }
    let (left, bits) = shape(root, 256)?;
    if left == 0 {
        return Ok(bits == 1 && root.refs == 1);
    }
    if bits != 0 || root.refs != 2 {
        return Ok(false);
    }
    let leaf = |n: Node| -> Result<bool> {
        if n.exotic || n.bits == 0 {
            return Ok(false);
        }
        Ok(shape(n, left - 1)? == (0, 1) && n.refs == 1)
    };
    Ok(leaf(nodes[1])? && leaf(nodes[2])?)
}

#[cfg(kani)]
fn node(refs: u8) -> Node {
    let n = Node {
        form: kani::any(),
        length: kani::any::<u16>() & 511,
        bits: kani::any::<u16>() & 1023,
        refs,
        exotic: kani::any(),
        unreadable: kani::any(),
        children: [1, 2],
    };
    kani::assume(n.form <= 2 && n.refs <= 4);
    kani::assume(n.form != 0 || n.length <= 2);
    n
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn send_libraries() {
    let nodes = [node(kani::any()), node(kani::any()), node(kani::any())];
    kani::assume(nodes[1].refs != 2 && nodes[2].refs != 2);
    let present = kani::any();
    let root: bool = kani::any();
    let state = if present { Some(Init(root.then_some(Cell(&nodes, 0)))) } else { None };
    let msg = Message { state, flags: kani::any() };
    let result = validate_send_message_libraries(&msg);
    let want = if present && root { expected(&nodes) } else { Ok(true) };
    assert!(result == want);
    let valid = present && root && result == Ok(true);
    let branch = valid && nodes[0].refs == 2;
    kani::cover!(!present, "no state");
    kani::cover!(present && !root, "empty dictionary");
    kani::cover!(valid && nodes[0].form == 1 && !branch, "long leaf");
    kani::cover!(valid && nodes[0].form == 2 && !branch, "uniform leaf");
    kani::cover!(branch && nodes[0].form == 0, "short fork");
    kani::cover!(branch && nodes[0].form == 1, "long fork");
    kani::cover!(branch && nodes[0].form == 2, "uniform fork");
    kani::cover!(branch && nodes[0].length == 255, "empty child label");
    kani::cover!(branch && nodes[1].form == 0, "short child");
    kani::cover!(branch && nodes[2].form == 2, "uniform child");
    kani::cover!(result == Ok(false) && nodes[0].exotic, "special root");
    kani::cover!(result == Ok(false) && nodes[0].bits == 0, "zero bits");
    kani::cover!(result == Err(()) && nodes[0].unreadable, "load failure");
    kani::cover!(result == Err(()) && !nodes[0].unreadable && nodes[0].length > 256, "bad size");
    kani::cover!(result == Ok(false) && nodes[0].refs == 4, "extra references");
    kani::cover!(result == Err(()) && nodes[0].bits == 1 && !nodes[0].unreadable, "truncation");
    kani::cover!(branch && msg.flags.1 == Some(true), "out of line");
}

#[cfg(not(kani))]
fn run(nodes: &[Node], flags: (Option<bool>, Option<bool>)) -> Result<bool> {
    let msg = Message { state: Some(Init(Some(Cell(nodes, 0)))), flags };
    validate_send_message_libraries(&msg)
}

#[cfg(not(kani))]
fn ordinary(form: u8, length: u16, bits: u16, refs: u8) -> Node {
    Node { form, length, bits, refs, exotic: false, unreadable: false, children: [1, 2] }
}

#[cfg(not(kani))]
#[test]
fn concrete_libraries() {
    let mut count = 0;
    let flags = (None, None);
    // Exhaust every valid root label length and both neighbors of its payload boundary.
    for length in 0..=256 {
        let child_key = 255u16.saturating_sub(length);
        let leaf = ordinary(0, child_key, 3 + 2 * child_key, 1);
        for (form, header) in [(0, 2 + 2 * length), (1, 11 + length), (2, 12)] {
            for bits in [0, 1, header - 1, header, header + 1, header + 2, 1023] {
                for refs in 0..=4 {
                    let root = ordinary(form, length, bits, refs);
                    let nodes = [root, leaf, leaf];
                    let want = expected(&nodes);
                    assert_eq!(run(&nodes, flags), want);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 26985);
    // Full short labels, overlong labels, and each change of field width.
    for bits in [0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255] {
        let fork = ordinary(2, 255 - bits, 12, 2);
        let width = (0..=8).find(|&w| bits < (1 << w)).unwrap();
        for (form, size) in [(0, 3 + 2 * bits), (1, 3 + width + bits), (2, 4 + width)] {
            let leaf = ordinary(form, bits, size, 1);
            assert_eq!(run(&[fork, leaf, leaf], flags), Ok(true));
        }
    }
    let overlong = ordinary(0, 257, 517, 1);
    assert_eq!(run(&[overlong], flags), Err(()));
    let mut nodes = [ordinary(0, 0, 2, 2), ordinary(0, 255, 513, 1), ordinary(0, 255, 513, 1)];
    nodes[1].exotic = true;
    nodes[2].unreadable = true;
    assert_eq!(run(&nodes, flags), Ok(false));
    nodes.swap(1, 2);
    assert_eq!(run(&nodes, flags), Err(()));
    nodes[0] = ordinary(1, 257, 268, 2);
    assert_eq!(run(&nodes, flags), Err(()));
}

// Preorder allocation makes the 1,024th visited record observable.
// Valid full binary trees have odd size. An injected error distinguishes
// the two budgets even though both reject a valid 1,025-node tree.
#[cfg(not(kani))]
#[test]
fn library_budget() {
    fn add(tree: &mut Vec<Node>, leaves: usize, bits: u16) -> usize {
        let id = tree.len();
        if leaves == 1 {
            tree.push(ordinary(0, bits, 3 + 2 * bits, 1));
        } else {
            tree.push(ordinary(0, 0, 2, 2));
            let left = add(tree, leaves / 2, bits - 1);
            let right = add(tree, leaves - leaves / 2, bits - 1);
            tree[id].children = [left, right];
        }
        id
    }
    for leaves in [511, 512, 513, 514] {
        let mut nodes = Vec::new();
        add(&mut nodes, leaves, 256);
        assert_eq!(nodes.len(), 2 * leaves - 1);
        for init in [None, Some(false), Some(true)] {
            for body in [None, Some(false), Some(true)] {
                let flags = (body, init);
                let accepted = leaves <= 512;
                assert_eq!(run(&nodes, flags), Ok(accepted));
                if !accepted {
                    for i in [1022, 1023, 1024] {
                        nodes[i].unreadable = true;
                        let reached = i == 1022 || (i == 1023 && init != Some(true));
                        assert_eq!(run(&nodes, flags), if reached { Err(()) } else { Ok(false) });
                        nodes[i].unreadable = false;
                    }
                }
            }
        }
    }
}
