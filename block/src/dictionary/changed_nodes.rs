// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Compares two augmented dictionaries and checks the nodes that the newer one has made.
//!
//! An entry is reached by its key, so reading the entries says nothing about the sums that the
//! forks above them hold, nor about data left over in a fork. The reference checks both in every
//! node of the new dictionary that the old one does not have at the same place, and so does this
//! walk. Its cost grows with the changed nodes, not with the dictionary.
//!
//! The number of entries does not follow from the number of cells: a fork may have the same cell
//! as both of its children, so that a few cells stand for any number of entries. Each entry is
//! therefore given to the caller as soon as it is reached, before the rest is read, and the sum of
//! a fork is taken only when everything below it was accepted. A caller that refuses an entry that
//! does not fit its key ends the walk at the first repetition.
use super::{hm_label, Augmentable, LabelReader};
use crate::{error, fail, BuilderData, Cell, Error, ExceptionCode, IBitstring, Result, SliceData};

/// What is checked beside the entries and the sums of the nodes that are new.
#[derive(Clone, Copy, Default)]
pub struct NodeChecks {
    /// The labels of the new nodes are written as the writer of a dictionary writes them.
    pub canonical_labels: bool,
    /// The nodes that are gone in the new dictionary hold the right sums, too.
    pub old_sums: bool,
}

/// A node whose label starts `skip` bits before the place that is compared.
struct Node {
    cell: Cell,
    skip: usize,
}

/// What a node holds from the place that is compared on: the rest of its label and its body.
struct Content {
    label: SliceData,
    body: SliceData,
}

enum Step {
    /// The two sides at the place with this key, with so many bits of the key left.
    Compare { old: Option<Node>, new: Option<Node>, key: BuilderData, bits: usize },
    /// A fork whose children, with keys of so many bits, were accepted.
    Sum { left: Cell, right: Cell, kept: SliceData, below: usize },
}

fn read_node(cell: &Cell, bits: usize) -> Result<(SliceData, SliceData)> {
    let mut reader = LabelReader::with_cell(cell)?;
    let label = reader.get_label(bits)?;
    if label.remaining_bits() > bits {
        fail!("label is longer than the key")
    }
    Ok((label, reader.remainder()?))
}

pub(super) fn node_extra<Y: Augmentable>(cell: &Cell, bits: usize) -> Result<Y> {
    let (label, mut body) = read_node(cell, bits)?;
    if label.remaining_bits() < bits {
        body.checked_drain_reference()?;
        body.checked_drain_reference()?;
    }
    Y::construct_from(&mut body)
}

/// The extra of a fork with these children.
///
/// An addition may read only a part of what it adds to. The writer of the fork added its children
/// in one of the two orders, and a state that holds only what was read lets just that one through.
fn sum_of<Y: Augmentable>(left: &Cell, right: &Cell, bits: usize) -> Result<Y> {
    let (left, right) = (node_extra::<Y>(left, bits)?, node_extra::<Y>(right, bits)?);
    let add = |mut sum: Y, other: &Y| {
        if !sum.calc(other)? {
            fail!("extras of a fork cannot be added")
        }
        Ok(sum)
    };
    match add(left.clone(), &right) {
        Err(e) if is_missing_cell(&e) => add(right, &left),
        result => result,
    }
}

fn is_missing_cell(e: &Error) -> bool {
    matches!(e.downcast_ref(), Some(ExceptionCode::PrunedCellAccess))
}

/// Whether the label at the start of this node is written in the shortest form.
fn has_canonical_label(cell: &Cell, bits: usize) -> Result<bool> {
    let (label, body) = read_node(cell, bits)?;
    let written = SliceData::load_builder(hm_label(&label, bits)?)?;
    let mut whole = SliceData::load_cell_ref(cell)?;
    let size = whole
        .remaining_bits()
        .checked_sub(body.remaining_bits())
        .ok_or_else(|| error!("too long label"))?;
    Ok(whole.get_next_slice(size)? == written)
}

impl Node {
    fn root(cell: &Cell) -> Self {
        Self { cell: cell.clone(), skip: 0 }
    }

    fn read(&self, bits: usize, canonical: bool) -> Result<Content> {
        let total = bits.checked_add(self.skip).ok_or_else(|| error!("too long key"))?;
        if canonical && !has_canonical_label(&self.cell, total)? {
            fail!("node label is not canonical")
        }
        let (mut label, body) = read_node(&self.cell, total)?;
        label.move_by(self.skip)?;
        Ok(Content { label, body })
    }

    /// The parts of this node under the two bits that may follow `common` bits of its label.
    fn children(self, content: &Content, common: usize) -> Result<[Option<Node>; 2]> {
        if content.label.remaining_bits() == common {
            let child = |i| -> Result<_> { Ok(Some(Self::root(&content.body.reference(i)?))) };
            return Ok([child(0)?, child(1)?]);
        }
        let skip = self
            .skip
            .checked_add(common)
            .and_then(|skip| skip.checked_add(1))
            .ok_or_else(|| error!("too long key"))?;
        let part = Some(Self { cell: self.cell, skip });
        Ok(if content.label.get_bit(common)? { [None, part] } else { [part, None] })
    }
}

fn common_bits(a: &SliceData, b: &SliceData) -> usize {
    (0..a.remaining_bits().min(b.remaining_bits()))
        .take_while(|i| a.get_bit_opt(*i) == b.get_bit_opt(*i))
        .count()
}

/// Calls `entry` with the key and the two values, each with its extra first, wherever one of the
/// dictionaries has an entry that the other does not have in the same node, and checks the sum in
/// every fork that `new` has made, and what `checks` asks for. Stops at the first error.
pub(super) fn compare_changed_nodes<Y: Augmentable>(
    old: Option<&Cell>,
    new: Option<&Cell>,
    bits: usize,
    checks: NodeChecks,
    mut entry: impl FnMut(SliceData, Option<SliceData>, Option<SliceData>) -> Result<()>,
) -> Result<()> {
    let (old, new) = (old.map(Node::root), new.map(Node::root));
    let mut pending = vec![Step::Compare { old, new, key: BuilderData::new(), bits }];
    while let Some(step) = pending.pop() {
        let (old, new, mut key, bits) = match step {
            Step::Compare { old, new, key, bits } => (old, new, key, bits),
            Step::Sum { left, right, kept, below } => {
                let sum = sum_of::<Y>(&left, &right, below)?;
                if SliceData::load_builder(sum.write_to_new_cell()?)? != kept {
                    fail!("a fork does not hold exactly the sum of its children")
                }
                continue;
            }
        };
        if matches!((&old, &new), (Some(old), Some(new)) if old.skip == new.skip && old.cell == new.cell)
        {
            continue;
        }
        let old_content = old.as_ref().map(|node| node.read(bits, false)).transpose()?;
        let new_content =
            new.as_ref().map(|node| node.read(bits, checks.canonical_labels)).transpose()?;
        let (label, common) = match (&old_content, &new_content) {
            (Some(old), Some(new)) => (&new.label, common_bits(&old.label, &new.label)),
            (Some(only), None) | (None, Some(only)) => (&only.label, only.label.remaining_bits()),
            (None, None) => continue,
        };
        if let (Some(old_content), Some(new_content)) = (&old_content, &new_content) {
            let (a, b) = (&old_content.label, &new_content.label);
            if common < a.remaining_bits() && common < b.remaining_bits() {
                // No key is in both. The part with the lower keys comes first.
                let only_old = Step::Compare { old, new: None, key: key.clone(), bits };
                let only_new = Step::Compare { old: None, new, key, bits };
                let new_is_lower = a.get_bit(common)?;
                let (first, second) =
                    if new_is_lower { (only_new, only_old) } else { (only_old, only_new) };
                pending.push(second);
                pending.push(first);
                continue;
            }
        }
        for i in 0..common {
            key.append_bit_bool(label.get_bit(i)?)?;
        }
        let left = bits.checked_sub(common).ok_or_else(|| error!("too long label"))?;
        let Some(below) = left.checked_sub(1) else {
            entry(
                SliceData::load_bitstring(key)?,
                old_content.map(|content| content.body),
                new_content.map(|content| content.body),
            )?;
            continue;
        };
        let replaced = if checks.old_sums { &old_content } else { &None };
        for Content { label, body } in [replaced, &new_content].into_iter().flatten() {
            if label.remaining_bits() == common {
                let mut kept = body.clone();
                let left = kept.checked_drain_reference()?;
                let right = kept.checked_drain_reference()?;
                pending.push(Step::Sum { left, right, kept, below });
            }
        }
        let children = |node: Option<Node>, content: &Option<Content>| match (node, content) {
            (Some(node), Some(content)) => node.children(content, common),
            _ => Ok([None, None]),
        };
        let [old_left, old_right] = children(old, &old_content)?;
        let [new_left, new_right] = children(new, &new_content)?;
        let mut right_key = key.clone();
        right_key.append_bit_one()?;
        key.append_bit_zero()?;
        pending.push(Step::Compare { old: old_right, new: new_right, key: right_key, bits: below });
        pending.push(Step::Compare { old: old_left, new: new_left, key, bits: below });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/test_changed_nodes.rs"]
mod tests;
