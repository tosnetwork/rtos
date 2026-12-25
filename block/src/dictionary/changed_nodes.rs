// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Checks the nodes that an update of an augmented dictionary makes.
//!
//! An entry is reached by its key, so reading the entries says nothing about the sums that the
//! forks above them hold, nor about data left over in a fork. The reference checks both in every
//! node of the new dictionary that the old one does not have at the same place, and so does this
//! walk. Its cost grows with the changed nodes, not with the dictionary.
use super::{Augmentable, LabelReader};
use crate::{error, fail, Cell, Error, ExceptionCode, Result, SliceData};

/// A node of the old dictionary whose label starts `skip` bits before the place that is compared.
struct OldNode {
    cell: Cell,
    skip: usize,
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

fn child_bits(bits: usize, label: usize) -> Result<usize> {
    bits.checked_sub(label)
        .and_then(|rest| rest.checked_sub(1))
        .ok_or_else(|| error!("fork below the end of the key"))
}

impl OldNode {
    /// The parts of this node that lie under the two children of a new fork with this label.
    fn under(self, label: &SliceData, bits: usize) -> Result<[Option<OldNode>; 2]> {
        let (mut node, mut bits, mut start) = (self, bits, 0);
        loop {
            let total = bits.checked_add(node.skip).ok_or_else(|| error!("too long key"))?;
            let (mut old, body) = read_node(&node.cell, total)?;
            old.move_by(node.skip)?;
            let wanted = label.remaining_bits().saturating_sub(start);
            let length = old.remaining_bits();
            let common = (0..wanted.min(length))
                .take_while(|i| old.get_bit_opt(*i) == label.get_bit_opt(start + i))
                .count();
            if common < wanted && common < length {
                return Ok([None, None]);
            }
            if common == wanted && common == length {
                let child =
                    |i| -> Result<_> { Ok(Some(OldNode { cell: body.reference(i)?, skip: 0 })) };
                return Ok([child(0)?, child(1)?]);
            }
            if common == wanted {
                let skip = node.skip + common + 1;
                let part = Some(OldNode { cell: node.cell, skip });
                return Ok(if old.get_bit(common)? { [None, part] } else { [part, None] });
            }
            let next = usize::from(label.get_bit(start + common)?);
            node = OldNode { cell: body.reference(next)?, skip: 0 };
            bits = child_bits(bits, common)?;
            start += common + 1;
        }
    }
}

/// Calls `leaf` with every changed entry, its extra first, and checks every changed fork.
pub(super) fn check_changed_nodes<Y: Augmentable>(
    old: Option<&Cell>,
    new: Option<&Cell>,
    bits: usize,
    mut leaf: impl FnMut(SliceData) -> Result<()>,
) -> Result<()> {
    let Some(new) = new else {
        return Ok(());
    };
    let old = old.map(|cell| OldNode { cell: cell.clone(), skip: 0 });
    let mut pending = vec![(old, new.clone(), bits)];
    while let Some((old, new, bits)) = pending.pop() {
        if old.as_ref().is_some_and(|old| old.skip == 0 && old.cell == new) {
            continue;
        }
        let (label, mut body) = read_node(&new, bits)?;
        if label.remaining_bits() == bits {
            leaf(body)?;
            continue;
        }
        let below = child_bits(bits, label.remaining_bits())?;
        let left = body.checked_drain_reference()?;
        let right = body.checked_drain_reference()?;
        let sum = sum_of::<Y>(&left, &right, below)?;
        if SliceData::load_builder(sum.write_to_new_cell()?)? != body {
            fail!("a fork does not hold exactly the sum of its children")
        }
        let [old_left, old_right] = match old {
            Some(old) => old.under(&label, bits)?,
            None => [None, None],
        };
        pending.push((old_right, right, below));
        pending.push((old_left, left, below));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/test_changed_nodes.rs"]
mod tests;
