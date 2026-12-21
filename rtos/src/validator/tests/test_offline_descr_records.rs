// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The reference's handwritten InMsgDescr and OutMsgDescr passes validate
//! every record with the handwritten `InMsg`, `OutMsg`, `MsgEnvelope`,
//! `Message` and `Transaction` validators, which refuse forms the generated
//! schema accepts: an `addr_var` that fits `addr_std`, an amount stored with
//! a leading zero byte, an `interm_addr_ext` workchain in the 8-bit range.
//!
//! The blocks below are real native candidates with one InMsgDescr record
//! changed so that it holds such a form and nothing else changes: the
//! augmentations still add up and the whole-block schema pass still accepts.
//! The ignored `write_descr_records_fixtures` writes them for the native probe
//! `ci/conformance/descr_record_budget_reference.py` and as validate contexts,
//! which the shared runner fills from the clean reference validator as the
//! `native-descr-record-mutants` family.
use super::{
    account_blocks_tests::{
        accepted_blocks, block_of, family_rows, rejection, resolve, source_context, with_child,
    },
    tests::family_contexts,
};
use crate::validator::descr_augmentation::{check_in_msg_descr, descr_pass, DescrCheck};
use rtos_block::{
    base64_encode, config_param_schema::block_schema_pass, write_boc, BuilderData, Cell,
    IBitstring, LabelReader, SliceData, UInt256,
};
use serde_json::json;
use std::{fs, path::PathBuf};

const MUTANTS: &str = "native-descr-record-mutants";
const GLOBAL_VERSION: u32 = 12;

/// The block's InMsgDescr cell: the first reference of BlockExtra.
fn in_msg_descr(root: &Cell) -> Cell {
    root.reference(3).unwrap().reference(0).unwrap()
}

fn with_in_msg_descr(root: &Cell, descr: Cell) -> Cell {
    let extra = root.reference(3).unwrap();
    with_child(root, 3, with_child(&extra, 0, descr))
}

/// Skips an `ImportFees` augmentation.
fn skip_import_fees(slice: &mut SliceData) {
    for _ in 0..2 {
        let len = slice.get_next_int(4).unwrap() as usize;
        slice.move_by(len * 8).unwrap();
    }
    if slice.get_next_bit().unwrap() {
        slice.checked_drain_reference().unwrap();
    }
}

/// Rebuilds the InMsgDescr node `cell` with `bits` key bits so that the
/// first leaf whose record `edit` changes holds the changed record. A record
/// is offered as its slice and the index of its first reference in the leaf
/// cell; `edit` returns the reference to replace and its new cell.
fn edit_first_leaf(
    cell: &Cell,
    bits: usize,
    edit: &dyn Fn(&SliceData) -> Option<(usize, Cell)>,
) -> Option<Cell> {
    let mut slice = SliceData::load_cell_ref(cell).unwrap();
    let label = LabelReader::read_label(&mut slice, bits).unwrap().remaining_bits();
    let rest = bits - label;
    if rest == 0 {
        skip_import_fees(&mut slice);
        let first = cell.references_count() - slice.remaining_references();
        let (offset, child) = edit(&slice)?;
        return Some(with_child(cell, first + offset, child));
    }
    for index in 0..2 {
        let child = cell.reference(index).unwrap();
        if let Some(child) = edit_first_leaf(&child, rest - 1, edit) {
            return Some(with_child(cell, index, child));
        }
    }
    None
}

/// The block with the first InMsgDescr record `edit` changes, or `None`.
fn with_record(root: &Cell, edit: &dyn Fn(&SliceData) -> Option<(usize, Cell)>) -> Option<Cell> {
    let descr = in_msg_descr(root);
    if !SliceData::load_cell_ref(&descr).unwrap().get_next_bit().unwrap() {
        return None;
    }
    let node = edit_first_leaf(&descr.reference(0).unwrap(), 256, edit)?;
    Some(with_in_msg_descr(root, with_child(&descr, 0, node)))
}

/// An inbound external message with its `addr_std` destination rewritten as
/// the same address in `addr_var` form, or `None` for any other message.
fn ext_in_dest_as_addr_var(msg: &Cell) -> Option<Cell> {
    let mut slice = SliceData::load_cell_ref(msg).unwrap();
    if slice.get_next_int(2).unwrap() != 0b10 {
        return None;
    }
    let mut b = BuilderData::new();
    b.append_bits(0b10, 2).unwrap();
    // src: addr_none$00 or addr_extern$01 len:(## 9) bits.
    match slice.get_next_int(2).unwrap() {
        0b00 => {
            b.append_bits(0b00, 2).unwrap();
        }
        0b01 => {
            let len = slice.get_next_int(9).unwrap() as usize;
            b.append_bits(0b01, 2).unwrap();
            b.append_bits(len, 9).unwrap();
            let bits = slice.get_next_bits(len).unwrap();
            b.append_raw(&bits, len).unwrap();
        }
        _ => return None,
    }
    // dest: addr_std$10 anycast:nothing only.
    if slice.get_next_int(3).unwrap() != 0b100 {
        return None;
    }
    let workchain = slice.get_next_int(8).unwrap() as u8 as i8;
    let address = slice.get_next_bits(256).unwrap();
    b.append_bits(0b110, 3).unwrap(); // addr_var$11 anycast:nothing
    b.append_bits(256, 9).unwrap();
    b.append_raw(&(workchain as i32).to_be_bytes(), 32).unwrap();
    b.append_raw(&address, 256).unwrap();
    b.checked_append_references_and_data(&slice).unwrap();
    Some(b.into_cell().unwrap())
}

/// Rewrites the message of a `msg_import_ext` record.
fn import_ext_addr_var(record: &SliceData) -> Option<(usize, Cell)> {
    let mut record = record.clone();
    if record.get_next_int(3).unwrap() != 0b000 {
        return None;
    }
    let msg = record.reference(0).unwrap();
    Some((0, ext_in_dest_as_addr_var(&msg)?))
}

/// A changed block and the candidate it comes from.
struct Mutant {
    name: &'static str,
    family: &'static str,
    fixture: &'static str,
    note: &'static str,
    edit: fn(&SliceData) -> Option<(usize, Cell)>,
}

const NOTE: &str = "the inbound external message of the first msg_import_ext record with its addr_std destination rewritten as the same workchain and address in addr_var form; the augmentations and the whole-block schema pass are unchanged";

fn mutants() -> Vec<Mutant> {
    vec![
        Mutant {
            name: "masterchain_import_ext_dest_addr_var",
            family: "native-critical-cp5-three-wins",
            fixture: "mc-16",
            note: NOTE,
            edit: import_ext_addr_var,
        },
        Mutant {
            name: "workchain_import_ext_dest_addr_var",
            family: "native-roundtrip",
            fixture: "base-28",
            note: NOTE,
            edit: import_ext_addr_var,
        },
    ]
}

fn mutant_context(mutant: &Mutant) -> (Cell, serde_json::Value) {
    let context = source_context(mutant.family, mutant.fixture);
    let root = with_record(&block_of(&context), &mutant.edit).unwrap();
    let boc = write_boc(&root).unwrap();
    let mut changed = context;
    changed["block"] = json!(base64_encode(&boc));
    changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
    changed["block_id"]["file_hash"] =
        json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
    (root, changed)
}

/// The block's OutMsgDescr cell: the second reference of BlockExtra.
fn out_msg_descr(root: &Cell) -> Cell {
    root.reference(3).unwrap().reference(1).unwrap()
}

/// The reference's budget of each descriptor pass.
const BUDGET: usize = 10_000_000;
/// The native probe's unlimited budget.
const UNLIMITED: usize = 1 << 30;

/// Prints both descriptor passes over every `.boc` block under
/// `DESCR_CORPUS` (colon-separated) in the native probe's shape.
#[test]
#[ignore]
fn print_descr_passes() {
    fn collect(path: &std::path::Path, out: &mut Vec<PathBuf>) {
        if path.is_dir() {
            let mut entries =
                fs::read_dir(path).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>();
            entries.sort();
            for entry in entries {
                collect(&entry, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "boc") {
            out.push(path.to_path_buf());
        }
    }
    let mut files = Vec::new();
    for path in std::env::var("DESCR_CORPUS").unwrap().split(':') {
        collect(std::path::Path::new(path), &mut files);
    }
    for file in files {
        let name = file.file_name().unwrap().to_str().unwrap().to_string();
        if !name.starts_with("block_") {
            continue;
        }
        let root = rtos_block::read_single_root_boc(fs::read(&file).unwrap()).unwrap();
        let (Ok(extra), true) = (root.reference(3), root.references_count() > 3) else {
            continue;
        };
        if extra.references_count() < 2 {
            continue;
        }
        let pass = |descr: &Cell, inbound: bool| {
            let budgeted = descr_pass(descr, inbound, GLOBAL_VERSION, BUDGET);
            let free = descr_pass(descr, inbound, GLOBAL_VERSION, UNLIMITED);
            json!({
                "accepted": budgeted.0 == DescrCheck::Valid,
                "budgeted_visits": budgeted.1.min(BUDGET),
                "unlimited_accepted": free.0 == DescrCheck::Valid,
                "visits": free.1,
            })
        };
        println!(
            "{}",
            json!({
                "fixture": name,
                "in_msg_descr": pass(&in_msg_descr(&root), true),
                "out_msg_descr": pass(&out_msg_descr(&root), false),
            })
        );
    }
}

/// Lists the accepted fixture blocks with a record the mutants can change.
#[test]
#[ignore]
fn print_descr_record_sources() {
    for (id, root) in accepted_blocks() {
        if with_record(&root, &import_ext_addr_var).is_some() {
            println!("{id}");
        }
    }
}

/// Writes the changed blocks for the native probe into
/// `DESCR_RECORDS_FIXTURES` and the validate contexts into
/// `DESCR_RECORDS_CONTEXTS`.
#[test]
#[ignore]
fn write_descr_records_fixtures() {
    let dir = PathBuf::from(std::env::var("DESCR_RECORDS_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    let mut contexts = String::new();
    for mutant in mutants() {
        let source = block_of(&source_context(mutant.family, mutant.fixture));
        fs::write(
            dir.join(format!("block_source_{}.boc", mutant.name)),
            write_boc(&source).unwrap(),
        )
        .unwrap();
        let (root, context) = mutant_context(&mutant);
        fs::write(dir.join(format!("block_{}.boc", mutant.name)), write_boc(&root).unwrap())
            .unwrap();
        let entry = json!({
            "fixture_id": format!("{}/{}:{}", mutant.family, mutant.fixture, mutant.name),
            "context": context,
            "note": format!("{}; derived from accepted {}/{}", mutant.note, mutant.family, mutant.fixture),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    fs::write(std::env::var("DESCR_RECORDS_CONTEXTS").unwrap(), contexts).unwrap();
}

#[test]
fn changed_blocks_pass_the_schema_pass_and_fail_the_record_check() {
    for mutant in mutants() {
        let source = block_of(&source_context(mutant.family, mutant.fixture));
        assert_eq!(check_in_msg_descr(&in_msg_descr(&source), GLOBAL_VERSION), DescrCheck::Valid);
        let (root, _) = mutant_context(&mutant);
        assert!(block_schema_pass(root.clone()).accepted, "{}", mutant.name);
        assert_eq!(
            check_in_msg_descr(&in_msg_descr(&root), GLOBAL_VERSION),
            DescrCheck::Inconsistent,
            "{}",
            mutant.name
        );
    }
}

#[test]
fn family_blocks_are_the_mutants() {
    let (rows, blobs) = family_rows(MUTANTS);
    let mutants = mutants();
    assert_eq!(rows.len(), mutants.len());
    for (row, mutant) in rows.iter().zip(&mutants) {
        let id = format!("{}/{}:{}", mutant.family, mutant.fixture, mutant.name);
        assert_eq!(row["metadata"]["fixture_id"], id.as_str());
        let (_, context) = mutant_context(mutant);
        assert_eq!(resolve(&row["context"], &blobs), context, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn descr_record_mutants_are_refused_by_the_handwritten_pass() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), mutants().len());
    for (id, effects, request) in rows {
        let message = rejection(request).await;
        assert!(
            message
                .contains("InMsgDescr of the new block failed to pass handwritten validity tests"),
            "{id}: {message}"
        );
        assert_eq!(effects["outcome"], "rejected", "{id}");
        assert_eq!(effects["reason"], "message_invalid", "{id}");
    }
}
