// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The reference's collated-data checks (ValidateQuery::extract_collated_data_from).
//!
//! Each row is the accepted native candidate base-88 with its collated data
//! changed and nothing else. The ignored `write_collated_data_fixtures`
//! writes the changed collated data as validate contexts, which the shared
//! runner fills from the clean reference validator as the
//! `native-collated-data-mutants` family, and every root as a `collated_*`
//! cell for `ci/conformance/validate_ref_gaps_reference.py`.
use super::{
    block_schema_tests::{source_block, source_context},
    run,
    tests::family_contexts,
    Outcome,
};
use rtos_block::{
    base64_decode, base64_encode, read_boc, write_boc, write_boc_multi, BuilderData, Cell,
    ConsensusExtraData, Deserializable, HashmapE, HashmapType, IBitstring, MerkleProof,
    Serializable, SliceData,
};
use serde_json::json;
use std::{fs, path::PathBuf};

const SOURCE_FAMILY: &str = "native-v17-nonempty-candidates";
const SOURCE_ID: &str = "base-88";
const MUTANTS: &str = "native-collated-data-mutants";

const TOP_BLOCK_DESCR_SET: u32 = 0x4ac789f3;
const ACCOUNT_STORAGE_DICT_PROOF: u32 = 0x37c1e3fc;
const CONSENSUS_EXTRA_DATA: u32 = 0x638eb292;

fn cell(tag: Option<u32>, bits: &[(u64, usize)], refs: &[Cell]) -> Cell {
    let mut b = BuilderData::new();
    if let Some(tag) = tag {
        b.append_u32(tag).unwrap();
    }
    for &(value, width) in bits {
        for bit in (0..width).rev() {
            b.append_bit_bool((value >> bit) & 1 == 1).unwrap();
        }
    }
    for r in refs {
        b.checked_append_reference(r.clone()).unwrap();
    }
    b.into_cell().unwrap()
}

/// The candidate's own collated data: one ConsensusExtraData.
fn source_collated() -> Vec<Cell> {
    let context = source_context();
    let data = base64_decode(context["collated_data"].as_str().unwrap()).unwrap();
    read_boc(data).unwrap().roots
}

/// A Merkle proof of `root` keeping every cell, and another of the same
/// virtual root that prunes its first child.
fn proofs(root: &Cell) -> (Cell, Cell) {
    let full = MerkleProof::create(root, |_| true).unwrap().serialize().unwrap();
    let first = root.reference(0).unwrap().repr_hash().clone();
    let pruned = MerkleProof::create(root, |hash| *hash != first).unwrap().serialize().unwrap();
    assert_ne!(full.repr_hash(), pruned.repr_hash());
    (full, pruned)
}

/// A TopBlockDescr for a workchain-0 shard top block with `len` proof links
/// (the schema allows 1 to 8), no signatures and arbitrary proof roots.
fn top_block_descr(len: u64) -> Cell {
    let mut b = BuilderData::new();
    b.append_bits(0xd5, 8).unwrap();
    // shard_ident$00 shard_pfx_bits:(#<= 60) workchain_id:int32 shard_prefix:uint64
    b.append_bits(0, 2).unwrap();
    b.append_bits(0, 6).unwrap();
    b.append_u32(0).unwrap();
    b.append_u64(0x8000_0000_0000_0000).unwrap();
    // seq_no root_hash file_hash
    b.append_u32(7).unwrap();
    b.append_raw(&[0x11; 32], 256).unwrap();
    b.append_raw(&[0x22; 32], 256).unwrap();
    b.append_bit_zero().unwrap();
    b.append_bits(len as usize, 8).unwrap();
    // chain_link root:^Cell prev:n?^(ProofChain n), innermost link last
    let mut chain = None;
    for link in 0..len {
        let mut c = BuilderData::new();
        c.checked_append_reference(cell(None, &[(link, 8)], &[])).unwrap();
        if let Some(prev) = chain.take() {
            c.checked_append_reference(prev).unwrap();
        }
        chain = Some(c.into_cell().unwrap());
    }
    // The outermost link is inline: only its references.
    if let Some(chain) = chain {
        for index in 0..chain.references_count() {
            b.checked_append_reference(chain.reference(index).unwrap()).unwrap();
        }
    }
    b.into_cell().unwrap()
}

/// A TopBlockDescrSet holding `descrs` under consecutive 96-bit keys.
fn top_block_descr_set(descrs: &[Cell]) -> Cell {
    let mut collection = HashmapE::with_bit_len(96);
    for (index, descr) in descrs.iter().enumerate() {
        let mut key = BuilderData::new();
        key.append_u32(0).unwrap();
        key.append_u64(0x8000_0000_0000_0000 | index as u64).unwrap();
        collection.setref(SliceData::load_builder(key).unwrap(), descr.clone()).unwrap();
    }
    let mut b = BuilderData::new();
    b.append_u32(TOP_BLOCK_DESCR_SET).unwrap();
    collection.write_hashmap_data(&mut b).unwrap();
    b.into_cell().unwrap()
}

/// Every changed collated data by name.
pub(super) fn cases() -> Vec<(&'static str, Vec<Cell>)> {
    let source = source_collated();
    assert_eq!(source.len(), 1);
    let ced = source[0].clone();
    let extra = ConsensusExtraData::construct_from_cell(ced.clone()).unwrap();
    let (flags, utime_ms) = (u64::from(extra.flags), extra.gen_utime_ms);
    let ced_with = |bits: &[(u64, usize)], refs: &[Cell]| {
        let mut all = vec![(flags, 32), (utime_ms, 64)];
        all.extend_from_slice(bits);
        cell(Some(CONSENSUS_EXTRA_DATA), &all, refs)
    };
    assert_eq!(ced_with(&[], &[]), ced);
    let leaf = cell(None, &[(0xabcd, 16)], &[]);
    let tree = cell(None, &[(1, 8)], &[leaf.clone(), cell(None, &[(2, 8)], &[])]);
    let (proof, proof_pruned) = proofs(&tree);
    let asdp = |bits: &[(u64, usize)], refs: &[Cell]| {
        cell(Some(ACCOUNT_STORAGE_DICT_PROOF), bits, refs)
    };
    let block = source_block();
    let block_proof = MerkleProof::create(&block, |_| true).unwrap().serialize().unwrap();
    let tbds_empty = cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 1)], &[]);
    let tbds_one = top_block_descr_set(&[top_block_descr(1)]);
    let with = |extra: Vec<Cell>| {
        let mut roots = vec![ced.clone()];
        roots.extend(extra);
        roots
    };
    vec![
        ("ced_trailing_bit", vec![ced_with(&[(0, 1)], &[])]),
        ("ced_reference", vec![ced_with(&[], &[leaf.clone()])]),
        ("ced_short", vec![cell(Some(CONSENSUS_EXTRA_DATA), &[(flags, 32), (utime_ms >> 1, 63)], &[])]),
        (
            "ced_duplicate",
            vec![ced.clone(), cell(Some(CONSENSUS_EXTRA_DATA), &[(flags, 32), (utime_ms + 1, 64)], &[])],
        ),
        ("short_datum_ignored", with(vec![cell(None, &[(0x638e, 16)], &[])])),
        ("unknown_tag_ignored", with(vec![cell(Some(0x01020304), &[(7, 8)], &[leaf.clone()])])),
        ("asdp_valid", with(vec![asdp(&[], &[proof.clone()])])),
        ("asdp_trailing_bit", with(vec![asdp(&[(1, 1)], &[proof.clone()])])),
        ("asdp_two_references", with(vec![asdp(&[], &[proof.clone(), leaf.clone()])])),
        ("asdp_no_reference", with(vec![asdp(&[], &[])])),
        ("asdp_ordinary_reference", with(vec![asdp(&[], &[tree.clone()])])),
        (
            "asdp_duplicate",
            with(vec![asdp(&[], &[proof.clone()]), asdp(&[], &[proof_pruned.clone()])]),
        ),
        ("merkle_proof_other", with(vec![proof.clone()])),
        ("merkle_proof_duplicate", with(vec![proof.clone(), proof_pruned.clone()])),
        ("merkle_block_proof_alone", with(vec![block_proof])),
        ("tbds_empty", with(vec![tbds_empty.clone()])),
        ("tbds_one", with(vec![tbds_one.clone()])),
        ("tbds_twice", with(vec![tbds_empty.clone(), tbds_one])),
        (
            "tbds_trailing_reference",
            with(vec![cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 1)], &[leaf.clone()])]),
        ),
        ("tbds_trailing_bit", with(vec![cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 2)], &[])])),
    ]
}

/// Writes the changed collated data as validate contexts into
/// `COLLATED_DATA_CONTEXTS` and every root into `COLLATED_DATA_FIXTURES`.
#[test]
#[ignore]
fn write_collated_data_fixtures() {
    let dir = PathBuf::from(std::env::var("COLLATED_DATA_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    let context = source_context();
    let mut contexts = String::new();
    for (name, roots) in cases() {
        for (index, root) in roots.iter().enumerate() {
            fs::write(dir.join(format!("collated_{name}_{index}.boc")), write_boc(root).unwrap())
                .unwrap();
        }
        let mut changed = context.clone();
        changed["collated_data"] = json!(base64_encode(write_boc_multi(roots).unwrap()));
        let entry = json!({
            "fixture_id": format!("{SOURCE_ID}:{name}"),
            "context": changed,
            "note": format!("{name}; collated data of accepted {SOURCE_FAMILY}/{SOURCE_ID} changed"),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    fs::write(std::env::var("COLLATED_DATA_CONTEXTS").unwrap(), contexts).unwrap();
}

/// The reason the reference's own refusal is expected to name, if any.
fn expected_refusal(name: &str) -> Option<&'static str> {
    Some(match name {
        "short_datum_ignored"
        | "unknown_tag_ignored"
        | "asdp_valid"
        | "merkle_proof_other"
        | "merkle_block_proof_alone"
        | "tbds_empty" => return None,
        // Every descriptor is unpacked to request its governing state.
        "tbds_one" => "cannot unpack ShardTopBlockDescr",
        "ced_trailing_bit" | "ced_reference" | "ced_short" => "invalid ConsensusExtraData",
        "ced_duplicate" => "duplicate ConsensusExtraData",
        "asdp_trailing_bit" | "asdp_two_references" | "asdp_no_reference" => {
            "invalid AccountStorageDictProof"
        }
        "asdp_ordinary_reference" => "invalid Merkle proof in AccountStorageDictProof",
        "asdp_duplicate" => "duplicate AccountStorageDictProof",
        "merkle_proof_duplicate" => "Merkle proof with duplicate virtual root hash",
        "tbds_twice" => "duplicate TopBlockDescrSet",
        "tbds_trailing_reference" | "tbds_trailing_bit" => "invalid TopBlockDescrSet",
        other => panic!("unexpected case {other}"),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn collated_data_verdicts_match_the_reference() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), cases().len());
    for (id, effects, request) in rows {
        let name = id.rsplit(':').next().unwrap();
        let outcome = run(request).await.unwrap();
        match (expected_refusal(name), outcome) {
            (None, Outcome::Accepted(_)) => assert_eq!(effects["outcome"], "accepted", "{id}"),
            (Some(reason), Outcome::Failed(e)) => {
                assert_eq!(effects["outcome"], "rejected", "{id}");
                let message = e.to_string();
                assert!(message.contains(reason), "{id}: {message}");
            }
            (expected, Outcome::Accepted(_)) => panic!("{id} accepted, expected {expected:?}"),
            (expected, Outcome::Failed(e)) => panic!("{id} refused ({e}), expected {expected:?}"),
        }
    }
}
