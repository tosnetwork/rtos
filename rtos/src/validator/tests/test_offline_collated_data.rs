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
    block_schema_tests::{rewrite, source_block, source_context},
    run,
    tests::family_contexts,
    Outcome,
};
use rtos_block::{
    base64_decode, base64_encode,
    config_param_schema::{tlb_type_pass, TlbProfile, TlbType},
    read_boc, write_boc, write_boc_multi, BuilderData, Cell, ConsensusExtraData, Deserializable,
    HashmapE, HashmapType, IBitstring, MerkleProof, Serializable, SliceData,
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
            // A field of more than 64 bits repeats the number, as in the recorded cases.
            b.append_bit_bool(value.wrapping_shr(bit as u32) & 1 == 1).unwrap();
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
    top_block_descr_with(len, None)
}

/// As `top_block_descr`, with `signatures` as its Maybe ^BlockSignatures.
fn top_block_descr_with(len: u64, signatures: Option<Cell>) -> Cell {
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
    match signatures {
        Some(signatures) => {
            b.append_bit_one().unwrap();
            b.checked_append_reference(signatures).unwrap();
        }
        None => {
            b.append_bit_zero().unwrap();
        }
    }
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

/// `block_signatures_ordinary#11` (or simplex `#12`, PQ simplex `#13`) with
/// no signatures.
fn block_signatures(constructor: u64) -> Cell {
    let mut bits = vec![(constructor, 8), (0, 32), (0, 32), (0, 32), (0, 64), (0, 1)];
    let mut refs = vec![];
    if constructor != 0x11 {
        bits.extend([(0, 256), (0, 32)]);
        refs.push(cell(None, &[(9, 8)], &[]));
    }
    cell(None, &bits, &refs)
}

/// A Hashmap node with `m` key bits left: `forks` levels of forks whose two
/// children are one shared cell, then a leaf holding `value` by reference.
fn shared_subtree(m: usize, forks: usize, value: &Cell) -> Cell {
    if forks == 0 {
        // hml_same$11 v:Bit n:(#<= m)
        let width = (usize::BITS - m.leading_zeros()) as usize;
        return cell(None, &[(0b11, 2), (0, 1), (m as u64, width)], std::slice::from_ref(value));
    }
    let child = shared_subtree(m - 1, forks - 1, value);
    // hml_short$0 with an empty label, then the fork.
    cell(None, &[(0, 2)], &[child.clone(), child])
}

type Shape = (usize, u64, bool);

/// A TopBlockDescrSet whose four quarters are shared subtrees of `forks`
/// levels over descriptors of `len` links, with signatures if `signed`.
fn shared_set(quarters: [Shape; 4]) -> Cell {
    let quarter = |(forks, len, signed): Shape| {
        let descr = top_block_descr_with(len, signed.then(|| block_signatures(0x11)));
        shared_subtree(94, forks, &descr)
    };
    let fork = |left: Shape, right: Shape| cell(None, &[(0, 2)], &[quarter(left), quarter(right)]);
    let root =
        cell(None, &[(0, 2)], &[fork(quarters[0], quarters[1]), fork(quarters[2], quarters[3])]);
    cell(Some(TOP_BLOCK_DESCR_SET), &[(1, 1)], &[root])
}

/// The reference visits of a quarter: every path to a node and to a
/// descriptor, its signatures and the proof links after the first.
fn quarter_visits((forks, len, signed): Shape) -> u64 {
    (1u64 << (forks + 1)) - 1 + (1u64 << forks) * (len + u64::from(signed))
}

/// Quarters whose set costs exactly `target` visits: the set, the
/// dictionary root and its two forks, then the quarters.
fn shared_set_at(target: u64) -> [Shape; 4] {
    let mut shapes = vec![];
    for forks in 0..=11 {
        for len in 1..=8 {
            for signed in [false, true] {
                shapes.push((forks, len, signed));
            }
        }
    }
    let mut pairs = std::collections::BTreeMap::new();
    for a in &shapes {
        for b in &shapes {
            pairs.entry(quarter_visits(*a) + quarter_visits(*b)).or_insert((*a, *b));
        }
    }
    for (sum, (a, b)) in &pairs {
        let Some(other) = (target - 4).checked_sub(*sum) else {
            continue;
        };
        if let Some((c, d)) = pairs.get(&other) {
            let quarters = [*a, *b, *c, *d];
            assert_eq!(4 + quarters.iter().map(|q| quarter_visits(*q)).sum::<u64>(), target);
            return quarters;
        }
    }
    panic!("no shape for {target}");
}

/// TopBlockDescrSet roots for the generated walk, against the probe.
pub(super) fn descriptor_sets() -> Vec<(&'static str, Cell)> {
    let set = |descrs: &[Cell]| top_block_descr_set(descrs);
    let chained = {
        // chained_signature#f signed_cert:^SignedCertificate
        //   temp_key_signature:CryptoSignatureSimple
        let simple = [(5, 4), (0, 256), (0, 256)];
        let mut certificate = vec![(4, 4), (0x8e81278a, 32), (0, 256), (1, 32), (2, 32)];
        certificate.extend(simple);
        let mut pair = vec![(0, 256), (0xf, 4)];
        pair.extend(simple);
        let pair = cell(None, &pair, &[cell(None, &certificate, &[])]);
        let mut dict = HashmapE::with_bit_len(16);
        dict.set_builder(
            SliceData::load_builder(0u16.write_to_new_cell().unwrap()).unwrap(),
            &BuilderData::from_cell(&pair).unwrap(),
        )
        .unwrap();
        let mut b = BuilderData::new();
        b.append_bits(0x11, 8).unwrap();
        b.append_raw(&[0; 20], 160).unwrap();
        dict.write_hashmap_data(&mut b).unwrap();
        b.into_cell().unwrap()
    };
    vec![
        ("empty", cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 1)], &[])),
        ("one", set(&[top_block_descr(1)])),
        ("eight_links", set(&[top_block_descr(8)])),
        ("ordinary_signatures", set(&[top_block_descr_with(2, Some(block_signatures(0x11)))])),
        ("simplex_signatures", set(&[top_block_descr_with(1, Some(block_signatures(0x12)))])),
        ("pq_signatures", set(&[top_block_descr_with(1, Some(block_signatures(0x13)))])),
        ("chained_signature", set(&[top_block_descr_with(1, Some(chained))])),
        ("several", set(&[top_block_descr(1), top_block_descr(3), top_block_descr(8)])),
        ("zero_links", set(&[top_block_descr(1), top_block_descr(0)])),
        ("nine_links", set(&[top_block_descr(9)])),
        ("descr_trailing_bit", set(&[rewrite(&top_block_descr(1), |bits| bits.push(true))])),
        ("signatures_tag", set(&[top_block_descr_with(1, Some(block_signatures(0x14)))])),
        ("budget_at_limit", shared_set(shared_set_at(10_000))),
        ("budget_over", shared_set(shared_set_at(10_001))),
    ]
}

/// The probe's verdicts and visits with an unlimited budget for every
/// descriptor set (/datax/rtos-conformance/2026-12-21-lane-bq/probe-collated-r2).
const NATIVE_DESCRIPTOR_SETS: &[(&str, bool, u32)] = &[
    ("empty", true, 1),
    ("one", true, 3),
    ("eight_links", true, 10),
    ("ordinary_signatures", true, 5),
    ("simplex_signatures", true, 4),
    ("pq_signatures", true, 4),
    ("chained_signature", true, 6),
    ("several", true, 18),
    ("zero_links", false, 6),
    ("nine_links", false, 3),
    ("descr_trailing_bit", false, 3),
    ("signatures_tag", false, 4),
    ("budget_at_limit", true, 10000),
    ("budget_over", false, 10001),
];

#[test]
fn descriptor_set_walk_matches_the_reference() {
    let sets = descriptor_sets();
    assert_eq!(sets.len(), NATIVE_DESCRIPTOR_SETS.len());
    for ((name, root), (native_name, accepted, visits)) in
        sets.into_iter().zip(NATIVE_DESCRIPTOR_SETS)
    {
        assert_eq!(name, *native_name);
        let budgeted =
            tlb_type_pass(TlbType::TopBlockDescrSet, TlbProfile::Generated, root.clone(), 10_000);
        let free = tlb_type_pass(TlbType::TopBlockDescrSet, TlbProfile::Generated, root, 1 << 30);
        assert_eq!(budgeted.accepted, *accepted, "{name}");
        if free.accepted {
            assert_eq!(free.visits, *visits, "{name}");
        }
    }
}

/// Prints the cost of the TopBlockDescrSet walk at its 10,000-visit budget,
/// the most one masterchain candidate can make the validator spend.
#[test]
#[ignore]
fn print_descriptor_set_walk_cost() {
    let root = descriptor_set("budget_at_limit");
    let rounds = 100u32;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        let pass =
            tlb_type_pass(TlbType::TopBlockDescrSet, TlbProfile::Generated, root.clone(), 10_000);
        assert!(pass.accepted);
    }
    println!(
        "COST top_block_descr_set_10000_visits_us {:.1}",
        start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
    );
}

fn descriptor_set(name: &str) -> Cell {
    descriptor_sets().into_iter().find(|(n, _)| *n == name).unwrap().1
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
    let asdp =
        |bits: &[(u64, usize)], refs: &[Cell]| cell(Some(ACCOUNT_STORAGE_DICT_PROOF), bits, refs);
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
        ("ced_reference", vec![ced_with(&[], std::slice::from_ref(&leaf))]),
        (
            "ced_short",
            vec![cell(Some(CONSENSUS_EXTRA_DATA), &[(flags, 32), (utime_ms >> 1, 63)], &[])],
        ),
        (
            "ced_duplicate",
            vec![
                ced.clone(),
                cell(Some(CONSENSUS_EXTRA_DATA), &[(flags, 32), (utime_ms + 1, 64)], &[]),
            ],
        ),
        ("short_datum_ignored", with(vec![cell(None, &[(0x638e, 16)], &[])])),
        (
            "unknown_tag_ignored",
            with(vec![cell(Some(0x01020304), &[(7, 8)], std::slice::from_ref(&leaf))]),
        ),
        ("asdp_valid", with(vec![asdp(&[], std::slice::from_ref(&proof))])),
        ("asdp_trailing_bit", with(vec![asdp(&[(1, 1)], std::slice::from_ref(&proof))])),
        ("asdp_two_references", with(vec![asdp(&[], &[proof.clone(), leaf.clone()])])),
        ("asdp_no_reference", with(vec![asdp(&[], &[])])),
        ("asdp_ordinary_reference", with(vec![asdp(&[], std::slice::from_ref(&tree))])),
        (
            "asdp_duplicate",
            with(vec![
                asdp(&[], std::slice::from_ref(&proof)),
                asdp(&[], std::slice::from_ref(&proof_pruned)),
            ]),
        ),
        ("merkle_proof_other", with(vec![proof.clone()])),
        ("merkle_proof_duplicate", with(vec![proof.clone(), proof_pruned.clone()])),
        ("merkle_block_proof_alone", with(vec![block_proof])),
        ("tbds_empty", with(vec![tbds_empty.clone()])),
        ("tbds_one", with(vec![tbds_one.clone()])),
        ("tbds_twice", with(vec![tbds_empty.clone(), tbds_one])),
        (
            "tbds_trailing_reference",
            with(vec![cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 1)], std::slice::from_ref(&leaf))]),
        ),
        ("tbds_trailing_bit", with(vec![cell(Some(TOP_BLOCK_DESCR_SET), &[(0, 2)], &[])])),
        ("tbds_zero_links", with(vec![descriptor_set("zero_links")])),
        ("tbds_descr_trailing_bit", with(vec![descriptor_set("descr_trailing_bit")])),
        ("tbds_budget_at_limit", with(vec![descriptor_set("budget_at_limit")])),
        ("tbds_budget_over", with(vec![descriptor_set("budget_over")])),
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
        if name == "ced_trailing_bit" {
            for (set, root) in descriptor_sets() {
                fs::write(dir.join(format!("collated_set_{set}.boc")), write_boc(&root).unwrap())
                    .unwrap();
            }
        }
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
        "tbds_trailing_reference"
        | "tbds_trailing_bit"
        | "tbds_zero_links"
        | "tbds_descr_trailing_bit"
        | "tbds_budget_over" => "invalid TopBlockDescrSet",
        "tbds_budget_at_limit" => "cannot unpack ShardTopBlockDescr",
        other => panic!("unexpected case {other}"),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn collated_data_verdicts_match_the_reference() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), cases().len());
    let mut differences = vec![];
    for (id, effects, request) in rows {
        let name = id.rsplit(':').next().unwrap();
        let expected = expected_refusal(name);
        let native = if expected.is_some() { "rejected" } else { "accepted" };
        assert_eq!(effects["outcome"], native, "{id}");
        match (expected, run(request).await.unwrap()) {
            (None, Outcome::Accepted(_)) => {}
            (Some(reason), Outcome::Failed(e)) if e.to_string().contains(reason) => {}
            (_, Outcome::Accepted(_)) => differences.push(format!("{id}: accepted")),
            (_, Outcome::Failed(e)) => differences.push(format!("{id}: refused: {e}")),
        }
    }
    assert!(differences.is_empty(), "differences from the reference:\n{}", differences.join("\n"));
}
