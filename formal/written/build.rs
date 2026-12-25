// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Takes what writes labels, amounts and cells out of the production source, unchanged.
use std::{env, fs, path::PathBuf};

fn read(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path).unwrap()
}

/// From the only `start` to the first line after it that is `stop`.
fn item<'a>(s: &'a str, start: &str, stop: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap()..];
    &rest[..rest.find(&format!("\n{stop}\n")).unwrap() + stop.len() + 2]
}

fn main() {
    let cell = read("../../block/src/cell/mod.rs");
    let tree = read("../../block/src/dictionary/mod.rs");
    let builder = read("../../block/src/cell/builder_operations.rs");
    let types = read("../../block/src/types.rs");
    println!("cargo:rerun-if-changed=../rules/encoding.rs");
    let to = PathBuf::from(env::var_os("OUT_DIR").unwrap());

    let label = [
        item(&tree, "fn hm_label_same(key: &SliceData, same: bool, max_len: usize)", "}"),
        item(&tree, "pub fn hm_label(key: &SliceData, max_len: usize)", "}"),
    ]
    .join("\n");
    let bits =
        item(&builder, "    fn append_bits(&mut self, value: usize, bits: usize) -> Result<&mut Self> {", "    }");
    let small = item(
        &types,
        "            fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
                let bits = 8 - ($N as u8).leading_zeros();",
        "            }",
    );
    let large = [
        item(&types, "            fn get_len(value: &BigInt) -> usize {", "            }"),
        item(&types, "            fn get_len_len() -> usize {", "            }"),
        item(&types, "            fn write_to_cell(value: &BigInt) -> Result<BuilderData> {", "            }"),
    ]
    .join("\n");
    // The verifier does not know what this function gives, so it is told, for the one number that is asked.
    assert_eq!(large.matches("max_bits.log2()").count(), 1);
    let large = large.replace("max_bits.log2()", "log2(max_bits)");
    let bytes = item(&types, "pub fn bits_to_bytes(bits: usize) -> usize {", "}");
    let amounts = [
        ("Coins", "15", "u128", small),
        ("VarUInteger7", "6", "u64", small),
        ("VarUInteger32", "32", "BigInt", large.as_str()),
    ]
    .map(|(name, most, number, text)| {
        let defined = format!("\ndefine_VarIntegerN!({name}, {most}, {number});\n");
        assert_eq!(types.matches(&defined).count(), 1, "how {name} is defined");
        let text = text.replace("$N", most).replace("$tt", number).replace("$varname", name);
        format!("impl {name} {{\n{text}}}\n")
    })
    .join("\n");
    fs::write(
        to.join("written.rs"),
        format!("{label}\nimpl BuilderData {{\n{bits}}}\n{bytes}\n{amounts}"),
    )
    .unwrap();

    let functions = [
        "pub fn find_tag(bitsting: &[u8]) -> usize {",
        "pub fn append_tag(data: &mut smallvec::SmallVec<[u8; 128]>, bits: usize) {",
        "pub fn calc_d1(",
        "pub fn calc_d2(data_bit_len: usize) -> u8 {",
        "pub fn cell_data_len(buf: &[u8]) -> usize {",
        "pub fn hashes_count(buf: &[u8]) -> usize {",
        "pub fn exotic(buf: &[u8]) -> bool {",
        "pub fn refs_count(buf: &[u8]) -> usize {",
        "pub fn level(buf: &[u8]) -> u8 {",
        "pub fn level_mask(buf: &[u8]) -> LevelMask {",
        "impl TryFrom<u8> for CellType {",
        "trait RefsHashes {",
    ]
    .map(|start| item(&cell, start, "}"))
    .join("\n");
    let constants = [
        "pub const SHA256_SIZE: usize",
        "pub const DEPTH_SIZE: usize",
        "pub const MAX_REFERENCES_COUNT: usize",
        "pub const MAX_DATA_BYTES: usize",
        "pub const MAX_DEPTH: u16",
        "pub const MAX_SAFE_DEPTH: u16",
        "const LEVELMASK_D1_OFFSET: usize",
        "const HASHES_D1_FLAG: u8",
        "const EXOTIC_D1_FLAG: u8",
        "const REFS_D1_MASK: u8",
    ]
    .map(|start| {
        let start = format!("\n{start}");
        assert_eq!(cell.matches(&start).count(), 1, "ambiguous {start}");
        let rest = &cell[cell.find(&start).unwrap() + 1..];
        &rest[..=rest.find('\n').unwrap()]
    })
    .join("");
    let mask = [
        "    pub fn is_valid(mask: u8) -> bool {",
        "    pub fn with_level(level: u8) -> Self {",
        "    pub fn with_mask(mask: u8) -> Self {",
        "    pub fn mask(&self) -> u8 {",
    ]
    .map(|start| item(&cell, start, "    }"))
    .join("\n");
    // The count of levels: the first of the two functions of this name that ask an object.
    let scope = item(&cell, "\nimpl LevelMask {", "}");
    let level = item(scope, "    pub fn level(&self) -> u8 {", "    }");
    let build = [
        item(&cell, "    const BUILD_DATA_MAX: usize = 268;", ""),
        item(&cell, "    pub fn build_data(", "    }"),
        item(&cell, "    unsafe fn compute_hashes<R: RefsHashes + ?Sized>(", "    }"),
    ]
    .join("\n");
    fs::write(
        to.join("cell.rs"),
        format!("{constants}\n{functions}\nimpl LevelMask {{\n{mask}\n{level}}}\nimpl Cell {{\n{build}}}\n"),
    )
    .unwrap();
}
