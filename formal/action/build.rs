// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
// Retain the actual single send result arm, loop tail and failure finalizer.
use std::{env, fs, path::PathBuf};

fn part<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap()..];
    assert_eq!(rest.matches(end).count(), 1, "ambiguous {end}");
    &rest[..rest.find(end).unwrap()]
}

fn main() {
    let path = "../../executor/src/transaction_executor.rs";
    println!("cargo:rerun-if-changed={path}");
    println!("cargo:rerun-if-changed=src/outer.in");
    let s = fs::read_to_string(path).unwrap();
    let constants =
        part(&s, "pub const RESULT_CODE_SKIPPED:", "pub const RESULT_CODE_UNSUPPORTED:");
    assert_eq!(s.matches("pub const RESULT_CODE_UNSUPPORTED: i32 = -1;").count(), 1);
    let actions = "../../block/src/out_actions.rs";
    println!("cargo:rerun-if-changed={actions}");
    assert_eq!(
        fs::read_to_string(actions)
            .unwrap()
            .matches("pub const SENDMSG_BOUNCE_IF_FAIL: u8 = 16;")
            .count(),
        1
    );

    assert_eq!(
        fs::read_to_string(actions)
            .unwrap()
            .matches("pub const SENDMSG_IGNORE_ERROR: u8 = 2;")
            .count(),
        1
    );
    assert_eq!(s.matches("const CURRENCY_VALIDATION_BUDGET: usize = 1024;").count(), 1);
    let dispatch = part(
        &s,
        "        let mut parsed_actions = Vec::with_capacity(action_slices.len());",
        "\n                Ok(OutAction::ReserveCurrency",
    );
    let decode_error = part(
        &s,
        "                Err(err) => {\n                    let msg = match err.downcast_ref()",
        "            init_balance.sub(&acc_remaining_balance)?;",
    );
    let tail = part(
        &s,
        "            init_balance.sub(&acc_remaining_balance)?;",
        "    /// Implementation of transaction's bounce phase.",
    );
    let fine = part(
        &s,
        "fn finish_action_phase_with_fine(",
        "#[cfg(debug_assertions)]\nfn check_vm_init_params",
    );
    let signature = part(&s, "fn outmsg_action_handler(", "    let had_extra = msg.int_header()");
    println!("cargo:rerun-if-changed=src/handler.in");
    let contract = fs::read_to_string("src/handler.in").unwrap();
    let prefix = fs::read_to_string("src/outer.in").unwrap();
    let output = format!("{constants}\n{fine}\n#[allow(unused_mut)]\n{signature}{contract}\n{prefix}\n{dispatch}\n{decode_error}{tail}\n}}");
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("outer.rs"), output).unwrap();

    // Exercise the same production blocks for two actions. Change only the
    // model array and handler contract, keeping the production loop intact.
    println!("cargo:rerun-if-changed=src/pair.in");
    let pair = fs::read_to_string("src/pair.in").unwrap();
    assert_eq!(prefix.matches("[self.input]").count(), 1);
    let pair_prefix = prefix.replace("[self.input]", "self.inputs");
    let pair_output = format!("#[allow(unused_mut)]\n{signature}{pair}\n{pair_prefix}\n{dispatch}\n{decode_error}{tail}\n}}");
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("pair.rs"), pair_output).unwrap();

    // Verify the uninterrupted validation prefix through the actual handoff.
    let block = "../../block/src/lib.rs";
    println!("cargo:rerun-if-changed={block}");
    let mask = fs::read_to_string(block).unwrap();
    let mask = part(&mask, "pub trait Mask:", "pub trait GasConsumer");
    let fs_actions = fs::read_to_string(actions).unwrap();
    let flags = part(&fs_actions, "pub const SENDMSG_ORDINARY:", "/// variants of reserve action");
    let codes = part(&s, "pub const RESULT_CODE_SKIPPED:", "const RESULT_CODE_LIB_BAD_CELL:");
    let budget =
        part(&s, "const CURRENCY_VALIDATION_BUDGET:", "/// Whether the extra currencies of");
    let layouts = part(&s, "fn message_layouts(", "fn outmsg_action_handler(");
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("layouts.rs"), layouts).unwrap();
    let source = part(&s, "fn check_replace_src_addr<'a>(", "fn is_valid_addr_len(");
    let handler = part(
        &s,
        "fn outmsg_action_handler(",
        "    let fwd_prices = config.get_fwd_prices(msg.is_masterchain());",
    );
    let entry = format!(
        "{mask}\n{flags}\n{codes}\n{budget}\n{source}\n{handler}\n    phase.fallback = true; Err(0)\n}}"
    );
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("entry.rs"), entry).unwrap();
    let decoder = part(
        &s,
        "fn decode_action(",
        "// Committed and frozen account states omit explicit zero-valued options.",
    );
    let action_tag = part(&fs_actions, "pub const ACTION_SEND_MSG:", "pub const ACTION_SET_CODE:");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let shard_path = "../../block/src/shard.rs";
    println!("cargo:rerun-if-changed={shard_path}");
    let shards = fs::read_to_string(shard_path).unwrap();
    let master = part(&shards, "pub const MASTERCHAIN_ID:", "pub const BASE_WORKCHAIN_ID:");
    let errors =
        part(&s, "pub enum IncorrectCheckRewrite {", "#[path = \"tests/plain_dispatch.rs\"]");
    let errors = errors.strip_suffix("#[cfg(test)]\n").unwrap();
    let dest = part(&s, "fn is_valid_addr_len(", "struct ActionMessageStorage {");
    // Exclude the storage documentation and any visibility qualifier.
    let dest = &dest[..dest.rfind("\n}\n").unwrap() + 3];
    fs::write(
        out.join("destination.rs"),
        format!("{master}#[derive(Debug, PartialEq)]\n{errors}{dest}"),
    )
    .unwrap();

    let storage = part(&s, "struct ActionMessageStorage {", "// Validate StateInitWithLibs");
    fs::write(out.join("storage.rs"), storage).unwrap();
    fs::write(out.join("decoder.rs"), decoder).unwrap();
    fs::write(out.join("send_tag.rs"), action_tag).unwrap();

    let slice_path = "../../block/src/cell/slice.rs";
    let types_path = "../../block/src/types.rs";
    println!("cargo:rerun-if-changed={slice_path}");
    println!("cargo:rerun-if-changed={types_path}");
    let slice = fs::read_to_string(slice_path).unwrap();
    let types = fs::read_to_string(types_path).unwrap();
    let values = part(
        &types,
        "pub enum ExtraCurrencyEncoding {",
        "impl Serializable for CurrencyCollection {",
    );
    let (encoding, body) = values.split_once("impl ExtraCurrencyCollection {").unwrap();
    fs::write(
        out.join("extras.rs"),
        format!("#[derive(Clone, Copy, PartialEq)]\n{encoding}impl ExtraCurrencyCollection<'_> {{{body}"),
    ).unwrap();
    let dictionary = "../../block/src/dictionary/mod.rs";
    println!("cargo:rerun-if-changed={dictionary}");
    let dict = fs::read_to_string(dictionary).unwrap();
    let skip = part(&dict, "    pub fn skip_label(", "    pub fn is_fork<");
    let size = part(&slice, "    pub fn get_next_size(", "    pub fn get_next_u16(");
    let libraries =
        part(&s, "fn validate_send_message_libraries(", "#[path = \"plain_fields.rs\"]");
    let code =
        format!("impl LabelReader<'_> {{\n{skip}}}\nimpl Cursor<'_> {{\n{size}}}\n{libraries}");
    fs::write(out.join("libraries.rs"), code).unwrap();

    let bytes = part(&types, "pub fn bits_to_bytes(", "/// var_uint$_");
    let mut wire = format!("{bytes}\nimpl SliceData {{\n");
    for (start, stop) in [
        ("pub const fn remaining_bits(", "pub fn remainig("),
        ("fn check_remaining_bits(", "pub fn reference("),
        ("pub fn get_bit_opt(", "/// Check whether all"),
        ("pub fn get_bits(", "pub fn get_next_bits("),
        ("pub fn get_next_bit(", "pub fn get_next_bit_int("),
        ("pub fn get_next_byte(", "pub fn get_next_size("),
        ("pub fn get_next_u32(", "pub fn get_next_i32("),
    ] {
        wire.push_str(part(&slice, start, stop));
    }
    wire.push('}');
    fs::write(out.join("wire.rs"), wire).unwrap();

    let mut windows = String::from("impl SliceData {\n");
    for (start, stop) in [
        ("pub fn load_cell(", "pub fn load_cell_with_window("),
        ("pub fn remaining_references(", "pub fn remainig("),
        ("pub fn shrink_by_remainder(", "/// trim zeros from right"),
        ("fn check_remaining_bits(", "pub fn reference_repr_hash("),
        ("pub fn into_builder(", "pub fn get_references("),
        ("pub fn is_empty_cell(", "pub fn pos("),
        ("pub fn cell_type(", "pub fn level("),
    ] {
        windows.push_str(part(&slice, start, stop));
    }
    windows.push('}');
    fs::write(out.join("windows.rs"), windows).unwrap();

    let cell_dir = "../../block/src/cell";
    let read = |name| {
        let path = format!("{cell_dir}/{name}.rs");
        println!("cargo:rerun-if-changed={path}");
        fs::read_to_string(path).unwrap()
    };
    let builder = read("builder");
    let operations = read("builder_operations");
    let cell = read("mod");
    let messages = read("../messages");
    let mut layout = String::new();
    layout.push_str(part(&cell, "pub const MAX_REFERENCES_COUNT:", "pub const MAX_HASHES_COUNT:"));
    layout.push_str(part(&cell, "pub const MAX_DATA_BITS:", "pub const MAX_DATA_BYTES:"));
    layout.push_str("impl Message {\n");
    layout.push_str(part(
        &messages,
        "pub fn serialize_with_params(",
        "pub fn normalize_external_inbound(",
    ));
    layout.push('}');
    fs::write(out.join("layout.rs"), layout).unwrap();

    let mut copy = String::new();
    copy.push_str(part(&cell, "pub const MAX_DATA_BITS:", "pub const MAX_DATA_BYTES:"));
    copy.push_str(part(&builder, "const EXACT_CAPACITY:", "pub type SmallData"));
    copy.push_str("impl BuilderData {\n");
    copy.push_str(part(&operations, "pub fn bits_capacity(", "/// used number of bits"));
    copy.push_str(part(&builder, "pub const fn new()", "pub fn with_raw_and_refs("));
    copy.push_str("}\nimpl SliceData {\n");
    copy.push_str(part(&slice, "fn remaining_data(", "pub fn shrink_by_remainder("));
    copy.push('}');
    fs::write(out.join("copy.rs"), copy).unwrap();

    let mut append = format!("{bytes}\n");
    append.push_str(part(&cell, "pub const MAX_DATA_BITS:", "pub const MAX_DATA_BYTES:"));
    append.push_str(part(&builder, "const EXACT_CAPACITY:", "pub type SmallData"));
    append.push_str(part(
        builder.split_once("pub struct BuilderData").unwrap().0,
        "trait AppendBits",
        "#[derive(",
    ));
    append.push_str(part(&builder, "impl AppendBits for BuilderData", "#[derive("));
    append.push_str("impl BuilderData {\n");
    append.push_str(part(&operations, "pub fn bits_capacity(", "/// used number of bits"));
    append.push_str(part(
        &builder,
        "pub fn append_raw(&mut self, slice: &[u8], bits: usize) -> Result<&mut Self>",
        "pub fn checked_append_reference(",
    ));
    append.push('}');
    fs::write(out.join("append.rs"), append).unwrap();

    // Keep the fixed-width coin writer and the builder calls made by decode_action.
    let fixed =
        part(&types, "( $varname:ident, $N:expr, $tt:ty ) => {", "// For the fixed-width forms");
    let mut rebuild = String::from("macro_rules! define_VarIntegerN {\n");
    rebuild.push_str(part(fixed, "( $varname:ident,", "pub const fn one()"));
    rebuild.push_str(part(fixed, "fn check_overflow(", "pub fn get_len("));
    rebuild.push_str("}\n");
    rebuild.push_str(part(fixed, "impl Serializable for", "impl Deserializable for"));
    rebuild.push_str(part(fixed, "impl std::convert::TryFrom<$tt>", "impl fmt::Display for"));
    rebuild.push_str("};}\n");
    rebuild.push_str(part(
        &types,
        "define_VarIntegerN!(Coins,",
        "// Macro which defines the type using BigInt",
    ));
    rebuild.push_str(part(&types, "pub type VarUInteger16 =", "impl Augmentable for Coins"));
    rebuild.push_str(part(&cell, "pub const MAX_REFERENCES_COUNT:", "pub const MAX_HASHES_COUNT:"));
    rebuild.push_str(part(&cell, "pub const MAX_DATA_BITS:", "pub const MAX_DATA_BYTES:"));
    rebuild.push_str("impl BuilderData {\n");
    for (start, stop) in [
        ("pub fn references(&self)", "pub fn cell_type("),
        ("pub const fn length_in_bits(", "pub fn prepend_raw("),
        ("pub fn checked_append_reference(", "pub fn checked_prepend_reference("),
        ("pub fn is_empty(", "pub fn trunc("),
    ] {
        rebuild.push_str(part(&builder, start, stop));
    }
    rebuild.push_str(part(&operations, "pub fn references_capacity(", "pub fn check_enough_refs("));
    let methods = part(
        &operations,
        "fn append_builder(&mut self, data: &BuilderData) -> Result<&mut Self> {",
        "fn append_u16(",
    );
    rebuild.push_str(part(methods, "fn append_builder(", "fn append_bitstring("));
    rebuild.push_str(part(methods, "fn append_bits(", "fn append_u8("));
    rebuild.push_str(
        "}\nfn write(prefix: &SliceData, flags: u128, rest: &SliceData) -> Result<BuilderData> {\n",
    );
    rebuild.push_str(part(
        decoder,
        "let mut rebuilt = prefix.as_builder()",
        "Message::construct_from_cell(rebuilt.into_cell()?)",
    ));
    rebuild.push_str("Ok(rebuilt)\n}");
    fs::write(out.join("rebuild.rs"), rebuild).unwrap();

    // Retain the ordinary builder path up to the cell constructor.
    let mut image = String::new();
    for (start, stop) in [
        ("pub const SHA256_SIZE:", "pub const MAX_LEVEL:"),
        ("pub const MAX_SAFE_DEPTH:", "#[derive(\n    Debug,\n    Default,"),
        ("pub struct CellRawInfo<", "// Variant view structs."),
        (
            "#[derive(Debug, Default, Eq, PartialEq, Clone, Copy, Hash)]\npub struct LevelMask(",
            "impl Display for LevelMask",
        ),
        ("pub fn find_tag(", "#[inline(always)]\npub fn cell_type(buf:"),
        ("pub fn refs_count(buf:", "#[inline(always)]\npub fn hashes_len("),
    ] {
        image.push_str(part(&cell, start, stop));
    }
    image.push_str("impl Cell {\n");
    image.push_str(part(&cell, "pub fn check_data<", "// Max raw data:"));
    image.push_str(part(&cell, "const BUILD_DATA_MAX:", "/// Write serialized cell data"));
    image.push_str("}\nimpl BuilderData {\n");
    image.push_str(part(&builder, "pub fn into_cell(", "/// loads builder as bitstring"));
    image.push_str(part(&builder, "pub fn finalize(", "pub fn references(&self)"));
    image.push('}');
    fs::write(out.join("image.rs"), image).unwrap();
}
