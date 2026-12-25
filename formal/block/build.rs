// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Takes what the validator checks of the money of a block out of the production source, unchanged.
use std::{env, fs, path::PathBuf};

fn read(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path).unwrap()
}

/// From the only `start` to the only `end` after it.
fn part<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap()..];
    assert_eq!(rest.matches(end).count(), 1, "ambiguous {end}");
    &rest[..rest.find(end).unwrap()]
}

/// The only function that starts with `start` in any `scope`, with its indentation of four.
fn method<'a>(s: &'a str, scope: &str, start: &str) -> &'a str {
    let mut found = s.match_indices(scope).flat_map(|(at, _)| {
        let rest = &s[at..];
        let rest = &rest[..=rest.find("\n}\n").unwrap()];
        rest.match_indices(start).map(|(at, _)| &rest[at..]).collect::<Vec<_>>()
    });
    let rest = found.next().unwrap_or_else(|| panic!("no {start}"));
    assert!(found.next().is_none(), "ambiguous {start}");
    &rest[..rest.find("\n    }\n").unwrap() + 7]
}

/// A function or an implementation at the start of a line, to its closing brace.
fn item<'a>(s: &'a str, start: &str) -> &'a str {
    assert_eq!(s.matches(start).count(), 1, "ambiguous {start}");
    let rest = &s[s.find(start).unwrap() + 1..];
    &rest[..rest.find("\n}\n").unwrap() + 3]
}

fn main() {
    let query = read("../../rtos/src/validator/validate_query.rs");
    let sums = read("../../rtos/src/validator/descr_augmentation.rs");
    let types = read("../../block/src/types.rs");
    let blocks = read("../../block/src/blocks.rs");
    let config = read("../../block/src/config_params.rs");
    println!("cargo:rerun-if-changed=../rules/block.rs");

    let scope = "\nimpl ValidateQuery {";
    let checks = [
        "    fn precheck_value_flow(base: &ValidateBase) -> Result<()> {",
        "    fn check_value_flow_fees(base: &ValidateBase) -> Result<()> {",
        "    fn expected_fee_burned(\n",
        "    fn check_burned_value_flow(base: &ValidateBase) -> Result<()> {",
    ]
    .map(|start| method(&query, scope, start))
    .concat();
    let total = part(
        &query,
        "        let extra = base.extra.custom_cell()",
        "        base.mc_extra.fees().iterate_slices_with_keys_and_aug(",
    );
    let shards = part(
        &query,
        "        let root_extra = base.mc_extra.fees().root_extra();\n        if !(",
        "        // ^[ prev_blk_signatures",
    );
    let state = part(
        &query,
        "        if !(currency_is_valid(next_state.total_balance())",
        "        // libraries:(HashmapE 256 LibDescr)",
    );
    let currency = "\nimpl CurrencyCollection {";
    let nothing = method(&types, currency, "    pub fn is_zero(&self) -> Result<bool> {");
    let equal =
        method(&blocks, "\nimpl ValueFlow {", "    pub fn validate(&self) -> Result<bool> {");
    let flow = format!(
        "{}{}impl CurrencyCollection {{\n{nothing}}}\nimpl ValueFlow {{\n{equal}}}\n\
         impl ValidateQuery {{\n{checks}    fn shard_fees(base: &ValidateBase) -> Result<()> {{\n{total}{shards}        Ok(())\n    }}\n\
         \x20   fn new_state(base: &ValidateBase, next_state: &NextState) -> Result<()> {{\n{state}        Ok(())\n    }}\n}}\n",
        item(&types, "\nimpl AddSub for CurrencyCollection {"),
        item(&query, "\nfn value_flow_is_valid(flow: &ValueFlow) -> bool {"),
    );
    let burnt = method(
        &config,
        "\nimpl BurningConfig {",
        "    pub fn calculate_burned_fees(&self, value: u128) -> Result<Coins> {",
    );
    let counted = [
        "\nfn carried_value(\n",
        "\nfn import_through(\n",
        "\nfn discarded(fwd_fee: Coins) -> ImportFees {",
        "\npub(super) fn import_fees(msg: &InMsg, global_version: u32) -> Result<Option<ImportFees>> {",
        "\npub(super) fn export_value(\n",
    ]
    .map(|start| item(&sums, start))
    .concat();
    let retired =
        part(&sums, "const IHR_FEE_RETIRED_VERSION: u32", "\n/// A dictionary's leaf evaluator.");
    let to = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(to.join("flow.rs"), flow).unwrap();
    fs::write(to.join("burnt.rs"), format!("impl BurningConfig {{\n{burnt}}}\n")).unwrap();
    fs::write(to.join("counted.rs"), format!("{retired}{counted}")).unwrap();
}
