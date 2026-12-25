// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Takes the records of processed messages out of the production source, unchanged.
use std::{env, fs, path::PathBuf};

fn read(path: &str) -> String {
    println!("cargo:rerun-if-changed={path}");
    fs::read_to_string(path).unwrap()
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

fn main() {
    let queue = read("../../rtos/src/validator/out_msg_queue.rs");
    let shard = read("../../block/src/shard.rs");
    println!("cargo:rerun-if-changed=../rules/queue.rs");

    let pick = |text: &str, scope: &str, starts: &[&str]| -> String {
        let found: Vec<_> = starts.iter().map(|start| method(text, scope, start)).collect();
        format!("{} {{\n{}}}\n", scope.trim_start().trim_end_matches(" {"), found.join("\n"))
    };
    let shards = pick(
        &shard,
        "\nimpl ShardIdent {",
        &[
            "    pub fn lower_bits(prefix: u64) -> u64 {",
            "    pub fn negate_bits(prefix: u64) -> u64 {",
            "    pub fn contains(parent: u64, child: u64) -> bool {",
            "    pub fn is_ancestor(parent: u64, child: u64) -> bool {",
            "    pub fn contains_full_prefix(&self, prefix: &AccountIdPrefixFull) -> bool {",
            "    pub fn contains_prefix(&self, workchain_id: i32, prefix_without_tag: u64) -> bool {",
            "    pub fn prefix_len(&self) -> u8 {",
        ],
    );
    let one = pick(
        &queue,
        "\nimpl ProcessedUptoStuff {",
        &[
            "    pub fn contains(&self, other: &Self) -> bool {",
            "    fn already_processed(&self, enq: &MsgEnqueueStuff) -> Result<bool> {",
        ],
    );
    let info = "\nimpl OutMsgQueueInfoStuff {";
    let some = pick(
        &queue,
        info,
        &["    pub fn already_processed(&self, enq: &MsgEnqueueStuff) -> Result<bool> {"],
    );
    let lists = pick(
        &queue,
        info,
        &[
            "    pub fn compactify(&mut self) -> Result<bool> {",
            "    fn compactify_entries(entries: &mut Vec<ProcessedUptoStuff>) -> Result<bool> {",
            "    pub fn is_reduced(&self) -> bool {",
            "    fn is_reduced_entries(entries: &[ProcessedUptoStuff]) -> bool {",
            "    pub fn contains(&self, other: &Self) -> bool {",
            "    pub fn contains_value(&self, value: &ProcessedUptoStuff) -> bool {",
            "    pub fn is_simple_update_of(&self, other: &Self) -> (bool, Option<ProcessedUptoStuff>) {",
        ],
    );
    let validator = read("../../rtos/src/validator/validate_query.rs");
    let query = "\nimpl ValidateQuery {";
    let message = pick(&validator, query, &["    fn check_neighbor_outbound_message_processed("]);
    let walk = pick(
        &validator,
        query,
        &["    fn check_in_queue(base: &ValidateBase, manager: &MsgQueueManager) -> Result<()> {"],
    );
    let to = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(to.join("message.rs"), message).unwrap();
    fs::write(to.join("walk.rs"), walk).unwrap();
    fs::write(to.join("shard.rs"), shards).unwrap();
    fs::write(to.join("records.rs"), one + &some).unwrap();
    fs::write(to.join("lists.rs"), lists).unwrap();
}
