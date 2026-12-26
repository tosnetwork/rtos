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
            "    pub fn shard_intersects(",
            "    pub fn shard_intersection(",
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
    let messages = read("../../rtos/src/types/messages.rs");
    let near = pick(
        &messages,
        "\nimpl MsgEnqueueStuff {",
        &["    pub fn same_workchain(&self) -> bool {"],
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
    // What is done with each record when a shard is split, and with those of the other half when two are merged.
    let part = |start: &str, scope: &str| {
        let whole = method(&queue, info, scope);
        assert_eq!(whole.matches(start).count(), 1, "ambiguous {start}");
        let rest = &whole[whole.find(start).unwrap()..];
        rest[..rest.find("\n        }\n").unwrap() + 11].to_owned()
    };
    let split = part("        for mut entry in mem::take(&mut self.entries).drain(..) {\n", "    fn split(\n");
    let merge = part("        for entry in &other.entries {\n", "    fn merge(&mut self, other: &Self) -> Result<()> {");
    let parts = format!(
        "impl Half {{\n    fn split(&mut self, subshard: Shard, sibling: Shard, entries: &mut Vec<Entry>) {{\n        \
         let mut min_seqno = u32::MAX;\n{split}    }}\n    fn merge(&mut self, other: &Self) {{\n{merge}    }}\n}}\n"
    );
    let validator = read("../../rtos/src/validator/validate_query.rs");
    let query = "\nimpl ValidateQuery {";
    let message = pick(&validator, query, &["    fn check_neighbor_outbound_message_processed("]);
    let walk = pick(
        &validator,
        query,
        &["    fn check_in_queue(base: &ValidateBase, manager: &MsgQueueManager) -> Result<()> {"],
    );
    // The two kinds of records that are counted as imports, where the messages that came are checked.
    let counted = |start: &str, stop: &str| {
        assert_eq!(validator.matches(start).count(), 1, "ambiguous {start}");
        let rest = &validator[validator.find(start).unwrap()..];
        rest[..rest.find(stop).unwrap()].to_owned()
    };
    let all = "total_imported_msgs";
    let arms = counted(
        "            // msg_import_fin$100 in_msg:^MsgEnvelope transaction:^Transaction fwd_fee:Coins\n            // importing and processing",
        "            // msg_import_ihr$010",
    );
    let elsewhere = validator.matches(all).count() - arms.matches(all).count();
    // Where it is declared and where it is read.
    assert_eq!(elsewhere, 2, "review what else is counted as an import");
    let walk = format!(
        "{walk}impl ValidateQuery {{\n    fn count(base: &ValidateBase, in_msg: &InMsg) -> u64 {{\n        let fwd_fee;\n        \
         match in_msg {{\n{arms}            InMsg::Other => return 0,\n        }}\n        fwd_fee\n    }}\n}}\n"
    );
    let to = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(to.join("message.rs"), message).unwrap();
    fs::write(to.join("walk.rs"), walk).unwrap();
    fs::write(to.join("shard.rs"), shards).unwrap();
    fs::write(to.join("records.rs"), one + &some + &near).unwrap();
    fs::write(to.join("lists.rs"), lists).unwrap();
    fs::write(to.join("parts.rs"), parts).unwrap();
}
