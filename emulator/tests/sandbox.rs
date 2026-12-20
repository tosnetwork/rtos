/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The `rtos-sandbox` experiment command: it reproduces a recorded chain
//! transaction on the node's own executor, refuses node configuration, keeps
//! the CHKSIG bypass an explicit profile switch, and links no node component.

use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, BuilderData, Deserializable,
    IBitstring, Message, Serializable, SliceData,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

const FIXTURE: &str =
    "src/tests/4C90C139A5736F34EA3EEF62F0B06431719913835EA5A1B9173F20B2EF711583_66815326000001.json";

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture() -> Value {
    let text = std::fs::read_to_string(manifest_dir().join(FIXTURE)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// The recorded transaction as an experiment profile. The recorded seed is
/// decimal, which the C ABI test ignores as unparsable, so it is left out.
fn fixture_profile() -> Value {
    let recorded = fixture();
    let mut profile = json!({ "kind": "experiment" });
    for key in ["config_params_boc", "shard_account_boc", "message_boc", "prev_blocks_info_boc"] {
        profile[key] = recorded[key].clone();
    }
    profile["now"] = recorded["now"].clone();
    profile["lt"] = recorded["lt"].clone();
    profile
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rtos-sandbox-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn run_profile(name: &str, profile: &Value) -> Output {
    let path = scratch(name);
    std::fs::write(&path, profile.to_string()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_rtos-sandbox")).arg("run").arg(&path).output().unwrap()
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn transaction_hash(result: &Value) -> String {
    let boc = base64_decode(result["transaction"].as_str().unwrap()).unwrap();
    read_single_root_boc(boc).unwrap().repr_hash().to_hex_string().to_uppercase()
}

#[test]
fn sandbox_reproduces_the_recorded_transaction() {
    let output = run_profile("recorded.json", &fixture_profile());
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    let result = stdout_json(&output);
    assert_eq!(result["success"], true);
    assert_eq!(transaction_hash(&result), fixture()["tx_hash"].as_str().unwrap());
    assert_eq!(result["sandbox"], json!({ "kind": "experiment", "ignore_chksig": false }));
}

#[test]
fn sandbox_and_library_share_one_execution_path() {
    let output = run_profile("library.json", &fixture_profile());
    let from_cli = stdout_json(&output);
    let profile =
        emulator::sandbox::ExperimentProfile::from_json(&fixture_profile().to_string()).unwrap();
    let from_library = profile.run().unwrap();
    assert_eq!(from_cli["transaction"], from_library["transaction"]);
    assert_eq!(from_cli["shard_account"], from_library["shard_account"]);
}

/// The recorded message with one bit of its signature flipped.
fn tampered_message(original: &str) -> String {
    let cell = read_single_root_boc(base64_decode(original).unwrap()).unwrap();
    let mut message = Message::construct_from_cell(cell).unwrap();
    assert!(message.ext_in_header().is_some(), "fixture message must be external");
    let body = message.body().unwrap();
    let mut bits = body.clone();
    let first = bits.get_next_bit().unwrap();
    let mut builder = BuilderData::new();
    builder.append_bit_bool(!first).unwrap();
    builder.append_bytestring(&bits).unwrap();
    message.set_body(SliceData::load_builder(builder).unwrap());
    base64_encode(write_boc(&message.serialize().unwrap()).unwrap())
}

#[test]
fn chksig_bypass_is_an_explicit_profile_switch() {
    let mut profile = fixture_profile();
    profile["message_boc"] = json!(tampered_message(profile["message_boc"].as_str().unwrap()));

    let refused = run_profile("tampered.json", &profile);
    assert_eq!(refused.status.code(), Some(1), "{}", String::from_utf8_lossy(&refused.stdout));
    let refused = stdout_json(&refused);
    assert_eq!(refused["success"], false);
    assert_eq!(refused["external_not_accepted"], true);

    profile["ignore_chksig"] = json!(true);
    let accepted = run_profile("tampered-ignore.json", &profile);
    assert_eq!(accepted.status.code(), Some(0), "{}", String::from_utf8_lossy(&accepted.stdout));
    assert!(String::from_utf8_lossy(&accepted.stderr).contains("ignore_chksig is on"));
    let accepted = stdout_json(&accepted);
    assert_eq!(accepted["success"], true);
    assert_eq!(accepted["sandbox"]["ignore_chksig"], true);
}

fn assert_refused(name: &str, profile: &Value, expected: &str) {
    let output = run_profile(name, profile);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{name}: {stderr}");
    assert!(stderr.contains(expected), "{name}: {stderr:?} lacks {expected:?}");
    assert!(output.stdout.is_empty(), "{name}: refused profile produced output");
}

#[test]
fn sandbox_refuses_node_configuration_and_bad_profiles() {
    let base = fixture_profile();

    let mut node = base.clone();
    node["internal_db_path"] = json!("node_db");
    node["control_server"] = json!({});
    assert_refused("node.json", &node, "this is a node configuration");

    let mut no_kind = base.clone();
    no_kind.as_object_mut().unwrap().remove("kind");
    assert_refused("no-kind.json", &no_kind, "\"kind\" is required");

    let mut production = base.clone();
    production["kind"] = json!("production");
    assert_refused("production.json", &production, "kind must be \"experiment\"");

    let mut unknown = base.clone();
    unknown["validator_index"] = json!(0);
    assert_refused("unknown.json", &unknown, "\"validator_index\" is not part");

    let mut seed = base.clone();
    seed["rand_seed"] = fixture()["rand_seed"].clone();
    assert_refused("seed.json", &seed, "64 hexadecimal digits");

    let mut now = base.clone();
    now["now"] = json!(u64::from(u32::MAX) + 1);
    assert_refused("now.json", &now, "exceeds 32 bits");

    let mut tock = base.clone();
    tock["is_tock"] = json!(true);
    assert_refused("tock.json", &tock, "\"is_tock\" must be false");

    let mut account = base.clone();
    account["shard_account_boc"] = json!("");
    assert_refused("account.json", &account, "\"shard_account_boc\" is required");

    let mut garbage = base;
    garbage["config_params_boc"] = json!("not base64 !!");
    let output = run_profile("garbage.json", &garbage);
    assert_eq!(output.status.code(), Some(2));

    let real_node_config = manifest_dir().join("../rtos/configs/default_config.json");
    let output = Command::new(env!("CARGO_BIN_EXE_rtos-sandbox"))
        .arg("run")
        .arg(&real_node_config)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("node configuration"));

    let usage = Command::new(env!("CARGO_BIN_EXE_rtos-sandbox")).output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
}

fn manifest_dependencies(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    let mut in_dependencies = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_dependencies = line.ends_with("dependencies]");
            continue;
        }
        if in_dependencies {
            if let Some((name, _)) = line.split_once('=') {
                out.push(name.trim().to_string());
            }
        }
    }
    out
}

fn path_of(manifest: &Path, crate_name: &str) -> Option<PathBuf> {
    let text = std::fs::read_to_string(manifest).unwrap();
    let line =
        text.lines().find(|line| line.trim_start().starts_with(&format!("{crate_name} ")))?;
    let start = line.find("path")?;
    let rest = &line[start..];
    let quote = rest.find(['\'', '"'])?;
    let rest = &rest[quote + 1..];
    let end = rest.find(['\'', '"'])?;
    manifest.parent()?.join(&rest[..end]).canonicalize().ok()
}

#[test]
fn sandbox_links_the_node_executor_and_no_node_component() {
    let ours = manifest_dir().join("Cargo.toml");
    let node = manifest_dir().join("../rtos/Cargo.toml");
    let dependencies = manifest_dependencies(&ours);
    for component in ["rtos", "adnl", "storage", "secrets-vault", "rtos_api", "tokio", "reqwest"] {
        assert!(
            !dependencies.iter().any(|name| name == component),
            "sandbox depends on node component {component}"
        );
    }
    assert!(
        !manifest_dependencies(&node).iter().any(|name| name == "emulator"),
        "the node must not link the emulator"
    );
    for shared in ["rtos_block", "rtos_executor", "rtos_vm"] {
        let in_sandbox = path_of(&ours, shared);
        assert!(in_sandbox.is_some(), "sandbox does not use {shared} by path");
        assert_eq!(in_sandbox, path_of(&node, shared), "{shared} differs from the node's");
    }
}
