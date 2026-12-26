/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The release build uses only release features.
//!
//! `docs/release-profile.md` classifies every feature of this crate. The release
//! `default` set must hold only `release` features, reach no other feature, and
//! the release Dockerfiles must build with no feature flags.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const RECORD: &str = "docs/release-profile.md";
const BEGIN: &str = "<!-- rtos-features:begin -->";
const END: &str = "<!-- rtos-features:end -->";
const CLASSES: [&str; 5] = ["release", "optional", "diagnostic", "test", "experimental"];
const DOCKERFILES: [&str; 2] = ["Dockerfile", "Dockerfile.rtosctl"];

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().map(Path::to_path_buf).unwrap_or_else(|| manifest.to_path_buf())
}

fn read(relative: &str) -> Result<String, String> {
    fs::read_to_string(workspace_root().join(relative)).map_err(|e| format!("{relative}: {e}"))
}

/// The `[features]` table of a manifest: feature name to its quoted entries.
fn features(manifest: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let start = manifest.find("\n[features]").ok_or("manifest has no [features] table")?;
    let mut table = BTreeMap::new();
    for line in manifest[start + 1..].lines().skip(1) {
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) =
            line.split_once('=').ok_or_else(|| format!("unparsed feature line: {line}"))?;
        let value = value.trim();
        if !value.starts_with('[') || !value.ends_with(']') {
            return Err(format!("feature value is not a one-line list: {line}"));
        }
        let entries = value[1..value.len() - 1]
            .split(',')
            .map(|entry| entry.trim().trim_matches(|c| c == '\'' || c == '"').to_string())
            .filter(|entry| !entry.is_empty())
            .collect();
        table.insert(name.trim().to_string(), entries);
    }
    Ok(table)
}

/// Feature name to class from the record's table.
fn classes(record: &str) -> Result<BTreeMap<String, String>, String> {
    let start = record.find(BEGIN).ok_or_else(|| format!("{RECORD} lacks {BEGIN}"))?;
    let rest = &record[start + BEGIN.len()..];
    let stop = rest.find(END).ok_or_else(|| format!("{RECORD} lacks {END}"))?;
    let mut table = BTreeMap::new();
    for line in rest[..stop].lines().filter(|line| line.trim_start().starts_with('|')) {
        let spans: Vec<&str> = line.split('`').skip(1).step_by(2).collect();
        if let [name, class, ..] = spans.as_slice() {
            if !CLASSES.contains(class) {
                return Err(format!("{RECORD}: unknown class {class} for {name}"));
            }
            if table.insert(name.to_string(), class.to_string()).is_some() {
                return Err(format!("{RECORD}: {name} listed twice"));
            }
        }
    }
    Ok(table)
}

/// Every declared feature reachable from `start` through the table. Entries
/// that name optional dependencies or dependency features are not features of
/// this crate.
fn reachable(table: &BTreeMap<String, Vec<String>>, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![start.to_string()];
    while let Some(feature) = pending.pop() {
        for entry in table.get(&feature).into_iter().flatten() {
            if table.contains_key(entry) && seen.insert(entry.clone()) {
                pending.push(entry.clone());
            }
        }
    }
    seen
}

/// Problems with a release profile, empty when it holds.
fn check(
    table: &BTreeMap<String, Vec<String>>,
    recorded: &BTreeMap<String, String>,
    dockerfiles: &[(&str, String)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let declared: BTreeSet<&String> = table.keys().filter(|name| *name != "default").collect();
    let listed: BTreeSet<&String> = recorded.keys().collect();
    for name in declared.difference(&listed) {
        problems.push(format!("feature {name} is not classified in {RECORD}"));
    }
    for name in listed.difference(&declared) {
        problems.push(format!("{RECORD} lists {name}, which the manifest does not declare"));
    }
    if !table.contains_key("default") {
        problems.push("the manifest has no default feature set".to_string());
    }
    for feature in reachable(table, "default") {
        match recorded.get(&feature).map(String::as_str) {
            Some("release") => {}
            class => problems.push(format!("default reaches {feature} of class {class:?}")),
        }
    }
    for entry in table.get("default").into_iter().flatten() {
        if let Some((dependency, feature)) = entry.split_once('/') {
            if (dependency, feature) != ("rtos_block", "export_key") {
                problems.push(format!("default enables unrecorded dependency feature {entry}"));
            }
        }
    }
    for (name, text) in dockerfiles {
        let builds: Vec<&str> = text.lines().filter(|line| line.contains("cargo build")).collect();
        if builds.is_empty() {
            problems.push(format!("{name} has no cargo build line"));
        }
        for line in builds {
            if !line.contains("--release") {
                problems.push(format!("{name} builds without --release: {line}"));
            }
            for flag in ["--features", "--all-features", "--no-default-features", " -F"] {
                if line.contains(flag) {
                    problems.push(format!("{name} passes {}: {line}", flag.trim()));
                }
            }
        }
    }
    problems
}

#[test]
fn release_profile_uses_only_release_features() -> Result<(), String> {
    let table = features(&read("rtos/Cargo.toml")?)?;
    let recorded = classes(&read(RECORD)?)?;
    let dockerfiles = DOCKERFILES
        .iter()
        .map(|name| read(name).map(|text| (*name, text)))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(check(&table, &recorded, &dockerfiles), Vec::<String>::new());
    // The experimental and test features exist and stay outside the release set.
    for name in [
        "xp25",
        "mirrornet",
        "isolated-consensus-signing",
        "interop-publication-capture",
        "wire-fault-injection",
        "slow-sync-injection",
    ] {
        assert!(matches!(recorded.get(name).map(String::as_str), Some("experimental" | "test")));
    }
    Ok(())
}

#[test]
fn release_profile_check_refuses_each_violation() -> Result<(), String> {
    let manifest = "[package]\nname = 'x'\n\n[features]\ndefault = ['telemetry', 'rtos_block/export_key']\ntelemetry = []\nxp25 = []\nwide = ['xp25']\n\n[[bin]]\nname = 'x'\n";
    let record = format!(
        "{BEGIN}\n| Feature | Class |\n|---|---|\n| `telemetry` | `release` |\n| `xp25` | `experimental` |\n| `wide` | `release` |\n{END}\n"
    );
    let good_docker = vec![("Dockerfile", "RUN cargo build --release --bin rtos\n".to_string())];
    let table = features(manifest)?;
    let recorded = classes(&record)?;
    assert_eq!(check(&table, &recorded, &good_docker), Vec::<String>::new());

    let expect = |table: &BTreeMap<String, Vec<String>>,
                  recorded: &BTreeMap<String, String>,
                  docker: &[(&str, String)],
                  fragment: &str| {
        let problems = check(table, recorded, docker);
        assert!(
            problems.iter().any(|problem| problem.contains(fragment)),
            "expected {fragment:?} in {problems:?}"
        );
    };
    let mut direct = table.clone();
    direct.insert("default".into(), vec!["telemetry".into(), "xp25".into()]);
    expect(&direct, &recorded, &good_docker, "default reaches xp25");
    let mut indirect = table.clone();
    indirect.insert("default".into(), vec!["wide".into()]);
    expect(&indirect, &recorded, &good_docker, "default reaches xp25");
    let mut dependency = table.clone();
    dependency.insert("default".into(), vec!["validator_session/export_key".into()]);
    expect(&dependency, &recorded, &good_docker, "unrecorded dependency feature");
    let mut unlisted = table.clone();
    unlisted.insert("new_mode".into(), vec![]);
    expect(&unlisted, &recorded, &good_docker, "new_mode is not classified");
    let mut stale = recorded.clone();
    stale.insert("gone".into(), "test".into());
    expect(&table, &stale, &good_docker, "lists gone");
    for line in [
        "RUN cargo build --release --features xp25 --bin rtos",
        "RUN cargo build --release --all-features",
        "RUN cargo build --release --no-default-features",
        "RUN cargo build --bin rtos",
    ] {
        let docker = vec![("Dockerfile", format!("{line}\n"))];
        expect(&table, &recorded, &docker, "Dockerfile");
    }
    assert!(classes(&format!("{BEGIN}\n| `a` | `beta` |\n{END}")).is_err());
    assert!(features("[package]\n").is_err());
    Ok(())
}
