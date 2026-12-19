// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Production code must not panic on an operation it does not implement.
//!
//! Every `unimplemented!` or `todo!` left in production source is either a
//! default of `EngineOperations` that the production `Engine` overrides, so
//! the node never reaches it, or an entry of `ALLOWED` with its reason. An
//! engine operation the production engine has no source for returns the typed
//! `UnsupportedEngineOperation` refusal instead.

use crate::{engine_traits::EngineOperations, error::UnsupportedEngineOperation};
use rtos_block::{BlockIdExt, ImportedMsgQueueLimits, ShardIdent};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

/// Production files that keep a panic macro, with the reason.
const ALLOWED: &[(&str, &str)] = &[
    (
        "adnl/raptorq/src/sparse_matrix.rs",
        "internal invariants of the decoder's matrix elimination, not reachable from input",
    ),
    ("tl/rtos_tl_codegen/src/lib.rs", "build-time code generator, not part of the node"),
];

const ENGINE_TRAIT: &str = "rtos/src/engine_traits.rs";
const ENGINE_IMPL: &str = "rtos/src/engine_operations.rs";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().map(Path::to_path_buf).unwrap_or_default()
}

fn is_test_path(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative.split('/').any(|part| matches!(part, "tests" | "examples" | "benches" | "target"))
        || name.starts_with("test_")
        || name.ends_with("_tests.rs")
        || name == "tests.rs"
}

fn source_files(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(relative) = path.strip_prefix(root) else { continue };
        let relative = relative.to_string_lossy().replace('\\', "/");
        if relative.split('/').any(|part| part.starts_with('.') || part == "target") {
            continue;
        }
        if path.is_dir() {
            source_files(&path, root, out);
        } else if relative.ends_with(".rs") && !is_test_path(&relative) {
            out.push((relative, path));
        }
    }
}

/// Production lines of a file: items under `#[cfg(test)]` are dropped.
fn production_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "#[cfg(test)]" {
            out.push(line);
            continue;
        }
        let mut depth = 0i64;
        let mut opened = false;
        for item in lines.by_ref() {
            let code = item.split("//").next().unwrap_or("");
            depth += code.matches('{').count() as i64;
            depth -= code.matches('}').count() as i64;
            opened |= code.contains('{');
            if (opened && depth <= 0) || (!opened && code.trim_end().ends_with(';')) {
                break;
            }
        }
    }
    out
}

fn panics(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or("");
    code.contains("unimplemented!") || code.contains("todo!(")
}

fn fn_name(line: &str) -> Option<String> {
    let rest = line.split("fn ").nth(1)?;
    let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// Lines of the brace block that opens on the first line containing `header`.
fn block_after<'a>(lines: &[&'a str], header: &str) -> Vec<&'a str> {
    let Some(start) = lines.iter().position(|line| line.contains(header)) else {
        return Vec::new();
    };
    let mut depth = 0i64;
    let mut out = Vec::new();
    for line in &lines[start..] {
        let code = line.split("//").next().unwrap_or("");
        depth += code.matches('{').count() as i64;
        depth -= code.matches('}').count() as i64;
        out.push(*line);
        if depth <= 0 && out.len() > 1 {
            break;
        }
    }
    out
}

/// Names of the `EngineOperations` default methods whose body panics.
fn panicking_engine_defaults(trait_lines: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut current = None;
    for line in block_after(trait_lines, "pub trait EngineOperations") {
        if let Some(name) = fn_name(line) {
            current = Some(name);
        }
        if panics(line) {
            if let Some(name) = &current {
                out.insert(name.clone());
            }
        }
    }
    out
}

fn engine_overrides(impl_lines: &[&str]) -> BTreeSet<String> {
    block_after(impl_lines, "impl EngineOperations for Engine")
        .into_iter()
        .filter_map(fn_name)
        .collect()
}

fn read_production(root: &Path, relative: &str) -> String {
    fs::read_to_string(root.join(relative)).unwrap_or_default()
}

#[test]
fn production_source_has_no_unlisted_panic_placeholder() {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    assert!(
        files.iter().any(|(relative, _)| relative == ENGINE_IMPL),
        "workspace scan found no engine"
    );
    let mut unlisted = Vec::new();
    for (relative, path) in &files {
        if relative == ENGINE_TRAIT || ALLOWED.iter().any(|(allowed, _)| allowed == relative) {
            continue;
        }
        let text = fs::read_to_string(path).unwrap_or_default();
        for (index, line) in production_lines(&text).iter().enumerate() {
            if panics(line) {
                unlisted.push(format!("{relative}:{}: {}", index + 1, line.trim()));
            }
        }
    }
    assert!(unlisted.is_empty(), "production panic placeholders:\n{}", unlisted.join("\n"));
    for (allowed, reason) in ALLOWED {
        let text = read_production(&root, allowed);
        assert!(
            production_lines(&text).iter().any(|line| panics(line)),
            "{allowed} is allowed ({reason}) but has no placeholder left; drop the entry"
        );
    }
}

#[test]
fn production_engine_overrides_every_panicking_engine_default() {
    let root = workspace_root();
    let trait_text = read_production(&root, ENGINE_TRAIT);
    let impl_text = read_production(&root, ENGINE_IMPL);
    let defaults = panicking_engine_defaults(&production_lines(&trait_text));
    let overrides = engine_overrides(&production_lines(&impl_text));
    assert!(defaults.len() > 100, "the trait scan found only {} defaults", defaults.len());
    let missing: Vec<_> = defaults.difference(&overrides).collect();
    assert!(
        missing.is_empty(),
        "the production engine reaches panicking EngineOperations defaults: {missing:?}"
    );
}

/// An engine without its own source gets the typed refusal from the defaults,
/// the production engine among them for neighbour queue proofs.
#[tokio::test]
async fn engine_operations_without_a_source_refuse_with_a_typed_error() {
    struct Bare;
    #[async_trait::async_trait]
    impl EngineOperations for Bare {}
    let engine = Bare;
    let id = BlockIdExt::with_params(ShardIdent::masterchain(), 1, [1; 32].into(), [2; 32].into());
    let refused = engine
        .download_out_msg_queue_proof(
            &ShardIdent::masterchain(),
            &[id],
            &ImportedMsgQueueLimits::new(1 << 20, 1000),
        )
        .await
        .expect_err("no neighbour queue proof source");
    assert!(refused.downcast_ref::<UnsupportedEngineOperation>().is_some(), "{refused}");
    let refused =
        engine.get_external_messages(&ShardIdent::masterchain()).expect_err("no message source");
    assert!(refused.downcast_ref::<UnsupportedEngineOperation>().is_some(), "{refused}");
    let refused = engine.update_validators(vec![], vec![]).await.expect_err("no overlay source");
    assert!(refused.downcast_ref::<UnsupportedEngineOperation>().is_some(), "{refused}");
    // The production engine has no override: it reaches this same refusal.
    let impl_text = read_production(&workspace_root(), ENGINE_IMPL);
    assert!(
        !engine_overrides(&production_lines(&impl_text)).contains("download_out_msg_queue_proof")
    );
}
