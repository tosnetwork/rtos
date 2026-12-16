/*
 * Copyright 2018-2022 TON DEV SOLUTIONS LTD.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the Apache License, Version 2.0.
 * See the common/LICENSE file in this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use std::{path::PathBuf, process::Command};

fn get_value(cmd: &str, args: &[&str]) -> String {
    if let Ok(result) = Command::new(cmd).args(args).output() {
        if let Ok(result) = String::from_utf8(result.stdout) {
            return result;
        }
    }
    "Unknown".to_string()
}

fn get_env_or_command(env_var: &str, cmd: &str, args: &[&str]) -> String {
    std::env::var(env_var).unwrap_or_else(|_| get_value(cmd, args))
}

fn git_text(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok().map(|text| text.trim_end().to_owned())
}

fn git_path(name: &str) -> Option<PathBuf> {
    git_text(&["rev-parse", "--path-format=absolute", "--git-path", name]).map(Into::into)
}

fn watch_build_identity() {
    for variable in ["GIT_BRANCH", "GIT_COMMIT", "GIT_COMMIT_DATE"] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let head = git_path("HEAD");
    if let Some(head) = &head {
        println!("cargo:rerun-if-changed={}", head.display());
    }
    if git_text(&["rev-parse", "--show-ref-format"]).as_deref() == Some("reftable") {
        // A linked worktree keeps its own HEAD in a separate reftable.
        let head_tables = head
            .as_deref()
            .and_then(std::path::Path::parent)
            .map(|dir| dir.join("reftable/tables.list"));
        if let Some(tables) = &head_tables {
            println!("cargo:rerun-if-changed={}", tables.display());
        }
        if let Some(common) = git_text(&["rev-parse", "--path-format=absolute", "--git-common-dir"])
        {
            let tables = PathBuf::from(common).join("reftable/tables.list");
            if head_tables.as_ref() != Some(&tables) {
                println!("cargo:rerun-if-changed={}", tables.display());
            }
        }
        return;
    }
    if let Some(reference) = git_text(&["symbolic-ref", "--quiet", "HEAD"]) {
        if let Some(mut path) = git_path(&reference) {
            // A packed ref may acquire a new loose file on the next commit.
            while !path.exists() && path.pop() {}
            println!("cargo:rerun-if-changed={}", path.display());
        }
        if let Some(path) = git_path("packed-refs").filter(|path| path.is_file()) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn main() {
    watch_build_identity();
    let git_branch =
        get_env_or_command("GIT_BRANCH", "git", &["rev-parse", "--abbrev-ref", "HEAD"]);
    let git_commit = get_env_or_command("GIT_COMMIT", "git", &["rev-parse", "HEAD"]);
    let commit_date = get_env_or_command(
        "GIT_COMMIT_DATE",
        "git",
        &["log", "-1", "--date=iso", "--pretty=format:%cd"],
    );
    let build_time = get_value("date", &["+%Y-%m-%d %T %z"]);
    let rust_version = get_value("rustc", &["--version"]);

    println!("cargo:rustc-env=BUILD_GIT_BRANCH={}", git_branch);
    println!("cargo:rustc-env=BUILD_GIT_COMMIT={}", git_commit);
    println!("cargo:rustc-env=BUILD_GIT_DATE={}", commit_date);
    println!("cargo:rustc-env=BUILD_TIME={}", build_time);
    println!("cargo:rustc-env=BUILD_RUST_VERSION={}", rust_version);
}
