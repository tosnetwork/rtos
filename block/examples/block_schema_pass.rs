// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Runs the validator's whole-block schema pass over block bags of cells.
//!
//! Each argument is a `.boc` file or a directory searched for them. For each
//! block it prints one JSON line: the verdict and visits within the
//! validator's budget, the verdict and visits without a budget (the same
//! fields as `ci/conformance/descr_record_budget_reference.py` reports for
//! the native pass) and the median wall time of `--repeat N` budgeted runs.
use rtos_block::{
    config_param_schema::{
        block_schema_pass, tlb_type_pass, TlbProfile, TlbType, BLOCK_SCHEMA_VISIT_BUDGET,
    },
    read_single_root_boc,
};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

/// The native probe's unlimited budget.
const UNLIMITED: u32 = 1 << 30;

fn collect(path: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if path.is_dir() {
        let mut entries = std::fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        entries.sort();
        for entry in entries {
            collect(&entry, out)?;
        }
    } else if path.extension().is_some_and(|ext| ext == "boc") {
        out.push(path.to_path_buf());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut repeat = 1usize;
    let mut files = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--repeat" {
            repeat = args.next().ok_or("--repeat needs a count")?.parse()?;
            if repeat == 0 {
                return Err("--repeat must be positive".into());
            }
        } else {
            collect(Path::new(&arg), &mut files)?;
        }
    }
    if files.is_empty() {
        return Err("no .boc files".into());
    }
    for file in files {
        let root = read_single_root_boc(std::fs::read(&file)?)?;
        let mut times = Vec::with_capacity(repeat);
        let mut budgeted = block_schema_pass(root.clone());
        for _ in 0..repeat {
            let started = Instant::now();
            budgeted = block_schema_pass(root.clone());
            times.push(started.elapsed().as_nanos());
        }
        times.sort_unstable();
        let median_ns = times.get(times.len() / 2).copied().unwrap_or_default();
        let unlimited = tlb_type_pass(TlbType::Block, TlbProfile::Generated, root, UNLIMITED);
        let name = file.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        println!(
            "{{\"fixture\":\"{name}\",\"kind\":\"block\",\"accepted\":{},\"budgeted_visits\":{},\
             \"unlimited_accepted\":{},\"visits\":{},\"budget\":{BLOCK_SCHEMA_VISIT_BUDGET},\
             \"median_ns\":{median_ns}}}",
            budgeted.accepted, budgeted.visits, unlimited.accepted, unlimited.visits,
        );
    }
    Ok(())
}
