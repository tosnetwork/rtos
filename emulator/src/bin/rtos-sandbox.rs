/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! `rtos-sandbox`: run one transaction locally on the node's own executor and
//! VM, from an experiment profile. See `emulator::sandbox` for the profile.
//!
//! Exit status: 0 when the transaction executed, 1 when it did not (the JSON
//! result still says why), 2 for a usage or profile error.

use emulator::sandbox::{ExperimentProfile, MAX_PROFILE_BOC_BYTES, PROFILE_KEYS};
use std::{
    io::{Read, Write},
    process::ExitCode,
};

const USAGE: &str = "usage: rtos-sandbox run <profile.json | ->

Runs one transaction on a copy of one account with the node's own executor
and VM. The profile is a JSON object with \"kind\": \"experiment\"; it is not
a node configuration and the sandbox never reads one, opens a node database,
opens a network socket or touches a key store.";

/// A profile holds at most a few BoCs; anything larger is refused unread.
const MAX_PROFILE_BYTES: u64 = 4 * MAX_PROFILE_BOC_BYTES as u64;

fn read_profile(source: &str) -> Result<String, String> {
    let mut text = String::new();
    let read = if source == "-" {
        std::io::stdin().take(MAX_PROFILE_BYTES.saturating_add(1)).read_to_string(&mut text)
    } else {
        let file = std::fs::File::open(source)
            .map_err(|err| format!("cannot open profile {source}: {err}"))?;
        file.take(MAX_PROFILE_BYTES.saturating_add(1)).read_to_string(&mut text)
    };
    read.map_err(|err| format!("cannot read profile {source}: {err}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_PROFILE_BYTES {
        return Err(format!("profile exceeds {MAX_PROFILE_BYTES} bytes"));
    }
    Ok(text)
}

fn run(args: &[String]) -> Result<bool, String> {
    let source = match args {
        [command, source] if command == "run" => source,
        _ => return Err(USAGE.to_string()),
    };
    let text = read_profile(source)?;
    let profile = ExperimentProfile::from_json(&text).map_err(|err| format!("{err}"))?;
    if profile.ignore_chksig() {
        eprintln!("rtos-sandbox: ignore_chksig is on; every signature check succeeds");
    }
    let result = profile.run().map_err(|err| format!("emulation failed: {err}"))?;
    let success = result.get("success").and_then(serde_json::Value::as_bool).unwrap_or(false);
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{result:#}")
        .and_then(|()| stdout.flush())
        .map_err(|err| format!("cannot write the result: {err}"))?;
    Ok(success)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("-h" | "--help" | "help")) {
        println!("{USAGE}\n\nprofile keys: {}", PROFILE_KEYS.join(", "));
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("rtos-sandbox: {message}");
            ExitCode::from(2)
        }
    }
}
