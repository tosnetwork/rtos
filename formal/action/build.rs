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

    let answer = part(
        &s,
        "                    match result {",
        "\n                }\n                Ok(OutAction::ReserveCurrency",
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
    let prefix = fs::read_to_string("src/outer.in").unwrap();
    let output = format!("{constants}\n{fine}\n{prefix}\n{answer};\n{tail}\n}}");
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("outer.rs"), output).unwrap();
}
