// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Proofs over the consensus rules of the node.
//!
//! Each `#[path]` module below is the production source file itself, not a copy.
//! Run with `cargo kani` in this directory; see `../README.md`.
#![allow(dead_code)]

/// What `block/src/quorum.rs` takes from its crate.
#[derive(Debug)]
pub struct Failure;
pub type Result<T> = core::result::Result<T, Failure>;
#[macro_export]
macro_rules! fail {
    ($($message:tt)*) => {
        return Err($crate::Failure)
    };
}

#[path = "../../../rtos/simplex/src/decision_rule.rs"]
mod decision_rule;
#[path = "../../../rtos/simplex/src/parent_rule.rs"]
mod parent_rule;
#[path = "../../../block/src/quorum.rs"]
mod quorum;
#[path = "../../rules/settlement.rs"]
#[rustfmt::skip]
#[allow(unused_parens)]
mod rules;
#[path = "../../../executor/src/send_adapter.rs"]
mod send_adapter;
#[path = "../../../executor/src/settlement.rs"]
mod settlement;

#[cfg(kani)]
mod adapter_proofs;
#[cfg(kani)]
mod decision_proofs;
#[cfg(kani)]
mod parent_proofs;
#[cfg(kani)]
mod quorum_proofs;
#[cfg(kani)]
mod settlement_proofs;
