// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What a message that fails does to the account it reaches, proved over the
//! production source. See ../README.md.
#![cfg(kani)]
#![allow(dead_code)]
mod fees;
mod receive;
mod rent;
#[allow(unused_parens)]
#[path = "../../rules/rent.rs"]
mod rent_rules;
#[allow(unused_parens)]
#[path = "../../rules/receive.rs"]
mod rules;
