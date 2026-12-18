// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! BLS_G1_MULTIEXP and BLS_G2_MULTIEXP with the point at infinity inside a
//! batch of fewer than 32 operands. Version 16 replays the native batched
//! routine, which loses the other operands. From version 17 the point at
//! infinity contributes nothing and every other operand still counts.
use rtos_block::ExceptionCode;
use rtos_vm::{
    boolean, int,
    stack::{integer::IntegerData, Stack, StackItem},
};

mod common;
use common::*;

const A1: &str = "x7abd13983c76661a98659da83066c71bd6581baf20c82c825b007bf8057a258dc53f7a6d44fb6fdecb63d9586e845d92";
const A2: &str = "x7a6990b38d5a7bfc47b38c5adeec60680637e8a5030dddd796e7befbec3585c54c378472daadd7756ce7a52adbea507c";
const A3: &str = "x4e51f1317a8d7981f7bb061488b6e6528978209226ded49b02fd45fcb9b5ff8d33c360cd6db9661143a77edb34aac125";
// x >= p: not a valid G1 encoding.
const BAD1: &str = "x9fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
// (0, 2): a point of order 3, rejected by decoding.
const O3: &str = "x800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
// (4, y): decodable, on the curve, outside the prime-order subgroup.
const Q1: &str = "x800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";
const B1: &str = "xcce34c6322b8f3b455617a975aff8b6eaedf04fbae74a8890db6bc3fab0475b94cd8fbde0e1182ce6993afd56ed6e71919cae59c891923b4014ed9e42d9f0e1a779d9a7edb64f5e2fd600012805fc773b5092af5d2f0c6c0946ee9ad8394bf19";
const B2: &str = "x2faa65f3431da8f04b8d029f7699b6426eb31feb06b3429b13b99fde35d5c0ab17e67943802313a96b2252a69dfdcc6e56f5671d905984940f4b9ce3b410042457dff7ae5fd4be6a0b73cad5d0390ed379d658cb24e11973d80f98bd7ff64f19";
const BAD2: &str = "x9fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
// (2 + 0i, y): decodable, on the twist, outside the prime-order subgroup.
const Q2: &str = "x800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002";
// 2^200 + 12345, large enough for the single-point multiplication's subgroup-only path.
const BIG: &str = "1606938044258990275541962092341162602522202993782792835313721";

fn g1(field: &str) -> String {
    format!("PUSHSLICE {field} BLS_MAP_TO_G1\n")
}

fn g2(field: &str) -> String {
    format!("PUSHSLICE {field} BLS_MAP_TO_G2\n")
}

fn term(point: &str, scalar: &str) -> String {
    format!("{point}PUSHINT {scalar}\n")
}

fn slice(bytes: &str) -> String {
    format!("PUSHSLICE {bytes}\n")
}

fn multiexp(group: u8, n: usize) -> String {
    format!("PUSHINT {n} BLS_G{group}_MULTIEXP\n")
}

fn mul(group: u8, point: &str, scalar: &str) -> String {
    format!("{point}PUSHINT {scalar} BLS_G{group}_MUL\n")
}

/// a1*111 + a2*222 + a3*(-333), computed with separate multiplications.
fn g1_sum3() -> String {
    format!(
        "{}{}{}BLS_G1_ADD BLS_G1_ADD\n",
        mul(1, &g1(A1), "111"),
        mul(1, &g1(A2), "222"),
        mul(1, &g1(A3), "-333")
    )
}

fn g1_batch_with_infinity() -> String {
    format!(
        "{}{}{}{}{}",
        term(&g1(A1), "111"),
        term(&g1(A2), "222"),
        term("BLS_G1_ZERO\n", "5"),
        term(&g1(A3), "-333"),
        multiexp(1, 4)
    )
}

fn g2_sum2() -> String {
    format!("{}{}BLS_G2_ADD\n", mul(2, &g2(B1), "111"), mul(2, &g2(B2), "222"))
}

fn g2_batch_with_infinity() -> String {
    format!(
        "{}{}{}{}",
        term(&g2(B1), "111"),
        term("BLS_G2_ZERO\n", "5"),
        term(&g2(B2), "222"),
        multiexp(2, 3)
    )
}

fn expect_bool(code: &str, version: u32, value: bool) {
    test_case(code)
        .with_block_version(version)
        .skip_fift_check()
        .expect_success()
        .expect_stack(Stack::new().push(boolean!(value)));
}

fn expect_decode_failure(code: &str, version: u32) {
    test_case(code)
        .with_block_version(version)
        .skip_fift_check()
        .expect_failure(ExceptionCode::UnknownError);
}

#[test]
fn g1_infinity_in_small_batch_by_version() {
    let code = format!("{}{}SDEQ", g1_batch_with_infinity(), g1_sum3());
    // Version 16 keeps the recorded native result, which loses the batch.
    expect_bool(&code, 16, false);
    expect_bool(&code, 17, true);

    let leading = format!(
        "{}{}{}{}{}{}SDEQ",
        term("BLS_G1_ZERO\n", "7"),
        term(&g1(A1), "111"),
        term(&g1(A2), "222"),
        term(&g1(A3), "-333"),
        multiexp(1, 4),
        g1_sum3()
    );
    expect_bool(&leading, 17, true);
}

#[test]
fn g1_batches_without_regular_terms_or_with_one() {
    let only_infinity = format!(
        "{}{}{}BLS_G1_ISZERO",
        term("BLS_G1_ZERO\n", "3"),
        term("BLS_G1_ZERO\n", "4"),
        multiexp(1, 2)
    );
    expect_bool(&only_infinity, 17, true);

    let one_regular = format!(
        "{}{}{}{}SDEQ",
        term(&g1(A1), "5"),
        term("BLS_G1_ZERO\n", "1"),
        multiexp(1, 2),
        mul(1, &g1(A1), "5")
    );
    expect_bool(&one_regular, 17, true);
}

#[test]
fn g1_batch_sizes_31_and_32() {
    let ones = term(&g1(A1), "1").repeat(15);
    let thirty_one = format!(
        "{ones}{}{ones}{}{}SDEQ",
        term("BLS_G1_ZERO\n", "9"),
        multiexp(1, 31),
        mul(1, &g1(A1), "30")
    );
    expect_bool(&thirty_one, 17, true);

    // 32 operands always take the unbatched path, at either version.
    let thirty_two = format!(
        "{ones}{}{}{ones}{}{}SDEQ",
        term("BLS_G1_ZERO\n", "9"),
        term(&g1(A2), "0"),
        multiexp(1, 32),
        mul(1, &g1(A1), "30")
    );
    expect_bool(&thirty_two, 17, true);
    expect_bool(&thirty_two, 16, true);
}

#[test]
fn g1_invalid_encodings_are_still_rejected() {
    for version in [16, 17] {
        let bad_in_batch = format!(
            "{}{}{}{}",
            term(&g1(A1), "1"),
            term(&slice(BAD1), "1"),
            term("BLS_G1_ZERO\n", "1"),
            multiexp(1, 3)
        );
        expect_decode_failure(&bad_in_batch, version);
        // Removing infinity leaves one operand with a zero scalar; its
        // encoding is still checked.
        let shrunk =
            format!("{}{}{}", term(&slice(BAD1), "0"), term("BLS_G1_ZERO\n", "1"), multiexp(1, 2));
        expect_decode_failure(&shrunk, version);
    }
    // Decoding rejects the points of order 3, so they never reach the batch.
    let order3 = format!("{}{}{}", term(&g1(A1), "1"), term(&slice(O3), "1"), multiexp(1, 2));
    expect_decode_failure(&order3, 17);
}

#[test]
fn g1_one_operand_calls_keep_their_behavior() {
    // A single operand with a zero scalar is not decoded, at either version.
    let zero_scalar = format!("{}{}BLS_G1_ISZERO", term(&slice(BAD1), "0"), multiexp(1, 1));
    expect_bool(&zero_scalar, 16, true);
    expect_bool(&zero_scalar, 17, true);

    let single =
        format!("{}{}{}SDEQ", term(&slice(Q1), BIG), multiexp(1, 1), mul(1, &slice(Q1), BIG));
    expect_bool(&single, 16, true);
    expect_bool(&single, 17, true);
}

#[test]
fn g1_batch_that_shrinks_to_one_operand_stays_batch_arithmetic() {
    expect_bool(&format!("{}BLS_G1_INGROUP", slice(Q1)), 17, false);
    let batch = format!("{}{}{}", term(&slice(Q1), BIG), term(&g1(A1), "0"), multiexp(1, 2));
    let shrunk = format!(
        "{}{}{}{batch}SDEQ",
        term(&slice(Q1), BIG),
        term("BLS_G1_ZERO\n", "1"),
        multiexp(1, 2)
    );
    expect_bool(&shrunk, 17, true);
    // Control: the single-point multiplication differs on q1, so the check
    // above fails if a shrunken batch took that path.
    let control = format!("{}{batch}SDEQ", mul(1, &slice(Q1), BIG));
    expect_bool(&control, 17, false);
}

#[test]
fn g2_infinity_in_small_batch_by_version() {
    let code = format!("{}{}SDEQ", g2_batch_with_infinity(), g2_sum2());
    expect_bool(&code, 16, false);
    expect_bool(&code, 17, true);

    let only_infinity = format!(
        "{}{}{}BLS_G2_ISZERO",
        term("BLS_G2_ZERO\n", "5"),
        term("BLS_G2_ZERO\n", "1"),
        multiexp(2, 2)
    );
    expect_bool(&only_infinity, 17, true);
}

#[test]
fn g2_invalid_encodings_and_one_operand_calls() {
    let bad_in_batch = format!(
        "{}{}{}{}",
        term(&g2(B1), "1"),
        term(&slice(BAD2), "1"),
        term("BLS_G2_ZERO\n", "1"),
        multiexp(2, 3)
    );
    expect_decode_failure(&bad_in_batch, 17);
    let shrunk =
        format!("{}{}{}", term(&slice(BAD2), "0"), term("BLS_G2_ZERO\n", "1"), multiexp(2, 2));
    expect_decode_failure(&shrunk, 17);
    let zero_scalar = format!("{}{}BLS_G2_ISZERO", term(&slice(BAD2), "0"), multiexp(2, 1));
    expect_bool(&zero_scalar, 16, true);
    expect_bool(&zero_scalar, 17, true);
}

#[test]
fn g2_batch_that_shrinks_to_one_operand_stays_batch_arithmetic() {
    expect_bool(&format!("{}BLS_G2_INGROUP", slice(Q2)), 17, false);
    let batch = format!("{}{}{}", term(&slice(Q2), BIG), term(&g2(B1), "0"), multiexp(2, 2));
    let shrunk = format!(
        "{}{}{}{batch}SDEQ",
        term(&slice(Q2), BIG),
        term("BLS_G2_ZERO\n", "1"),
        multiexp(2, 2)
    );
    expect_bool(&shrunk, 17, true);
    let control = format!("{}{batch}SDEQ", mul(2, &slice(Q2), BIG));
    expect_bool(&control, 17, false);
}

// An order-11 point outside the subgroup; 627 = 57 * 11, so 627 * Q is the
// point at infinity.
const Q11: &str = "xb9b3e2c8c6bbf59d3c326b531fc1e639d29200c28624ac604f251a12908c9b7f735318617f625954cc71cdf03229b1ef";

#[test]
fn g1_single_remaining_operand_follows_the_native_w5_routine() {
    // A two-point batch computes 627 * Q exactly.
    let exact = format!(
        "{}{}{}BLS_G1_ISZERO",
        term(&slice(Q11), "627"),
        term(&g1(A1), "0"),
        multiexp(1, 2)
    );
    expect_bool(&exact, 17, true);
    // With the point at infinity removed, the native routine multiplies Q
    // alone with signed 5-bit digits. At one window two equal points meet in
    // the non-doubling addition, so the native result is a finite point
    // instead of infinity. The exact native value is pinned by the local
    // `rtos-bls-single-w5` conformance family.
    let shrunk = format!(
        "{}{}{}BLS_G1_ISZERO",
        term(&slice(Q11), "627"),
        term("BLS_G1_ZERO\n", "1"),
        multiexp(1, 2)
    );
    expect_bool(&shrunk, 17, false);
}
