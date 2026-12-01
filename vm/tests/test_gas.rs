/*
 * RTOS project modifications (2026-10-10): restore bounded arithmetic gas regression.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
mod common;
use common::*;
use rtos_assembler::compile_code_to_cell;
use rtos_block::{ExceptionCode, SliceData};
use rtos_vm::{
    error::tvm_exception_code,
    executor::{gas::gas_state::Gas, Engine},
    int,
    stack::{integer::IntegerData, savelist::SaveList, Stack, StackItem},
};

#[test]
fn gas_spending_success() {
    test_case("ONE").with_gas(Gas::test_with_limit(1000)).expect_gas(1000000000, 1000, 0, 977);
}

#[test]
fn gas_spending_with_ref_success() {
    let code = compile_code_to_cell("TWO").unwrap();
    test_case_with_ref("ONE", code)
        .with_gas(Gas::test_with_limit(1000))
        .expect_gas(1000000000, 1000, 0, 849);
}

#[test]
fn gas_spending_failure_out_of_gas() {
    test_case("PUSHINT 1")
        .with_gas(Gas::test_with_limit(0))
        .skip_fift_check() // disable fift because specific gas limit
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn max_gas_limit() {
    let gas = Gas::test_with_limit(1000);
    assert_eq!(gas.get_gas_limit(), 1000);
    assert_eq!(gas.get_gas_max(), 1000000000);
}

#[test]
fn new_gas_limit() {
    let mut gas = Gas::test();
    for i in 0..2 {
        gas.new_gas_limit(1000);
        let using_result = gas.use_gas(100);
        assert_eq!(using_result, 900 - i * 100);
        assert_eq!(gas.get_gas_limit(), 1000);
        assert_eq!(gas.get_gas_credit(), 0);
        assert_eq!(gas.get_gas_remaining(), 900 - i * 100);
        assert_eq!(gas.get_gas_max(), 1000000000);
    }
}

#[test]
fn gas_using_negate() {
    let mut gas = Gas::test_with_limit(1000);
    let using_result = gas.use_gas(2000);
    assert_eq!(using_result, -1000);
    assert_eq!(gas.get_gas_limit(), 1000);
    assert_eq!(gas.get_gas_credit(), 0);
    assert_eq!(gas.get_gas_remaining(), -1000);
    assert_eq!(gas.get_gas_max(), 1000000000);
}

#[test]
fn accept() {
    test_case(
        "
        NEWC
        PUSHINT 100
        STUR 8
        ENDC
        ACCEPT
        ACCEPT
    ",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_success()
    .expect_gas(1000000000, 1000000000, 0, 999999347);
}

#[test]
fn set_gas_limit_more() {
    test_case(
        "PUSHINT 10000
         SETGASLIMIT",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_success()
    .expect_gas(1000000000, 10000, 0, 9935); // PUSHINT 1000 (34) + SETGASLIMIT (26)
}

#[test]
fn set_gas_limit_spec_limit() {
    test_case(format!(
        "PUSHINT {}
         SETGASLIMIT",
        i64::MAX
    ))
    .with_gas(Gas::test_with_limit(1000))
    .expect_success()
    .expect_gas(1000000000, 1000000000, 0, 999999946); // PUSHINT 1000 (34) + SETGASLIMIT (26)
}

#[test]
fn set_gas_limit_fail_stack_underflow() {
    test_case("SETGASLIMIT")
        .with_gas(Gas::test_with_limit(1000))
        .expect_gas(1000000000, 1000, 0, 924)
        .expect_failure(ExceptionCode::StackUnderflow);
}

#[test]
fn set_gas_limit_negative() {
    test_case(
        "PUSHINT -7
        SETGASLIMIT",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_gas(1000000000, 1000, 0, 948)
    .expect_failure(ExceptionCode::OutOfGas);
}

/// C++ reference results for raw opcode bytes on the F8 gas page: (opcode,
/// global version, integer stack items, gas limit, exit code, gas used, steps).
/// F802, F804 and F805 are not registered by the reference VM, so they are
/// rejected as invalid opcodes before any operand is examined; F801 and F807
/// are implemented neighbours kept as controls.
#[rustfmt::skip]
const RAW_GAS_PAGE_CASES: &[(u16, u32, usize, i64, i32, i64, u32)] = &[
    (0xf802, 0, 0, 1000, 6, 60, 2),
    (0xf802, 0, 0, 60, 6, 60, 2),
    (0xf802, 0, 0, 59, -14, 60, 3),
    (0xf802, 0, 0, 10, -14, 60, 3),
    (0xf802, 0, 0, 9, -14, 60, 3),
    (0xf802, 0, 0, 0, -14, 60, 3),
    (0xf802, 0, 1, 1000, 6, 60, 2),
    (0xf802, 0, 1, 60, 6, 60, 2),
    (0xf802, 0, 1, 59, -14, 60, 3),
    (0xf802, 0, 1, 10, -14, 60, 3),
    (0xf802, 0, 1, 9, -14, 60, 3),
    (0xf802, 0, 1, 0, -14, 60, 3),
    (0xf802, 3, 0, 1000, 6, 60, 2),
    (0xf802, 3, 0, 60, 6, 60, 2),
    (0xf802, 3, 0, 59, -14, 60, 3),
    (0xf802, 3, 0, 10, -14, 60, 3),
    (0xf802, 3, 0, 9, -14, 60, 3),
    (0xf802, 3, 0, 0, -14, 60, 3),
    (0xf802, 3, 1, 1000, 6, 60, 2),
    (0xf802, 3, 1, 60, 6, 60, 2),
    (0xf802, 3, 1, 59, -14, 60, 3),
    (0xf802, 3, 1, 10, -14, 60, 3),
    (0xf802, 3, 1, 9, -14, 60, 3),
    (0xf802, 3, 1, 0, -14, 60, 3),
    (0xf802, 4, 0, 1000, 6, 60, 2),
    (0xf802, 4, 0, 60, 6, 60, 2),
    (0xf802, 4, 0, 59, -14, 60, 3),
    (0xf802, 4, 0, 10, -14, 60, 3),
    (0xf802, 4, 0, 9, -14, 10, 2),
    (0xf802, 4, 0, 0, -14, 10, 2),
    (0xf802, 4, 1, 1000, 6, 60, 2),
    (0xf802, 4, 1, 60, 6, 60, 2),
    (0xf802, 4, 1, 59, -14, 60, 3),
    (0xf802, 4, 1, 10, -14, 60, 3),
    (0xf802, 4, 1, 9, -14, 10, 2),
    (0xf802, 4, 1, 0, -14, 10, 2),
    (0xf802, 16, 0, 1000, 6, 60, 2),
    (0xf802, 16, 0, 60, 6, 60, 2),
    (0xf802, 16, 0, 59, -14, 60, 3),
    (0xf802, 16, 0, 10, -14, 60, 3),
    (0xf802, 16, 0, 9, -14, 10, 2),
    (0xf802, 16, 0, 0, -14, 10, 2),
    (0xf802, 16, 1, 1000, 6, 60, 2),
    (0xf802, 16, 1, 60, 6, 60, 2),
    (0xf802, 16, 1, 59, -14, 60, 3),
    (0xf802, 16, 1, 10, -14, 60, 3),
    (0xf802, 16, 1, 9, -14, 10, 2),
    (0xf802, 16, 1, 0, -14, 10, 2),
    (0xf804, 0, 0, 1000, 6, 60, 2),
    (0xf804, 0, 0, 60, 6, 60, 2),
    (0xf804, 0, 0, 59, -14, 60, 3),
    (0xf804, 0, 0, 10, -14, 60, 3),
    (0xf804, 0, 0, 9, -14, 60, 3),
    (0xf804, 0, 0, 0, -14, 60, 3),
    (0xf804, 0, 1, 1000, 6, 60, 2),
    (0xf804, 0, 1, 60, 6, 60, 2),
    (0xf804, 0, 1, 59, -14, 60, 3),
    (0xf804, 0, 1, 10, -14, 60, 3),
    (0xf804, 0, 1, 9, -14, 60, 3),
    (0xf804, 0, 1, 0, -14, 60, 3),
    (0xf804, 3, 0, 1000, 6, 60, 2),
    (0xf804, 3, 0, 60, 6, 60, 2),
    (0xf804, 3, 0, 59, -14, 60, 3),
    (0xf804, 3, 0, 10, -14, 60, 3),
    (0xf804, 3, 0, 9, -14, 60, 3),
    (0xf804, 3, 0, 0, -14, 60, 3),
    (0xf804, 3, 1, 1000, 6, 60, 2),
    (0xf804, 3, 1, 60, 6, 60, 2),
    (0xf804, 3, 1, 59, -14, 60, 3),
    (0xf804, 3, 1, 10, -14, 60, 3),
    (0xf804, 3, 1, 9, -14, 60, 3),
    (0xf804, 3, 1, 0, -14, 60, 3),
    (0xf804, 4, 0, 1000, 6, 60, 2),
    (0xf804, 4, 0, 60, 6, 60, 2),
    (0xf804, 4, 0, 59, -14, 60, 3),
    (0xf804, 4, 0, 10, -14, 60, 3),
    (0xf804, 4, 0, 9, -14, 10, 2),
    (0xf804, 4, 0, 0, -14, 10, 2),
    (0xf804, 4, 1, 1000, 6, 60, 2),
    (0xf804, 4, 1, 60, 6, 60, 2),
    (0xf804, 4, 1, 59, -14, 60, 3),
    (0xf804, 4, 1, 10, -14, 60, 3),
    (0xf804, 4, 1, 9, -14, 10, 2),
    (0xf804, 4, 1, 0, -14, 10, 2),
    (0xf804, 16, 0, 1000, 6, 60, 2),
    (0xf804, 16, 0, 60, 6, 60, 2),
    (0xf804, 16, 0, 59, -14, 60, 3),
    (0xf804, 16, 0, 10, -14, 60, 3),
    (0xf804, 16, 0, 9, -14, 10, 2),
    (0xf804, 16, 0, 0, -14, 10, 2),
    (0xf804, 16, 1, 1000, 6, 60, 2),
    (0xf804, 16, 1, 60, 6, 60, 2),
    (0xf804, 16, 1, 59, -14, 60, 3),
    (0xf804, 16, 1, 10, -14, 60, 3),
    (0xf804, 16, 1, 9, -14, 10, 2),
    (0xf804, 16, 1, 0, -14, 10, 2),
    (0xf805, 0, 0, 1000, 6, 60, 2),
    (0xf805, 0, 0, 60, 6, 60, 2),
    (0xf805, 0, 0, 59, -14, 60, 3),
    (0xf805, 0, 0, 10, -14, 60, 3),
    (0xf805, 0, 0, 9, -14, 60, 3),
    (0xf805, 0, 0, 0, -14, 60, 3),
    (0xf805, 0, 1, 1000, 6, 60, 2),
    (0xf805, 0, 1, 60, 6, 60, 2),
    (0xf805, 0, 1, 59, -14, 60, 3),
    (0xf805, 0, 1, 10, -14, 60, 3),
    (0xf805, 0, 1, 9, -14, 60, 3),
    (0xf805, 0, 1, 0, -14, 60, 3),
    (0xf805, 3, 0, 1000, 6, 60, 2),
    (0xf805, 3, 0, 60, 6, 60, 2),
    (0xf805, 3, 0, 59, -14, 60, 3),
    (0xf805, 3, 0, 10, -14, 60, 3),
    (0xf805, 3, 0, 9, -14, 60, 3),
    (0xf805, 3, 0, 0, -14, 60, 3),
    (0xf805, 3, 1, 1000, 6, 60, 2),
    (0xf805, 3, 1, 60, 6, 60, 2),
    (0xf805, 3, 1, 59, -14, 60, 3),
    (0xf805, 3, 1, 10, -14, 60, 3),
    (0xf805, 3, 1, 9, -14, 60, 3),
    (0xf805, 3, 1, 0, -14, 60, 3),
    (0xf805, 4, 0, 1000, 6, 60, 2),
    (0xf805, 4, 0, 60, 6, 60, 2),
    (0xf805, 4, 0, 59, -14, 60, 3),
    (0xf805, 4, 0, 10, -14, 60, 3),
    (0xf805, 4, 0, 9, -14, 10, 2),
    (0xf805, 4, 0, 0, -14, 10, 2),
    (0xf805, 4, 1, 1000, 6, 60, 2),
    (0xf805, 4, 1, 60, 6, 60, 2),
    (0xf805, 4, 1, 59, -14, 60, 3),
    (0xf805, 4, 1, 10, -14, 60, 3),
    (0xf805, 4, 1, 9, -14, 10, 2),
    (0xf805, 4, 1, 0, -14, 10, 2),
    (0xf805, 16, 0, 1000, 6, 60, 2),
    (0xf805, 16, 0, 60, 6, 60, 2),
    (0xf805, 16, 0, 59, -14, 60, 3),
    (0xf805, 16, 0, 10, -14, 60, 3),
    (0xf805, 16, 0, 9, -14, 10, 2),
    (0xf805, 16, 0, 0, -14, 10, 2),
    (0xf805, 16, 1, 1000, 6, 60, 2),
    (0xf805, 16, 1, 60, 6, 60, 2),
    (0xf805, 16, 1, 59, -14, 60, 3),
    (0xf805, 16, 1, 10, -14, 60, 3),
    (0xf805, 16, 1, 9, -14, 10, 2),
    (0xf805, 16, 1, 0, -14, 10, 2),
    (0xf801, 0, 1, 1000, 0, 31, 2),
    (0xf807, 0, 0, 1000, 6, 60, 2),
    (0xf801, 16, 1, 1000, 0, 31, 2),
    (0xf807, 16, 0, 1000, 0, 31, 2),
];

#[test]
fn unregistered_gas_conversion_opcodes_match_cpp() {
    for &(opcode, version, items, gas_limit, exit, gas_used, steps) in RAW_GAS_PAGE_CASES {
        let name = format!("{opcode:04x}-v{version}-items{items}-gas{gas_limit}");
        let code =
            SliceData::new(vec![(opcode >> 8) as u8, opcode as u8, 0x80]).into_cell().unwrap();
        let mut stack = Stack::new();
        for _ in 0..items {
            stack.push(int!(1000));
        }
        let mut engine = Engine::with_capabilities(0)
            .setup_checked(code, SaveList::new(), stack, Gas::test_with_limit(gas_limit), vec![])
            .unwrap();
        engine.set_block_version(version as i32);
        let actual_exit = match engine.execute() {
            Ok(code) => code,
            Err(error) => match tvm_exception_code(&error) {
                Some(ExceptionCode::OutOfGas) => -14,
                Some(code) => code as i32,
                None => panic!("{name}: {error}"),
            },
        };
        assert_eq!(
            (actual_exit, engine.gas_used(), engine.steps()),
            (exit, gas_used, steps),
            "{name}: exit, gas, steps"
        );
    }
}

#[test]
fn unregistered_gas_conversion_mnemonics_are_not_assembled_or_disassembled() {
    for mnemonic in ["BUYGAS", "GRAMTOGAS", "GASTOGRAM"] {
        assert!(compile_code_to_cell(mnemonic).is_err(), "{mnemonic} must not assemble");
    }
    for bytes in [[0xf8u8, 0x02], [0xf8, 0x04], [0xf8, 0x05]] {
        let mut slice = SliceData::from_raw(bytes.to_vec(), 16);
        if let Ok(text) = rtos_assembler::disasm::disasm(&mut slice) {
            for mnemonic in ["BUYGAS", "GRAMTOGAS", "GASTOGRAM"] {
                assert!(!text.contains(mnemonic), "{text}");
            }
        }
    }
}

#[test]
fn gasconsumed() {
    test_case("GASCONSUMED").expect_int_stack(&[26]);
}

#[test]
fn commit_with_out_of_gas() {
    test_case(
        "
        COMMIT
        ",
    )
    .with_gas_limit(9)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn commit_with_throw() {
    test_case(
        "
        PUSHINT 100

        NEWC
        STSLICECONST x1234_
        ENDC
        POPROOT

        COMMIT

        NEWC
        STSLICECONST xF_
        ENDC
        POPROOT

        THROW 101
        ",
    )
    .expect_custom_failure(101);
}

#[test]
fn commit_with_default_commit() {
    test_case(
        "
        PUSHINT 100
        COMMIT

        NEWC
        STSLICECONST xF_
        ENDC
        POPROOT
        ",
    )
    .expect_item(int!(100));
}

#[test]
fn commit_with_sendrawmsg() {
    test_case(
        "
        NEWC
        STSLICECONST xF_
        ENDC
        PUSHINT 10
        SENDRAWMSG
        COMMIT
        THROW 101
        ",
    )
    .expect_custom_failure(101);
}

#[test]
fn commit_with_double_sendrawmsg() {
    test_case(
        "
        NEWC
        STSLICECONST xF_
        ENDC
        PUSHINT 10
        SENDRAWMSG
        COMMIT

        NEWC
        STSLICECONST x1234_
        ENDC
        PUSHINT 10
        SENDRAWMSG
        THROW 101
        ",
    )
    .expect_custom_failure(101);
}

#[test]
fn commit_with_double_poproot() {
    test_case(
        "
        NEWC
        STSLICECONST xF_
        ENDC
        POPROOT
        COMMIT

        NEWC
        STSLICECONST x1234_
        ENDC
        POPROOT
        THROW 9
        ",
    )
    .expect_custom_failure(9);
}

#[test]
fn test_out_of_gas_inside_command() {
    let code = compile_code_to_cell("TWO").unwrap();
    test_case_with_ref("ONE", code)
        .with_gas(Gas::test_with_limit(10))
        .expect_gas(1000000000, 10, 0, -8)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_bad_command() {
    let code = compile_code_to_cell("TWO").unwrap();
    test_case_with_ref("CTOS", code)
        .with_gas(Gas::test_with_limit(10))
        .expect_gas(1000000000, 10, 0, -8)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_implicit_jmpref_cmd() {
    let code = compile_code_to_cell("TWO").unwrap();
    test_case_with_ref("ONE", code)
        .with_gas(Gas::test_with_limit(18))
        .expect_gas(1000000000, 18, 0, -10)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_implicit_jmpref_load_cell() {
    let code = compile_code_to_cell("TWO").unwrap();
    test_case_with_ref("ONE", code)
        .with_gas(Gas::test_with_limit(28))
        .expect_gas(1000000000, 28, 0, -100)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_bad_implicit_jmpref() {
    test_case_with_ref("ONE", SliceData::new(vec![0x40]).into_cell().unwrap())
        .with_gas(Gas::test_with_limit(28))
        .expect_gas(1000000000, 28, 0, -100)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_after_bad_implicit_jmpref_exact() {
    test_case_with_ref("ONE", SliceData::new(vec![0x40]).into_cell().unwrap())
        .with_gas(Gas::test_with_limit(128))
        .expect_gas(1000000000, 128, 0, -18)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_after_bad_implicit_jmpref_and_command() {
    test_case_with_ref("ONE", SliceData::new(vec![0x70, 40]).into_cell().unwrap())
        .with_gas(Gas::test_with_limit(146))
        .expect_gas(1000000000, 146, 0, -18)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_implicit_ret() {
    test_case("NOP")
        .with_gas(Gas::test_with_limit(18))
        .expect_gas(1000000000, 18, 0, -5)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_try_command() {
    test_case(
        "
        PUSHCONT {
            CTOS
        }
        PUSHCONT {
            PUSHINT 7
        }
        TRY
    ",
    )
    .with_gas(Gas::test_with_limit(36))
    .expect_gas(1000000000, 36, 0, -26)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_try_block() {
    test_case(
        "
        PUSHCONT {
            CTOS
        }
        PUSHCONT {
            PUSHINT 7
        }
        TRY
    ",
    )
    .with_gas(Gas::test_with_limit(62))
    .expect_gas(1000000000, 62, 0, -18)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_catch_block() {
    test_case(
        "
        PUSHCONT {
            CTOS
        }
        PUSHCONT {
            PUSHINT 7
        }
        TRY
    ",
    )
    .with_gas(Gas::test_with_limit(130))
    .expect_gas(1000000000, 130, 0, -18)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_out_of_gas_inside_ret_of_catch_block() {
    test_case(
        "
        PUSHCONT {
            CTOS
        }
        PUSHCONT {
            PUSHINT 7
        }
        TRY
    ",
    )
    .with_gas(Gas::test_with_limit(148))
    .expect_gas(1000000000, 148, 0, -5)
    .expect_failure(ExceptionCode::OutOfGas);
}

// #[test]
// fn test_out_of_gas_with_credit() {
//     test_case("
//         PUSHINT 7
//     ")
//     .with_gas(Gas::test_with_credit(100))
//     .expect_gas(1000000000, 0, 100, -8)
//     .expect_failure(ExceptionCode::OutOfGas);
// }

#[test]
fn test_arithmetic_with_sufficient_gas() {
    let code = "ZERO ADDCONST 2";
    test_case(code)
        .with_gas(Gas::test_with_limit(105))
        .expect_gas(1000000000, 105, 0, 56)
        .expect_int_stack(&[2]);
}

#[test]
fn test_system_exception_steps() {
    test_case("CTOS").expect_steps(2).expect_failure(ExceptionCode::StackUnderflow);
}

#[test]
fn test_direct_exception_steps_oog() {
    test_case("THROW 111")
        .with_gas(Gas::test_with_limit(30))
        .expect_gas(1000000000, 30, 0, -4)
        .expect_steps(2)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_direct_exception_steps() {
    test_case("THROW 111").expect_steps(1).expect_custom_failure(111);
}

#[test]
fn test_system_exception_steps_oog() {
    test_case("CTOS")
        .with_gas(Gas::test_with_limit(10))
        .expect_gas(1000000000, 10, 0, -8)
        .expect_steps(2)
        .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_system_exception_steps_oog_implicit_ret() {
    test_case(
        "
        PUSHCONT {
        }
        CALLX
    ",
    )
    .with_gas(Gas::test_with_limit(36))
    .expect_gas(1000000000, 36, 0, -5)
    .expect_steps(4)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_system_exception_steps_oog_repeat() {
    test_case(
        "
        PUSHINT 2000
        PUSHCONT {
            PUSHINT 100
            PUSHINT 100
            ADD
        }
        REPEAT
    ",
    )
    .with_gas(Gas::test_with_limit(99999))
    .expect_gas(1000000000, 99999, 0, -23)
    .expect_steps(5334)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_system_exception_steps_oog_sendrawmsg() {
    test_case(
        "
        PUSHINT 1
        PUSHINT 2
        SENDRAWMSG
    ",
    )
    .with_gas(Gas::test_with_limit(50))
    .expect_gas(1000000000, 50, 0, -12)
    .expect_steps(4)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_tuple_gas() {
    test_case(
        "
        GETGLOB 4
        PUSHINT -1
        SETINDEXQ 1
        PUSHINT 10000000
        SETINDEXQ 2
        NULL
        SETINDEXQ 3
        PUSHINT 0
        SETINDEXQ 4
        SETGLOB 4
    ",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_gas(1000000000, 1000, 0, 747)
    .expect_success();
}

#[test]
fn test_tuple_non_quiet_gas() {
    test_case(
        "GETGLOB 4
        PUSHINT 0
        SETINDEXQ 0
        NULL
        SETINDEX 0
        SETGLOB 4",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_gas(1000000000, 1000, 0, 848)
    .expect_success();
}

#[test]
fn test_tuple_null_outbound_gas() {
    test_case(
        "PUSHINT 7
        TUPLE 1
        NULL
        SETINDEXQ 1",
    )
    .with_gas(Gas::test_with_limit(1000))
    .expect_gas(1000000000, 1000, 0, 906)
    .expect_item(create::tuple(&[int!(7)]));
}

#[test]
fn test_deep_stack_switch() {
    test_case(
        "NULL
        PUSHINT 10000
        PUSHCONT {
            BLKPUSH 15, 0
        }
        REPEAT
        ZERO
        ONLYX
    ",
    )
    .expect_steps(20007)
    .expect_success();
}

#[test]
fn test_long_tuple_chain() {
    test_case(
        "
        NULL
        AGAINEND
        TUPLE 1
    ",
    )
    .with_gas_limit(10_000_000)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_call_stack_overflow() {
    test_case(
        "
        CALL 0
    ",
    )
    .with_gas_limit(10_000_000)
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_stack_overflow_bugreport() {
    test_case(
        "
        PUSHCONT {
            DUP
            EXECUTE
        }
        DUP
        EXECUTE
    ",
    )
    .with_gas(Gas::test_with_limit(1000000))
    .expect_failure(ExceptionCode::OutOfGas);
}

#[test]
fn test_chksignu_revised() {
    const ITERS: usize = 11;
    let code = format!("
        PUSHINT 64173879152840467909425465404518979291640888877140559404928490924164878686861
        PUSHSLICE xedf0554ee6f844bb7b08c91771d44c30dd69cc5b192ca2d8beff2e38b34f3d8f3c6e76b8c37c2a2fa3ea0bf082a128e2ae4c5befd941160ffcf4aed9e0d8f905
        PUSHINT 111233756821887609796309114891759447673260034901478403836056446283110540365989
        PUSHINT {ITERS}
        PUSHCONT {{
            BLKPUSH 3, 2
            CHKSIGNU
            THROWIFNOT 111
        }}
        REPEAT
    ");
    test_case(&code)
        .with_gas(Gas::test_with_limit(10_000))
        .expect_gas(1000000000, 10_000, 0, 4748)
        .expect_success();
}

#[test]
fn test_stack_switch_gas_bug() {
    test_case(
        "
        PUSHCONT {}
        DUP
        TRYARGS 0, 0
        CALLDICT 0
    ",
    )
    .with_gas_limit(100_000)
    .expect_steps(1950)
    .expect_failure(ExceptionCode::OutOfGas);
}
