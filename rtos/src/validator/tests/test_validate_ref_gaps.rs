// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Single values the reference validator checks with its handwritten
//! validators: configuration parameter 7 before minting (an invalid one only
//! disables minting) and the CurrencyCollection values it reads with
//! `CurrencyCollection::validate_unpack`.
//!
//! The ignored `write_validate_ref_gap_cells` writes every case as a
//! `param7_*` or `currency_*` cell for
//! `ci/conformance/validate_ref_gaps_reference.py`; `NATIVE_*` hold its
//! verdicts.
use super::*;
use rtos_block::{BuilderData, ExtraCurrencyCollection, HashmapE, HashmapType, IBitstring};
use std::path::PathBuf;

fn bits(b: &mut BuilderData, value: u64, width: usize) {
    for bit in (0..width).rev() {
        b.append_bit_bool((value >> bit) & 1 == 1).unwrap();
    }
}

/// A `VarUInteger 32` written as a length and these bytes, minimal or not.
fn var32(bytes: &[u8]) -> BuilderData {
    let mut b = BuilderData::new();
    bits(&mut b, bytes.len() as u64, 5);
    for byte in bytes {
        bits(&mut b, u64::from(*byte), 8);
    }
    b
}

/// An extra-currency dictionary from raw values.
fn extras(entries: &[(u32, BuilderData)]) -> HashmapE {
    let mut dict = HashmapE::with_bit_len(32);
    for (id, value) in entries {
        dict.set_builder(SliceData::load_builder(id.write_to_new_cell().unwrap()).unwrap(), value)
            .unwrap();
    }
    dict
}

fn many(count: u32) -> Vec<(u32, BuilderData)> {
    (1..=count).map(|id| (id, var32(&[1]))).collect()
}

/// ExtraCurrencyCollection cells as configuration parameter 7 holds them.
fn param7_cases() -> Vec<(&'static str, Cell)> {
    let cell = |dict: HashmapE, trailing: bool| {
        let mut b = BuilderData::new();
        dict.write_hashmap_data(&mut b).unwrap();
        if trailing {
            b.append_bit_zero().unwrap();
        }
        b.into_cell().unwrap()
    };
    vec![
        ("empty", cell(extras(&[]), false)),
        ("one", cell(extras(&[(1, var32(&[100]))]), false)),
        ("two", cell(extras(&[(1, var32(&[100])), (7, var32(&[1, 0, 0]))]), false)),
        ("currency_zero_id", cell(extras(&[(0, var32(&[5])), (2, var32(&[9]))]), false)),
        ("zero_amount", cell(extras(&[(1, var32(&[]))]), false)),
        ("leading_zero_byte", cell(extras(&[(1, var32(&[0, 100]))]), false)),
        ("valid_and_zero", cell(extras(&[(1, var32(&[100])), (2, var32(&[]))]), false)),
        ("trailing_bit", cell(extras(&[(1, var32(&[100]))]), true)),
        // The root and 2k - 1 dictionary cells: 1024 visits, then 1026.
        ("budget_at_limit", cell(extras(&many(512)), false)),
        ("budget_over", cell(extras(&many(513)), false)),
    ]
}

/// CurrencyCollection slices, each the whole contents of its cell.
fn currency_cases() -> Vec<(&'static str, Cell)> {
    let cell = |coins: &[u8], dict: HashmapE, trailing: bool| {
        let mut b = BuilderData::new();
        bits(&mut b, coins.len() as u64, 4);
        for byte in coins {
            bits(&mut b, u64::from(*byte), 8);
        }
        dict.write_hashmap_data(&mut b).unwrap();
        if trailing {
            bits(&mut b, 0b101, 3);
        }
        b.into_cell().unwrap()
    };
    vec![
        ("zero", cell(&[], extras(&[]), false)),
        ("coins", cell(&[1, 2], extras(&[]), false)),
        ("coins_leading_zero_byte", cell(&[0, 2], extras(&[]), false)),
        ("one_extra", cell(&[3], extras(&[(1, var32(&[100]))]), false)),
        ("extra_zero_amount", cell(&[3], extras(&[(1, var32(&[]))]), false)),
        ("extra_leading_zero_byte", cell(&[3], extras(&[(1, var32(&[0, 1]))]), false)),
        ("extra_31_bytes", cell(&[3], extras(&[(1, var32(&[0xff; 31]))]), false)),
        ("trailing_data", cell(&[3], extras(&[(1, var32(&[100]))]), true)),
        // The dictionary's 2k - 1 cells: 1023 visits, then 1025.
        ("budget_under", cell(&[], extras(&many(512)), false)),
        ("budget_over", cell(&[], extras(&many(513)), false)),
    ]
}

/// The probe's verdicts: `tlb::t_ExtraCurrencyCollection.validate_ref` of
/// the parameter cell (/datax/rtos-conformance/2026-12-21-lane-bq/probe-values-r1).
const NATIVE_PARAM7: &[(&str, bool)] = &[
    ("empty", true),
    ("one", true),
    ("two", true),
    ("currency_zero_id", true),
    ("zero_amount", false),
    ("leading_zero_byte", false),
    ("valid_and_zero", false),
    ("trailing_bit", false),
    ("budget_at_limit", true),
    ("budget_over", false),
];

/// The probe's verdicts: `CurrencyCollection::validate_unpack` of the slice
/// (/datax/rtos-conformance/2026-12-21-lane-bq/probe-values-r1).
const NATIVE_CURRENCY: &[(&str, bool)] = &[
    ("zero", true),
    ("coins", true),
    ("coins_leading_zero_byte", false),
    ("one_extra", true),
    ("extra_zero_amount", false),
    ("extra_leading_zero_byte", false),
    ("extra_31_bytes", true),
    // validate_unpack also consumes the whole slice; at every validator
    // site the slice is exactly the field.
    ("trailing_data", false),
    ("budget_under", true),
    ("budget_over", false),
];

fn config(params: &[(u32, Cell)]) -> ConfigParams {
    let mut config = ConfigParams::default();
    for (index, cell) in params {
        config
            .config_params
            .setref(
                SliceData::load_builder(index.write_to_new_cell().unwrap()).unwrap(),
                cell.clone(),
            )
            .unwrap();
    }
    config
}

fn minter() -> Cell {
    let mut b = BuilderData::new();
    b.append_raw(&[0x33; 32], 256).unwrap();
    b.into_cell().unwrap()
}

#[test]
fn param7_minting_matches_the_reference() {
    let cases = param7_cases();
    assert_eq!(cases.len(), NATIVE_PARAM7.len());
    let mut balance = CurrencyCollection::default();
    balance.set_other(1, 40).unwrap();
    for ((name, param7), (native_name, valid)) in cases.into_iter().zip(NATIVE_PARAM7) {
        assert_eq!(name, *native_name);
        let config = config(&[(2, minter()), (7, param7.clone())]);
        let minted = ValidateQuery::minted_amount(&config, &balance, "test").unwrap();
        if *valid {
            // Only what parameter 7 requires beyond the balance, never
            // currency 0.
            let required = ExtraCurrencyCollection::construct_from_cell(param7).unwrap();
            let mut expected = CurrencyCollection::default();
            required
                .iterate_with_keys(|id: u32, amount| {
                    let have = balance.get_other(id)?.unwrap_or_default();
                    if id != 0 && amount > have {
                        let mut delta = amount.clone();
                        delta.sub(&have)?;
                        expected.set_other_ex(id, &delta)?;
                    }
                    Ok(true)
                })
                .unwrap();
            assert_eq!(minted, expected, "{name}");
        } else {
            assert!(minted.is_zero().unwrap(), "{name}: invalid parameter 7 minted {minted}");
        }
    }
}

#[test]
fn minting_needs_parameter_2_or_0() {
    let param7 = param7_cases().remove(1).1;
    let balance = CurrencyCollection::default();
    let none = config(&[(7, param7.clone())]);
    assert!(ValidateQuery::minted_amount(&none, &balance, "test").unwrap().is_zero().unwrap());
    for index in [0, 2] {
        let config = config(&[(index, minter()), (7, param7.clone())]);
        let minted = ValidateQuery::minted_amount(&config, &balance, "test").unwrap();
        assert_eq!(minted.get_other(1).unwrap(), Some(100u8.into()), "parameter {index}");
    }
}

#[test]
fn currency_values_match_the_reference() {
    let cases = currency_cases();
    assert_eq!(cases.len(), NATIVE_CURRENCY.len());
    for ((name, cell), (native_name, valid)) in cases.into_iter().zip(NATIVE_CURRENCY) {
        assert_eq!(name, *native_name);
        let mut slice = SliceData::load_cell(cell).unwrap();
        let rust = CurrencyCollection::construct_from(&mut slice)
            .is_ok_and(|value| currency_is_valid(&value))
            && slice.remaining_bits() == 0
            && slice.remaining_references() == 0;
        assert_eq!(rust, *valid, "{name}");
    }
}

/// Prints the cost of the new checks at their budgets: parameter 7 at 1024
/// visits (once per masterchain block) and a CurrencyCollection at 1024
/// visits (once per checked value).
#[test]
#[ignore]
fn print_value_check_costs() {
    let rounds = 1000u32;
    let param7 = param7_cases().into_iter().find(|(n, _)| *n == "budget_at_limit").unwrap().1;
    let start = std::time::Instant::now();
    for _ in 0..rounds {
        assert!(tlb_type_is_valid(
            TlbType::ExtraCurrencyCollection,
            TlbProfile::Handwritten,
            param7.clone(),
            MINT_CONFIG_VISIT_BUDGET
        ));
    }
    println!(
        "COST param7_1024_visits_us {:.1}",
        start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
    );
    for name in ["one_extra", "budget_under"] {
        let cell = currency_cases().into_iter().find(|(n, _)| *n == name).unwrap().1;
        let value = CurrencyCollection::construct_from_cell(cell).unwrap();
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(currency_is_valid(&value));
        }
        println!(
            "COST currency_{name}_us {:.2}",
            start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
        );
    }
}

/// Writes every case for the native probe into `VALIDATE_REF_GAP_FIXTURES`.
#[test]
#[ignore]
fn write_validate_ref_gap_cells() {
    let dir = PathBuf::from(std::env::var("VALIDATE_REF_GAP_FIXTURES").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    for (kind, cases) in [("param7", param7_cases()), ("currency", currency_cases())] {
        for (name, cell) in cases {
            std::fs::write(dir.join(format!("{kind}_{name}.boc")), write_boc(&cell).unwrap())
                .unwrap();
        }
    }
}
