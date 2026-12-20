/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;

fn number(text: &str) -> StackEntry {
    stackentry::StackEntryNumber {
        number: Number::Tvm_NumberDecimal(NumberDecimal { number: text.to_owned().into() }),
    }
    .into_boxed()
}

fn sample_stack() -> StackEntry {
    let cell =
        stackentry::StackEntryCell { cell: TvmCell { bytes: vec![0xb5, 0xee, 0x9c] } }.into_boxed();
    let slice =
        stackentry::StackEntrySlice { slice: slice::Slice { bytes: vec![1, 2, 3] } }.into_boxed();
    let list = stackentry::StackEntryList {
        list: List::Tvm_List(list::List { elements: vec![number("-7"), cell.clone()] }),
    }
    .into_boxed();
    StackEntry::Tvm_StackEntryTuple(stackentry::StackEntryTuple {
        tuple: Tuple::Tvm_Tuple(tuple::Tuple {
            elements: vec![number("123"), cell, slice, list, StackEntry::Tvm_StackEntryUnsupported],
        }),
    })
}

#[test]
fn stack_entries_round_trip_through_the_tagged_json() -> Result<()> {
    let entry = sample_stack();
    let json = serde_json::to_value(StackEntryJson::try_from(&entry)?)?;
    assert_eq!(json["@type"], "tvm.stackEntryTuple");
    assert_eq!(json["tuple"]["@type"], "tvm.tuple");
    assert_eq!(json["tuple"]["elements"][0]["number"]["number"], "123");
    assert_eq!(json["tuple"]["elements"][1]["cell"]["bytes"], "te6c");
    assert_eq!(json["tuple"]["elements"][2]["slice"]["@type"], "tvm.slice");
    assert_eq!(json["tuple"]["elements"][3]["list"]["@type"], "tvm.list");
    assert_eq!(json["tuple"]["elements"][3]["list"]["elements"][0]["number"]["number"], "-7");
    assert_eq!(json["tuple"]["elements"][4]["@type"], "tvm.stackEntryUnsupported");
    let back = StackEntry::try_from(serde_json::from_value::<StackEntryJson>(json)?)?;
    assert_eq!(back, entry);
    Ok(())
}

#[test]
fn hexadecimal_numbers_are_written_in_decimal() -> Result<()> {
    let json = StackEntryJson::try_from(&number("-0x7b"))?;
    assert_eq!(
        json,
        StackEntryJson::Number { number: NumberJson::Decimal { number: "-123".to_owned() } }
    );
    Ok(())
}

#[test]
fn malformed_tagged_json_is_refused() {
    for text in [
        r#"{"@type":"tvm.stackEntryCell","cell":{"@type":"tvm.cell","bytes":"%%"}}"#,
        r#"{"@type":"tvm.stackEntrySlice","slice":{"@type":"tvm.cell","bytes":""}}"#,
        r#"{"@type":"tvm.stackEntryNumber"}"#,
        r#"{"@type":"tvm.stackEntryMissing"}"#,
    ] {
        let parsed = serde_json::from_str::<StackEntryJson>(text)
            .map_err(anyhow::Error::from)
            .and_then(StackEntry::try_from);
        assert!(parsed.is_err(), "{text}");
    }
}

#[test]
fn input_payloads_accept_both_forms() -> Result<()> {
    let simple: BytesInput = serde_json::from_str(r#""AQID""#)?;
    assert_eq!(simple.into_bytes()?, vec![1, 2, 3]);
    let detailed: BytesInput =
        serde_json::from_str(r#"{"bytes":"AQID","object":{"data":{"b64":"","len":0}}}"#)?;
    assert_eq!(detailed.into_bytes()?, vec![1, 2, 3]);
    let invalid: BytesInput = serde_json::from_str(r#""%%""#)?;
    assert!(invalid.into_bytes().is_err());
    for (text, expected) in
        [(r#""0x10""#, "0x10"), ("-5", "-5"), ("18446744073709551615", "18446744073709551615")]
    {
        assert_eq!(serde_json::from_str::<NumberInput>(text)?.into_string(), expected);
    }
    assert_eq!(serde_json::from_str::<NumberInput>("4.0")?.into_string(), "4");
    assert_eq!(serde_json::from_str::<NumberInput>("4.5")?.into_string(), "4.5");
    Ok(())
}

#[test]
fn normalize_number_decimal_converts_hex_and_keeps_decimal() {
    assert_eq!(normalize_number_decimal("0x0"), "0");
    assert_eq!(normalize_number_decimal("0x7b"), "123");
    assert_eq!(normalize_number_decimal("-0x7b"), "-123");
    assert_eq!(normalize_number_decimal("0XFF"), "255");
    assert_eq!(normalize_number_decimal("-0Xf"), "-15");
    assert_eq!(normalize_number_decimal("123"), "123");
    assert_eq!(normalize_number_decimal("-456"), "-456");
}

#[test]
fn normalize_number_decimal_invalid_hex_returns_original() {
    assert_eq!(normalize_number_decimal("0x"), "0x");
    assert_eq!(normalize_number_decimal("-0x"), "-0x");
    assert_eq!(normalize_number_decimal("0xZZ"), "0xZZ");
    assert_eq!(normalize_number_decimal("-0x1G"), "-0x1G");
}
