/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */

//! JSON forms of the TL `tvm.*` stack types, shared by the node's JSON-RPC
//! server and the HTTP API client.
//!
//! The tagged forms (`{"@type": "tvm.stackEntryNumber", ...}`) map one to
//! one onto the `rtos_api::ton::tvm` types. The input forms accept the
//! shorter payloads of the tagged-sequence stack encoding (`["num", ...]`,
//! `["cell", ...]`, `["slice", ...]`).

use rtos_api::{
    ton::tvm::{
        cell::Cell as TvmCell, list, numberdecimal::NumberDecimal, slice, stackentry, tuple, List,
        Number, StackEntry, Tuple,
    },
    IntoBoxed,
};
use rtos_block::{base64_decode, base64_encode, Result};
use serde_derive::{Deserialize, Serialize};

/// `tvm.Number`: a decimal number. A `0x`-prefixed hexadecimal value read
/// from the stack is written in decimal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum NumberJson {
    #[serde(rename = "tvm.numberDecimal")]
    Decimal { number: String },
}

/// Writes a `0x`-prefixed hexadecimal number, optionally negative, in
/// decimal. Anything else is returned unchanged.
pub fn normalize_number_decimal(number: &str) -> String {
    let (negative, value) =
        if let Some(value) = number.strip_prefix('-') { (true, value) } else { (false, number) };
    let Some(hex_digits) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) else {
        return number.to_owned();
    };
    if hex_digits.is_empty() {
        return number.to_owned();
    }
    let Some(parsed) = num::BigInt::parse_bytes(hex_digits.as_bytes(), 16) else {
        return number.to_owned();
    };
    let parsed = if negative { -parsed } else { parsed };
    parsed.to_str_radix(10)
}

impl TryFrom<&Number> for NumberJson {
    type Error = anyhow::Error;
    fn try_from(value: &Number) -> Result<Self> {
        Ok(match value {
            Number::Tvm_NumberDecimal(inner) => {
                NumberJson::Decimal { number: normalize_number_decimal(inner.number.as_str()?) }
            }
        })
    }
}

impl TryFrom<NumberJson> for Number {
    type Error = anyhow::Error;
    fn try_from(value: NumberJson) -> Result<Self> {
        match value {
            NumberJson::Decimal { number } => {
                Ok(Number::Tvm_NumberDecimal(NumberDecimal { number: number.into() }))
            }
        }
    }
}

/// `tvm.cell`: the cell's bag of cells in base64.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum CellJson {
    #[serde(rename = "tvm.cell")]
    Cell { bytes: String },
}

impl From<&TvmCell> for CellJson {
    fn from(value: &TvmCell) -> Self {
        CellJson::Cell { bytes: base64_encode(&value.bytes) }
    }
}

impl TryFrom<CellJson> for TvmCell {
    type Error = anyhow::Error;
    fn try_from(value: CellJson) -> Result<Self> {
        match value {
            CellJson::Cell { bytes } => Ok(TvmCell { bytes: base64_decode(&bytes)? }),
        }
    }
}

/// `tvm.slice`: the slice's bytes in base64.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum SliceJson {
    #[serde(rename = "tvm.slice")]
    Slice { bytes: String },
}

impl From<&slice::Slice> for SliceJson {
    fn from(value: &slice::Slice) -> Self {
        SliceJson::Slice { bytes: base64_encode(&value.bytes) }
    }
}

impl TryFrom<SliceJson> for slice::Slice {
    type Error = anyhow::Error;
    fn try_from(value: SliceJson) -> Result<Self> {
        match value {
            SliceJson::Slice { bytes } => Ok(slice::Slice { bytes: base64_decode(&bytes)? }),
        }
    }
}

/// `tvm.list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum ListJson {
    #[serde(rename = "tvm.list")]
    List { elements: Vec<StackEntryJson> },
}

impl TryFrom<&List> for ListJson {
    type Error = anyhow::Error;
    fn try_from(value: &List) -> Result<Self> {
        Ok(match value {
            List::Tvm_List(inner) => ListJson::List {
                elements: inner
                    .elements
                    .iter()
                    .map(StackEntryJson::try_from)
                    .collect::<Result<Vec<_>>>()?,
            },
        })
    }
}

impl TryFrom<ListJson> for List {
    type Error = anyhow::Error;
    fn try_from(value: ListJson) -> Result<Self> {
        match value {
            ListJson::List { elements } => {
                let elements =
                    elements.into_iter().map(StackEntry::try_from).collect::<Result<Vec<_>>>()?;
                Ok(List::Tvm_List(list::List { elements }))
            }
        }
    }
}

/// `tvm.tuple`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum TupleJson {
    #[serde(rename = "tvm.tuple")]
    Tuple { elements: Vec<StackEntryJson> },
}

impl TryFrom<&Tuple> for TupleJson {
    type Error = anyhow::Error;
    fn try_from(value: &Tuple) -> Result<Self> {
        Ok(match value {
            Tuple::Tvm_Tuple(inner) => TupleJson::Tuple {
                elements: inner
                    .elements
                    .iter()
                    .map(StackEntryJson::try_from)
                    .collect::<Result<Vec<_>>>()?,
            },
        })
    }
}

impl TryFrom<TupleJson> for Tuple {
    type Error = anyhow::Error;
    fn try_from(value: TupleJson) -> Result<Self> {
        match value {
            TupleJson::Tuple { elements } => {
                let elements =
                    elements.into_iter().map(StackEntry::try_from).collect::<Result<Vec<_>>>()?;
                Ok(Tuple::Tvm_Tuple(tuple::Tuple { elements }))
            }
        }
    }
}

/// `tvm.StackEntry`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "@type")]
pub enum StackEntryJson {
    #[serde(rename = "tvm.stackEntryNumber")]
    Number { number: NumberJson },
    #[serde(rename = "tvm.stackEntryCell")]
    Cell { cell: CellJson },
    #[serde(rename = "tvm.stackEntryList")]
    List { list: ListJson },
    #[serde(rename = "tvm.stackEntrySlice")]
    Slice { slice: SliceJson },
    #[serde(rename = "tvm.stackEntryTuple")]
    Tuple { tuple: TupleJson },
    #[serde(rename = "tvm.stackEntryUnsupported")]
    Unsupported,
}

impl TryFrom<&StackEntry> for StackEntryJson {
    type Error = anyhow::Error;
    fn try_from(value: &StackEntry) -> Result<Self> {
        Ok(match value {
            StackEntry::Tvm_StackEntryNumber(inner) => {
                StackEntryJson::Number { number: NumberJson::try_from(&inner.number)? }
            }
            StackEntry::Tvm_StackEntryCell(inner) => {
                StackEntryJson::Cell { cell: CellJson::from(&inner.cell) }
            }
            StackEntry::Tvm_StackEntryList(inner) => {
                StackEntryJson::List { list: ListJson::try_from(&inner.list)? }
            }
            StackEntry::Tvm_StackEntrySlice(inner) => {
                StackEntryJson::Slice { slice: SliceJson::from(&inner.slice) }
            }
            StackEntry::Tvm_StackEntryTuple(inner) => {
                StackEntryJson::Tuple { tuple: TupleJson::try_from(&inner.tuple)? }
            }
            StackEntry::Tvm_StackEntryUnsupported => StackEntryJson::Unsupported,
        })
    }
}

impl TryFrom<StackEntryJson> for StackEntry {
    type Error = anyhow::Error;
    fn try_from(value: StackEntryJson) -> Result<Self> {
        Ok(match value {
            StackEntryJson::Number { number } => {
                stackentry::StackEntryNumber { number: number.try_into()? }.into_boxed()
            }
            StackEntryJson::Cell { cell } => {
                stackentry::StackEntryCell { cell: cell.try_into()? }.into_boxed()
            }
            StackEntryJson::List { list } => {
                stackentry::StackEntryList { list: list.try_into()? }.into_boxed()
            }
            StackEntryJson::Slice { slice } => {
                stackentry::StackEntrySlice { slice: slice.try_into()? }.into_boxed()
            }
            StackEntryJson::Tuple { tuple } => {
                StackEntry::Tvm_StackEntryTuple(stackentry::StackEntryTuple {
                    tuple: tuple.try_into()?,
                })
            }
            StackEntryJson::Unsupported => StackEntry::Tvm_StackEntryUnsupported,
        })
    }
}

/// The payload of a `cell` or `slice` entry in the tagged-sequence
/// encoding: a base64 string, or an object holding one in `bytes` (any
/// `object` field next to it is ignored).
#[derive(Deserialize)]
#[serde(untagged)]
pub enum BytesInput {
    Simple(String),
    Detailed {
        bytes: String,
        #[serde(default)]
        _object: Option<serde::de::IgnoredAny>,
    },
}

impl BytesInput {
    pub fn into_bytes(self) -> Result<Vec<u8>> {
        let data = match self {
            BytesInput::Simple(bytes) => bytes,
            BytesInput::Detailed { bytes, .. } => bytes,
        };
        base64_decode(&data)
    }
}

/// The payload of a `num` entry in the tagged-sequence encoding: a string
/// or a JSON number.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum NumberInput {
    String(String),
    Int(i64),
    UInt(u64),
    Float(f64),
}

impl NumberInput {
    /// The number as text. A float with no fractional part is written
    /// without a decimal point.
    pub fn into_string(self) -> String {
        match self {
            NumberInput::String(s) => s,
            NumberInput::Int(v) => v.to_string(),
            NumberInput::UInt(v) => v.to_string(),
            NumberInput::Float(v) => {
                if v.fract() == 0.0 {
                    format!("{:.0}", v)
                } else {
                    v.to_string()
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/test_tvm_stack.rs"]
mod tests;
