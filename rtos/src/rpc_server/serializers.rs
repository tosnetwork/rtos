/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::rpc_server::JsonResult;
use rtos_api::ton::tvm::{
    cell::Cell as TvmCell, numberdecimal::NumberDecimal, stackentry, Number, StackEntry,
};
use rtos_block::{
    base64_encode, read_single_root_boc, BlockIdExt, BocFlags, BocWriter, Cell, CellType,
    Error as TonError, ShardAccount, UInt256,
};
use rtos_block_json::tvm_stack::{BytesInput, ListJson, NumberInput, StackEntryJson, TupleJson};
use std::{
    convert::{TryFrom, TryInto},
    fmt,
};

pub(crate) fn write_boc(root_cell: &Cell) -> rtos_block::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let writer = BocWriter::with_flags([root_cell.clone()], BocFlags::Crc32)?;
    writer.write(&mut buf)?;
    Ok(buf)
}

pub(crate) fn serialize_block_id(block_id: &BlockIdExt) -> serde_json::Value {
    serde_json::json!({
        "@type": "tos.blockIdExt",
        "workchain": block_id.shard().workchain_id(),
        "shard": (block_id.shard().shard_prefix_with_tag() as i64).to_string(),
        "seqno": block_id.seq_no(),
        "root_hash": serialize_uint256(block_id.root_hash()),
        "file_hash": serialize_uint256(block_id.file_hash())
    })
}

pub(crate) fn serialize_shard_account(shard_account: &ShardAccount) -> serde_json::Value {
    serde_json::json!({
        "@type": "internal.transactionId",
        "lt": shard_account.last_trans_lt().to_string(),
        "hash": serialize_uint256(shard_account.last_trans_hash())
    })
}

pub(crate) fn serialize_uint256(id: &UInt256) -> serde_json::Value {
    serde_json::json!(base64_encode(id.as_slice()))
}

type ConversionError = TonError;
type ConvResult<T> = rtos_block::Result<T>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct CellObject {
    data: CellDataObject,
    refs: Vec<CellObject>,
    special: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct CellDataObject {
    b64: String,
    len: usize,
}

fn _cell_object_from_boc(bytes: &[u8]) -> ConvResult<CellObject> {
    let root = read_single_root_boc(bytes)?;
    build_cell_object(&root)
}

fn build_cell_object(cell: &Cell) -> ConvResult<CellObject> {
    let refs = (0..cell.references_count())
        .map(|idx| {
            let reference = cell.reference(idx)?;
            build_cell_object(&reference)
        })
        .collect::<Result<_, _>>()?;
    Ok(CellObject {
        data: CellDataObject { b64: base64_encode(cell.data()), len: cell.bit_length() },
        refs,
        special: cell.cell_type() != CellType::Ordinary,
    })
}

#[derive(serde::Serialize)]
struct CellEntrySerializable {
    bytes: String,
    object: CellObject,
}

pub(crate) fn serialize_stack<Item>(stack: impl IntoIterator<Item = Item>) -> JsonResult
where
    Item: Into<StackEntry>,
{
    stack.into_iter().map(|e| serialize_stack_entry(&e.into())).collect()
}

/// Only the round-trip tests read it: runGetMethodStd answers in the
/// reference's own form.
#[cfg(test)]
pub(crate) fn serialize_stack_std<Item>(stack: impl IntoIterator<Item = Item>) -> JsonResult
where
    Item: Into<StackEntry>,
{
    let values = stack
        .into_iter()
        .map(|entry| -> ConvResult<_> {
            let entry = entry.into();
            Ok(serde_json::to_value(StackEntryJson::try_from(&entry)?)?)
        })
        .collect::<ConvResult<Vec<_>>>()?;
    Ok(serde_json::Value::Array(values))
}

fn serialize_stack_entry(entry: &StackEntry) -> JsonResult {
    let result = match entry {
        StackEntry::Tvm_StackEntryNumber(value) => {
            serde_json::json!(["num", value.number.number().as_str()?])
        }
        StackEntry::Tvm_StackEntryCell(cell) => {
            let root_cell = read_single_root_boc(&cell.cell.bytes)?;
            let boc = write_boc(&root_cell)?;
            let bytes = base64_encode(&boc);
            let object = build_cell_object(&root_cell)?;
            serde_json::json!(["cell", CellEntrySerializable { bytes, object }])
        }
        StackEntry::Tvm_StackEntryList(list) => {
            serde_json::json!(["list", ListJson::try_from(&list.list)?])
        }
        StackEntry::Tvm_StackEntrySlice(slice_entry) => {
            serde_json::json!(["slice", base64_encode(&slice_entry.slice.bytes)])
        }
        StackEntry::Tvm_StackEntryTuple(tuple_entry) => {
            serde_json::json!(["tuple", TupleJson::try_from(&tuple_entry.tuple)?])
        }
        StackEntry::Tvm_StackEntryUnsupported => {
            serde_json::json!(["unsupported"])
        }
    };
    Ok(result)
}

#[derive(Debug)]
#[allow(non_camel_case_types)]
pub(crate) enum RPCStackEntry {
    Tvm_StackEntryCell(stackentry::StackEntryCell),
    Tvm_StackEntryList(stackentry::StackEntryList),
    Tvm_StackEntryNumber(stackentry::StackEntryNumber),
    Tvm_StackEntrySlice(stackentry::StackEntrySlice),
    Tvm_StackEntryTuple(stackentry::StackEntryTuple),
}

#[derive(Debug)]
pub(crate) struct RPCStackEntryStd(StackEntry);

impl From<RPCStackEntryStd> for StackEntry {
    fn from(value: RPCStackEntryStd) -> Self {
        value.0
    }
}

impl<'de> serde::Deserialize<'de> for RPCStackEntryStd {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let entry = <StackEntryJson as serde::Deserialize>::deserialize(deserializer)?;
        let entry = entry.try_into().map_err(serde::de::Error::custom)?;
        Ok(Self(entry))
    }
}

impl Into<StackEntry> for RPCStackEntry {
    fn into(self) -> StackEntry {
        match self {
            RPCStackEntry::Tvm_StackEntryCell(e) => StackEntry::Tvm_StackEntryCell(e),
            RPCStackEntry::Tvm_StackEntryList(e) => StackEntry::Tvm_StackEntryList(e),
            RPCStackEntry::Tvm_StackEntryNumber(e) => StackEntry::Tvm_StackEntryNumber(e),
            RPCStackEntry::Tvm_StackEntrySlice(e) => StackEntry::Tvm_StackEntrySlice(e),
            RPCStackEntry::Tvm_StackEntryTuple(e) => StackEntry::Tvm_StackEntryTuple(e),
        }
    }
}

impl<'de> serde::Deserialize<'de> for RPCStackEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StackEntryVisitor;

        impl<'de> serde::de::Visitor<'de> for StackEntryVisitor {
            type Value = RPCStackEntry;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a TVM stack entry encoded as a tagged sequence")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let tag_raw: String = seq.next_element()?.ok_or_else(|| {
                    serde::de::Error::invalid_length(0, &"tag as the first element")
                })?;
                let tag = tag_raw.to_lowercase();
                match tag.as_str() {
                    "num" | "number" | "tvm.numberdecimal" => {
                        let value: NumberInput = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::invalid_length(1, &"payload for `num`")
                        })?;
                        let inner = stackentry::StackEntryNumber {
                            number: Number::Tvm_NumberDecimal(NumberDecimal {
                                number: value.into_string().into(),
                            }),
                        };
                        Ok(RPCStackEntry::Tvm_StackEntryNumber(inner))
                    }
                    "cell" | "tvm.cell" => {
                        let payload: BytesInput = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::invalid_length(1, &"payload for `cell`")
                        })?;
                        let bytes = payload.into_bytes().map_err(|e| {
                            serde::de::Error::custom(format!("invalid base64 for `cell`: {e}"))
                        })?;
                        let inner = stackentry::StackEntryCell { cell: TvmCell { bytes } };
                        Ok(RPCStackEntry::Tvm_StackEntryCell(inner))
                    }
                    "slice" | "tvm.slice" => {
                        let payload: BytesInput = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::invalid_length(1, &"payload for `slice`")
                        })?;
                        let bytes = payload.into_bytes().map_err(|e| {
                            serde::de::Error::custom(format!("invalid base64 for `slice`: {e}"))
                        })?;
                        let inner = stackentry::StackEntrySlice {
                            slice: rtos_api::ton::tvm::slice::Slice { bytes },
                        };
                        Ok(RPCStackEntry::Tvm_StackEntrySlice(inner))
                    }
                    "list" | "tvm.list" => {
                        let payload: ListJson = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::invalid_length(1, &"payload for `list`")
                        })?;
                        let list = payload.try_into().map_err(|e: ConversionError| {
                            serde::de::Error::custom(e.to_string())
                        })?;
                        let inner = stackentry::StackEntryList { list };
                        Ok(RPCStackEntry::Tvm_StackEntryList(inner))
                    }
                    "tuple" | "tvm.tuple" => {
                        let payload: TupleJson = seq.next_element()?.ok_or_else(|| {
                            serde::de::Error::invalid_length(1, &"payload for `tuple`")
                        })?;
                        let tuple = payload.try_into().map_err(|e: ConversionError| {
                            serde::de::Error::custom(e.to_string())
                        })?;
                        let inner = stackentry::StackEntryTuple { tuple };
                        Ok(RPCStackEntry::Tvm_StackEntryTuple(inner))
                    }
                    _other => Err(serde::de::Error::unknown_variant(
                        &tag_raw,
                        &["num", "cell", "slice", "list", "tuple"],
                    )),
                }
            }
        }

        deserializer.deserialize_seq(StackEntryVisitor)
    }
}

#[cfg(test)]
#[path = "tests/test_serializers.rs"]
pub mod test;
