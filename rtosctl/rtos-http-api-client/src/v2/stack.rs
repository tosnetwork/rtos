/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use base64::Engine;
use rtos_api::ton::tvm::{
    Number, StackEntry, cell::Cell as TvmCell, numberdecimal::NumberDecimal, stackentry,
};
use rtos_block::base64_encode;
use rtos_block_json::tvm_stack::{BytesInput, ListJson, NumberInput, TupleJson};
use serde::ser::SerializeSeq;
use std::fmt::Formatter;

type ConversionError = anyhow::Error;

#[derive(Clone, Debug)]
#[allow(non_camel_case_types)]
pub enum RPCStackEntry {
    Tvm_StackEntryCell(stackentry::StackEntryCell),
    Tvm_StackEntryList(stackentry::StackEntryList),
    Tvm_StackEntryNumber(stackentry::StackEntryNumber),
    Tvm_StackEntrySlice(stackentry::StackEntrySlice),
    Tvm_StackEntryTuple(stackentry::StackEntryTuple),
    Tvm_StackEntryUnsupported,
}

impl Into<StackEntry> for RPCStackEntry {
    fn into(self) -> StackEntry {
        match self {
            RPCStackEntry::Tvm_StackEntryCell(e) => StackEntry::Tvm_StackEntryCell(e),
            RPCStackEntry::Tvm_StackEntryList(e) => StackEntry::Tvm_StackEntryList(e),
            RPCStackEntry::Tvm_StackEntryNumber(e) => StackEntry::Tvm_StackEntryNumber(e),
            RPCStackEntry::Tvm_StackEntrySlice(e) => StackEntry::Tvm_StackEntrySlice(e),
            RPCStackEntry::Tvm_StackEntryTuple(e) => StackEntry::Tvm_StackEntryTuple(e),
            RPCStackEntry::Tvm_StackEntryUnsupported => StackEntry::Tvm_StackEntryUnsupported,
        }
    }
}

impl From<StackEntry> for RPCStackEntry {
    fn from(value: StackEntry) -> Self {
        match value {
            StackEntry::Tvm_StackEntryCell(e) => RPCStackEntry::Tvm_StackEntryCell(e),
            StackEntry::Tvm_StackEntryList(e) => RPCStackEntry::Tvm_StackEntryList(e),
            StackEntry::Tvm_StackEntryNumber(e) => RPCStackEntry::Tvm_StackEntryNumber(e),
            StackEntry::Tvm_StackEntrySlice(e) => RPCStackEntry::Tvm_StackEntrySlice(e),
            StackEntry::Tvm_StackEntryTuple(e) => RPCStackEntry::Tvm_StackEntryTuple(e),
            StackEntry::Tvm_StackEntryUnsupported => RPCStackEntry::Tvm_StackEntryUnsupported,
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

            fn expecting(&self, f: &mut Formatter) -> std::fmt::Result {
                f.write_str("a TVM stack entry encoded as a tagged sequence")
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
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
                    "unsupported" => Ok(RPCStackEntry::Tvm_StackEntryUnsupported),
                    _other => Err(serde::de::Error::unknown_variant(
                        &tag_raw,
                        &["num", "cell", "slice", "list", "tuple", "unsupported"],
                    )),
                }
            }
        }

        deserializer.deserialize_seq(StackEntryVisitor)
    }
}

impl serde::Serialize for RPCStackEntry {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let entry = self.clone().into();
        let json_value = serialize_stack_entry(&entry).map_err(serde::ser::Error::custom)?;
        let arr = json_value.as_array().ok_or(serde::ser::Error::custom("Expected array"))?;
        let mut seq = serializer.serialize_seq(Some(2))?;
        seq.serialize_element(&arr[0])?;
        seq.serialize_element(&arr[1])?;
        seq.end()
    }
}

fn serialize_stack_entry(entry: &StackEntry) -> Result<serde_json::Value, String> {
    let result = match entry {
        StackEntry::Tvm_StackEntryNumber(value) => {
            serde_json::json!(["num", value.number.number().as_str().map_err(|e| e.to_string())?])
        }
        StackEntry::Tvm_StackEntryCell(cell) => {
            let bytes = base64_encode(&cell.cell.bytes);
            serde_json::json!(["cell", { "bytes": bytes }])
        }
        StackEntry::Tvm_StackEntrySlice(slice_entry) => {
            serde_json::json!(["slice", base64_encode(&slice_entry.slice.bytes)])
        }
        StackEntry::Tvm_StackEntryList(list) => {
            let elements: Result<Vec<_>, _> =
                list.list.elements().iter().map(serialize_stack_entry).collect();
            serde_json::json!(["list", { "@type": "tvm.list", "elements": elements? }])
        }
        StackEntry::Tvm_StackEntryTuple(tuple) => {
            let elements: Result<Vec<_>, _> =
                tuple.tuple.elements().iter().map(serialize_stack_entry).collect();
            serde_json::json!(["tuple", { "@type": "tvm.tuple", "elements": elements? }])
        }
        StackEntry::Tvm_StackEntryUnsupported => {
            return Err("Unsupported stack entry".to_string());
        }
    };
    Ok(result)
}

pub fn base64_decode(input: impl AsRef<[u8]>) -> Result<Vec<u8>, base64::DecodeError> {
    Ok(base64::engine::general_purpose::STANDARD.decode(input)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_api::ton::tvm::{List, Tuple};

    fn read(text: &str) -> anyhow::Result<StackEntry> {
        Ok(serde_json::from_str::<RPCStackEntry>(text)?.into())
    }

    #[test]
    fn reads_the_tagged_sequence_entries_the_server_writes() -> anyhow::Result<()> {
        let StackEntry::Tvm_StackEntryNumber(number) = read(r#"["num", "0x7b"]"#)? else {
            anyhow::bail!("not a number");
        };
        assert_eq!(number.number.number().as_str()?, "0x7b");
        let StackEntry::Tvm_StackEntrySlice(slice) = read(r#"["slice", "AQID"]"#)? else {
            anyhow::bail!("not a slice");
        };
        assert_eq!(slice.slice.bytes, vec![1, 2, 3]);
        let StackEntry::Tvm_StackEntryCell(cell) =
            read(r#"["cell", {"bytes": "AQID", "object": {"data": {}}}]"#)?
        else {
            anyhow::bail!("not a cell");
        };
        assert_eq!(cell.cell.bytes, vec![1, 2, 3]);

        let list = r#"["list", {"@type": "tvm.list", "elements": [
            {"@type": "tvm.stackEntryNumber",
             "number": {"@type": "tvm.numberDecimal", "number": "5"}},
            {"@type": "tvm.stackEntryTuple", "tuple": {"@type": "tvm.tuple", "elements": []}}
        ]}]"#;
        let StackEntry::Tvm_StackEntryList(list) = read(list)? else {
            anyhow::bail!("not a list");
        };
        let List::Tvm_List(list) = list.list;
        assert_eq!(list.elements.len(), 2);
        assert!(matches!(list.elements[1], StackEntry::Tvm_StackEntryTuple(_)));

        let tuple = r#"["tuple", {"@type": "tvm.tuple", "elements": [
            {"@type": "tvm.stackEntrySlice", "slice": {"@type": "tvm.slice", "bytes": "AQID"}}
        ]}]"#;
        let StackEntry::Tvm_StackEntryTuple(tuple) = read(tuple)? else {
            anyhow::bail!("not a tuple");
        };
        let Tuple::Tvm_Tuple(tuple) = tuple.tuple;
        assert_eq!(tuple.elements.len(), 1);
        Ok(())
    }

    #[test]
    fn refuses_malformed_entries() {
        for text in [
            r#"["list", {"@type": "tvm.tuple", "elements": []}]"#,
            r#"["tuple", {"@type": "tvm.tuple", "elements": [{"@type": "tvm.stackEntryNone"}]}]"#,
            r#"["cell", "%%"]"#,
            r#"["num"]"#,
            r#"["map", 1]"#,
        ] {
            assert!(read(text).is_err(), "{text}");
        }
    }
}
