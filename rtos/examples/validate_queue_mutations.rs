// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Derives negative `validate` contexts from accepted native candidates by
//! changing one inbound or outbound message descriptor of the block.
//!
//! The previous states and every other context field are kept as captured,
//! so the reference validator decides each changed candidate against the same
//! state proofs that accepted the original. Expected effects never come from
//! this tool: its output is the context input of the shared runner's `create`
//! command, which fills effects from the clean C++ reference.
//!
//! Usage: `validate_queue_mutations FAMILY.jsonl [FIXTURE_ID ...] > CONTEXTS.jsonl`
use anyhow::{bail, ensure, Context, Result};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, Augmentation, Block, BlockIdExt,
    BuilderData, Cell, CellType, ChildCell, Coins, Deserializable, ExtraCurrencyCollection,
    HashmapAugType, IBitstring, InMsg, InMsgDescr, LabelReader, MerkleProof, OutMsg, OutMsgDequeue,
    OutMsgDequeueShort, OutMsgDescr, OutMsgQueueKey, Serializable, ShardIdent, ShardStateUnsplit,
    SliceData, UInt256,
};
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, fs, path::Path};

/// One changed candidate block and the description recorded in its note.
struct Mutant {
    name: &'static str,
    block: Block,
    note: String,
}

fn resolve(value: &Value, blobs: &Map<String, Value>) -> Result<Value> {
    Ok(match value {
        Value::Object(object) if object.len() == 1 && object.contains_key("blob") => {
            let key = object["blob"].as_str().context("blob reference must be a string")?;
            blobs.get(key).with_context(|| format!("blob {key} is not in the family"))?.clone()
        }
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(k, v)| Ok((k.clone(), resolve(v, blobs)?)))
                .collect::<Result<_>>()?,
        ),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| resolve(v, blobs)).collect::<Result<_>>()?)
        }
        other => other.clone(),
    })
}

fn out_entries(block: &Block) -> Result<Vec<(UInt256, OutMsg)>> {
    let mut entries = Vec::new();
    block.read_extra()?.read_out_msg_descr()?.iterate_with_keys(|key: UInt256, msg| {
        entries.push((key, msg));
        Ok(true)
    })?;
    Ok(entries)
}

fn in_entries(block: &Block) -> Result<Vec<(UInt256, InMsg)>> {
    let mut entries = Vec::new();
    block.read_extra()?.read_in_msg_descr()?.iterate_with_keys(|key: UInt256, msg| {
        entries.push((key, msg));
        Ok(true)
    })?;
    Ok(entries)
}

fn with_out_descr(
    block: &Block,
    edit: impl FnOnce(&mut OutMsgDescr) -> Result<()>,
) -> Result<Block> {
    let mut changed = block.clone();
    let mut extra = changed.read_extra()?;
    let mut descr = extra.read_out_msg_descr()?;
    edit(&mut descr)?;
    extra.write_out_msg_descr(&descr)?;
    changed.write_extra(&extra)?;
    Ok(changed)
}

fn with_in_descr(block: &Block, edit: impl FnOnce(&mut InMsgDescr) -> Result<()>) -> Result<Block> {
    let mut changed = block.clone();
    let mut extra = changed.read_extra()?;
    let mut descr = extra.read_in_msg_descr()?;
    edit(&mut descr)?;
    extra.write_in_msg_descr(&descr)?;
    changed.write_extra(&extra)?;
    Ok(changed)
}

fn replace_out(block: &Block, key: &UInt256, msg: &OutMsg) -> Result<Block> {
    with_out_descr(block, |descr| {
        ensure!(descr.get(key)?.is_some(), "no OutMsgDescr entry {key:x}");
        descr.set(key, msg, &msg.aug()?)?;
        Ok(())
    })
}

fn kind(msg: &OutMsg) -> &'static str {
    match msg {
        OutMsg::None => "none",
        OutMsg::External(_) => "external",
        OutMsg::New(_) => "new",
        OutMsg::Immediate(_) => "immediate",
        OutMsg::Transit(_) => "transit",
        OutMsg::DequeueImmediate(_) => "dequeue_immediate",
        OutMsg::Dequeue(_) => "dequeue_long",
        OutMsg::DequeueShort(_) => "dequeue_short",
        OutMsg::TransitRequeued(_) => "transit_requeued",
        OutMsg::NewDefer(_) => "new_deferred",
        OutMsg::DeferredTransit(_) => "transit_deferred",
    }
}

fn in_kind(msg: &InMsg) -> &'static str {
    match msg {
        InMsg::None => "none",
        InMsg::External(_) => "external",
        InMsg::IHR(_) => "ihr",
        InMsg::Immediate(_) => "immediate",
        InMsg::Final(_) => "final",
        InMsg::Transit(_) => "transit",
        InMsg::DiscardedFinal(_) => "discarded_final",
        InMsg::DiscardedTransit(_) => "discarded_transit",
        InMsg::DeferredFinal(_) => "deferred_final",
        InMsg::DeferredTransit(_) => "deferred_transit",
    }
}

/// The envelope the previous state queued for a short dequeue record, when the
/// supplied state proof holds it.
fn queued_envelope(
    prev: Option<&Cell>,
    key: &UInt256,
    short: &OutMsgDequeueShort,
) -> Result<Option<Cell>> {
    let Some(prev) = prev else {
        return Ok(None);
    };
    let queue = ShardStateUnsplit::construct_from_cell(prev.clone())?.read_out_msg_queue_info()?;
    let queue_key = OutMsgQueueKey::with_workchain_id_and_prefix(
        short.next_workchain,
        short.next_addr_pfx,
        key.clone(),
    );
    let Some(enqueued) = queue.out_queue().get(&queue_key)? else {
        return Ok(None);
    };
    let envelope = enqueued.envelope_cell();
    ensure!(
        envelope.repr_hash() == &short.msg_env_hash,
        "queued envelope {key:x} has another hash"
    );
    Ok(Some(envelope))
}

/// Every single-descriptor change this tool derives from `block`.
fn mutants(block: &Block, prev: Option<&Cell>) -> Result<Vec<Mutant>> {
    let mut result = Vec::new();
    let outs = out_entries(block)?;
    // The first entry of each kind; dictionary order keeps the choice stable.
    let mut first = BTreeMap::new();
    for (key, msg) in &outs {
        first.entry(kind(msg)).or_insert_with(|| (key.clone(), msg.clone()));
    }
    for (kind, (key, msg)) in &first {
        if matches!(*kind, "dequeue_short" | "dequeue_long" | "dequeue_immediate" | "transit") {
            result.push(Mutant {
                name: match *kind {
                    "dequeue_short" => "dequeue_short_removed",
                    "dequeue_long" => "dequeue_long_removed",
                    "dequeue_immediate" => "dequeue_immediate_removed",
                    _ => "transit_out_removed",
                },
                block: with_out_descr(block, |descr| {
                    descr.del(key)?;
                    Ok(())
                })?,
                note: format!("OutMsgDescr {kind} entry {key:x} removed"),
            });
        }
        match msg {
            OutMsg::DequeueShort(short) => {
                let variants: [(&'static str, OutMsgDequeueShort, String); 4] = [
                    (
                        "dequeue_short_next_prefix_flipped",
                        OutMsgDequeueShort {
                            next_addr_pfx: short.next_addr_pfx ^ (1 << 63),
                            ..short.clone()
                        },
                        "next_addr_pfx top bit flipped (another destination shard)".to_string(),
                    ),
                    (
                        "dequeue_short_next_workchain_other",
                        OutMsgDequeueShort {
                            next_workchain: if short.next_workchain == 0 { 1 } else { 0 },
                            ..short.clone()
                        },
                        "next_workchain changed to another workchain".to_string(),
                    ),
                    (
                        "dequeue_short_import_lt_plus_one",
                        OutMsgDequeueShort {
                            import_block_lt: short
                                .import_block_lt
                                .checked_add(1)
                                .context("import_block_lt overflows")?,
                            ..short.clone()
                        },
                        "import_block_lt increased by 1".to_string(),
                    ),
                    (
                        "dequeue_short_envelope_hash_flipped",
                        OutMsgDequeueShort {
                            msg_env_hash: {
                                let mut bytes = short.msg_env_hash.as_slice().to_vec();
                                if let Some(last) = bytes.last_mut() {
                                    *last ^= 1;
                                }
                                UInt256::from_slice(&bytes)
                            },
                            ..short.clone()
                        },
                        "msg_env_hash lowest bit flipped".to_string(),
                    ),
                ];
                for (name, changed, what) in variants {
                    result.push(Mutant {
                        name,
                        block: replace_out(block, key, &OutMsg::DequeueShort(changed))?,
                        note: format!("OutMsgDescr dequeue_short entry {key:x}: {what}"),
                    });
                }
                if let Some(envelope) = queued_envelope(prev, key, short)? {
                    let long = OutMsgDequeue::with_cells(
                        ChildCell::with_cell(envelope),
                        short.import_block_lt,
                    );
                    result.push(Mutant {
                        name: "dequeue_short_as_long",
                        block: replace_out(block, key, &OutMsg::Dequeue(long))?,
                        note: format!(
                            "OutMsgDescr dequeue_short entry {key:x} written in the long form with the envelope the previous state queued and the same import lt"
                        ),
                    });
                }
            }
            OutMsg::Dequeue(long) => {
                let mut later = long.clone();
                later.import_block_lt =
                    later.import_block_lt.checked_add(1).context("import_block_lt overflows")?;
                result.push(Mutant {
                    name: "dequeue_long_import_lt_plus_one",
                    block: replace_out(block, key, &OutMsg::Dequeue(later))?,
                    note: format!(
                        "OutMsgDescr dequeue_long entry {key:x}: import_block_lt increased by 1"
                    ),
                });
                let envelope = long.read_out_message()?;
                let (_, next) = envelope.calc_cur_next_prefix()?;
                let short = OutMsgDequeueShort {
                    msg_env_hash: long.out_message_cell().repr_hash().clone(),
                    next_workchain: next.workchain_id,
                    next_addr_pfx: next.prefix,
                    import_block_lt: long.import_block_lt,
                };
                result.push(Mutant {
                    name: "dequeue_long_as_short",
                    block: replace_out(block, key, &OutMsg::DequeueShort(short))?,
                    note: format!(
                        "OutMsgDescr dequeue_long entry {key:x} written in the short form with the same envelope hash, next hop and import lt"
                    ),
                });
            }
            _ => (),
        }
    }
    let ins = in_entries(block)?;
    let mut first_in = BTreeMap::new();
    for (key, msg) in &ins {
        first_in.entry(in_kind(msg)).or_insert_with(|| (key.clone(), msg.clone()));
    }
    for (kind, (key, msg)) in &first_in {
        if matches!(*kind, "final" | "transit") {
            result.push(Mutant {
                name: if *kind == "final" { "in_final_removed" } else { "in_transit_removed" },
                block: with_in_descr(block, |descr| {
                    descr.del(key)?;
                    Ok(())
                })?,
                note: format!("InMsgDescr {kind} entry {key:x} removed"),
            });
        }
        let one = Coins::from(1u64);
        // The augmentation follows the changed record as an honest collator
        // would compute it: the declared fee is collected, and a final
        // delivery also imports it.
        let mut aug = msg.aug()?;
        ensure!(aug.fees_collected.add_checked(&one), "fees_collected overflows");
        let (name, changed) = match msg {
            InMsg::Final(entry) => {
                let mut entry = entry.clone();
                ensure!(entry.fwd_fee.add_checked(&one), "fwd_fee overflows");
                ensure!(aug.value_imported.coins.add_checked(&one), "value_imported overflows");
                ("in_final_fwd_fee_plus_one", InMsg::Final(entry))
            }
            InMsg::Transit(entry) => {
                let mut entry = entry.clone();
                ensure!(entry.transit_fee.add_checked(&one), "transit_fee overflows");
                ("in_transit_fee_plus_one", InMsg::Transit(entry))
            }
            _ => continue,
        };
        result.push(Mutant {
            name,
            block: with_in_descr(block, |descr| {
                ensure!(descr.get(key)?.is_some(), "no InMsgDescr entry {key:x}");
                descr.set(key, &changed, &aug)?;
                Ok(())
            })?,
            note: format!("InMsgDescr {kind} entry {key:x}: declared fee increased by 1"),
        });
    }
    // The dictionary root carries a total the nodes below do not sum to;
    // every record and node is left as captured.
    let one = Coins::from(1u64);
    if !ins.is_empty() {
        result.push(Mutant {
            name: "in_descr_root_extra_plus_one",
            block: with_in_descr(block, |descr| {
                let mut total = descr.root_extra().clone();
                ensure!(total.fees_collected.add_checked(&one), "fees_collected overflows");
                descr.set_root_extra(total);
                Ok(())
            })?,
            note: "InMsgDescr root fees_collected increased by 1 without changing any node"
                .to_string(),
        });
    }
    if !outs.is_empty() {
        result.push(Mutant {
            name: "out_descr_root_extra_plus_one",
            block: with_out_descr(block, |descr| {
                let mut total = descr.root_extra().clone();
                ensure!(total.coins.add_checked(&one), "exported value overflows");
                descr.set_root_extra(total);
                Ok(())
            })?,
            note: "OutMsgDescr root exported value increased by 1 without changing any node"
                .to_string(),
        });
    }
    result.extend(deferred_transit_mutants(block, &outs, &ins)?);
    result.extend(transaction_ref_mutants(block, &outs)?);
    for (name, index) in [("in_descr_stray_bit", 0), ("out_descr_stray_bit", 1)] {
        result.push(Mutant {
            name,
            block: with_descr_stray_bit(block, index)?,
            note: "one bit appended to the descriptor's dictionary cell, after its total"
                .to_string(),
        });
    }
    // The descriptor totals' extra-currency dictionaries, with one bit after
    // the amount of their first entry; only the root total changes.
    let in_total = block.read_extra()?.read_in_msg_descr()?.root_extra().clone();
    if let Some(root) = in_total.value_imported.other.root() {
        let changed = stray_bit_in_first_entry(root, 32)?;
        result.push(Mutant {
            name: "in_descr_total_currency_stray_bit",
            block: with_in_descr(block, |descr| {
                let mut total = in_total.clone();
                total.value_imported.other = ExtraCurrencyCollection::with_hashmap(Some(changed));
                descr.set_root_extra(total);
                Ok(())
            })?,
            note: "one bit after the first extra-currency amount of the InMsgDescr total"
                .to_string(),
        });
    }
    let out_total = block.read_extra()?.read_out_msg_descr()?.root_extra().clone();
    if let Some(root) = out_total.other.root() {
        let changed = stray_bit_in_first_entry(root, 32)?;
        result.push(Mutant {
            name: "out_descr_total_currency_stray_bit",
            block: with_out_descr(block, |descr| {
                let mut total = out_total.clone();
                total.other = ExtraCurrencyCollection::with_hashmap(Some(changed));
                descr.set_root_extra(total);
                Ok(())
            })?,
            note: "one bit after the first extra-currency amount of the OutMsgDescr total"
                .to_string(),
        });
    }
    Ok(result)
}

/// The dictionary at `cell`, with `bits` key bits, with one bit appended to
/// its leftmost leaf; the path to it is rebuilt, nothing else changes.
fn stray_bit_in_first_entry(cell: &Cell, bits: usize) -> Result<Cell> {
    let mut slice = SliceData::load_cell_ref(cell)?;
    let label = LabelReader::read_label(&mut slice, bits)?.remaining_bits();
    let rest = bits.checked_sub(label).context("label longer than its key")?;
    let mut builder = BuilderData::from_cell(cell)?;
    if rest == 0 {
        builder.append_bit_one()?;
    } else {
        let child = stray_bit_in_first_entry(&cell.reference(0)?, rest - 1)?;
        builder.replace_reference_cell(0, child);
    }
    builder.into_cell()
}

/// `block` with one bit appended to the cell of its InMsgDescr (`index` 0) or
/// OutMsgDescr (`index` 1); every augmentation stays consistent.
fn with_descr_stray_bit(block: &Block, index: usize) -> Result<Block> {
    let root = block.serialize()?;
    let extra = root.reference(3)?;
    let descr = extra.reference(index)?;
    let parsed = block.read_extra()?;
    let expected =
        if index == 0 { parsed.in_msg_descr_cell() } else { parsed.out_msg_descr_cell() };
    ensure!(descr == expected, "block extra reference {index} is not the expected descriptor");
    let mut changed = BuilderData::from_cell(&descr)?;
    changed.append_bit_one()?;
    let mut extra = BuilderData::from_cell(&extra)?;
    extra.replace_reference_cell(index, changed.into_cell()?);
    let mut root = BuilderData::from_cell(&root)?;
    root.replace_reference_cell(3, extra.into_cell()?);
    Block::construct_from_cell(root.into_cell()?)
}

/// The first new outbound record pointed at another transaction of the block,
/// and at its creating transaction with `now` moved by one second, which is
/// in no account block. The augmentation does not depend on the reference.
fn transaction_ref_mutants(block: &Block, outs: &[(UInt256, OutMsg)]) -> Result<Vec<Mutant>> {
    let Some((key, msg @ OutMsg::New(new))) =
        outs.iter().find(|(_, m)| matches!(m, OutMsg::New(_)))
    else {
        return Ok(Vec::new());
    };
    let creating = new.transaction_cell();
    let mut other = None;
    block.read_extra()?.read_account_blocks()?.iterate_objects(|account_block| {
        account_block.transaction_iterate_full(|_, cell, _| {
            if other.is_none() && cell != creating {
                other = Some(cell);
            }
            Ok(other.is_none())
        })
    })?;
    let mut moved = new.read_transaction()?;
    moved.set_now(moved.now().checked_add(1).context("transaction time overflows")?);
    let mut references = vec![(
        "new_transaction_not_in_block",
        moved.serialize()?,
        "creating transaction with now + 1, absent from the block".to_string(),
    )];
    if let Some(other) = other {
        let note = format!("transaction {:x} of the block", other.repr_hash());
        references.push(("new_transaction_other", other, note));
    }
    let aug = msg.aug()?;
    let mut result = Vec::new();
    for (name, transaction, note) in references {
        let changed = OutMsg::new(
            ChildCell::with_struct(&new.read_out_message()?)?,
            ChildCell::with_cell(transaction),
        );
        result.push(Mutant {
            name,
            block: with_out_descr(block, |descr| {
                descr.set(key, &changed, &aug)?;
                Ok(())
            })?,
            note: format!("OutMsgDescr new entry {key:x} refers to {note}"),
        });
    }
    Ok(result)
}

/// The first new outbound record restated as a deferred transit whose
/// envelope's emitted_lt lies just outside the block's logical time range.
/// The exported value, and so every augmentation, is unchanged; the record
/// reimports the block's first inbound record.
fn deferred_transit_mutants(
    block: &Block,
    outs: &[(UInt256, OutMsg)],
    ins: &[(UInt256, InMsg)],
) -> Result<Vec<Mutant>> {
    let Some((key, msg @ OutMsg::New(new))) =
        outs.iter().find(|(_, m)| matches!(m, OutMsg::New(_)))
    else {
        return Ok(Vec::new());
    };
    let Some((_, imported)) = ins.first() else {
        return Ok(Vec::new());
    };
    let info = block.read_info()?;
    let before_start = info.start_lt().checked_sub(1).context("block start_lt is zero")?;
    let aug = msg.aug()?;
    let mut result = Vec::new();
    for (name, emitted_lt) in [
        ("new_as_deferred_transit_emitted_before_start_lt", before_start),
        ("new_as_deferred_transit_emitted_at_end_lt", info.end_lt()),
    ] {
        let mut env = new.read_out_message()?;
        env.set_emitted_lt(emitted_lt);
        let changed = OutMsg::deferred_transit(
            ChildCell::with_struct(&env)?,
            ChildCell::with_struct(imported)?,
        );
        result.push(Mutant {
            name,
            block: with_out_descr(block, |descr| {
                descr.set(key, &changed, &aug)?;
                Ok(())
            })?,
            note: format!(
                "OutMsgDescr new entry {key:x} restated as a deferred transit with \
                 emitted_lt {emitted_lt} (block lt range {}..{})",
                info.start_lt(),
                info.end_lt()
            ),
        });
    }
    Ok(result)
}

fn block_id(v: &Value) -> Result<BlockIdExt> {
    let hash = |k: &str| -> Result<UInt256> {
        Ok(UInt256::from_slice(&hex::decode(v[k].as_str().context("hash required")?)?))
    };
    Ok(BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(
            i32::try_from(v["workchain"].as_i64().context("workchain required")?)?,
            u64::from_str_radix(v["shard"].as_str().context("shard required")?, 16)?,
        )?,
        u32::try_from(v["seqno"].as_u64().context("seqno required")?)?,
        hash("root_hash")?,
        hash("file_hash")?,
    ))
}

fn state_of(context: &Value, wanted: &Value) -> Result<Option<Cell>> {
    let wanted = block_id(wanted)?;
    for item in context["states"].as_array().context("states required")? {
        if block_id(&item["block"])? != wanted {
            continue;
        }
        let bytes = base64_decode(item["state"].as_str().context("state BOC required")?)?;
        let mut root = read_single_root_boc(&bytes)?;
        if root.cell_type() == CellType::MerkleProof {
            root = MerkleProof::construct_from_cell(root)?.proof.virtualize(1);
        }
        return Ok(Some(root));
    }
    Ok(None)
}

fn hex_upper(hash: &UInt256) -> String {
    hash.to_hex_string().to_uppercase()
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let family = args.next().context("usage: validate_queue_mutations FAMILY.jsonl [ID ...]")?;
    let wanted: Vec<String> = args.collect();
    let family = Path::new(&family);
    let blobs_path = family.with_extension("blobs.json");
    let blobs = if blobs_path.exists() {
        match serde_json::from_str::<Value>(&fs::read_to_string(&blobs_path)?)? {
            Value::Object(map) => map,
            _ => bail!("{}: object required", blobs_path.display()),
        }
    } else {
        Map::new()
    };
    let text = fs::read_to_string(family)?;
    let mut emitted = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let fixture: Value = serde_json::from_str(line)?;
        let id = fixture["metadata"]["fixture_id"].as_str().context("fixture_id required")?;
        if !wanted.is_empty() && !wanted.iter().any(|w| w == id) {
            continue;
        }
        if fixture["effects"]["outcome"].as_str() != Some("accepted") {
            continue;
        }
        let context = resolve(&fixture["context"], &blobs)?;
        let bytes = base64_decode(context["block"].as_str().context("block BOC required")?)?;
        let root = read_single_root_boc(&bytes)?;
        let block = Block::construct_from_cell(root.clone())?;
        // The tool must not change anything but the chosen descriptor: the
        // unchanged block has to serialize back to the captured root.
        ensure!(
            block.serialize()?.repr_hash() == root.repr_hash(),
            "{id}: block does not reserialize to its captured root"
        );
        // The single previous state, as the validator reads it, when supplied.
        let prev_state = match context["prev"].as_array().map(Vec::as_slice) {
            Some([prev]) => state_of(&context, prev)?,
            _ => None,
        };
        for mutant in mutants(&block, prev_state.as_ref())? {
            let cell = mutant.block.serialize()?;
            let data = write_boc(&cell)?;
            let mut changed = context.clone();
            changed["block"] = json!(base64_encode(&data));
            changed["block_id"]["root_hash"] = json!(hex_upper(cell.repr_hash()));
            changed["block_id"]["file_hash"] = json!(hex_upper(&UInt256::calc_file_hash(&data)));
            let entry = json!({
                "fixture_id": format!("{id}:{}", mutant.name),
                "context": changed,
                "note": format!("{}; derived from accepted {id}", mutant.note),
            });
            println!("{}", serde_json::to_string(&entry)?);
            emitted = emitted.saturating_add(1);
        }
    }
    eprintln!("emitted {emitted} contexts");
    Ok(())
}
