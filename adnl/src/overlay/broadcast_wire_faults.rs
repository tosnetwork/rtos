// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Test-only crafted two-step FEC broadcasts with one wire defect each.
//!
//! An isolated interop fixture uses these to check that every receiver, native
//! or Rust, refuses a defective broadcast the way the reference node does.
//! The parts are signed with the sender's own overlay key, so the defect is
//! the only reason to refuse them. Nothing here is compiled into production
//! builds.
use super::{
    BroadcastSendContext, BroadcastSendMethod, BroadcastTwostepFecProtocol, FecProtocol,
    MAX_RAPTORQ_SOURCE_SYMBOLS,
};
use crate::common::{hash, TaggedByteSlice};
use rtos_api::{
    ton::overlay::{
        broadcast::BroadcastTwostepFec, broadcast_twostep::id::Id as BroadcastTwostepId,
    },
    IntoBoxed,
};
use rtos_block::{error, fail, sha256_digest, Result, UInt256};

/// The single defect of a crafted two-step FEC broadcast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwostepFecFault {
    /// Well-formed parts: the control, which every receiver must accept.
    Valid,
    /// Well-formed parameters, every symbol byte flipped before signing.
    CorruptSymbols,
    /// The part is the whole payload, so it is not smaller than the data.
    PartNotSmallerThanData,
    /// Empty parts.
    EmptyPart,
    /// Symbol ids start at the fixed member count.
    SeqnoOutOfRange,
    /// The declared size is one byte short of the payload.
    TruncatedDataSize,
    /// One-byte parts declaring one more source symbol than a RaptorQ block holds.
    TooManySymbols,
    /// A declared size of the given value over otherwise well-formed parts.
    DeclaredDataSize(i32),
}

/// What one crafted broadcast carried and where it went.
#[derive(Clone, Debug)]
pub struct TwostepFecFaultSent {
    pub broadcast_id: [u8; 32],
    pub data_hash: [u8; 32],
    pub payload_size: usize,
    pub declared_data_size: i32,
    pub part_size: usize,
    pub seqnos: Vec<u32>,
    pub recipients: Vec<String>,
}

/// Source symbols of the well-formed parts: any two of the parts sent to at
/// least two relays decode the payload.
const SOURCE_SYMBOLS: usize = 2;

/// One encoding symbol of `data` cut into `symbol_size`-byte source symbols,
/// as the two-step sender encodes it (one block, alignment 1).
pub(crate) fn twostep_symbol(data: &[u8], symbol_size: usize, id: u32) -> Result<Vec<u8>> {
    let length = u64::try_from(data.len())?;
    let size = u32::try_from(symbol_size)?;
    if size == 0 || data.is_empty() {
        fail!("an empty payload or symbol has no RaptorQ encoding");
    }
    let config = raptorq::ObjectTransmissionInformation::new(length, size, 1, 1, 1);
    let encoder = raptorq::Encoder::new(data, config);
    let block = encoder
        .get_block_encoders()
        .first()
        .ok_or_else(|| error!("the RaptorQ encoder has no block"))?;
    let source = block.source_symbol_count();
    let packet = if id < source {
        block
            .source_packets()
            .into_iter()
            .find(|packet| packet.payload_id().encoding_symbol_id() == id)
            .ok_or_else(|| error!("source symbol {id} is missing"))?
    } else {
        let repair = id.checked_sub(source).ok_or_else(|| error!("symbol id underflow"))?;
        block
            .repair_packets(repair, 1)
            .pop()
            .ok_or_else(|| error!("repair symbol {id} is missing"))?
    };
    Ok(packet.data().to_vec())
}

/// Send `fault` over `ctx.data` to every first-hop relay of the overlay, one
/// signed part each.
pub(crate) async fn send_twostep_fec_fault(
    ctx: &BroadcastSendContext<'_>,
    extra: Vec<u8>,
    fault: TwostepFecFault,
) -> Result<TwostepFecFaultSent> {
    let overlay = ctx.overlay;
    let data = ctx.data.object;
    if data.len() < 4 {
        fail!("a crafted two-step FEC broadcast needs at least four payload bytes");
    }
    let relays = overlay.select_broadcast_twostep_intermediates();
    if relays.is_empty() {
        fail!("the overlay has no two-step relay to send a crafted broadcast to");
    }
    let members = match overlay.persistent_member_count() {
        Some(members) => members,
        None => relays.len().checked_add(1).ok_or_else(|| error!("member count overflow"))?,
    };
    let payload = i32::try_from(data.len())?;
    let honest_part = data.len().div_ceil(SOURCE_SYMBOLS);
    let too_many = i32::try_from(MAX_RAPTORQ_SOURCE_SYMBOLS.saturating_add(1))?;
    let (declared, part_size, first_seqno) = match fault {
        TwostepFecFault::Valid | TwostepFecFault::CorruptSymbols => (payload, honest_part, 0),
        TwostepFecFault::PartNotSmallerThanData => (payload, data.len(), 0),
        TwostepFecFault::EmptyPart => (payload, 0, 0),
        TwostepFecFault::SeqnoOutOfRange => (payload, honest_part, u32::try_from(members)?),
        TwostepFecFault::TruncatedDataSize => (payload.saturating_sub(1), honest_part, 0),
        TwostepFecFault::TooManySymbols => (too_many, 1, 0),
        TwostepFecFault::DeclaredDataSize(size) => (size, honest_part, 0),
    };
    let data_hash = sha256_digest(data);
    let date = overlay.broadcast_time();
    let flags = i32::try_from(ctx.flags).unwrap_or(0);
    let bcast_id = hash(BroadcastTwostepId {
        date,
        flags,
        src: UInt256::from_slice(ctx.src_key.id().data()),
        src_adnl_id: UInt256::from_slice(ctx.src_adnl_key_id.data()),
        data_hash: UInt256::with_array(data_hash),
        data_size: declared,
        part_size: i32::try_from(part_size)?,
        extra: extra.clone(),
    })?;
    let mut seqnos = Vec::with_capacity(relays.len());
    let mut recipients = Vec::with_capacity(relays.len());
    for (offset, relay) in relays.iter().enumerate() {
        let seqno = first_seqno
            .checked_add(u32::try_from(offset)?)
            .ok_or_else(|| error!("symbol id overflow"))?;
        let part = match fault {
            TwostepFecFault::EmptyPart => Vec::new(),
            TwostepFecFault::TooManySymbols => data[..1].to_vec(),
            TwostepFecFault::PartNotSmallerThanData => data.to_vec(),
            TwostepFecFault::CorruptSymbols => {
                let mut symbol = twostep_symbol(data, part_size, seqno)?;
                symbol.iter_mut().for_each(|byte| *byte ^= 0x5a);
                symbol
            }
            TwostepFecFault::Valid
            | TwostepFecFault::SeqnoOutOfRange
            | TwostepFecFault::TruncatedDataSize
            | TwostepFecFault::DeclaredDataSize(_) => twostep_symbol(data, part_size, seqno)?,
        };
        let to_sign =
            <BroadcastTwostepFecProtocol as FecProtocol<BroadcastTwostepFec>>::calc_to_sign(
                &bcast_id,
                0,
                &part,
                seqno,
                date,
                overlay.wire_profile,
            )?;
        let signature = ctx.src_key.sign(&to_sign)?;
        let bcast = BroadcastTwostepFec {
            date,
            flags,
            src: ctx.src_key.try_into()?,
            src_adnl_id: UInt256::from_slice(ctx.src_adnl_key_id.data()),
            certificate: ctx.certificate.clone(),
            data_hash: UInt256::with_array(data_hash),
            data_size: declared,
            seqno: i32::try_from(seqno)?,
            part,
            extra: extra.clone(),
            signature: signature.to_vec(),
        }
        .into_boxed();
        let bytes = overlay.serialize_broadcast(&bcast)?;
        overlay
            .distribute_broadcast(
                &TaggedByteSlice {
                    object: &bytes,
                    #[cfg(feature = "telemetry")]
                    tag: ctx.data.tag,
                },
                &bcast_id,
                seqno,
                ctx.src_adnl_key_id,
                std::slice::from_ref(relay),
                &BroadcastSendMethod::TwostepReliable,
            )
            .await?;
        seqnos.push(seqno);
        recipients.push(relay.to_string());
    }
    Ok(TwostepFecFaultSent {
        broadcast_id: bcast_id,
        data_hash,
        payload_size: data.len(),
        declared_data_size: declared,
        part_size,
        seqnos,
        recipients,
    })
}
