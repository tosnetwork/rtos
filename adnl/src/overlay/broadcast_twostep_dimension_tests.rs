// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Two-step FEC parts refused from their declared dimensions as the reference
//! node refuses them, and a RaptorQ decoder that drops the symbols the
//! reference decoder refuses instead of failing.
use super::wire_faults::twostep_symbol;
use super::*;

const MEMBERS: Option<usize> = Some(4);
const LIMIT: Option<u32> = Some(5 << 20);

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8).collect()
}

fn twostep_part(data: &[u8], declared: i32, part: Vec<u8>, seqno: i32) -> BroadcastTwostepFec {
    BroadcastTwostepFec {
        date: 0,
        flags: 0,
        src: Default::default(),
        src_adnl_id: UInt256::default(),
        certificate: OverlayCertificate::Overlay_EmptyCertificate,
        data_hash: UInt256::with_array(sha256_digest(data)),
        data_size: declared,
        seqno,
        part,
        extra: Vec::new(),
        signature: Vec::new(),
    }
}

#[test]
fn well_formed_parts_pass() {
    assert_eq!(twostep_fec_refusal(4000, 2000, 0, MEMBERS, LIMIT), None);
    assert_eq!(twostep_fec_refusal(4000, 2000, 3, MEMBERS, LIMIT), None);
    // At the limit, and outside a private overlay without a member count.
    assert_eq!(twostep_fec_refusal(5 << 20, 1 << 20, 0, MEMBERS, LIMIT), None);
    assert_eq!(twostep_fec_refusal(4000, 2000, 1000, None, None), None);
}

#[test]
fn each_reference_refusal_is_reported() {
    assert_eq!(twostep_fec_refusal(4000, 4000, 0, MEMBERS, LIMIT), Some("too big part size"));
    assert_eq!(twostep_fec_refusal(4000, 4001, 0, MEMBERS, LIMIT), Some("too big part size"));
    assert_eq!(twostep_fec_refusal(0, 0, 0, MEMBERS, LIMIT), Some("too big part size"));
    assert_eq!(twostep_fec_refusal(4000, 2000, 4, MEMBERS, LIMIT), Some("too big seqno"));
    assert_eq!(twostep_fec_refusal(4000, 2000, u32::MAX, MEMBERS, LIMIT), Some("too big seqno"));
    assert_eq!(
        twostep_fec_refusal((5 << 20) + 1, 1 << 20, 0, MEMBERS, LIMIT),
        Some("broadcast is forbidden")
    );
    assert_eq!(twostep_fec_refusal(4000, 0, 0, MEMBERS, LIMIT), Some("invalid FEC parameters"));
    assert_eq!(twostep_fec_refusal(56_404, 1, 0, MEMBERS, LIMIT), Some("invalid FEC parameters"));
    assert_eq!(twostep_fec_refusal(56_403, 1, 0, MEMBERS, LIMIT), None);
}

#[test]
fn refusals_follow_the_reference_order() {
    // A part not smaller than the data is refused before its symbol id.
    assert_eq!(twostep_fec_refusal(10, 10, 99, MEMBERS, LIMIT), Some("too big part size"));
    // A symbol id is refused before the size rule.
    assert_eq!(twostep_fec_refusal(u32::MAX, 10, 99, MEMBERS, LIMIT), Some("too big seqno"));
    // The size rule before the decoder parameters.
    assert_eq!(twostep_fec_refusal(u32::MAX, 1, 0, MEMBERS, LIMIT), Some("broadcast is forbidden"));
}

#[test]
fn a_negative_wire_size_is_a_size_above_every_limit() {
    let data = payload(4000);
    let part = twostep_part(&data, -1, vec![0; 2000], 0);
    assert_eq!(part.declared_data_size(), u32::MAX);
    assert_eq!(
        twostep_fec_refusal(part.declared_data_size(), 2000, 0, MEMBERS, LIMIT),
        Some("broadcast is forbidden")
    );
    // No FEC type can be built from it, and no arithmetic overflows.
    assert!(part.fec_type().is_none());
    // A size whose symbol count would overflow has no FEC type either.
    assert!(twostep_part(&data, i32::MAX, vec![0; 2000], 0).fec_type().is_none());
    let near_max = twostep_part(&data, i32::MAX - 1999, vec![0; 2000], 0);
    assert_eq!(near_max.fec_type().map(|fec| fec.symbols_count), Some(i32::MAX / 2000));
    assert!(twostep_part(&data, 4000, Vec::new(), 0).fec_type().is_none());
}

#[test]
fn crafted_symbols_decode_from_any_two_ids() {
    let data = payload(3001);
    let part_size = data.len().div_ceil(2);
    for ids in [[0u32, 1], [0, 2], [1, 2], [2, 3], [4, 5]] {
        let part = twostep_part(&data, 3001, twostep_symbol(&data, part_size, ids[0]).unwrap(), 0);
        let mut decoder = RaptorqDecoder::with_params(part.fec_type().unwrap()).unwrap();
        assert!(decoder.decode(ids[0], &part.part).is_none());
        let second = twostep_symbol(&data, part_size, ids[1]).unwrap();
        assert_eq!(decoder.decode(ids[1], &second).as_deref(), Some(&data[..]), "ids {ids:?}");
    }
}

/// Red control: without the dimension check, a part equal to the payload is
/// one source symbol the decoder completes from at once, and a symbol id past
/// the member count is an ordinary repair symbol. The reference node refuses
/// both broadcasts, so a receiver lacking the check would accept them.
#[test]
fn without_the_check_the_refused_parts_would_decode() {
    let data = payload(3001);
    let whole = twostep_part(&data, 3001, data.clone(), 0);
    let mut decoder = RaptorqDecoder::with_params(whole.fec_type().unwrap()).unwrap();
    assert_eq!(decoder.decode(0, &whole.part).as_deref(), Some(&data[..]));
    assert_eq!(
        twostep_fec_refusal(whole.declared_data_size(), whole.part.len(), 0, MEMBERS, LIMIT),
        Some("too big part size")
    );

    let part_size = data.len().div_ceil(2);
    let late = twostep_part(&data, 3001, twostep_symbol(&data, part_size, 4).unwrap(), 4);
    let mut decoder = RaptorqDecoder::with_params(late.fec_type().unwrap()).unwrap();
    assert!(decoder.decode(4, &late.part).is_none());
    let next = twostep_symbol(&data, part_size, 5).unwrap();
    assert_eq!(decoder.decode(5, &next).as_deref(), Some(&data[..]));
    assert_eq!(
        twostep_fec_refusal(late.declared_data_size(), part_size, 4, MEMBERS, LIMIT),
        Some("too big seqno")
    );
}

#[test]
fn the_decoder_drops_symbols_the_reference_refuses() {
    let data = payload(3001);
    let part_size = data.len().div_ceil(2);
    let fec = twostep_part(&data, 3001, vec![0; part_size], 0).fec_type().unwrap();
    let mut decoder = RaptorqDecoder::with_params(fec).unwrap();
    // A 24-bit id overflow and wrong lengths are dropped, not decoded.
    assert!(decoder.decode(1 << 24, &vec![0; part_size]).is_none());
    assert!(decoder.decode(u32::MAX, &vec![0; part_size]).is_none());
    assert!(decoder.decode(0, &vec![0; part_size - 1]).is_none());
    assert!(decoder.decode(0, &vec![0; part_size + 1]).is_none());
    assert!(decoder.decode(0, &[]).is_none());
    // The decoder still completes from well-formed symbols afterwards.
    let first = twostep_symbol(&data, part_size, 0).unwrap();
    let second = twostep_symbol(&data, part_size, 3).unwrap();
    assert!(decoder.decode(0, &first).is_none());
    assert_eq!(decoder.decode(3, &second).as_deref(), Some(&data[..]));
}

#[test]
fn corrupted_symbols_decode_to_another_payload() {
    let data = payload(3001);
    let part_size = data.len().div_ceil(2);
    let fec = twostep_part(&data, 3001, vec![0; part_size], 0).fec_type().unwrap();
    let mut decoder = RaptorqDecoder::with_params(fec).unwrap();
    let mut decoded = None;
    for id in 0..3 {
        let mut symbol = twostep_symbol(&data, part_size, id).unwrap();
        symbol.iter_mut().for_each(|byte| *byte ^= 0x5a);
        decoded = decoder.decode(id, &symbol).or(decoded);
    }
    let decoded = decoded.expect("corrupted symbols still decode");
    assert_eq!(decoded.len(), data.len());
    assert_ne!(sha256_digest(&decoded), sha256_digest(&data), "the data hash refuses it");
}
