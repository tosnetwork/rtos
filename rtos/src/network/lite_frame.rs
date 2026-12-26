// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Lite-server query frames read as the reference engine reads them: the
//! `liteServer.query` envelope and the optional wait prefix as its manager
//! reads them, then the function as its query actor reads it. A frame the
//! reference parser refuses is answered with that parser's message, never
//! by closing the connection.

use crate::network::reference_tl::{
    Field::{self, *},
    Parser,
};

/// `liteServer.query data:bytes = Object;`
pub(crate) const QUERY: u32 = 0x798c_06df;
/// `liteServer.queryPrefix = Object;`
const QUERY_PREFIX: u32 = 0x72d3_e686;
/// `liteServer.waitMasterchainSeqno seqno:int timeout_ms:int = Object;`
const WAIT_MASTERCHAIN_SEQNO: u32 = 0xbaea_b892;

const BLOCK_ID: &[Field] = &[Int, Long, Int];
const BLOCK_ID_EXT: &[Field] = &[Int, Long, Int, Int256, Int256];
const ACCOUNT_ID: &[Field] = &[Int, Int256];
const TRANSACTION_ID3: &[Field] = &[Int256, Long];
const CANDIDATE_ID: &[Field] = &[Bare(BLOCK_ID_EXT), Int256, Int256];
const SHARD_FILTER: &[Field] = &[Mode, If(1, &[Int]), If(1, &[Long])];
const LIST_TRANSACTIONS: &[Field] =
    &[Bare(BLOCK_ID_EXT), Mode, Nat, If(128, &[Bare(TRANSACTION_ID3)])];

/// What the reference query actor does with a function it read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Function {
    /// Runs the query.
    Query,
    /// Refuses a schema function that is not a query.
    NotQuery,
    /// Refuses a non-final query: the reference engine serves those only
    /// when its operator enables them, and this engine does not serve them.
    NotAllowed,
}

use Function::{NotAllowed, NotQuery, Query};

/// Every function of the reference schema with its fields. The three
/// envelope objects are functions of that schema too; the reference query
/// actor reads them and then refuses them as unknown queries.
const FUNCTIONS: &[(u32, &[Field], Function)] = &[
    (0x89b5_e62e, &[], Query),                         // getMasterchainInfo
    (0x70a6_71df, &[Mode], Query),                     // getMasterchainInfoExt
    (0x16ad_5a34, &[], Query),                         // getTime
    (0x232b_940b, &[], Query),                         // getVersion
    (0xeac2_eaad, &[], Query),                         // getNodeBuildRecords
    (0xe6c6_14dc, &[Bare(BLOCK_ID_EXT)], Query),       // getBlock
    (0x4b3f_7d2f, &[Bare(BLOCK_ID_EXT)], Query),       // getState
    (0xb198_f8d1, &[Bare(BLOCK_ID_EXT), Mode], Query), // getBlockHeader
    (0x690a_d482, &[Bytes], Query),                    // sendMessage
    (0xc639_9fe0, &[Bare(BLOCK_ID_EXT), Bare(ACCOUNT_ID)], Query), // getAccountState
    (0xf7d9_14c2, &[Bare(BLOCK_ID_EXT), Bare(ACCOUNT_ID)], Query), // getAccountStatePrunned
    (0x5e5f_4cd8, &[Mode, Bare(BLOCK_ID_EXT), Bare(ACCOUNT_ID), Long, Bytes], Query), // runSmcMethod
    (0xb742_493b, &[Bare(BLOCK_ID_EXT), Int, Long, Bool], Query), // getShardInfo
    (0x0beb_1110, &[Bare(BLOCK_ID_EXT)], Query),                  // getAllShardsInfo
    (0x53b4_75cf, &[Bare(BLOCK_ID_EXT), Bare(ACCOUNT_ID), Long], Query), // getOneTransaction
    (0x1c40_e7a1, &[Nat, Bare(ACCOUNT_ID), Long, Int256], Query), // getTransactions
    (0x2dd1_7474, &[Mode, Bare(BLOCK_ID), If(2, &[Long]), If(4, &[Int])], Query), // lookupBlock
    (
        0x1761_ead7,
        &[Mode, Bare(BLOCK_ID), Bare(BLOCK_ID_EXT), If(2, &[Long]), If(4, &[Int])],
        Query,
    ), // lookupBlockWithProof
    (0xc391_75f1, LIST_TRANSACTIONS, Query),                      // listBlockTransactions
    (0xd191_a5ec, LIST_TRANSACTIONS, Query),                      // listBlockTransactionsExt
    (0xcf76_3830, &[Mode, Bare(BLOCK_ID_EXT), If(1, &[Bare(BLOCK_ID_EXT)])], Query), // getBlockProof
    (0x604a_752e, &[Mode, Bare(BLOCK_ID_EXT)], Query),                               // getConfigAll
    (0x231f_41e2, &[Mode, Bare(BLOCK_ID_EXT), Vector(&[Int])], Query), // getConfigParams
    (0x091a_58bc, &[Mode, Bare(BLOCK_ID_EXT), Int, If(1, &[Int256]), If(4, &[Int])], Query), // getValidatorStats
    (0xd122_b662, &[Vector(&[Int256])], Query), // getLibraries
    (0x5709_e9c6, &[Bare(BLOCK_ID_EXT), Mode, Vector(&[Int256])], Query), // getLibrariesWithProof
    (0x29d1_7206, &[Bare(BLOCK_ID_EXT)], Query), // getShardBlockProof
    (0x7bc1_9c36, SHARD_FILTER, Query),         // getOutMsgQueueSizes
    (0xbee9_5a10, &[Mode, Bare(BLOCK_ID_EXT)], Query), // getBlockOutMsgQueueSize
    (0x0a2f_13fb, &[Mode, Bare(BLOCK_ID_EXT), If(2, &[Int256]), Int], Query), // getDispatchQueueInfo
    (0x138d_fd9e, &[Mode, Bare(BLOCK_ID_EXT), Int256, Long, Int], Query), // getDispatchQueueMessages
    (0xa599_15e3, SHARD_FILTER, NotAllowed), // nonfinal.getValidatorGroups
    (0x3007_94de, &[Bare(CANDIDATE_ID)], NotAllowed), // nonfinal.getCandidate
    (0x5a8e_e82c, SHARD_FILTER, NotAllowed), // nonfinal.getPendingShardBlocks
    (QUERY, &[Bytes], NotQuery),
    (QUERY_PREFIX, &[], NotQuery),
    (WAIT_MASTERCHAIN_SEQNO, &[Int, Int], NotQuery),
];

/// The reference code of a frame its parser refuses.
pub(crate) const PARSE_ERROR_CODE: i32 = 0;
/// The reference code and message of a schema function that is not a query.
pub(crate) const UNKNOWN_QUERY_CODE: i32 = 621;
pub(crate) const UNKNOWN_QUERY: &str = "unknown query";
/// The reference answer to a non-final query while those are disabled.
pub(crate) const NOT_ALLOWED_CODE: i32 = 0;
pub(crate) const NOT_ALLOWED: &str = "query is not allowed";

/// The function bytes of a `liteServer.query` frame. The reference manager
/// reads the frame as a whole envelope, and failing that as a bare
/// `liteServer.queryPrefix` followed by the query.
pub(crate) fn read_envelope(frame: &[u8]) -> Result<&[u8], String> {
    let mut envelope = Parser::new(frame);
    if envelope.int() == Some(QUERY) {
        let data = envelope.bytes();
        envelope.end();
        if let (Some(data), Ok(())) = (data, envelope.result()) {
            return Ok(data);
        }
    }
    let mut prefix = Parser::new(frame);
    if let Some(value) = prefix.int() {
        if value != QUERY_PREFIX {
            prefix.fail("Wrong constructor found");
        }
    }
    prefix.result()?;
    Ok(prefix.rest())
}

/// A wait prefix as the reference manager reads it: present only when the
/// whole object is there; otherwise the bytes are the query as they are.
pub(crate) fn split_wait(data: &[u8]) -> (Option<(u32, i32)>, &[u8]) {
    let mut prefix = Parser::new(data);
    if prefix.int() != Some(WAIT_MASTERCHAIN_SEQNO) {
        return (None, data);
    }
    match (prefix.int(), prefix.int()) {
        (Some(seqno), Some(timeout_ms)) => {
            (Some((seqno, i32::from_le_bytes(timeout_ms.to_le_bytes()))), prefix.rest())
        }
        _ => (None, data),
    }
}

/// Reads the function as the reference query actor reads it; a failure is
/// the reference parser's message with its position.
pub(crate) fn read_function(data: &[u8]) -> Result<Function, String> {
    let mut parser = Parser::new(data);
    let constructor = parser.int();
    parser.result()?;
    let Some(constructor) = constructor else {
        return Err("Not enough data to read at 0".to_string());
    };
    let Some((_, fields, function)) = FUNCTIONS.iter().find(|(id, _, _)| *id == constructor) else {
        parser.fail(&format!("Unknown constructor found 0x{constructor:08x}"));
        parser.result()?;
        return Err(format!("Unknown constructor found 0x{constructor:08x}"));
    };
    parser.fields(fields);
    parser.end();
    parser.result()?;
    Ok(*function)
}

/// Whether the function's constructor is one of the reference schema; such a
/// function has the reference layout in every wire profile.
pub(crate) fn is_reference_function(data: &[u8]) -> bool {
    let mut parser = Parser::new(data);
    parser.int().is_some_and(|constructor| FUNCTIONS.iter().any(|(id, _, _)| *id == constructor))
}

/// The constructors of every query function, for checks against the
/// network wire profile.
#[cfg(test)]
pub(crate) fn query_constructors() -> impl Iterator<Item = u32> {
    FUNCTIONS.iter().filter(|(_, _, function)| *function == Query).map(|(id, _, _)| *id)
}
