# Resource attacks on real ingress paths

This pack records what attacks that combine sources, compression, signature
sets and budget exhaustion cost the node on its real receive paths. Every row
names the production function under attack, the bound, and the test that
measures it. Single-message length limits are recorded in
`docs/boc-decode-budgets.md` and are not repeated here.

## Covered

| Attack | Ingress under test | Bound | Evidence |
|---|---|---|---|
| Compression bomb: a small LZ4 block that claims up to 16 MiB of output | `adnl/src/adnl/node.rs::decompress_raw` (every compressed ADNL message and inbound RLDP transfer); `block/src/wrappers.rs::lz4_decompress` (block broadcasts, candidates, downloads, BOC compression) | The exact output length is read from the block's LZ4 sequence headers before anything is allocated. A block costs its real expansion, at most about 255 times its length, and never its claim. A claim the block does not match is refused before allocation | `adnl/tests/ingress_amplification.rs::compressed_messages_cost_their_real_expansion_not_their_claim`: a 26-byte message claiming 16 MiB peaks at 1 KiB of heap (16 MiB before the fix) |
| The same bomb from many sources at once | `decompress_raw`, 128 concurrent sources × 8 messages | Peak heap is the sources times the real expansion | Same test: about 60 KiB peak for 128 sources sending 2 GiB of claims |
| Candidate that expands past the block limit, from many sources | `rtos/src/network/mod.rs::decompress_and_check_candidate_data` | Refused from the LZ4 headers once the output would pass `MAX_BLOCK_SIZE` (4 MiB), before any output is allocated | `rtos/src/network/tests/test_ingress_attack_pack.rs::candidates_that_expand_past_the_block_limit_are_refused_before_expansion`, 64 concurrent sources |
| Malformed claims: truncated block, match offset before the output, claim above the cap | `decompress_raw` | Refused before allocation | `compressed_messages_cost_their_real_expansion_not_their_claim` |
| Extreme signature set in a classical block broadcast (about 160,000 entries fit in 16 MiB) | `rtos/src/network/mod.rs::unpack_signature_set` (V2 broadcasts), `rtos/src/full_node/shard_client.rs::validate_brodcast` and `validate_brodcast_v2` | At most `MAX_CLASSICAL_SIGNATURES` (1024) entries are decoded, and never more signatures than the validator subset has members. The count is checked before any entry is decoded or verified; duplicates and unknown signers are refused before their verification, as before | `test_ingress_attack_pack.rs::extreme_signature_sets_are_refused_by_count_before_decoding` (160,000 entries refused in well under 50 ms), `broadcast_signature_count_is_bounded_by_the_subset` |
| ADNL message parts: declared totals straight from the wire (a negative one became a usize near 2^64), parts at any offset, any number of concurrent transfers | `adnl/src/adnl/node.rs::admit_message_part`, called by `process_message` before a part is stored | A transfer declares at most `MAX_PART_TRANSFER_SIZE` (16 MiB, the node's message ceiling), and a part lies inside its total and its transfer's total. A zero hash is refused, as by the reference node. Open transfers over all peers are limited to `MAX_PART_TRANSFERS` (8192) and to `MAX_PART_TRANSFER_BYTES` (128 MiB) of declared totals | `adnl/tests/ingress_part_budget.rs::parts_lie_inside_a_bounded_declared_total` |
| Part budgets exhausted, then recovery | `admit_message_part` and the per-transfer `TransferCharge` | When a budget is full, new transfers are refused and parts of open transfers still complete. A transfer releases its share when it completes or expires (5 s after its last part), and new transfers are admitted again | `ingress_part_budget.rs::transfer_budgets_are_exhausted_then_recover`; `adnl/tests/test_adnl.rs` sessions still exchange 128 KiB messages in parts |

RLDP v2 receive budgets, with their exhaustion and recovery, were already
covered before this pack: `adnl/tests/rldp2_receive.rs`,
`adnl/tests/rldp2_budget.rs` and the `native_*_tests` in `adnl/src/rldp`.
The same holds for full-node query admission
(`rtos/src/network/tests/test_full_node_protocol.rs`). They are not counted
again here.

## Open

These paths are still bounded only by time, by the rate of the transport, or
not at all. Each needs its own bound and test.

| Path | What grows |
|---|---|
| `adnl/src/adnl/node.rs` receive queue (`RecvPipeline::put`) | Packets queued before decryption: an unbounded queue, dropped only 10 s after arrival. The pre-authentication gate in `adnl/src/preauth.rs` exists but no production path calls it |
| `adnl/src/adnl/node.rs::add_peer` | Peers created by any packet with a valid self-signed `from` key; nothing ages them out |
| `adnl/src/rldp` legacy (v1) receive | v1 peers and transfers have no per-peer or global cap. Each transfer is small (2 KB) and expires in 10 s |
| `adnl/src/overlay/broadcast.rs` FEC broadcasts | In-flight broadcasts have no total or per-source cap. Each holds a decoder of up to 16 MiB (32 MiB without a public policy) for 60 s |
| `adnl/src/quic` | No total or per-IP connection cap (only the accept rate), and 1000 streams per connection, each read up to 16 MiB |
| LiteServer, ADNL TCP server, JSON-RPC | Global semaphores only; no per-client share, no connection limit, unbounded wait queues |
| ADNL part transfers, per source | The part budgets are global. One source that declares large totals can fill the byte budget for 5 s. The reference node keeps one transfer of at most 8,320 bytes per peer, but nodes of this implementation send larger messages in parts, so that limit cannot be adopted on its own |
| Simplex `Certificate::from_tl`, repair notarisation sets | The count is checked before verification, but weight only after all signatures are verified |
