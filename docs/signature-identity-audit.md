# Caches, deduplication and replay keyed by signed bytes

Consensus signatures are ML-DSA, and ML-DSA signing is randomized: one
protocol event, such as one validator's skip vote for one slot, can travel
under many valid signatures. A key computed over bytes that include the
signature therefore names a **carrier** (one exact encoding), not an
**event**. That is correct for transport deduplication, where a carrier key
only suppresses re-flooding of the same bytes. It is wrong wherever the key
decides weight, records "already voted", detects equivocation or runs a side
effect once: there the key must be the event, meaning the signer plus the
unsigned payload or its coordinates.

Only Simplex votes, candidates and certificates, and the block signature sets
built from them, are ML-DSA. Overlay, Plumtree, catchain and validator-session
signatures are Ed25519, which is deterministic, so for those a carrier key and
an event key coincide today.

## Entries

Identity: **E** means event identity, **C** means carrier identity (the key
covers signature bytes).

| Entry | Key | Identity | Effect of the key | Verdict |
|---|---|---|---|---|
| Overlay simple broadcast id (`adnl/src/overlay/broadcast.rs`, `calc_broadcast_id`) | `src`, `sha256(data)`, flags | C for signatures inside `data`; the outer Ed25519 signature is excluded | Drops re-flooded copies | Correct: transport only |
| Overlay FEC and two-step broadcast ids (same file) | `src`, type, `sha256(data)`, sizes, flags | As above | Drops re-flooded copies | Correct: transport only |
| Plumtree part keys and repair state (`adnl/src/overlay/plumtree.rs`) | FEC id over `sha256(data)` or the caller's simple id | As above | Relay and repair deduplication | Correct: transport only |
| Finality broadcast transport id (`rtos/src/network/full_node_overlays/propagation.rs`, `pq_finality_wire`) | `FinalityBroadcastId{block}` plus the hash of the serialized signature set | C | Plumtree id of the broadcast; a different signature set is a new message | Correct: transport only. Receivers count signers by validator id (below) |
| Simplex receiver vote deduplication (`rtos/simplex/src/receiver.rs`, `process_vote`) | Source index plus the hash of the **unsigned vote** | E (was C: the hash of the signature) | Drops a vote before signature verification and before the listener | **Fixed here.** With the carrier key every re-signed copy of an accepted vote cost one ML-DSA verification and one map entry, and reached the session as a duplicate. Only verified votes are inserted, so a copy with a forged signature cannot shadow the real vote; a conflicting vote has a different unsigned vote and still passes. This matches the reference pool, which checks `votes[source].wants(unsigned_vote)` before verifying the signature |
| Simplex vote counting (`rtos/simplex/src/simplex_state.rs`, `SlotVotes`, notarize, finalize and skip weights) | Slot, validator index and vote kind; block hash compared | E | Counts weight once; a differing block hash is misbehavior | Correct |
| Certificate signer set (`rtos/simplex/src/certificate.rs`) | Validator index | E | Certificate weight; a second signature of one validator is refused | Correct |
| Accepted certificates (`receiver.rs`, `accepted_certs`) | Slot and certificate kind | E | Drops duplicate certificates | Correct |
| Standstill own-vote cache (`receiver.rs`, `our_vote_keys`) | Slot, kind, candidate hash | E | Rebroadcasts own votes from the cache, byte for byte | Correct |
| Candidate store and leader duplicate guard (`rtos/simplex/src/candidate_book.rs`, `utils.rs`) | `RawCandidateId{slot, sha256(CandidateHashData)}` | E | Candidate storage and one candidate per leader slot | Correct |
| Candidate repair requests (`receiver.rs`, `pending_requests`, resolver) | Slot and candidate hash | E | Repair cache | Correct |
| Vote database key (`rtos/simplex/src/database.rs`) | `sha256(raw_vote)` | C | Persists a vote | Correct: written only when the state machine applied the vote, which is keyed by E |
| Restart replay of notarizations (`rtos/simplex/src/startup_recovery.rs`) | Candidate id to validator index, first wins | E | Replays notarizations once | Correct |
| Certificate database key (`session_processor.rs`, `database.rs`) | Hash of the certificate bytes | C | Persists a certificate | Correct: the write is gated by an E check (one notarization certificate per candidate, new certificates only) |
| Signing journal (`rtos/simplex/src/signing_coordinator.rs`) | Hash of the unsigned decision (kind, slot, hash) | E | Returns the stored signed bytes; never signs again | Correct |
| Finality intent files (`rtos/src/full_node/finality_recovery.rs`) | Slot and block hash; the first certificate is kept | E | Freezes the finality evidence | Correct |
| PQ block signature pairs (`tl/rtos_api/src/pq_finality/network.rs`, `block/src/signature.rs`) | Validator id | E | Weight sum; a duplicate signer is refused | Correct |
| Classical block signatures (`block/src/signature.rs`, `check_signatures`) | Short node id | E | Weight sum | Correct |
| Propagation outbox delivery (`rtos/src/propagation_outbox.rs`, `stage_draft`) | `delivery_id` over domain, protocol, profile, session, block and finality flag | E, with the carrier compared for equality | One delivery per block and role; the same id with other carrier bytes is refused | Correct: fails closed. Finality intents freeze the first certificate, so replays carry identical bytes |
| Propagation outbox legacy coalescing (`propagation_outbox.rs`, `enqueue`, `same_intent`) | Every record field, the carrier included | C | Coalesces exact retries; a different carrier is a new record and is published | Correct for a carrier: publishing a new signature set is a transport effect, and receivers count signers by validator id |
| Shard top block descriptors (`rtos/src/shard_blocks.rs`) | Shard and catchain seqno, then seqno | E | One descriptor per shard top | Correct |
| Neighbour queue caches (`rtos/src/validator/out_msg_queue_manager.rs`) | Block id and shard | E | Queue proof cache | Correct |
| Block broadcast acceptance (`rtos/src/full_node/shard_client.rs`) | Block handle by block id | E | Drops a known block | Correct |
| External messages (`rtos/src/ext_messages.rs`) | Message hash and normalized hash | C for the user's own signature | Mempool deduplication; not consensus | Correct: a re-signed external message is a different message |
| Catchain block identity and fork detection (`rtos/catchain/src/utils.rs`, `received_block.rs`) | Incarnation, source, height and data hash; the data hash covers dependency signatures | C for dependency signatures | Fork blame when two blocks share source and height | Correct today: Ed25519 is deterministic. Would need an event key if catchain keys became randomized |
| Validator-session approval hash (`rtos/validator-session/src/block_candidate.rs`) | Hash of the signature | C | Part of the session state hash | Correct today: Ed25519 |

## Tests

- `rtos/simplex/src/tests/test_receiver.rs::pq_receiver_drops_a_re_signed_copy_of_an_accepted_vote`:
  two real ML-DSA signatures of one skip vote and one conflicting notarize
  vote. The receiver delivers the first and the conflicting vote, and drops
  the re-signed copy without rejecting a signature. With the old carrier key
  the copy is delivered as well.
- `rtos/simplex/src/tests/test_certificate.rs`: a second signature from one
  validator is refused as a duplicate validator index.
- `rtos/simplex/src/tests/test_production_signer.rs`: the journal returns the
  committed bytes and does not sign again.
- `rtos/simplex/src/tests/test_receiver.rs::test_receiver_standstill_cache_deduplicates_equivalent_local_votes`.
- `rtos/src/network/full_node_overlays/propagation.rs::propagation_finality_id_binds_certificate_and_approval_stays_nonfinal`:
  the finality transport id changes with the signature set.
