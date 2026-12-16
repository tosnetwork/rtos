// Copyright (C) 2026 TOS Blockchain Teams
// SPDX-License-Identifier: GPL-3.0-only

use crate::{
    engine::Engine,
    engine_traits::EngineOperations,
    network::full_node_overlay_client::{verify_startup_successor, FullNodeOverlayClient},
    shard_state::ShardStateStuff,
    types::service_tasks::spawn_owned,
};
use futures::{stream::FuturesUnordered, StreamExt};
use rand::seq::IteratorRandom;
use rtos_api::ton::ton_node::DataFull;
use rtos_block::{error, fail, BlockIdExt, KeyId, Result, ShardIdent};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::time::{sleep_until, timeout_at, Instant};

// TOS validator/startup-catchup.h. Every restart shares the same window and
// probe budget, while distinct-peer accounting is for one predecessor.
const DISCOVERY_WINDOW: Duration = Duration::from_secs(30);
const PROBE_SLOTS: usize = 3;
const PROBE_BUDGET: usize = 6;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const PEER_RESELECT: Duration = Duration::from_secs(2);
const PROOF_CHECK: Duration = Duration::from_secs(2);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DiscoveryDecision {
    Verified { predecessor: BlockIdExt, successor: BlockIdExt },
    NoVerifiedSuccessor,
}

enum ProbeAnswer {
    Verified(BlockIdExt),
    Empty,
    Inconclusive,
    FrontierMoved,
}

fn applied_tip(engine: &Engine) -> Result<Arc<BlockIdExt>> {
    engine
        .load_last_applied_mc_block_id()?
        .ok_or_else(|| error!("Missing applied masterchain cursor during startup discovery"))
}

async fn probe(
    engine: &Engine,
    client: &FullNodeOverlayClient,
    state: Arc<ShardStateStuff>,
    peer: Arc<KeyId>,
    deadline: Instant,
) -> Result<ProbeAnswer> {
    let predecessor = state.block_id().clone();
    let query_deadline = deadline.min(Instant::now() + QUERY_TIMEOUT);
    let time_left = query_deadline.saturating_duration_since(Instant::now());
    if time_left.is_zero() {
        return Ok(ProbeAnswer::Inconclusive);
    }
    let result = timeout_at(
        query_deadline,
        client.query_next_block_full_over_quic(
            &predecessor,
            &peer,
            (time_left.as_millis() as u64).max(1),
        ),
    )
    .await;
    let reply = match result {
        Ok(Ok(DataFull::TonNode_DataFullEmpty)) => return Ok(ProbeAnswer::Empty),
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => {
            log::debug!("Startup successor query to {peer} after {predecessor}: {error}");
            return Ok(ProbeAnswer::Inconclusive);
        }
        Err(_) => return Ok(ProbeAnswer::Inconclusive),
    };
    if *applied_tip(engine)? != predecessor {
        return Ok(ProbeAnswer::FrontierMoved);
    }
    let proof_deadline = Instant::now() + PROOF_CHECK;
    if proof_deadline > deadline {
        return Ok(ProbeAnswer::Inconclusive);
    }
    let task = spawn_owned(engine, "startup successor proof", async move {
        tokio::task::spawn_blocking(move || {
            if Instant::now() >= proof_deadline {
                fail!("Startup successor proof deadline elapsed before verification");
            }
            let next = verify_startup_successor(reply, &state)?;
            if Instant::now() >= proof_deadline {
                fail!("Startup successor proof completed after its deadline");
            }
            Ok(next)
        })
        .await
        .map_err(|error| error!("Startup successor proof worker: {error}"))?
    })?;
    let verified = match timeout_at(proof_deadline, task).await {
        Ok(Ok(Ok(next))) => ProbeAnswer::Verified(next),
        Ok(Ok(Err(error))) => {
            log::debug!("Startup successor proof from {peer} after {predecessor}: {error}");
            ProbeAnswer::Inconclusive
        }
        Ok(Err(error)) => fail!("Startup successor proof service: {error}"),
        Err(_) => ProbeAnswer::Inconclusive,
    };
    Ok(verified)
}

/// The startup owner calls this after authenticating the restored/initial state
/// and fencing group admission. A positive result carries the exact predecessor
/// that must still be applied when the owner admits an import.
pub(crate) async fn discover_verified_successor(engine: &Arc<Engine>) -> Result<DiscoveryDecision> {
    let deadline = Instant::now() + DISCOVERY_WINDOW;
    let stopping = engine.stopper()._token();
    let discovery = discover(engine, deadline);
    tokio::select! {
        biased;
        _ = stopping.cancelled() => fail!("Startup successor discovery stopped"),
        result = timeout_at(deadline, discovery) => {
            result.unwrap_or(Ok(DiscoveryDecision::NoVerifiedSuccessor))
        }
    }
}

async fn discover(engine: &Engine, deadline: Instant) -> Result<DiscoveryDecision> {
    let masterchain = ShardIdent::masterchain();
    let mut remaining = PROBE_BUDGET;
    let client = loop {
        if Instant::now() >= deadline {
            return Ok(DiscoveryDecision::NoVerifiedSuccessor);
        }
        match engine.overlay_client(&masterchain).await {
            Ok(client) => break client,
            Err(error) => {
                log::debug!("Startup successor masterchain overlay: {error}");
                sleep_until((Instant::now() + PEER_RESELECT).min(deadline)).await;
            }
        }
    };

    'frontier: loop {
        if Instant::now() >= deadline {
            return Ok(DiscoveryDecision::NoVerifiedSuccessor);
        }
        let predecessor = applied_tip(engine)?;
        // The applied cursor is owned by the caller's authenticated startup
        // path. Read this exact predecessor, never an arbitrary peer state.
        let state = engine.load_state(&predecessor).await?;
        if state.block_id() != predecessor.as_ref() {
            fail!("Applied masterchain state does not match startup predecessor");
        }
        let mut tried = HashSet::new();
        let mut pending = FuturesUnordered::new();
        let mut empty = 0;

        loop {
            if Instant::now() >= deadline {
                return Ok(DiscoveryDecision::NoVerifiedSuccessor);
            }
            if applied_tip(engine)? != predecessor {
                if remaining == 0 {
                    return Ok(DiscoveryDecision::NoVerifiedSuccessor);
                }
                continue 'frontier;
            }
            let available = (PROBE_SLOTS - empty - pending.len()).min(remaining);
            if available != 0 {
                let peers = client
                    .overlay_client()
                    .neighbours()
                    .get_peers_iter()
                    .filter(|peer| !tried.contains(peer.id()))
                    .choose_multiple(&mut rand::thread_rng(), available);
                for peer in peers {
                    if !tried.insert(peer.id().clone()) {
                        continue;
                    }
                    remaining -= 1;
                    pending.push(probe(
                        engine,
                        &client,
                        state.clone(),
                        peer.id().clone(),
                        deadline,
                    ));
                }
            }

            let result = tokio::select! {
                answer = pending.next(), if !pending.is_empty() => answer,
                _ = sleep_until((Instant::now() + PEER_RESELECT).min(deadline)) => None,
            };
            if let Some(answer) = result {
                if applied_tip(engine)? != predecessor {
                    if remaining == 0 {
                        return Ok(DiscoveryDecision::NoVerifiedSuccessor);
                    }
                    continue 'frontier;
                }
                match answer? {
                    ProbeAnswer::Verified(successor) => {
                        return Ok(DiscoveryDecision::Verified {
                            predecessor: predecessor.as_ref().clone(),
                            successor,
                        });
                    }
                    ProbeAnswer::Empty => {
                        empty += 1;
                        if empty == PROBE_SLOTS {
                            return Ok(DiscoveryDecision::NoVerifiedSuccessor);
                        }
                    }
                    ProbeAnswer::Inconclusive => {}
                    ProbeAnswer::FrontierMoved => {
                        if remaining == 0 {
                            return Ok(DiscoveryDecision::NoVerifiedSuccessor);
                        }
                        continue 'frontier;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_api::{ton::ton_node::datafull::DataFull as FullBlock, IntoBoxed};
    use rtos_block::UInt256;

    #[test]
    fn startup_successor_authenticates_native_full_proof_against_genesis() -> Result<()> {
        // TOS 5e1418b6, network 130233 from the native freshness rehearsal.
        let zero = include_bytes!("testdata/zerostate.boc");
        let block = include_bytes!("testdata/mc1-block.boc");
        let proof = include_bytes!("testdata/mc1-proof.boc");
        let id = |seqno, root: &str, file: &str| -> Result<BlockIdExt> {
            Ok(BlockIdExt::with_params(
                ShardIdent::masterchain(),
                seqno,
                root.parse::<UInt256>()?,
                file.parse::<UInt256>()?,
            ))
        };
        let predecessor = id(
            0,
            "7c1322ac2bb792711c2dd32d0cea07b8bba678b85d1e6c345a4100104bfed815",
            "79823d06f1635fb44d39473a47e7c4b7ec8f096f92347fd76baaa2a591ddbf90",
        )?;
        let state = ShardStateStuff::deserialize_zerostate(
            predecessor,
            zero,
            #[cfg(feature = "telemetry")]
            &crate::collator_test_bundle::create_engine_telemetry(),
            &crate::collator_test_bundle::create_engine_allocated(),
        )?;
        let successor = id(
            1,
            "f96f7576915821f45ba02cd2548ff106b6f3086f1d3608ba3b08d4aa395743ab",
            "fc15bd368866f883ebf225a32cae4f3addee69df478e66e7b20d8d812ede6af3",
        )?;
        let reply = FullBlock {
            id: successor.clone(),
            block: block.to_vec(),
            proof: proof.to_vec(),
            is_link: false.into(),
        };
        assert_eq!(verify_startup_successor(reply.clone().into_boxed(), &state)?, successor);
        let link = FullBlock { is_link: true.into(), ..reply };
        assert!(verify_startup_successor(link.into_boxed(), &state).is_err());
        Ok(())
    }
}
