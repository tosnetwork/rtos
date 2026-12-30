// SPDX-License-Identifier: GPL-3.0-only

//! A build record between two whole nodes: the validator sends it by itself
//! through the masterchain's public overlay, and the other one accepts it.

use super::*;
use crate::network::node_build_record::{reading::Reading, CLIENT_RUST};
use std::panic::AssertUnwindSafe;

fn reading(node: &Node) -> Reading {
    node.router.node_build_records().unwrap().reading()
}

/// Whether the node holds a record of the one seat of the current set.
fn has_record(node: &Node) -> bool {
    reading(node).sets.is_some_and(|sets| sets.current[0].record.is_some())
}

/// Make two nodes neighbours in the masterchain's public overlay as it is now;
/// it is created anew when the receive rules change.
async fn connect(a: &Node, b: &Node) -> Result<()> {
    let mc = ShardIdent::MASTERCHAIN;
    for (local, remote) in [(a, b), (b, a)] {
        let local_client = local.router.overlay_client(&mc).await?.overlay_client().clone();
        let remote_client = remote.router.overlay_client(&mc).await?.overlay_client().clone();
        let id = |client: &OverlayClient| KeyId::from_data(*client.id().data());
        let (local_id, remote_id) = (id(&local_client), id(&remote_client));
        let remote_stack = &remote.network().context().stack;
        let advertised = remote_stack.overlay.get_signed_node(&remote_id, false)?;
        let stack = &local.network().context().stack;
        let address = remote_stack.adnl.ip_address_adnl();
        if let Some(key) = stack.overlay.add_public_peer(address, &advertised, &local_id)? {
            local_client.neighbours().add_overlay_peer(key.clone());
            local_client.neighbours().add(key)?;
        }
    }
    Ok(())
}

/// What the two nodes held at the end.
struct Outcome {
    /// Whether the place of the consumer was taken on the masterchain's overlay
    /// and on the one of the basic workchain.
    attached: Vec<bool>,
    arrived: bool,
    /// Of the observer and of the validator.
    readings: [Reading; 2],
}

async fn exchange(validator: &Node, observer: &Node) -> Result<Outcome> {
    knows(validator, validator.full_node.id(), observer);
    // The transport key comes from the validator entry alone, as consensus
    // takes it: an explicit binding is not needed to report.
    assert!(validator.network().config_handler().consensus_transport_bindings()?.is_empty());
    for node in [validator, observer] {
        assert!(reading(node).sets.is_none());
        // The records take their seats from the applied state even if the
        // private overlays of this fixture cannot be built from it.
        if let Err(error) = node.router.refresh_fast_sync_from_applied_state().await {
            println!("private overlays: {error}");
        }
        let sets = reading(node).sets.expect("the seats of the applied state");
        assert_eq!((sets.key_block_seqno, sets.current.len(), sets.incomplete()), (0, 1, false));
        assert!(sets.next.is_none());
    }
    let mut arrived = false;
    for _ in 0..240 {
        connect(validator, observer).await?;
        arrived = has_record(observer) && has_record(validator);
        if arrived {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // Only the masterchain's overlay hands its broadcasts to the records: the
    // place is taken there and free on every other public overlay.
    let mut attached = Vec::new();
    for shard in [ShardIdent::MASTERCHAIN, ShardIdent::BASE_WORKCHAIN] {
        let client = observer.router.overlay_client(&shard).await?;
        let records = observer.router.node_build_records()?;
        attached.push(client.overlay_client().set_simple_broadcast_consumer(records).is_err());
    }
    Ok(Outcome { attached, arrived, readings: [reading(observer), reading(validator)] })
}

/// Stop both nodes whatever became of the test, and only then report it. A node
/// left running keeps the runtime alive, and a failure would hang the test.
async fn stop_all<T>(nodes: &[&Node], outcome: std::thread::Result<Result<T>>) -> Result<T> {
    let stops = nodes.iter().map(|node| AssertUnwindSafe(node.stop()).catch_unwind());
    let stopped = futures::future::join_all(stops).await;
    let outcome = outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    for result in stopped {
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    }
    Ok(outcome)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_validator_reports_its_build_to_another_node() -> Result<()> {
    let bootstrap = EmulatorNetworkBootstrap::build(1)?;
    let (state, _) = applied_state(&bootstrap)?;
    let policy = ShardOverlayCertificatePolicy::default;
    let validator = node(&bootstrap, 10, true, policy(), &state, &[]).await?;
    let known = [&validator];
    let observer =
        AssertUnwindSafe(node(&bootstrap, 21, false, policy(), &state, &known)).catch_unwind();
    let observer = match observer.await {
        Ok(Ok(observer)) => observer,
        failed => return stop_all(&[&validator], failed).await.map(drop),
    };
    let outcome = AssertUnwindSafe(exchange(&validator, &observer)).catch_unwind().await;
    let Outcome { attached, arrived, readings } =
        stop_all(&[&validator, &observer], outcome).await?;

    // Checked first: records that are read from the wrong overlay do not
    // arrive either, and the cause is worth more than that symptom.
    assert_eq!(attached, [true, false], "only the masterchain's overlay feeds the records");
    assert!(arrived, "the record of the validator reaches both caches");
    for reading in readings {
        assert_eq!(&reading.zero_state_file_hash, bootstrap.zerostate_id.file_hash().as_array());
        let seat = reading.sets.unwrap().current.remove(0);
        assert_eq!(seat.member.pair.validator_id, [20; 32]);
        let stored = seat.record.unwrap();
        assert_eq!(stored.record.client, CLIENT_RUST);
        assert_eq!(stored.record.supported_version, rtos_block::SUPPORTED_VERSION as i32);
        assert!((stored.received_at - i64::from(stored.record.issued_at)).abs() <= 60);
    }
    Ok(())
}
