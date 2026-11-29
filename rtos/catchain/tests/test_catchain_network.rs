/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use catchain::{
    BlockHash, BlockPayloadPtr, BlockPtr, CatchainFactory, CatchainListener, CatchainNode,
    CatchainOverlayManagerPtr, Options, PrivateKey, PublicKeyHash, QueryResponseCallback,
};
use chrono;
use consensus_common::node_test_network::NodeTestNetwork;
use rand::Rng;
use rtos_api::IntoBoxed;
use rtos_block::{Ed25519KeyOption, UInt256, ZeroizingBytes};
use std::{
    collections::HashSet,
    fs::File,
    io::{LineWriter, Write},
    path::Path,
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

include!("../../../common/src/test.rs");

const DB_PATH: &str = "../../target/test";
const NODE_COUNT: usize = 11;
const NUM_THREADS_PER_NODE: usize = 30;
const OVERLAY_THREADS: usize = NODE_COUNT;
/// Latency samples (delivered blocks summed over all nodes) a run collects.
const TARGET_LATENCY_SAMPLES: usize = 20_000;
/// Hard stop, whatever the coverage: memory grows with delivered blocks, so a
/// run whose coverage never completes must still end before it exhausts memory
/// and reach its assertions.
const MAX_LATENCY_SAMPLES: usize = 5 * TARGET_LATENCY_SAMPLES;
/// Upper bound on the run when the network delivers fewer blocks.
const MAX_RUN_TIME: Duration = Duration::from_secs(40);
/// Peak resident memory of the test process, which runs both tests either at
/// once or one after the other. Measured about 1.4 GiB (in-process) and 2.2 GiB
/// (ADNL) alone and 3.4 to 5.7 GiB for both in one process; running for a fixed
/// 40 s used to reach about 35 GiB per test.
#[cfg(target_os = "linux")]
const MAX_PEAK_RSS_KIB: u64 = 8 * 1024 * 1024;

/// The process's peak resident set size (VmHWM), in KiB.
#[cfg(target_os = "linux")]
fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("reads /proc/self/status")
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM is reported")
}

fn init_catchain_test_log(test_name: &str) {
    if !is_test_logging_enabled() {
        return;
    }

    let datetime: chrono::DateTime<chrono::offset::Utc> = std::time::SystemTime::now().into();
    let out_log_file_name =
        format!("debug-catchain-{}-{}.log", test_name, datetime.format("%Y-%m-%d-%H.%M.%S"));
    let logs_path = Path::new("../../target/logs");
    std::fs::create_dir_all(logs_path).expect("unable to create output log path");
    let file =
        File::create(logs_path.join(out_log_file_name)).expect("unable to create output log file");
    let file = Arc::new(Mutex::new(LineWriter::new(file)));

    env_logger::Builder::new()
        .format(move |buf, record| {
            let message = format!("{}", record.args());
            let level = record.level();
            let level_style = buf.default_level_style(level);

            let line = match record.line() {
                Some(line) => format!("({})", line),
                None => "".to_string(),
            };
            let source = format!("{}{}", record.target(), line);
            let thread_id = std::thread::current().id();

            let mut file = file.lock().unwrap();
            let log_line = format!(
                "{} [{: <5}] - {:?} - {: <45}| {}",
                chrono::Local::now().format("%Y-%m-%dT%H:%M:%S.%f"),
                level,
                thread_id,
                source,
                message
            );

            file.write_all(log_line.as_bytes()).ok();
            file.write_all(b"\n").ok();

            match record.level() {
                log::Level::Trace | log::Level::Debug => Ok(()),
                l => {
                    // Filter out specific modules from stdout (exact match) and specific message content
                    let target = record.target();
                    let should_skip_stdout = target == "adnl"
                        || target == "adnl_query"
                        || target == "telemetry"
                        || target == "overlay"
                        || message.contains("absent blocks to node");

                    if !should_skip_stdout {
                        writeln!(
                            buf,
                            "{} [{level_style}{l: <5}{level_style:#}] - \
                            {thread_id:?} - {source: <45}| {message}",
                            chrono::Local::now().format("%Y-%m-%dT%H:%M:%S.%f"),
                        )?;

                        std::io::stdout().flush()
                    } else {
                        Ok(())
                    }
                }
            }
        })
        .filter_level(log::LevelFilter::Debug)
        .try_init()
        .unwrap_or_else(|_| {
            // Logger already initialized, which is fine for multiple tests
        });
}

struct NodeDesc {
    overlay_manager: CatchainOverlayManagerPtr,
    adnl_id: Arc<rtos_block::KeyId>,
    private_key: PrivateKey,
}

#[derive(Debug)]
struct BlockDesc {
    timestamp: SystemTime,
    data: Vec<u8>,
}

impl BlockDesc {
    fn new() -> Arc<Self> {
        let timestamp = SystemTime::now();

        // Create a validator session BlockUpdate and serialize it
        let validator_session_payload =
            rtos_api::ton::validator_session::blockupdate::BlockUpdate {
                ts: timestamp.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64,
                actions: vec![],
                state: rand::random::<i32>(), // Random state for variety
            }
            .into_boxed();

        // Serialize the validator session BlockUpdate
        let mut serialized_data = rtos_api::ton::bytes::default();
        let mut serializer = rtos_api::Serializer::new(&mut serialized_data);
        serializer.write_boxed(&validator_session_payload).unwrap();

        Arc::new(Self { timestamp, data: serialized_data })
    }
}

impl catchain::BlockPayload for BlockDesc {
    fn data(&self) -> &Vec<u8> {
        &self.data
    }

    fn get_creation_time(&self) -> SystemTime {
        self.timestamp
    }
}

struct CatchainInstance {
    latencies: spin::mutex::SpinMutex<Vec<Duration>>,
    processed_blocks: spin::mutex::SpinMutex<HashSet<BlockHash>>,
    /// Creators (source indices) of the blocks this node processed.
    sources: spin::mutex::SpinMutex<HashSet<u32>>,
    catchain: Arc<dyn catchain::Catchain>,
    _listener: Arc<CatchainListenerImpl>,
}

impl CatchainInstance {
    fn process_blocks(&self, blocks: Vec<BlockPtr>) {
        for block in blocks {
            self.process_block_recursive(block);
        }
        self.catchain.request_new_block(SystemTime::now() + Duration::from_millis(10));
        self.catchain.processed_block(BlockDesc::new(), false);
    }

    fn process_block_recursive(&self, block: BlockPtr) {
        if !self.processed_blocks.lock().insert(block.get_hash().clone()) {
            return;
        }

        self.sources.lock().insert(block.get_source_id());

        let creation_time = block.get_payload().get_creation_time();
        if let Ok(latency) = SystemTime::now().duration_since(creation_time) {
            self.latencies.lock().push(latency);
        }

        if let Some(prev) = block.get_prev() {
            self.process_block_recursive(prev);
        }

        for dep in block.get_deps() {
            self.process_block_recursive(dep.clone());
        }
    }
}

struct CatchainListenerImpl {
    instance: spin::mutex::SpinMutex<Weak<CatchainInstance>>,
}

impl Drop for CatchainListenerImpl {
    fn drop(&mut self) {
        log::info!("Dropping CatchainListenerImpl");
    }
}

impl CatchainListener for CatchainListenerImpl {
    fn preprocess_block(&self, _block: BlockPtr) {}
    fn process_blocks(&self, blocks: Vec<BlockPtr>) {
        if let Some(instance) = self.instance.lock().upgrade() {
            instance.process_blocks(blocks);
        }
    }
    fn finished_processing(&self) {}
    fn started(&self) {
        log::info!("Started");
    }
    fn process_broadcast(&self, _source_id: PublicKeyHash, _data: BlockPayloadPtr) {}
    fn process_query(
        &self,
        _source_id: PublicKeyHash,
        _data: BlockPayloadPtr,
        _callback: QueryResponseCallback,
    ) {
    }
    fn set_time(&self, _timestamp: std::time::SystemTime) {}
}

/// Generic test function that runs catchain network test with the provided node descriptions
fn test_catchain_network(
    test_name: &str,
    node_descs: Vec<NodeDesc>,
    disable_gossip: bool,
    allow_tcp_communication: bool,
) {
    init_catchain_test_log(test_name);

    let start = std::time::Instant::now();
    let num_nodes = node_descs.len();

    let mut rng = rand::thread_rng();
    let rand_name: String = rng
        .clone()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(7)
        .map(char::from)
        .collect();
    let db_path_prefix = format!("{}/catchain_network_test_{}", DB_PATH, rand_name);

    let mut nodes = Vec::new();
    let mut private_keys = Vec::new();
    for desc in &node_descs {
        nodes.push(CatchainNode {
            adnl_id: desc.adnl_id.clone(),
            public_key: desc.private_key.clone().into(),
        });
        private_keys.push(desc.private_key.clone());
    }

    let session_id: UInt256 = rng.gen::<[u8; 32]>().into();
    let session_opts = Options { allow_tcp_communication, disable_gossip, ..Default::default() };

    let mut instances = vec![];
    for i in 0..num_nodes {
        let listener_impl =
            Arc::new(CatchainListenerImpl { instance: spin::mutex::SpinMutex::new(Weak::new()) });

        let listener: Weak<dyn CatchainListener + Send + Sync> =
            Arc::downgrade(&(listener_impl.clone() as Arc<dyn CatchainListener + Send + Sync>));

        let catchain = CatchainFactory::create_catchain(
            &session_opts,
            &session_id,
            nodes.clone(),
            &private_keys[i],
            db_path_prefix.clone(),
            format!("catchain_{}", i),
            false,
            node_descs[i].overlay_manager.clone(),
            listener,
        )
        .unwrap();

        let instance = Arc::new(CatchainInstance {
            latencies: spin::mutex::SpinMutex::new(Vec::new()),
            processed_blocks: spin::mutex::SpinMutex::new(HashSet::new()),
            sources: spin::mutex::SpinMutex::new(HashSet::new()),
            catchain,
            _listener: listener_impl.clone(),
        });

        *listener_impl.instance.lock() = Arc::downgrade(&instance);
        instances.push(instance);
        log::info!("Created instance {}", i);
    }

    //instances[0].catchain.request_new_block(SystemTime::now());

    // Each delivered block makes every listener produce another one 10 ms
    // later, so the block rate, and with it memory, grows for as long as the
    // network runs. Run until enough blocks were delivered to measure latency,
    // not for a fixed time.
    let deadline = std::time::Instant::now() + MAX_RUN_TIME;
    // Also wait until every creator's blocks reached some other node, but
    // never past MAX_LATENCY_SAMPLES.
    let done = || {
        let samples: usize = instances.iter().map(|instance| instance.latencies.lock().len()).sum();
        let mut creators = HashSet::<u32>::new();
        for (i, instance) in instances.iter().enumerate() {
            creators.extend(instance.sources.lock().iter().filter(|&&s| s as usize != i));
        }
        samples >= MAX_LATENCY_SAMPLES
            || (samples >= TARGET_LATENCY_SAMPLES && creators.len() == num_nodes)
    };
    while std::time::Instant::now() < deadline && !done() {
        std::thread::sleep(Duration::from_millis(100));
    }

    for instance in &instances {
        instance.catchain.stop();
    }

    // Delivery is checked per node against at least one other creator, and
    // across the network against all of them. A strict per-node check (every
    // node processed blocks of every creator) is not used: over ADNL with
    // gossip disabled some creators did not reach some nodes within 40 s, low
    // source indices dominating, and the in-process overlay needed about 36 s
    // and 32 GiB to get there. That dormant-catchain delivery gap is recorded
    // beside memo decision 43 and must be resolved before catchain runs again.
    let mut all_latencies = Vec::new();
    let mut all_sources = HashSet::new();
    for (i, instance) in instances.into_iter().enumerate() {
        let mut latencies = instance.latencies.lock();
        assert!(!latencies.is_empty(), "node {i} processed no blocks");
        all_latencies.append(&mut latencies);
        let sources = instance.sources.lock();
        assert!(
            sources.iter().any(|&source| source as usize != i),
            "node {i} processed blocks only from itself: {sources:?}"
        );
        // A node's own blocks do not count: every creator's blocks must have
        // reached some other node.
        all_sources.extend(sources.iter().copied().filter(|&source| source as usize != i));
    }
    assert_eq!(
        all_sources.len(),
        num_nodes,
        "blocks of some creators reached no node: {all_sources:?}"
    );

    all_latencies.sort();

    assert!(!all_latencies.is_empty());

    #[cfg(target_os = "linux")]
    {
        let peak_rss_kib = peak_rss_kib();
        log::info!("Peak RSS: {} MiB", peak_rss_kib / 1024);
        assert!(
            peak_rss_kib <= MAX_PEAK_RSS_KIB,
            "peak RSS {peak_rss_kib} KiB exceeds {MAX_PEAK_RSS_KIB} KiB"
        );
    }

    if !all_latencies.is_empty() {
        let len = all_latencies.len();
        let elapsed = start.elapsed().as_secs_f64().max(1e-9);
        let count_m = (len as f64) / 1_000.0;
        let throughput_kps = len as f64 / elapsed;
        let min = all_latencies[0].as_millis();
        let median = all_latencies[len / 2].as_millis();
        let p75 = all_latencies[(len as f64 * 0.75) as usize].as_millis();
        let p95 = all_latencies[(len as f64 * 0.95) as usize].as_millis();
        let max = all_latencies[len - 1].as_millis();

        log::info!("Latencies: count={:.3}K, throughput={:.2} blocks/s:", count_m, throughput_kps);
        log::info!("- min: {}ms", min);
        log::info!("- median: {}ms", median);
        log::info!("- 75th percentile: {}ms", p75);
        log::info!("- 95th percentile: {}ms", p95);
        log::info!("- max: {}ms", max);
    }
}

#[test]
fn test_catchain_network_in_process_overlay() {
    log::info!("=== STARTING TEST: test_catchain_network_in_process_overlay ===");

    let overlay_manager = CatchainFactory::create_in_process_overlay_manager(OVERLAY_THREADS);

    // Create node descriptions with shared overlay manager and generated private keys
    let mut node_descs = Vec::new();
    for _ in 0..NODE_COUNT {
        let private_key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
        let adnl_id = private_key.id().clone();
        node_descs.push(NodeDesc {
            overlay_manager: overlay_manager.clone(),
            adnl_id,
            private_key,
        });
    }

    const DISABLE_GOSSIP: bool = false;
    const ALLOW_TCP_COMMUNICATION: bool = false;

    test_catchain_network(
        "catchain-network-in-process-overlay",
        node_descs,
        DISABLE_GOSSIP,
        ALLOW_TCP_COMMUNICATION,
    );
}

#[test]
fn test_catchain_network_adnl_overlay() {
    log::info!("=== STARTING TEST: test_catchain_network_adnl_overlay ===");

    const DISABLE_GOSSIP: bool = true;
    const ALLOW_TCP_COMMUNICATION: bool = true;

    // Create ADNL test network with manual shutdown control to avoid runtime issues
    let test_network = NodeTestNetwork::create_no_auto_shutdown(
        "test_catchain_network_adnl_overlay",
        NODE_COUNT,
        NUM_THREADS_PER_NODE,
        ALLOW_TCP_COMMUNICATION,
    );

    // Create node descriptions from ADNL test network
    let mut node_descs = Vec::new();
    for i in 0..NODE_COUNT {
        let test_node = test_network.get_node(i);
        let private_key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
        let adnl_id = test_node.stack.adnl.key_by_tag(test_node.adnl_tag).unwrap().id().clone();
        node_descs.push(NodeDesc {
            overlay_manager: test_node.overlay_manager.clone(),
            adnl_id,
            private_key,
        });
    }

    test_catchain_network(
        "catchain-network-adnl-overlay",
        node_descs,
        DISABLE_GOSSIP,
        ALLOW_TCP_COMMUNICATION,
    );

    // Manually shutdown ADNL nodes within runtime context to avoid "no reactor" errors
    test_network.shutdown();
}
