/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Rust peer of the two-process network interoperability matrix.
//!
//! It composes the ADNL node, DHT, T0 overlay node, QUIC transport and RLDP
//! node the way the node network does, joins the overlays named on the command
//! line and records what it observes as JSON lines. It never decides pass or
//! fail: `ci/interop/net_peer_matrix.py` compares both implementations' events.
//! The command line matches `ci/interop/net_peer/net-peer.cpp`.

use adnl::{
    common::{
        hash, AdnlPeers, Answer, QueryAnswer, QueryResult, Subscriber, TaggedByteSlice,
        TaggedByteVec, TaggedTlObject,
    },
    node::{AdnlNode, AdnlNodeConfig},
    AddressSearchContext, DhtNode, DhtSearchPolicy, OverlayNode, OverlayNodesSearchContext,
    OverlayParams, OverlayShortId, OverlayUtils, QuicNode, RldpNode,
};
use rtos_api::{
    ton::{
        dht::Node as DhtNodeBoxed,
        overlay::Pong,
        pub_::publickey::Overlay as OverlayKey,
        rpc::{overlay::Ping, ton_node::GetCapabilities},
        ton_node::capabilities::Capabilities,
    },
    AnyBoxedSerialize, IntoBoxed, TLObject, WireProfile,
};
use rtos_block::{
    base64_decode, base64_encode, error, fail, sha256_digest, KeyId, KeyOption, Result,
};
use std::{
    convert::TryInto,
    fs::OpenOptions,
    io::Write,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const TAG_DHT: usize = 1;
const TAG_MEMBER: usize = 2;
const SHARD_MASTER: i64 = i64::MIN;
const RLDP_PREFIX: &[u8] = b"NPRLDP";
const RLDP_MAX_ANSWER: u64 = 16 << 20;
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(20);
const PROBE_TIMEOUT: Duration = Duration::from_millis(3500);

struct Events {
    file: Mutex<std::fs::File>,
    role: String,
    started: Instant,
}

impl Events {
    fn emit(&self, event: &str, mut fields: serde_json::Map<String, serde_json::Value>) {
        fields.insert("impl".into(), "rust".into());
        fields.insert("role".into(), self.role.clone().into());
        fields.insert(
            "t".into(),
            serde_json::Value::from(
                (self.started.elapsed().as_millis() as f64 / 1000.0 * 1000.0).round() / 1000.0,
            ),
        );
        fields.insert("event".into(), event.into());
        let line = serde_json::Value::Object(fields).to_string();
        if let Ok(mut file) = self.file.lock() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

macro_rules! fields {
    ($($key:expr => $value:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut map = serde_json::Map::new();
        $(map.insert($key.to_string(), serde_json::Value::from($value));)*
        map
    }};
}

#[derive(Default)]
struct Options {
    db: String,
    addr: String,
    keys_tag: String,
    print_node: String,
    bootstrap: Vec<String>,
    role: String,
    zero_state: [u8; 32],
    members: Vec<Arc<KeyId>>,
    target: Option<Arc<KeyId>>,
    duration: u64,
    events: String,
    private_name: String,
    wrong_name: String,
    rldp_queries: Vec<(u64, u64, u32)>,
    rldp_timeout_ms: u64,
    rldp_v1: bool,
}

fn parse_hex256(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).map_err(|e| error!("bad hex {value}: {e}"))?;
    bytes.as_slice().try_into().map_err(|_| error!("expected 32 bytes: {value}"))
}

fn parse_args() -> Result<Options> {
    let mut opts = Options {
        role: "member".into(),
        duration: 60,
        private_name: "net-peer-private".into(),
        rldp_timeout_ms: 10_000,
        ..Default::default()
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let Some(name) = arg.strip_prefix("--") else { fail!("unexpected argument {arg}") };
        let mut value = || args.next().ok_or_else(|| error!("--{name} needs a value"));
        match name {
            "db" => opts.db = value()?,
            "addr" => opts.addr = value()?,
            "keys-tag" => opts.keys_tag = value()?,
            "print-node" => opts.print_node = value()?,
            "bootstrap" => opts.bootstrap.push(value()?),
            "role" => opts.role = value()?,
            "zero-state" => opts.zero_state = parse_hex256(&value()?)?,
            "member" => opts.members.push(KeyId::from_data(parse_hex256(&value()?)?)),
            "target" => opts.target = Some(KeyId::from_data(parse_hex256(&value()?)?)),
            "duration" => opts.duration = value()?.parse()?,
            "events" => opts.events = value()?,
            "private-name" => opts.private_name = value()?,
            "wrong-name" => opts.wrong_name = value()?,
            "rldp-query" => {
                let spec = value()?;
                let parts: Vec<&str> = spec.split(':').collect();
                let (size, limit, delay) = match parts.as_slice() {
                    [size, limit] => (size.parse()?, limit.parse()?, 0),
                    [size, limit, delay] => (size.parse()?, limit.parse()?, delay.parse()?),
                    _ => fail!("expected size:limit[:delay_ms]"),
                };
                opts.rldp_queries.push((size, limit, delay));
            }
            "rldp-timeout-ms" => opts.rldp_timeout_ms = value()?.parse()?,
            "rldp-v1" => opts.rldp_v1 = true,
            other => fail!("unknown option --{other}"),
        }
    }
    if opts.addr.is_empty() || opts.keys_tag.is_empty() {
        fail!("--addr and --keys-tag are required")
    }
    Ok(opts)
}

fn derive_seed(tag: &str) -> [u8; 32] {
    sha256_digest(tag.as_bytes())
}

fn hex_id(id: &KeyId) -> String {
    hex::encode_upper(id.data())
}

fn named_overlay(name: &str) -> Result<Arc<OverlayShortId>> {
    Ok(OverlayShortId::from_data(hash(OverlayKey { name: name.as_bytes().to_vec().into() })?))
}

fn rldp_payload(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i.wrapping_mul(131).wrapping_add(7)) & 0xff) as u8).collect()
}

/// Answers the capability probe a public overlay sends before admitting a
/// pending peer, as the shard full node does, and the RLDP payload probe.
struct PeerService {
    events: Arc<Events>,
}

#[async_trait::async_trait]
impl Subscriber for PeerService {
    async fn try_consume_query(&self, query: TLObject, peers: &AdnlPeers) -> Result<QueryResult> {
        match query.downcast::<GetCapabilities>() {
            Ok(_) => {
                self.events.emit(
                    "overlay_capability_probe",
                    fields!("overlay" => "public", "from" => hex_id(peers.other())),
                );
                let answer = TaggedTlObject {
                    object: Capabilities { version_major: 3, version_minor: 2 }
                        .into_boxed()
                        .into_tl_object(),
                    #[cfg(feature = "telemetry")]
                    tag: 0,
                };
                Ok(QueryResult::Consumed(QueryAnswer::Ready(Some(Answer::Object(answer)))))
            }
            Err(query) => {
                self.events.emit(
                    "overlay_custom_query",
                    fields!("from" => hex_id(peers.other()), "query" => format!("{query:?}")),
                );
                Ok(QueryResult::Rejected(query))
            }
        }
    }

    async fn try_consume_raw_query(
        &self,
        bytes: &[u8],
        peers: &AdnlPeers,
    ) -> Result<Option<QueryAnswer>> {
        let Some(rest) = bytes.strip_prefix(RLDP_PREFIX) else { return Ok(None) };
        let parsed: Option<([u8; 8], [u8; 4])> = (rest.len() == 12)
            .then(|| Some((rest[..8].try_into().ok()?, rest[8..].try_into().ok()?)))
            .flatten();
        let (size, delay) = match parsed {
            Some(fields) => fields,
            None => {
                self.events.emit(
                    "rldp_served",
                    fields!("from" => hex_id(peers.other()), "status" => "bad_query"),
                );
                fail!("bad rldp probe")
            }
        };
        let size = u64::from_le_bytes(size);
        let delay = u32::from_le_bytes(delay);
        if size > RLDP_MAX_ANSWER || delay > 120_000 {
            self.events.emit(
                "rldp_served",
                fields!("from" => hex_id(peers.other()), "status" => "too_large"),
            );
            fail!("rldp probe out of range")
        }
        let size = usize::try_from(size)?;
        self.events.emit(
            "rldp_served",
            fields!(
                "from" => hex_id(peers.other()),
                "status" => "answered",
                "bytes" => size,
                "delay_ms" => delay,
            ),
        );
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(u64::from(delay))).await;
        }
        Ok(Some(QueryAnswer::Ready(Some(Answer::Raw(TaggedByteVec {
            object: rldp_payload(size),
            #[cfg(feature = "telemetry")]
            tag: 0,
        })))))
    }
}

struct Probe {
    name: &'static str,
    expect: &'static str,
    overlay: Arc<OverlayShortId>,
    needs_control: bool,
    attempts: u32,
    answers: u32,
    next_at: Instant,
}

async fn build_node(opts: &Options) -> Result<Arc<AdnlNode>> {
    let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
        &opts.addr,
        vec![
            (derive_seed(&format!("{}/dht", opts.keys_tag)), TAG_DHT),
            (derive_seed(&format!("{}/member", opts.keys_tag)), TAG_MEMBER),
        ],
    )?;
    AdnlNode::with_config(config).await
}

async fn print_node(opts: &Options) -> Result<()> {
    let adnl = build_node(opts).await?;
    let dht = DhtNode::with_adnl_node(adnl.clone(), TAG_DHT)?;
    let node = dht.get_signed_node()?;
    let encoded = base64_encode(WireProfile::T0.serialize(&node.into_boxed())?);
    let member = adnl.key_by_tag(TAG_MEMBER)?;
    let out = serde_json::json!({
        "impl": "rust",
        "dht_node": encoded,
        "dht_id": hex_id(dht.key().id()),
        "member_id": hex_id(member.id()),
    });
    std::fs::write(&opts.print_node, format!("{out}\n"))?;
    Ok(())
}

async fn run(opts: Options) -> Result<()> {
    let file = OpenOptions::new().create(true).append(true).open(&opts.events)?;
    let events = Arc::new(Events {
        file: Mutex::new(file),
        role: opts.role.clone(),
        started: Instant::now(),
    });
    std::fs::create_dir_all(&opts.db)?;
    let adnl = build_node(&opts).await?;
    let dht = DhtNode::with_adnl_node(adnl.clone(), TAG_DHT)?;
    let overlay = OverlayNode::with_params_and_profile(
        adnl.clone(),
        &opts.zero_state,
        TAG_MEMBER,
        WireProfile::T0,
    )?;
    let service: Arc<dyn Subscriber> = Arc::new(PeerService { events: events.clone() });
    let overlay_subscriber: Arc<dyn Subscriber> = overlay.clone();
    let rldp = RldpNode::with_params(
        adnl.clone(),
        vec![overlay_subscriber.clone(), service.clone()],
        None,
        #[cfg(feature = "debug")]
        None,
        #[cfg(feature = "debug")]
        None,
    )?;
    overlay.set_rldp(rldp.clone())?;
    let cancellation = tokio_util::sync::CancellationToken::new();
    let quic = QuicNode::new(
        vec![overlay_subscriber.clone()],
        cancellation.clone(),
        tokio::runtime::Handle::current(),
        None,
    );
    overlay.set_quic(quic.clone())?;
    overlay.use_quic_for_ordinary_broadcasts()?;
    let member = adnl.key_by_tag(TAG_MEMBER)?;
    let listen: SocketAddr = opts.addr.parse()?;
    let quic_port = listen
        .port()
        .checked_add(QuicNode::OFFSET_PORT)
        .ok_or_else(|| error!("QUIC port overflow"))?;
    {
        let pvt = member.pvt_key()?.lock()?;
        quic.add_key(
            pvt.as_ref().try_into()?,
            member.id(),
            SocketAddr::new(listen.ip(), quic_port),
        )?;
    }
    for b64 in &opts.bootstrap {
        let bytes = base64_decode(b64)?;
        let node: DhtNodeBoxed = WireProfile::T0.deserialize_value_bounded(&bytes, bytes.len())?;
        dht.add_peer(&node.only())?.ok_or_else(|| error!("bootstrap DHT node was not accepted"))?;
    }
    adnl.start_over_udp(vec![dht.clone(), overlay.clone(), rldp.clone(), service.clone()]).await?;

    let public_full = OverlayUtils::calc_overlay_id_with_profile(
        -1,
        SHARD_MASTER,
        &opts.zero_state,
        WireProfile::T0,
    )?;
    let public_short = OverlayUtils::calc_overlay_short_id_with_profile(
        -1,
        SHARD_MASTER,
        &opts.zero_state,
        WireProfile::T0,
    )?;
    overlay.add_local_workchain_overlay(OverlayParams::with_id_only(&public_short))?;
    overlay.add_consumer(&public_short, service.clone())?;

    let mut members = vec![member.id().clone()];
    members.extend(opts.members.iter().cloned());
    let private_short = named_overlay(&opts.private_name)?;
    overlay.add_private_overlay(
        OverlayParams::with_id_only(&private_short),
        &member,
        &members,
        true,
        None,
    )?;
    let now = Instant::now();
    let mut probes = vec![Probe {
        name: "public_ping",
        expect: "answer",
        overlay: public_short.clone(),
        needs_control: false,
        attempts: 0,
        answers: 0,
        next_at: now,
    }];
    match opts.role.as_str() {
        "member" => {
            probes.push(Probe {
                name: "private_member_ping",
                expect: "answer",
                overlay: private_short.clone(),
                needs_control: false,
                attempts: 0,
                answers: 0,
                next_at: now,
            });
            if !opts.wrong_name.is_empty() {
                let wrong_short = named_overlay(&opts.wrong_name)?;
                overlay.add_private_overlay(
                    OverlayParams::with_id_only(&wrong_short),
                    &member,
                    &members,
                    true,
                    None,
                )?;
                events.emit(
                    "overlay_created",
                    fields!("overlay" => "wrong", "id" => hex_id(&wrong_short)),
                );
                probes.push(Probe {
                    name: "wrong_overlay_ping",
                    expect: "refusal",
                    overlay: wrong_short,
                    needs_control: true,
                    attempts: 0,
                    answers: 0,
                    next_at: now,
                });
            }
        }
        "intruder" => probes.push(Probe {
            name: "private_nonmember_ping",
            expect: "refusal",
            overlay: private_short.clone(),
            needs_control: true,
            attempts: 0,
            answers: 0,
            next_at: now,
        }),
        _ => {}
    }
    events.emit(
        "started",
        fields!(
            "dht_id" => hex_id(dht.key().id()),
            "member_id" => hex_id(member.id()),
            "public_overlay" => hex_id(&public_short),
            "private_overlay" => hex_id(&private_short),
            "private_members" => members.len(),
        ),
    );

    let end = Instant::now() + Duration::from_secs(opts.duration);
    {
        // Republish like the node network: retry quickly until stored, and sign
        // the overlay record again each time.
        let (dht, member) = (dht.clone(), member.clone());
        let (overlay, public_short) = (overlay.clone(), public_short.clone());
        tokio::spawn(async move {
            loop {
                let address = matches!(
                    tokio::time::timeout(STEP_TIMEOUT, dht.store_ip_address(&member)).await,
                    Ok(Ok(true))
                );
                let node = match signed_v1(&overlay, &public_short) {
                    Ok(OverlayNodeInfoV1(signed)) => matches!(
                        tokio::time::timeout(
                            STEP_TIMEOUT,
                            dht.store_overlay_node(&public_full, &signed)
                        )
                        .await,
                        Ok(Ok(true))
                    ),
                    Err(_) => false,
                };
                let pause = if address && node { 60 } else { 3 };
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
        });
    }
    {
        // DHT discovery as the node network runs it: each known peer is asked
        // for nodes with the signed local node attached, which is how the
        // other side learns this DHT node.
        let dht = dht.clone();
        tokio::spawn(async move {
            loop {
                let mut iter = None;
                while let Some(id) = dht.get_known_peer(&mut iter) {
                    let _ = tokio::time::timeout(STEP_TIMEOUT, dht.find_dht_nodes(&id)).await;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });
    }
    let address_found = Arc::new(AtomicBool::new(false));
    let rldp_completed = Arc::new(AtomicUsize::new(0));
    if let Some(target) = &opts.target {
        let (events, rldp, member, target) =
            (events.clone(), rldp.clone(), member.clone(), target.clone());
        let (address_found, rldp_completed) = (address_found.clone(), rldp_completed.clone());
        let (queries, timeout, v1) =
            (opts.rldp_queries.clone(), opts.rldp_timeout_ms, opts.rldp_v1);
        tokio::spawn(async move {
            while !address_found.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            for (index, (size, limit, delay)) in queries.into_iter().enumerate() {
                let case = RldpCase { index, size, limit, delay, timeout_ms: timeout, v1 };
                rldp_query(&events, &rldp, &member, &target, case).await;
                rldp_completed.fetch_add(1, Ordering::AcqRel);
            }
        });
    }
    let mut public_peer_found = false;
    let mut control_answered = false;
    while Instant::now() < end {
        if let Some(target) = &opts.target {
            if !address_found.load(Ordering::Acquire) {
                let mut ctx =
                    AddressSearchContext::with_params(target, DhtSearchPolicy::FullSearch(5))?;
                if let Ok(Ok(Some((ip, quic_ip, key)))) =
                    tokio::time::timeout(STEP_TIMEOUT, dht.find_address(&mut ctx)).await
                {
                    events.emit(
                        "dht_address_found",
                        fields!("target" => hex_id(target), "address" => ip.to_string()),
                    );
                    overlay.add_private_peers_to_adnl(member.id(), vec![(ip, quic_ip, key)])?;
                    address_found.store(true, Ordering::Release);
                }
            }
            if !public_peer_found {
                let mut ctx = OverlayNodesSearchContext::with_params(
                    &public_short,
                    DhtSearchPolicy::FullSearch(5),
                )?;
                if let Ok(Ok(found)) =
                    tokio::time::timeout(STEP_TIMEOUT, dht.find_overlay_nodes(&mut ctx)).await
                {
                    for (ip, node) in found.iter() {
                        let id = node.key()?.id().clone();
                        overlay.add_public_peer(ip, node, &public_short)?;
                        if &id == target && !public_peer_found {
                            public_peer_found = true;
                            events.emit(
                                "public_overlay_peer_found",
                                fields!("target" => hex_id(target), "address" => ip.to_string()),
                            );
                        }
                    }
                }
            }
            let now = Instant::now();
            let due: Vec<usize> = probes
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    now >= p.next_at
                        && !(p.needs_control && !control_answered)
                        && !(p.expect == "answer" && p.answers >= 3)
                })
                .map(|(i, _)| i)
                .collect();
            let results = futures::future::join_all(due.iter().map(|&i| {
                let overlay = overlay.clone();
                let overlay_id = probes[i].overlay.clone();
                async move {
                    let query = TaggedTlObject {
                        object: Ping.into_tl_object(),
                        #[cfg(feature = "telemetry")]
                        tag: 0,
                    };
                    tokio::time::timeout(
                        PROBE_TIMEOUT,
                        overlay.query_via_quic(target, &query, &overlay_id, Some(3000)),
                    )
                    .await
                }
            }))
            .await;
            for (&i, result) in due.iter().zip(results) {
                let probe = &mut probes[i];
                probe.attempts = probe.attempts.saturating_add(1);
                probe.next_at = Instant::now() + Duration::from_secs(2);
                let (outcome, detail) = match result {
                    Ok(Ok(Some(answer))) => match answer.downcast::<Pong>() {
                        Ok(_) => {
                            probe.answers = probe.answers.saturating_add(1);
                            if probe.name == "public_ping" {
                                control_answered = true;
                            }
                            ("answer", String::new())
                        }
                        Err(other) => ("bad_answer", format!("{other:?}")),
                    },
                    Ok(Ok(None)) => ("timeout", String::new()),
                    Ok(Err(e)) => ("error", e.to_string()),
                    Err(_) => ("timeout", "no answer within the probe timeout".to_string()),
                };
                events.emit(
                    "probe",
                    fields!(
                        "probe" => probe.name,
                        "expect" => probe.expect,
                        "outcome" => outcome,
                        "attempt" => probe.attempts,
                        "detail" => detail,
                    ),
                );
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let address_found = address_found.load(Ordering::Acquire);
    let rldp_next = rldp_completed.load(Ordering::Acquire);
    let summary: serde_json::Map<String, serde_json::Value> = probes
        .iter()
        .map(|p| {
            (p.name.to_string(), serde_json::json!({"attempts": p.attempts, "answers": p.answers}))
        })
        .collect();
    events.emit(
        "finished",
        fields!(
            "address_found" => address_found,
            "public_peer_found" => public_peer_found,
            "rldp_completed" => rldp_next,
            "probes" => serde_json::Value::Object(summary),
        ),
    );
    tokio::time::timeout(STOP_TIMEOUT, async {
        quic.shutdown_and_wait().await?;
        adnl.stop_checked().await
    })
    .await
    .map_err(|_| error!("the network did not stop in time"))?
}

struct OverlayNodeInfoV1(rtos_api::ton::overlay::node::Node);

fn signed_v1(overlay: &OverlayNode, id: &Arc<OverlayShortId>) -> Result<OverlayNodeInfoV1> {
    match overlay.get_signed_node(id, false)? {
        adnl::OverlayNodeInfo::V1(node) => Ok(OverlayNodeInfoV1(node)),
        adnl::OverlayNodeInfo::V2(_) => fail!("unexpected V2 overlay node"),
    }
}

struct RldpCase {
    index: usize,
    size: u64,
    limit: u64,
    delay: u32,
    timeout_ms: u64,
    v1: bool,
}

async fn rldp_query(
    events: &Events,
    rldp: &Arc<RldpNode>,
    member: &Arc<dyn KeyOption>,
    target: &Arc<KeyId>,
    case: RldpCase,
) {
    let mut query = RLDP_PREFIX.to_vec();
    query.extend_from_slice(&case.size.to_le_bytes());
    query.extend_from_slice(&case.delay.to_le_bytes());
    let peers = AdnlPeers::with_keys(member.id().clone(), target.clone());
    let started = Instant::now();
    let data = TaggedByteSlice {
        object: &query,
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    // RLDP2 fixes its own ten-second query deadline; the outer bound only
    // guards the harness.
    let result = tokio::time::timeout(
        Duration::from_millis(case.timeout_ms.saturating_add(5_000)),
        rldp.query(&data, Some(case.limit), &peers, !case.v1, None),
    )
    .await;
    let (outcome, bytes, detail) = match result {
        Ok(Ok((Some(answer), _))) => {
            let intact = usize::try_from(case.size).is_ok_and(|n| answer == rldp_payload(n));
            (if intact { "answer" } else { "corrupt" }, answer.len() as i64, String::new())
        }
        Ok(Ok((None, _))) => ("timeout", -1, "no answer".to_string()),
        Ok(Err(e)) => ("error", -1, e.to_string()),
        Err(_) => ("timeout", -1, "query did not complete".to_string()),
    };
    events.emit(
        "rldp_query",
        fields!(
            "case" => case.index,
            "size" => case.size,
            "limit" => case.limit,
            "delay_ms" => case.delay,
            "timeout_ms" => case.timeout_ms,
            "outcome" => outcome,
            "bytes" => bytes,
            "elapsed_ms" => started.elapsed().as_millis() as u64,
            "detail" => detail,
            "version" => if case.v1 { 1 } else { 2 },
        ),
    );
}

/// Warnings and errors of the network stack go to stderr, so the refusal side
/// of each probe is visible in the process log.
struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("[{}][{}] {}", record.level(), record.target(), record.args());
        }
    }
    fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn main() {
    let opts = match parse_args() {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("bad options: {e}");
            std::process::exit(2);
        }
    };
    if opts.print_node.is_empty() && log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("cannot start runtime: {e}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(async move {
        if !opts.print_node.is_empty() {
            print_node(&opts).await
        } else {
            if opts.db.is_empty() || opts.events.is_empty() {
                fail!("--db and --events are required")
            }
            run(opts).await
        }
    });
    // No task may run any more when the exit handlers free what it uses.
    runtime.shutdown_timeout(STOP_TIMEOUT);
    if let Err(e) = result {
        eprintln!("net peer failed: {e}");
        std::process::exit(1);
    }
    std::process::exit(0);
}
