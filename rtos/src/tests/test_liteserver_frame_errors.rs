// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Lite-server query frames answered as the pinned native engine answers
//! them. `data/liteserver-frame-errors.tsv` holds the native answers, written
//! by `ci/conformance/liteserver_frame_reference.py`; every frame goes through
//! the lite-server port's subscriber exactly as the ADNL server hands it over.
use super::*;
use rtos_api::{ton::lite_server::Error as LiteServerError, WireProfile};

const FIXTURE: &str = include_str!("data/liteserver-frame-errors.tsv");
const LITE_SERVER_ERROR: u32 = 0xbba9_e148;
const LITE_SERVER_QUERY: u32 = 0x798c_06df;

#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    /// The native query actor accepted the function.
    Query,
    /// The native answer: liteServer.error code and message.
    Error(i32, String),
}

struct Row {
    name: String,
    frame: Vec<u8>,
    wait: Option<(u32, i32)>,
    outcome: Outcome,
}

fn tl_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = if data.len() < 254 {
        vec![data.len() as u8]
    } else {
        let mut head = vec![254];
        head.extend_from_slice(&(data.len() as u32).to_le_bytes()[..3]);
        head
    };
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn envelope(function: &[u8]) -> Vec<u8> {
    let mut frame = LITE_SERVER_QUERY.to_le_bytes().to_vec();
    frame.extend(tl_bytes(function));
    frame
}

/// The function bytes of a well-formed envelope with a short string.
fn function_of(frame: &[u8]) -> Vec<u8> {
    let len = frame[4] as usize;
    assert!(len < 254);
    frame[5..5 + len].to_vec()
}

/// The native answer's bytes: the error encoded as the reference encodes it.
fn native_error(code: i32, message: &str) -> Vec<u8> {
    let mut out = LITE_SERVER_ERROR.to_le_bytes().to_vec();
    out.extend_from_slice(&code.to_le_bytes());
    out.extend(tl_bytes(message.as_bytes()));
    out
}

fn rows() -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for line in FIXTURE.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let frame = if let Some(cut) = fields[1].strip_prefix("cut:") {
            let (whole, length) = cut.rsplit_once(':').unwrap();
            let length: usize = length.parse().unwrap();
            let whole = rows.iter().find(|row| row.name == whole).unwrap();
            envelope(&function_of(&whole.frame)[..length])
        } else {
            hex::decode(fields[1]).unwrap()
        };
        let wait = (fields[2] != "-").then(|| {
            let (seqno, timeout) = fields[2].split_once(',').unwrap();
            (seqno.parse().unwrap(), timeout.parse().unwrap())
        });
        let outcome = match fields[3] {
            "query" => Outcome::Query,
            code => Outcome::Error(code.parse().unwrap(), fields[4].to_string()),
        };
        rows.push(Row { name: fields[0].to_string(), frame, wait, outcome });
    }
    rows
}

/// What the port answers to the frame: the decoded error and its bytes, or
/// `None` for any other answer.
async fn answer(
    subscriber: &LiteServerQuerySubscriber,
    frame: &[u8],
) -> Option<(i32, String, Vec<u8>)> {
    let peers = AdnlPeers::with_keys(KeyId::from_data([0; 32]), KeyId::from_data([1; 32]));
    let answer = match subscriber.try_consume_raw_query(frame, &peers).await {
        Ok(Some(answer)) => answer,
        Ok(None) => panic!("the lite-server port did not take a liteServer.query frame"),
        Err(error) => panic!("the lite-server port refused a frame without answer: {error}"),
    };
    let raw = match answer {
        QueryAnswer::Ready(Some(Answer::Raw(raw))) => raw.object,
        QueryAnswer::Ready(_) => return None,
        QueryAnswer::Pending(handle) => {
            match tokio::time::timeout(Duration::from_secs(10), handle).await {
                Ok(Ok(Ok(timed))) => match timed.answer {
                    Some(Answer::Raw(raw)) => raw.object,
                    _ => return None,
                },
                _ => return None,
            }
        }
    };
    let object = WireProfile::T0.deserialize(&raw).ok()?;
    let error = object.downcast::<LiteServerError>().ok()?.only();
    Some((error.code, error.message.to_string(), raw))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn liteserver_port_answers_native_frame_error_vectors() -> Result<()> {
    let engine = Arc::new(LiteServerTestEngine::new().await);
    let subscriber = LiteServerQuerySubscriber::new_with_profile(
        WireProfile::T0,
        tokio::runtime::Handle::current(),
        engine.clone(),
        16,
        16,
        1,
    )?;
    let last = get_last_liteserver_state_block(&(engine.clone() as Arc<dyn EngineOperations>))
        .await?
        .seq_no;
    let rows = rows();
    assert!(rows.len() > 1500, "the fixture lost its vectors");
    let (mut errors, mut queries, mut admitted, mut not_allowed) = (0, 0, 0, 0);
    for row in &rows {
        // Wait admission precedes the function in the native manager: a
        // reached seqno runs the function, a past timeout and a seqno beyond
        // the admission window are answered before the function is read.
        let expected = match row.wait {
            Some((seqno, timeout)) if seqno > last => {
                admitted += 1;
                if timeout <= 0 {
                    Outcome::Error(652, "timeout".to_string())
                } else {
                    assert!(seqno > last + 100, "{}: the fixture has no pending wait", row.name);
                    Outcome::Error(651, "too big masterchain block seqno".to_string())
                }
            }
            // The native engine runs non-final queries only when its operator
            // enables them (`nonfinal_ls_queries_enabled_`, off by default) and
            // otherwise answers "query is not allowed"; this engine serves none.
            _ if row.outcome == Outcome::Query && row.name.starts_with("nonfinal.") => {
                not_allowed += 1;
                Outcome::Error(0, "query is not allowed".to_string())
            }
            _ => row.outcome.clone(),
        };
        // The wait prefix the native manager read is the one the port reads.
        if let Ok(data) = crate::network::lite_frame::read_envelope(&row.frame) {
            assert_eq!(crate::network::lite_frame::split_wait(data).0, row.wait, "{}", row.name);
        }
        match expected {
            Outcome::Error(code, message) => {
                errors += 1;
                let Some((got_code, got_message, raw)) = answer(&subscriber, &row.frame).await
                else {
                    panic!("{}: expected {code} {message:?}, got no error", row.name);
                };
                assert_eq!(
                    (got_code, got_message.as_str()),
                    (code, message.as_str()),
                    "{}",
                    row.name
                );
                assert_eq!(raw, native_error(code, &message), "{}: answer bytes", row.name);
            }
            Outcome::Query => {
                // The port reads the function the native actor accepts into the
                // query its handlers run; running every one of them needs a
                // full engine and is not what these vectors check.
                queries += 1;
                let data = crate::network::lite_frame::read_envelope(&row.frame).unwrap();
                let (_, function) = crate::network::lite_frame::split_wait(data);
                if let Err(refusal) = subscriber.read_function(function) {
                    panic!(
                        "{}: a function the native actor accepts was refused: {refusal:?}",
                        row.name
                    );
                }
            }
        }
    }
    // Accepted functions this engine can serve run through the whole port.
    for name in ["getTime/whole", "getVersion/whole", "wait/get-time"] {
        let row = rows.iter().find(|row| row.name == name).unwrap();
        assert_eq!(row.outcome, Outcome::Query);
        assert!(answer(&subscriber, &row.frame).await.is_none(), "{name} was refused");
    }
    println!(
        "frame vectors: {errors} refusals ({not_allowed} non-final), {queries} accepted, \
         {admitted} wait admissions"
    );
    assert!(errors > 1000 && queries > 50 && admitted > 0 && not_allowed > 0);
    Ok(())
}

#[test]
fn liteserver_frame_reader_tracks_the_network_schema() {
    // The reference table and the network wire profile name the same query
    // functions, and the envelope objects keep the reference constructors.
    use rtos_api::{
        ton::rpc::lite_server::{Query, QueryPrefix, WaitMasterchainSeqno},
        Constructor,
    };
    assert_eq!(Query::constructor_const(), LITE_SERVER_QUERY);
    assert_eq!(QueryPrefix::constructor_const(), 0x72d3_e686);
    assert_eq!(WaitMasterchainSeqno::constructor_const(), 0xbaea_b892);
    let served: Vec<TLObject> = vec![
        GetTime.into_tl_object(),
        GetVersion.into_tl_object(),
        GetMasterchainInfo.into_tl_object(),
        GetNodeBuildRecords.into_tl_object(),
    ];
    for object in served {
        let bytes = WireProfile::T0.serialize(&object).unwrap();
        let constructor = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        assert!(
            crate::network::lite_frame::query_constructors().any(|id| id == constructor),
            "{constructor:08x}"
        );
        assert_eq!(
            crate::network::lite_frame::read_function(&bytes),
            Ok(crate::network::lite_frame::Function::Query)
        );
    }
}

/// A wait-prefixed function in the T0 domain.
fn waited(seqno: u32, timeout_ms: i32, function: &[u8]) -> Vec<u8> {
    let mut data = 0xbaea_b892u32.to_le_bytes().to_vec();
    data.extend_from_slice(&seqno.to_le_bytes());
    data.extend_from_slice(&timeout_ms.to_le_bytes());
    data.extend_from_slice(function);
    envelope(&data)
}

async fn pending(
    subscriber: &LiteServerQuerySubscriber,
    frame: &[u8],
) -> tokio::task::JoinHandle<Result<TimedAnswer<Answer>>> {
    let peers = AdnlPeers::with_keys(KeyId::from_data([0; 32]), KeyId::from_data([1; 32]));
    match subscriber.try_consume_raw_query(frame, &peers).await.unwrap() {
        Some(QueryAnswer::Pending(handle)) => handle,
        _ => panic!("a wait for an unreached seqno must park"),
    }
}

fn decoded_error(answer: TimedAnswer<Answer>) -> (i32, String) {
    let Some(Answer::Raw(raw)) = answer.answer else { panic!("not an encoded answer") };
    let error = WireProfile::T0
        .deserialize(&raw.object)
        .unwrap()
        .downcast::<LiteServerError>()
        .unwrap()
        .only();
    (error.code, error.message.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn liteserver_wait_admission_precedes_the_function_read() -> Result<()> {
    let (mut engine, block_tx) = WaitRegistryTestEngine::new("frame_admission").await;
    let (handle, data, id) = engine.prepare_block(11);
    let engine = Arc::new(engine);
    let subscriber = LiteServerQuerySubscriber::new_with_profile(
        WireProfile::T0,
        tokio::runtime::Handle::current(),
        engine.clone(),
        16,
        16,
        1,
    )?;
    let get_time = WireProfile::T0.serialize(&GetTime.into_tl_object())?;
    let malformed = [get_time.clone(), vec![0]].concat();
    let peers = AdnlPeers::with_keys(KeyId::from_data([0; 32]), KeyId::from_data([1; 32]));
    let at_once = |frame: Vec<u8>| {
        let subscriber = &subscriber;
        let peers = &peers;
        async move {
            match subscriber.try_consume_raw_query(&frame, peers).await.unwrap() {
                Some(QueryAnswer::Ready(Some(Answer::Raw(raw)))) => {
                    let error = WireProfile::T0
                        .deserialize(&raw.object)
                        .unwrap()
                        .downcast::<LiteServerError>()
                        .unwrap()
                        .only();
                    (error.code, error.message.to_string())
                }
                _ => panic!("expected an immediate refusal"),
            }
        }
    };
    let timeout = (652, "timeout".to_string());
    let too_big = (651, "too big masterchain block seqno".to_string());
    // The tip is 10. A past timeout and a seqno beyond the window are answered
    // before the function is read, even a function the parser refuses.
    assert_eq!(at_once(waited(11, 0, &get_time)).await, timeout);
    assert_eq!(at_once(waited(11, -5, &malformed)).await, timeout);
    assert_eq!(at_once(waited(111, 1000, &get_time)).await, too_big);
    assert_eq!(at_once(waited(u32::MAX, 1000, &malformed)).await, too_big);
    // A reached seqno reads the function at once.
    let trailing = (0, "Too much data to fetch at 4".to_string());
    assert_eq!(at_once(waited(10, 1000, &malformed)).await, trailing);
    // An admitted wait parks even a refused function: it times out as a
    // wait, and once the block arrives the refusal is the answer.
    let expires = pending(&subscriber, &waited(110, 200, &malformed)).await;
    assert_eq!(decoded_error(expires.await??), timeout);
    let refused = pending(&subscriber, &waited(11, 5000, &malformed)).await;
    let served = pending(&subscriber, &waited(11, 5000, &get_time)).await;
    engine.tip_seqno.store(11, Ordering::Relaxed);
    block_tx.send(Some((handle, data, id))).unwrap();
    assert_eq!(decoded_error(refused.await??), trailing);
    let Some(Answer::Raw(raw)) = served.await??.answer else { panic!("no answer") };
    assert!(WireProfile::T0
        .deserialize(&raw.object)?
        .downcast::<rtos_api::ton::lite_server::CurrentTime>()
        .is_ok());
    Ok(())
}
