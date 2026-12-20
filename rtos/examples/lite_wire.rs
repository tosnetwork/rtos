// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Raw lite-server wire client for differential comparison.
//!
//! Reads JSON lines `{"server":"ip:port","key":"<base64 ed25519 key>","query":"<hex>"}`.
//! The query is a serialized lite_api function; it is sent inside
//! liteServer.query over ADNL TCP and the answer bytes are printed unchanged
//! as `{"answer":"<hex>","ms":N}`. A transport failure prints
//! `{"transport_error":"..."}` and the next line reconnects. It never decodes
//! or judges an answer: `ci/interop/liteserver_wire_compare.py` does.
use adnl::{
    client::{AdnlClient, AdnlClientConfig},
    common::TaggedTlObject,
};
use rtos_api::{AnyBoxedSerialize, WireProfile};
use rtos_block::{error, Result};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::{BufRead, Write},
    time::{Duration, Instant},
};

const QUERY_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_LINE: usize = 4 << 20;

async fn connect(server: &str, key: &str) -> Result<AdnlClient> {
    let config = json!({
        "server_address": server,
        "server_key": {"type_id": 1209251014, "pub_key": key},
    });
    let (_, config) = AdnlClientConfig::from_json(&config.to_string())?;
    tokio::time::timeout(QUERY_TIMEOUT, AdnlClient::connect(&config))
        .await
        .map_err(|_| error!("connect to {server} timed out"))?
}

async fn run_line(clients: &mut HashMap<String, AdnlClient>, line: &str) -> Value {
    let parsed: Result<(String, String, Vec<u8>)> = (|| {
        let value: Value = serde_json::from_str(line)?;
        let field = |name: &str| {
            value[name].as_str().map(str::to_owned).ok_or_else(|| error!("{name} required"))
        };
        Ok((field("server")?, field("key")?, hex::decode(field("query")?)?))
    })();
    let (server, key, data) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => return json!({"input_error": e.to_string()}),
    };
    let client = match clients.remove(&server) {
        Some(client) => client,
        None => match connect(&server, &key).await {
            Ok(client) => client,
            Err(e) => return json!({"transport_error": e.to_string()}),
        },
    };
    let mut client = client;
    let query: TaggedTlObject =
        rtos_api::ton::rpc::lite_server::Query { data: data.into() }.into_tl_object().into();
    let started = Instant::now();
    match tokio::time::timeout(QUERY_TIMEOUT, client.query_raw(&query, WireProfile::T0)).await {
        Ok(Ok(answer)) => {
            clients.insert(server, client);
            json!({"answer": hex::encode(answer), "ms": started.elapsed().as_millis() as u64})
        }
        Ok(Err(e)) => json!({"transport_error": e.to_string()}),
        Err(_) => json!({"transport_error": "timeout"}),
    }
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let mut clients = HashMap::new();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let result = if line.len() > MAX_LINE {
            json!({"input_error": "line too long"})
        } else {
            runtime.block_on(run_line(&mut clients, &line))
        };
        writeln!(stdout, "{result}")?;
        stdout.flush()?;
    }
    Ok(())
}
