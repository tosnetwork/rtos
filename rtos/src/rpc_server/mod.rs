/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    config::JsonRpcServerConfig,
    confirmed_blocks::ConfirmedBlockEvent,
    engine_traits::{EngineOperations, Stoppable},
};
use rtos_block::{base64_encode, error, Result};
use std::{
    collections::HashMap,
    convert::Infallible,
    error::Error,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use warp::{Filter, Reply};

mod envelope;
mod handlers;
mod node_infos;
mod production;
mod serializers;
mod token;
mod version;
mod wallets;

/// Maximum size of an incoming JSON-RPC / REST request body, in bytes.
/// This bounds the size of any BOC accepted via the public API.
const MAX_BODY_SIZE: u64 = 16 << 20;
const SSE_PENDING_EVENT_CAPACITY: usize = 16;
pub(crate) const UPSTREAM_TESTNET_GLOBAL_ID: i32 = -3;

pub struct RpcServer {
    shutdown: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}

impl RpcServer {
    pub async fn start(
        conf: JsonRpcServerConfig,
        engine: Arc<dyn EngineOperations>,
    ) -> Result<Self> {
        log::info!("start rpc server!");
        let listener = tokio::net::TcpListener::bind(conf.address).await?;
        Self::start_with_listener(listener, engine).await
    }

    async fn start_with_listener(
        listener: tokio::net::TcpListener,
        engine: Arc<dyn EngineOperations>,
    ) -> Result<Self> {
        Self::start_with_budget(listener, engine, Self::connection_budget()).await
    }

    /// Connections the server holds at once, and the part of them one source
    /// (an IPv4 address or an IPv6 /64) may hold: an eighth, as the reference
    /// JSON-RPC listener divides its connection limit. A connection serves
    /// one request at a time, so a source's share also bounds its requests.
    pub const MAX_CONNECTIONS: usize = 1024;
    pub const MAX_CONNECTIONS_PER_SOURCE: usize = Self::MAX_CONNECTIONS / 8;

    fn connection_budget() -> Arc<adnl::budget::SourceBudget> {
        adnl::budget::SourceBudget::with_share(
            Self::MAX_CONNECTIONS,
            Self::MAX_CONNECTIONS_PER_SOURCE,
        )
    }

    async fn start_with_budget(
        listener: tokio::net::TcpListener,
        engine: Arc<dyn EngineOperations>,
        connections: Arc<adnl::budget::SourceBudget>,
    ) -> Result<Self> {
        let wallet_library = Arc::new(wallets::WalletLibrary::new()?);
        let ctx = Ctx::new(engine, wallet_library);
        let routes = build_routes(ctx);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let join = tokio::spawn(serve_bounded(listener, routes, connections, async move {
            rx.await.ok();
        }));
        Ok(Self { shutdown: tx, join })
    }
}

/// Serve HTTP/1 connections until `shutdown`, then finish the open ones. A
/// connection is accepted only with a slot of `connections` for its source;
/// otherwise it is closed at once, before any request is read.
async fn serve_bounded(
    listener: tokio::net::TcpListener,
    routes: RestFilter,
    connections: Arc<adnl::budget::SourceBudget>,
    shutdown: impl Future<Output = ()>,
) {
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (stream, address) = tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    log::debug!("rpc server accept error: {error}");
                    // Out of descriptors: give open connections time to close.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Some(slot) = connections.try_reserve(address, 1) else {
            log::debug!("rpc server refuses {address}: connection limit");
            drop(stream);
            continue;
        };
        let service = hyper_util::service::TowerToHyperService::new(warp::service(routes.clone()));
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let _slot = slot;
            let builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            let connection = builder
                .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), service);
            if let Err(error) = watcher.watch(connection).await {
                log::debug!("rpc server connection error: {error:?}");
            }
        });
    }
    drop(listener);
    graceful.shutdown().await;
}

#[async_trait::async_trait]
impl Stoppable for RpcServer {
    fn name(&self) -> &'static str {
        "rpcserver"
    }
    async fn shutdown(self: Box<Self>) {
        self.shutdown.send(()).ok();
        self.join.await.ok();
    }
}

#[derive(Clone)]
struct Ctx {
    engine: Arc<dyn EngineOperations>,
    wallet_library: Arc<wallets::WalletLibrary>,
    /// The served masterchain seqno getConsensusBlock last reported and the
    /// wall-clock second at which this server first saw it.
    consensus_clock: Arc<std::sync::Mutex<ConsensusClock>>,
    block_production_served: bool,
    node_infos_served: bool,
    readiness: Arc<tokio::sync::Mutex<Option<(tokio::time::Instant, HttpAnswer)>>>,
}

#[derive(Default)]
struct ConsensusClock {
    seqno: u32,
    timestamp: u64,
}

impl ConsensusClock {
    /// The timestamp of `seqno`: the current second when the served seqno
    /// changes (or was never stamped), otherwise the one stamped before, as
    /// the reference server keeps it.
    fn stamp(&mut self, seqno: u32, now: u64) -> u64 {
        if self.seqno != seqno || self.timestamp == 0 {
            self.seqno = seqno;
            self.timestamp = now;
        }
        self.timestamp
    }
}

impl Ctx {
    fn new(engine: Arc<dyn EngineOperations>, wallet_library: Arc<wallets::WalletLibrary>) -> Self {
        Self {
            engine,
            wallet_library,
            consensus_clock: Default::default(),
            block_production_served: false,
            node_infos_served: false,
            readiness: Default::default(),
        }
    }

    async fn is_testnet(&self) -> bool {
        if let Ok(state) = self.engine.load_last_applied_mc_state().await {
            if let Ok(st) = state.state() {
                return st.global_id() == UPSTREAM_TESTNET_GLOBAL_ID;
            }
        }
        true
    }
}

type JsonResult = Result<serde_json::Value>;
type RestFilter = warp::filters::BoxedFilter<(warp::reply::Response,)>;

#[async_trait::async_trait]
trait JsonRpcHandler: Send + Sync {
    async fn handle(&self, params: serde_json::Value, ctx: Ctx) -> Result<RpcResult>;
}

#[async_trait::async_trait]
impl<P> JsonRpcHandler for Arc<dyn RpcHandler<P>>
where
    P: serde::de::DeserializeOwned + Send + Sync,
{
    async fn handle(&self, params: serde_json::Value, ctx: Ctx) -> Result<RpcResult> {
        let params: P = serde_json::from_value(params).map_err(params_error)?;
        self.invoke(params, ctx).await.map(RpcResult::Value)
    }
}

enum RpcResult {
    Value(serde_json::Value),
    Ordered(String),
}

struct OrderedHandler<F>(F);

#[async_trait::async_trait]
impl<F, Fut> JsonRpcHandler for OrderedHandler<F>
where
    F: Fn(serde_json::Value, Ctx) -> Fut + Send + Sync,
    Fut: Future<Output = Result<String>> + Send,
{
    async fn handle(&self, params: serde_json::Value, ctx: Ctx) -> Result<RpcResult> {
        (self.0)(params, ctx).await.map(RpcResult::Ordered)
    }
}

/// A params object the handler's parameters cannot be read from, worded as
/// the reference words a missing parameter (`Missing 'address'`).
fn params_error(error: serde_json::Error) -> ApiError {
    let text = error.to_string();
    let missing = text
        .strip_prefix("missing field `")
        .and_then(|rest| rest.split_once('`'))
        .map(|(name, _)| name.to_string());
    match missing {
        Some(name) => ApiError::MissingParam(name),
        None => ApiError::bad_request(format!("Invalid params: {text}")),
    }
}

#[async_trait::async_trait]
trait RpcHandler<P>: Send + Sync {
    async fn invoke(&self, params: P, ctx: Ctx) -> JsonResult;
}

#[async_trait::async_trait]
impl<F, P, X> RpcHandler<P> for F
where
    F: Fn(P, Ctx) -> X + Send + Sync,
    P: Send + 'static,
    X: Future<Output = JsonResult> + Send,
{
    async fn invoke(&self, params: P, ctx: Ctx) -> JsonResult {
        (self)(params, ctx).await
    }
}

/// One served method: its handler and whether `GET /<name>` also serves it.
struct MethodEntry {
    handler: Box<dyn JsonRpcHandler>,
    rest_get: bool,
}

struct RpcRegistryBuilder {
    json: HashMap<String, MethodEntry>,
    order: Vec<&'static str>,
}

impl RpcRegistryBuilder {
    fn add_ordered<F, Fut>(&mut self, name: &'static str, handler: F)
    where
        F: Fn(serde_json::Value, Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String>> + Send,
    {
        self.insert(
            name,
            MethodEntry { handler: Box::new(OrderedHandler(handler)), rest_get: true },
        );
    }

    fn insert(&mut self, name: &'static str, entry: MethodEntry) {
        if self.json.insert(name.to_owned(), entry).is_none() {
            self.order.push(name);
        }
    }

    /// Serves `name` on the JSON-RPC envelope route and on `POST /<name>`,
    /// and on `GET /<name>` too when `rest_get` is set.
    pub(crate) fn add_jsonrpc<T>(
        &mut self,
        name: &'static str,
        handler: impl RpcHandler<T> + 'static,
        rest_get: bool,
    ) where
        T: serde::de::DeserializeOwned + Send + Sync + 'static,
    {
        let handler: Arc<dyn RpcHandler<T>> = Arc::new(handler);
        self.insert(name, MethodEntry { handler: Box::new(handler), rest_get });
    }
}

#[derive(Clone)]
struct RpcRegistry {
    json: Arc<HashMap<String, MethodEntry>>,
    order: Arc<Vec<&'static str>>,
    ctx: Ctx,
}

impl RpcRegistry {
    fn with_context(mut ctx: Ctx) -> Self {
        let mut builder = RpcRegistryBuilder { json: HashMap::new(), order: Vec::new() };
        handlers::register(&mut builder);
        builder.add_ordered("getVersion", version::get);
        builder.add_ordered("getBlockProduction", production::get);
        builder.add_ordered("getValidatorNodeInfos", node_infos::get);
        ctx.block_production_served = builder.json.contains_key("getBlockProduction");
        ctx.node_infos_served = builder.json.contains_key("getValidatorNodeInfos");
        Self { json: Arc::new(builder.json), order: Arc::new(builder.order), ctx }
    }

    /// The machine-readable API description served at `/api-info`, derived
    /// from the method table so it cannot drift from what is served.
    fn api_info(&self) -> serde_json::Value {
        let get_routes: Vec<String> = self
            .order
            .iter()
            .filter(|name| self.json.get(**name).is_some_and(|entry| entry.rest_get))
            .map(|name| format!("/{name}"))
            .collect();
        serde_json::json!({
            "name": "TOS JSON-RPC API",
            "version": "2.0.0",
            "methods_count": self.order.len(),
            "methods": self.order.as_slice(),
            "readonly": false,
            "endpoints": {
                "jsonrpc": "/jsonRPC",
                "rest_post": "/<method>",
                "rest_get": get_routes,
                "health": "/healthcheck",
                "readyz": "/readyz",
                "api_info": "/api-info",
            },
            "openapi_spec": "doc/openapi.yaml",
            "explorer_schema": "doc/explorer-pq-rpc-v1.schema.json",
        })
    }

    /// Runs `method` with `params` and answers under `id`, as one JSON-RPC
    /// object. An unknown method is refused as the reference refuses it.
    async fn dispatch(
        &self,
        method: &str,
        params: serde_json::Value,
        id: &serde_json::Value,
    ) -> String {
        let Some(entry) = self.json.get(method) else {
            return envelope::error_body(
                id,
                &envelope::METHOD_NOT_FOUND,
                &format!("Method not found: {method}"),
            );
        };
        match entry.handler.handle(params, self.ctx.clone()).await {
            Ok(RpcResult::Value(result)) => envelope::result_body(id, &result),
            Ok(RpcResult::Ordered(result)) => envelope::ordered_result_body(id, &result),
            Err(error) => {
                let (kind, message) = error_kind(error);
                envelope::error_body(id, &kind, &message)
            }
        }
    }

    /// One request object of the envelope route, or `None` for a
    /// notification, which runs but is not answered.
    async fn answer_request(&self, request: &serde_json::Value) -> Option<String> {
        let checked = envelope::check_request(request);
        if let Some(message) = &checked.invalid {
            return Some(envelope::error_body(&checked.id, &envelope::INVALID_REQUEST, message));
        }
        let answer = match &checked.envelope {
            Err((kind, message)) => envelope::error_body(&checked.id, kind, message),
            Ok(parsed) => {
                self.dispatch(&parsed.method, envelope::params_of(request), &checked.id).await
            }
        };
        if checked.notification() {
            None
        } else {
            Some(answer)
        }
    }
}

/// The JSON-RPC error a handler failure is answered with.
fn error_kind(error: rtos_block::Error) -> (envelope::ErrorKind, String) {
    match error.downcast::<ApiError>() {
        Ok(api) => (api.kind(), api.to_string()),
        Err(other) => (envelope::INTERNAL_ERROR, other.to_string()),
    }
}

/// One HTTP answer: status, content type and body. A 204 has no body.
#[derive(Clone)]
struct HttpAnswer {
    status: warp::http::StatusCode,
    content_type: &'static str,
    body: String,
}

impl HttpAnswer {
    fn json(body: String) -> Self {
        Self { status: warp::http::StatusCode::OK, content_type: "application/json", body }
    }

    fn status_json(status: warp::http::StatusCode, body: String) -> Self {
        Self { status, content_type: "application/json", body }
    }

    fn no_content() -> Self {
        Self { status: warp::http::StatusCode::NO_CONTENT, content_type: "", body: String::new() }
    }

    fn into_response(self) -> warp::reply::Response {
        let mut response = warp::reply::Response::new(self.body.into());
        *response.status_mut() = self.status;
        if !self.content_type.is_empty() {
            response.headers_mut().insert(
                warp::http::header::CONTENT_TYPE,
                warp::http::HeaderValue::from_static(self.content_type),
            );
        }
        response
    }
}

/// The CORS preflight answer: 204 naming the methods and headers served.
fn preflight_response() -> warp::reply::Response {
    let mut response = HttpAnswer::no_content().into_response();
    let headers = response.headers_mut();
    for (name, value) in [
        ("access-control-allow-methods", "POST, GET, OPTIONS"),
        ("access-control-allow-headers", "Content-Type, X-API-Key"),
        ("access-control-max-age", "86400"),
    ] {
        headers.insert(name, warp::http::HeaderValue::from_static(value));
    }
    response
}

/// An HTTP-level refusal: the uniform error object with id null.
fn http_error(
    status: warp::http::StatusCode,
    kind: &envelope::ErrorKind,
    message: &str,
) -> HttpAnswer {
    HttpAnswer::status_json(status, envelope::error_body(&serde_json::Value::Null, kind, message))
}

/// The body of a request, or `None` when it exceeds `limit` bytes or cannot
/// be read.
async fn read_body<S, B>(body: S, limit: u64) -> Option<Vec<u8>>
where
    S: futures::Stream<Item = std::result::Result<B, warp::Error>> + Send,
    B: warp::Buf,
{
    use futures::StreamExt;
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut collected = Vec::new();
    let mut body = std::pin::pin!(body);
    while let Some(chunk) = body.next().await {
        let mut chunk = chunk.ok()?;
        while chunk.has_remaining() {
            let piece = chunk.chunk();
            if collected.len().checked_add(piece.len())? > limit {
                return None;
            }
            collected.extend_from_slice(piece);
            let advance = piece.len();
            chunk.advance(advance);
        }
    }
    Some(collected)
}

/// How long one readiness probe may lag the last masterchain block before
/// the node reports itself not ready, in seconds (the reference default).
const READYZ_THRESHOLD_SECS: u32 = 60;

/// `GET /readyz`: ready while the last applied masterchain block is less
/// than [`READYZ_THRESHOLD_SECS`] old; 503 otherwise or when it is unknown.
async fn readyz(ctx: &Ctx) -> HttpAnswer {
    let mut cache = ctx.readiness.lock().await;
    if let Some((expires, answer)) = &*cache {
        if tokio::time::Instant::now() < *expires {
            return answer.clone();
        }
    }
    let answer = read_readiness(ctx).await;
    *cache =
        Some((tokio::time::Instant::now() + std::time::Duration::from_secs(1), answer.clone()));
    answer
}

async fn read_readiness(ctx: &Ctx) -> HttpAnswer {
    let not_ready = |error: String| {
        HttpAnswer::status_json(
            warp::http::StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "ready": false, "error": error }).to_string(),
        )
    };
    let served = match crate::block::get_last_liteserver_state(&ctx.engine).await {
        Ok(served) => served,
        Err(error) => return not_ready(error.to_string()),
    };
    let last_utime = match served.state().state() {
        Ok(state) => state.gen_time(),
        Err(error) => return not_ready(error.to_string()),
    };
    let now = rtos_block::UnixTime::now();
    let sync_lag = now.saturating_sub(u64::from(last_utime));
    let ready = sync_lag < u64::from(READYZ_THRESHOLD_SECS);
    let body = serde_json::json!({
        "ready": ready,
        "sync_lag_seconds": sync_lag,
        "last_block_utime": last_utime,
        "node_time": now,
        "last_block": serializers::serialize_block_id(served.state().block_id()),
    });
    let status = if ready {
        warp::http::StatusCode::OK
    } else {
        warp::http::StatusCode::SERVICE_UNAVAILABLE
    };
    HttpAnswer::status_json(status, body.to_string())
}

/// Answers one HTTP request on every route but the confirmed-block stream,
/// in the order the reference listener routes it.
async fn route_request<S, B>(
    method: warp::http::Method,
    path: String,
    query: String,
    content_type: Option<String>,
    body: S,
    registry: RpcRegistry,
) -> warp::reply::Response
where
    S: futures::Stream<Item = std::result::Result<B, warp::Error>> + Send,
    B: warp::Buf,
{
    if method == warp::http::Method::OPTIONS {
        return preflight_response();
    }
    route_answer(method, path, query, content_type, body, registry).await.into_response()
}

async fn route_answer<S, B>(
    method: warp::http::Method,
    path: String,
    query: String,
    content_type: Option<String>,
    body: S,
    registry: RpcRegistry,
) -> HttpAnswer
where
    S: futures::Stream<Item = std::result::Result<B, warp::Error>> + Send,
    B: warp::Buf,
{
    use warp::http::{Method, StatusCode};
    let exact = |name: &str| query.is_empty() && (path == name || path == format!("{name}/"));
    if method == Method::GET {
        if exact("/healthcheck") || exact("/livez") {
            return HttpAnswer {
                status: StatusCode::OK,
                content_type: "text/plain",
                body: "OK".into(),
            };
        }
        if exact("/api-info") {
            return HttpAnswer::json(registry.api_info().to_string());
        }
        if exact("/readyz") {
            return readyz(&registry.ctx).await;
        }
        let mut name = path.as_str();
        if name.len() > 1 {
            name = name.strip_suffix('/').unwrap_or(name);
        }
        let entry = name.strip_prefix('/').and_then(|method| {
            registry.json.get(method).filter(|entry| entry.rest_get).map(|_| method)
        });
        if let Some(method) = entry {
            let params = envelope::query_to_params(&query);
            return HttpAnswer::json(
                registry.dispatch(method, params, &serde_json::Value::Null).await,
            );
        }
        return http_error(
            StatusCode::NOT_FOUND,
            &envelope::METHOD_NOT_FOUND,
            &format!("Unknown endpoint: GET {name}"),
        );
    }
    if method != Method::POST {
        return http_error(
            StatusCode::METHOD_NOT_ALLOWED,
            &envelope::INVALID_REQUEST,
            "Only POST, GET, and OPTIONS are supported",
        );
    }
    if !envelope::is_json_content_type(content_type.as_deref()) {
        return http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &envelope::INVALID_REQUEST,
            "write requests must use Content-Type: application/json",
        );
    }
    let null = serde_json::Value::Null;
    let Some(body) = read_body(body, MAX_BODY_SIZE).await else {
        return HttpAnswer::json(envelope::error_body(
            &null,
            &envelope::INVALID_REQUEST,
            "Request body too large",
        ));
    };
    let rest_method = path
        .trim_end_matches('/')
        .strip_prefix('/')
        .filter(|name| registry.json.contains_key(*name));
    if let Some(method) = rest_method {
        // POST /<name>: the body is the params object, with no envelope.
        if body.is_empty() {
            let params = serde_json::Value::Object(serde_json::Map::new());
            return HttpAnswer::json(registry.dispatch(method, params, &null).await);
        }
        return HttpAnswer::json(match serde_json::from_slice::<serde_json::Value>(&body) {
            Err(_) => envelope::error_body(
                &null,
                &envelope::PARSE_ERROR,
                "Parse error: invalid JSON body",
            ),
            Ok(params @ serde_json::Value::Object(_)) => {
                registry.dispatch(method, params, &null).await
            }
            Ok(_) => envelope::error_body(
                &null,
                &envelope::INVALID_ARGUMENT,
                "Body must be a JSON object",
            ),
        });
    }
    // Every other POST path is the envelope route, as `/jsonRPC` is.
    answer_envelope_body(&registry, &body).await
}

/// The envelope route: one request object or a batch of them.
async fn answer_envelope_body(registry: &RpcRegistry, body: &[u8]) -> HttpAnswer {
    let null = serde_json::Value::Null;
    if body.is_empty() {
        return HttpAnswer::json(envelope::error_body(
            &null,
            &envelope::PARSE_ERROR,
            "Empty request body",
        ));
    }
    let request = match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(request) => request,
        Err(_) => {
            return HttpAnswer::json(envelope::error_body(
                &null,
                &envelope::PARSE_ERROR,
                "Parse error: invalid JSON",
            ))
        }
    };
    match &request {
        serde_json::Value::Array(elements) => {
            if elements.is_empty() {
                return HttpAnswer::json(envelope::error_body(
                    &null,
                    &envelope::INVALID_REQUEST,
                    "Invalid Request: empty batch",
                ));
            }
            if elements.len() > envelope::MAX_BATCH_SIZE {
                return HttpAnswer::json(envelope::error_body(
                    &null,
                    &envelope::INVALID_REQUEST,
                    &format!(
                        "Batch too large: max {} requests, got {}",
                        envelope::MAX_BATCH_SIZE,
                        elements.len()
                    ),
                ));
            }
            // Sequential, as the reference runs a batch: one element in
            // flight at a time keeps memory bounded.
            let mut answers = Vec::with_capacity(elements.len());
            for element in elements {
                if !element.is_object() {
                    answers.push(envelope::error_body(
                        &null,
                        &envelope::INVALID_REQUEST,
                        "Invalid Request: batch element is not a JSON object",
                    ));
                    continue;
                }
                if let Some(answer) = registry.answer_request(element).await {
                    answers.push(answer);
                }
            }
            if answers.is_empty() {
                return HttpAnswer::no_content();
            }
            HttpAnswer::json(format!("[{}]", answers.join(",")))
        }
        serde_json::Value::Object(_) => match registry.answer_request(&request).await {
            Some(answer) => HttpAnswer::json(answer),
            None => HttpAnswer::no_content(),
        },
        _ => HttpAnswer::json(envelope::error_body(
            &null,
            &envelope::INVALID_REQUEST,
            "Invalid Request: expected JSON object or array",
        )),
    }
}

async fn confirmed_block_events_handler(
    query: ConfirmedBlockEventsQuery,
    ctx: Ctx,
) -> std::result::Result<warp::reply::Response, warp::Rejection> {
    let Some(events) = ctx.engine.confirmed_block_events() else {
        return Ok(json_status(
            warp::http::StatusCode::SERVICE_UNAVAILABLE,
            "confirmed block stream is not available",
        ));
    };
    if query.limit == Some(0) {
        return Ok(json_status(
            warp::http::StatusCode::BAD_REQUEST,
            "limit must be greater than 0",
        ));
    }

    let rx = events.subscribe();
    let (sender, stream) = SseEventStream::new();
    tokio::spawn(forward_confirmed_block_sse_events(
        rx,
        sender,
        query.include_data.unwrap_or(true),
        query.limit,
    ));

    let reply = warp::sse::reply(warp::sse::keep_alive().stream(stream));
    let reply = warp::reply::with_header(reply, warp::http::header::CACHE_CONTROL, "no-cache");
    let reply = warp::reply::with_header(reply, "X-Accel-Buffering", "no");
    Ok(reply.into_response())
}

/// A refusal of the confirmed-block stream: the uniform error object, at the
/// HTTP status that says why.
fn json_status(
    status: warp::http::StatusCode,
    message: impl Into<String>,
) -> warp::reply::Response {
    let kind = if status == warp::http::StatusCode::BAD_REQUEST {
        envelope::INVALID_ARGUMENT
    } else {
        envelope::UPSTREAM_UNAVAILABLE
    };
    http_error(status, &kind, &message.into()).into_response()
}

#[derive(serde::Deserialize)]
struct ConfirmedBlockEventsQuery {
    include_data: Option<bool>,
    limit: Option<usize>,
}

async fn forward_confirmed_block_sse_events(
    mut rx: tokio::sync::broadcast::Receiver<ConfirmedBlockEvent>,
    sender: SseEventSender,
    include_data: bool,
    limit: Option<usize>,
) {
    let mut sent = 0usize;
    loop {
        tokio::select! {
            _ = sender.closed() => return,
            result = rx.recv() => {
                match result {
                    Ok(block_event) => {
                        if let Some(event) = confirmed_block_sse_event(block_event, include_data) {
                            if !sender.send(event) {
                                return;
                            }
                            sent += 1;
                            if limit.map_or(false, |limit| sent >= limit) {
                                return;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        log::warn!("confirmed block SSE receiver lagged by {skipped} block id(s)");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return;
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
struct SseEventSender {
    tx: tokio::sync::mpsc::Sender<warp::sse::Event>,
}

struct SseEventStream {
    rx: tokio::sync::mpsc::Receiver<warp::sse::Event>,
}

impl SseEventStream {
    fn new() -> (SseEventSender, Self) {
        let (tx, rx) = tokio::sync::mpsc::channel(SSE_PENDING_EVENT_CAPACITY);
        (SseEventSender { tx }, Self { rx })
    }
}

impl SseEventSender {
    fn send(&self, event: warp::sse::Event) -> bool {
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                log::warn!(
                    "confirmed block SSE client is too slow; closing stream with {SSE_PENDING_EVENT_CAPACITY} pending event(s)"
                );
                false
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    async fn closed(&self) {
        self.tx.closed().await;
    }
}

impl futures::Stream for SseEventStream {
    type Item = std::result::Result<warp::sse::Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx).map(|event| event.map(Ok))
    }
}

fn confirmed_block_sse_event(
    event: ConfirmedBlockEvent,
    include_data: bool,
) -> Option<warp::sse::Event> {
    let block_id = event.id;
    if block_id.shard().is_masterchain() {
        return None;
    }
    let event_id = block_id.to_string();
    let mut block = serde_json::json!({
        "@type": "liteServer.blockData",
        "id": serializers::serialize_block_id(&block_id),
    });
    if include_data {
        block["data"] = serde_json::json!(base64_encode(event.data.as_slice()));
    }
    let payload = serde_json::json!({
        "status": "confirmed",
        "block": block,
    });
    let data = serde_json::to_string(&payload)
        .unwrap_or_else(|_| r#"{"status":"confirmed","serialization_error":true}"#.to_string());
    Some(warp::sse::Event::default().event("confirmed_block").id(event_id).data(data))
}

/// A request warp could not take apart, answered as the reference answers a
/// request it cannot route: the uniform error object.
async fn handle_rejection(
    err: warp::Rejection,
) -> std::result::Result<warp::reply::Response, std::convert::Infallible> {
    use warp::http::StatusCode;
    let answer = if err.is_not_found() {
        http_error(StatusCode::NOT_FOUND, &envelope::METHOD_NOT_FOUND, "Not Found")
    } else if err.find::<warp::reject::InvalidQuery>().is_some() {
        HttpAnswer::json(envelope::error_body(
            &serde_json::Value::Null,
            &envelope::INVALID_ARGUMENT,
            "Invalid query parameters",
        ))
    } else if err.find::<warp::reject::MethodNotAllowed>().is_some() {
        http_error(
            StatusCode::METHOD_NOT_ALLOWED,
            &envelope::INVALID_REQUEST,
            "Only POST, GET, and OPTIONS are supported",
        )
    } else {
        log::info!("unhandled http error: {:?}", err);
        HttpAnswer::json(envelope::error_body(
            &serde_json::Value::Null,
            &envelope::INTERNAL_ERROR,
            "Internal error",
        ))
    };
    Ok(answer.into_response())
}

fn build_routes(ctx: Ctx) -> RestFilter {
    let registry = RpcRegistry::with_context(ctx);
    let events_ctx = registry.ctx.clone();
    // A stream of confirmed shard blocks with no reference counterpart; it
    // takes no method name, and every other path is routed as the reference
    // routes it.
    let confirmed_block_events_route = warp::path("jsonRPC".to_string())
        .and(warp::path("events".to_string()))
        .and(warp::path("confirmed-blocks".to_string()))
        .and(warp::path::end())
        .and(warp::get())
        .and(warp::query::<ConfirmedBlockEventsQuery>())
        .and(warp::any().map(move || events_ctx.clone()))
        .and_then(confirmed_block_events_handler)
        .boxed();
    let routed = warp::method()
        .and(warp::path::full())
        .and(warp::query::raw().or(warp::any().map(String::new)).unify())
        .and(warp::header::optional::<String>("content-type"))
        .and(warp::body::stream())
        .and(warp::any().map(move || registry.clone()))
        .then(
            |method: warp::http::Method,
             path: warp::path::FullPath,
             query: String,
             content_type: Option<String>,
             body,
             registry: RpcRegistry| async move {
                route_request(
                    method,
                    path.as_str().to_string(),
                    query,
                    content_type,
                    body,
                    registry,
                )
                .await
            },
        )
        .boxed();
    confirmed_block_events_route.or(routed).unify().recover(handle_rejection).unify().boxed()
}

#[derive(Default, Debug, thiserror::Error)]
pub(crate) enum ApiError {
    #[error("Internal Error")]
    #[default]
    InternalError,
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    InvalidArgument(String),
    #[error("Missing '{0}'")]
    MissingParam(String),
    #[error("Invalid '{0}'")]
    InvalidParam(String),
    #[error("{0}")]
    ContractKindUnsupported(String),
    /// A lite-server query the method made failed, worded as the reference
    /// words it: `<method>: [Error : <code> : <message>]`. A not-ready, a
    /// timeout or a cancelled answer can succeed later.
    #[error("{method}: [Error : {code} : {message}]")]
    Upstream { method: &'static str, code: i32, message: String },
    /// The configuration holds no such parameter: an answer about the chain,
    /// typed apart from a failure to look.
    #[error("config param {0} not found")]
    ConfigParamAbsent(i32),
    /// A request the node refused, which the reference reports as an
    /// invalid request.
    #[error("{0}")]
    RequestRefused(String),
    #[error("{1}")]
    Operator(envelope::ErrorKind, String),
}

/// The reference's error codes for a query that is not ready yet, timed
/// out or was cancelled (`ErrorCode::notready`, `timeout`, `cancelled`).
const LITE_NOT_READY: i32 = 651;
const LITE_TIMEOUT: i32 = 652;
const LITE_CANCELLED: i32 = 653;

impl ApiError {
    /// The failure of the lite-server query behind `method`.
    pub(crate) fn upstream(method: &'static str, error: &rtos_block::Error) -> Self {
        let (code, message) = crate::network::liteserver::map_liteserver_error(error);
        ApiError::Upstream { method, code, message }
    }

    pub(crate) fn bad_request(msg: impl ToString) -> Self {
        ApiError::BadRequest(msg.to_string())
    }

    /// The JSON-RPC error kind the reference answers this failure with.
    pub(crate) fn kind(&self) -> envelope::ErrorKind {
        match self {
            ApiError::InternalError => envelope::INTERNAL_ERROR,
            ApiError::BadRequest(_)
            | ApiError::InvalidArgument(_)
            | ApiError::MissingParam(_)
            | ApiError::InvalidParam(_) => envelope::INVALID_ARGUMENT,
            ApiError::NotFound(_) => envelope::NOT_FOUND,
            ApiError::ContractKindUnsupported(_) => envelope::CONTRACT_KIND_UNSUPPORTED,
            ApiError::ConfigParamAbsent(_) => envelope::CONFIG_PARAM_ABSENT,
            ApiError::RequestRefused(_) => envelope::INVALID_REQUEST,
            ApiError::Operator(kind, _) => *kind,
            ApiError::Upstream { code, .. } => match *code {
                LITE_NOT_READY | LITE_TIMEOUT | LITE_CANCELLED => envelope::UPSTREAM_UNAVAILABLE,
                _ => envelope::INTERNAL_ERROR,
            },
        }
    }
}
