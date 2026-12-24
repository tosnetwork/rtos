/*
 * Copyright 2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */

//! The JSON-RPC wire contract the reference node answers with, kept free of
//! HTTP so it can be tested on its own: the result and error bodies, the typed
//! error reasons and the request envelope rules.
//!
//! Every answer on every route is one JSON-RPC 2.0 object at HTTP 200:
//! `{"jsonrpc":"2.0","id":<id>,"result":<value>}` or
//! `{"jsonrpc":"2.0","id":<id>,"error":{"code","message","data"}}`, where
//! `data` carries `schema_version`, a stable machine-readable `reason` and
//! whether repeating the request can succeed (`retryable`).

use serde_json::Value;

/// One kind of error answer: the reason a client branches on, the JSON-RPC
/// code it travels under and whether the same request can succeed later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ErrorKind {
    pub(crate) reason: &'static str,
    pub(crate) code: i64,
    pub(crate) retryable: bool,
}

pub(crate) const PARSE_ERROR: ErrorKind =
    ErrorKind { reason: "PARSE_ERROR", code: -32700, retryable: false };
pub(crate) const INVALID_REQUEST: ErrorKind =
    ErrorKind { reason: "INVALID_REQUEST", code: -32600, retryable: false };
pub(crate) const METHOD_NOT_FOUND: ErrorKind =
    ErrorKind { reason: "METHOD_NOT_FOUND", code: -32601, retryable: false };
pub(crate) const INVALID_ARGUMENT: ErrorKind =
    ErrorKind { reason: "INVALID_ARGUMENT", code: -32602, retryable: false };
pub(crate) const INTERNAL_ERROR: ErrorKind =
    ErrorKind { reason: "INTERNAL_ERROR", code: -32603, retryable: false };
pub(crate) const NOT_FOUND: ErrorKind =
    ErrorKind { reason: "NOT_FOUND", code: -32004, retryable: false };
pub(crate) const CONTRACT_KIND_UNSUPPORTED: ErrorKind =
    ErrorKind { reason: "CONTRACT_KIND_UNSUPPORTED", code: -32006, retryable: false };
pub(crate) const CONFIG_PARAM_ABSENT: ErrorKind =
    ErrorKind { reason: "CONFIG_PARAM_ABSENT", code: -32004, retryable: false };
pub(crate) const UPSTREAM_UNAVAILABLE: ErrorKind =
    ErrorKind { reason: "UPSTREAM_UNAVAILABLE", code: -32603, retryable: true };

/// The longest request id, as serialized JSON, that is echoed back.
pub(crate) const MAX_REFLECTED_ID_BYTES: usize = 256;

/// Most elements one batch request may hold.
pub(crate) const MAX_BATCH_SIZE: usize = 100;

fn json_text(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

/// `{"jsonrpc":"2.0","id":<id>,"result":<result>}`.
pub(crate) fn result_body(id: &Value, result: &Value) -> String {
    ordered_result_body(id, &json_text(result))
}

pub(super) fn ordered_result_body(id: &Value, result: &str) -> String {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{result}}}", json_text(id))
}

/// `{"jsonrpc":"2.0","id":<id>,"error":{"code","message","data":{...}}}`.
pub(crate) fn error_body(id: &Value, kind: &ErrorKind, message: &str) -> String {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":{},\"data\":{{\"schema_version\":1,\"reason\":\"{}\",\"retryable\":{}}}}}}}",
        json_text(id),
        kind.code,
        json_text(&Value::String(message.to_string())),
        kind.reason,
        kind.retryable,
    )
}

/// What a valid request envelope asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Envelope {
    pub(crate) method: String,
}

/// Everything decided about one request (a single body or one batch element)
/// before it may run, so every path applies the same rules in the same order:
///
/// 1. not an object, or an id that cannot be echoed: invalid, id null;
/// 2. an envelope refused with -32600: invalid, id echoed;
/// 3. otherwise `envelope`, which may still be the -32602 refusal of
///    positional parameters.
///
/// Only a request that is not invalid and has no `id` member is a
/// notification.
#[derive(Debug)]
pub(crate) struct CheckedRequest {
    pub(crate) id: Value,
    pub(crate) has_id: bool,
    pub(crate) invalid: Option<String>,
    pub(crate) envelope: std::result::Result<Envelope, (ErrorKind, String)>,
}

impl CheckedRequest {
    pub(crate) fn notification(&self) -> bool {
        self.invalid.is_none() && !self.has_id
    }
}

/// The id to echo, or why it cannot be echoed.
fn reflected_id(id: &Value) -> std::result::Result<Value, &'static str> {
    match id {
        Value::Null => Ok(Value::Null),
        Value::String(raw) => {
            if raw.len() > MAX_REFLECTED_ID_BYTES || json_text(id).len() > MAX_REFLECTED_ID_BYTES {
                return Err("request id is too long");
            }
            Ok(id.clone())
        }
        Value::Number(_) => {
            if json_text(id).len() > MAX_REFLECTED_ID_BYTES {
                return Err("request id is too long");
            }
            Ok(id.clone())
        }
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
            Err("request id must be a string, a number or null")
        }
    }
}

/// Validates the envelope of one request object:
///   jsonrpc  exactly the string "2.0";
///   method   a string;
///   params   absent or an object; an array is refused as positional
///            parameters (-32602), anything else as an invalid request.
fn check_envelope(
    request: &serde_json::Map<String, Value>,
) -> std::result::Result<Envelope, (ErrorKind, String)> {
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err((
            INVALID_REQUEST,
            "Invalid Request: 'jsonrpc' must be the string \"2.0\"".to_string(),
        ));
    }
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Err((INVALID_REQUEST, "Invalid Request: 'method' must be a string".to_string()));
    };
    match request.get("params") {
        None | Some(Value::Object(_)) => Ok(Envelope { method: method.to_string() }),
        Some(Value::Array(_)) => Err((
            INVALID_ARGUMENT,
            "Invalid params: positional parameters are not supported; 'params' must be an object"
                .to_string(),
        )),
        Some(_) => Err((
            INVALID_REQUEST,
            "Invalid Request: 'params' must be an object when present".to_string(),
        )),
    }
}

pub(crate) fn check_request(request: &Value) -> CheckedRequest {
    let mut checked = CheckedRequest {
        id: Value::Null,
        has_id: false,
        invalid: None,
        envelope: Err((INVALID_REQUEST, "Invalid Request".to_string())),
    };
    let Value::Object(object) = request else {
        checked.invalid = Some("Invalid Request: request is not a JSON object".to_string());
        return checked;
    };
    if let Some(id) = object.get("id") {
        checked.has_id = true;
        match reflected_id(id) {
            Ok(id) => checked.id = id,
            Err(reason) => {
                checked.invalid = Some(format!("Invalid Request: {reason}"));
                return checked;
            }
        }
    }
    checked.envelope = check_envelope(object);
    if let Err((kind, message)) = &checked.envelope {
        if *kind == INVALID_REQUEST {
            checked.invalid = Some(message.clone());
        }
    }
    checked
}

/// The params object of a valid envelope: the `params` member, or an empty
/// object when it is absent.
pub(crate) fn params_of(request: &Value) -> Value {
    match request.get("params") {
        Some(Value::Object(params)) => Value::Object(params.clone()),
        _ => Value::Object(serde_json::Map::new()),
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decoding as the reference REST adapter does it: `+` is a space, a
/// `%` followed by two hex digits is that byte, any other `%` stays itself.
fn url_decode(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&byte) = bytes.get(i) {
        if byte == b'+' {
            out.push(b' ');
        } else if byte == b'%' {
            let pair = bytes
                .get(i.saturating_add(1))
                .copied()
                .and_then(hex_digit)
                .zip(bytes.get(i.saturating_add(2)).copied().and_then(hex_digit));
            if let Some((high, low)) = pair {
                out.push((high << 4) | low);
                i = i.saturating_add(3);
                continue;
            }
            out.push(byte);
        } else {
            out.push(byte);
        }
        i = i.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Query parameters whose text becomes a JSON integer when it is exactly a
/// canonical 32-bit integer.
const INTEGER_QUERY_KEYS: [&str; 5] = ["workchain", "seqno", "unixtime", "param", "config_id"];
/// Query parameters whose text becomes a JSON boolean when it is exactly
/// `true` or `false`.
const BOOLEAN_QUERY_KEYS: [&str; 4] =
    ["include_pq", "include_decoded", "with_proof", "include_experimental"];

/// A REST query string as the params object of the same method: every value
/// is a string except the known integer and boolean parameters written
/// exactly as one. `api_key` is dropped; for a repeated key the first wins,
/// as a reference handler reads the first member of that name.
pub(crate) fn query_to_params(query: &str) -> Value {
    let mut params = serde_json::Map::new();
    for token in query.split('&').filter(|token| !token.is_empty()) {
        let (key, value) = match token.split_once('=') {
            Some((key, value)) => (url_decode(key), url_decode(value)),
            None => (url_decode(token), String::new()),
        };
        if key.is_empty() || key == "api_key" {
            continue;
        }
        let typed = if INTEGER_QUERY_KEYS.contains(&key.as_str()) {
            value.parse::<i32>().ok().filter(|number| number.to_string() == value).map(Value::from)
        } else if BOOLEAN_QUERY_KEYS.contains(&key.as_str()) {
            match value.as_str() {
                "true" => Some(Value::Bool(true)),
                "false" => Some(Value::Bool(false)),
                _ => None,
            }
        } else {
            None
        };
        params.entry(key).or_insert_with(|| typed.unwrap_or(Value::String(value)));
    }
    Value::Object(params)
}

/// True for `application/json`, optionally followed by parameters, compared
/// case-insensitively; a missing Content-Type is not JSON.
pub(crate) fn is_json_content_type(content_type: Option<&str>) -> bool {
    let Some(content_type) = content_type else {
        return false;
    };
    let lower = content_type.to_ascii_lowercase();
    match lower.strip_prefix("application/json") {
        Some(rest) => rest.is_empty() || rest.starts_with(';') || rest.starts_with(' '),
        None => false,
    }
}

#[cfg(test)]
#[path = "tests/test_envelope.rs"]
mod tests;
