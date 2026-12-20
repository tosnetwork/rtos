/*
 * Copyright 2026 TOS Blockchain Teams.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
use serde_json::json;

#[test]
fn result_and_error_bodies_are_byte_identical_to_the_reference() {
    assert_eq!(result_body(&json!(1), &json!("0")), r#"{"jsonrpc":"2.0","id":1,"result":"0"}"#);
    // The reference's unauthorized refusal, written out in its HTTP policy.
    assert_eq!(
        error_body(
            &Value::Null,
            &ErrorKind { reason: "UNAUTHORIZED", code: -32000, retryable: false },
            "Unauthorized: invalid or missing API key"
        ),
        concat!(
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"#,
            r#""message":"Unauthorized: invalid or missing API key","#,
            r#""data":{"schema_version":1,"reason":"UNAUTHORIZED","retryable":false}}}"#
        )
    );
    assert_eq!(
        error_body(&json!("a\"b"), &UPSTREAM_UNAVAILABLE, "x\ny"),
        concat!(
            r#"{"jsonrpc":"2.0","id":"a\"b","error":{"code":-32603,"message":"x\ny","#,
            r#""data":{"schema_version":1,"reason":"UPSTREAM_UNAVAILABLE","retryable":true}}}"#
        )
    );
}

#[test]
fn envelope_rules_follow_the_reference_order() {
    let ok = check_request(&json!({"jsonrpc": "2.0", "id": 7, "method": "m"}));
    assert_eq!(ok.invalid, None);
    assert_eq!(ok.id, json!(7));
    assert!(!ok.notification());
    assert_eq!(ok.envelope.as_ref().map(|e| e.method.as_str()), Ok("m"));

    let notification = check_request(&json!({"jsonrpc": "2.0", "method": "m"}));
    assert!(notification.notification());
    // A null id is a request, not a notification.
    assert!(!check_request(&json!({"jsonrpc": "2.0", "id": null, "method": "m"})).notification());

    let no_version = check_request(&json!({"id": 1, "method": "m"}));
    assert_eq!(
        no_version.invalid.as_deref(),
        Some("Invalid Request: 'jsonrpc' must be the string \"2.0\"")
    );
    assert_eq!(no_version.id, json!(1));
    // An invalid envelope is answered even without an id.
    assert!(!check_request(&json!({"method": "m"})).notification());

    let bad_method = check_request(&json!({"jsonrpc": "2.0", "id": 1, "method": 5}));
    assert_eq!(bad_method.invalid.as_deref(), Some("Invalid Request: 'method' must be a string"));

    let positional =
        check_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "m", "params": []}));
    assert_eq!(positional.invalid, None);
    assert_eq!(positional.envelope.as_ref().err().map(|(kind, _)| *kind), Some(INVALID_ARGUMENT));

    let scalar = check_request(&json!({"jsonrpc": "2.0", "id": 1, "method": "m", "params": 3}));
    assert_eq!(
        scalar.invalid.as_deref(),
        Some("Invalid Request: 'params' must be an object when present")
    );

    let bad_id = check_request(&json!({"jsonrpc": "2.0", "id": true, "method": "m"}));
    assert_eq!(
        bad_id.invalid.as_deref(),
        Some("Invalid Request: request id must be a string, a number or null")
    );
    assert_eq!(bad_id.id, Value::Null);

    let long_id = check_request(&json!({"jsonrpc": "2.0", "id": "x".repeat(255), "method": "m"}));
    assert_eq!(long_id.invalid.as_deref(), Some("Invalid Request: request id is too long"));
    let fits = check_request(&json!({"jsonrpc": "2.0", "id": "x".repeat(254), "method": "m"}));
    assert_eq!(fits.invalid, None);

    let not_object = check_request(&json!([1]));
    assert_eq!(
        not_object.invalid.as_deref(),
        Some("Invalid Request: request is not a JSON object")
    );
}

#[test]
fn params_default_to_an_empty_object() {
    assert_eq!(params_of(&json!({"method": "m"})), json!({}));
    assert_eq!(params_of(&json!({"params": {"a": 1}})), json!({"a": 1}));
}

#[test]
fn query_strings_become_params_as_the_reference_types_them() {
    assert_eq!(
        query_to_params("workchain=-1&seqno=12&shard=-9223372036854775808&limit=3&api_key=k"),
        json!({"workchain": -1, "seqno": 12, "shard": "-9223372036854775808", "limit": "3"})
    );
    // Not a canonical 32-bit integer: stays a string for the handler to refuse.
    assert_eq!(
        query_to_params("seqno=012&workchain=4294967296&config_id=+1"),
        json!({"seqno": "012", "workchain": "4294967296", "config_id": " 1"})
    );
    assert_eq!(
        query_to_params("with_proof=true&include_pq=yes&flag"),
        json!({"with_proof": true, "include_pq": "yes", "flag": ""})
    );
    assert_eq!(
        query_to_params("address=0%3A77&body=a%2Bb+c&bad=%zz&end=%4"),
        json!({"address": "0:77", "body": "a+b c", "bad": "%zz", "end": "%4"})
    );
    assert_eq!(query_to_params("a=1&a=2&&=x"), json!({"a": "1"}));
    assert_eq!(query_to_params(""), json!({}));
}

#[test]
fn only_application_json_is_a_json_content_type() {
    assert!(is_json_content_type(Some("application/json")));
    assert!(is_json_content_type(Some("Application/JSON; charset=utf-8")));
    assert!(is_json_content_type(Some("application/json ")));
    assert!(!is_json_content_type(Some("application/jsonx")));
    assert!(!is_json_content_type(Some("text/plain")));
    assert!(!is_json_content_type(None));
}
