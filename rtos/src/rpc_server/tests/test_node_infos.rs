// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::{
    engine_traits::{EngineOperations, Stoppable},
    network::node_build_record::{Member, MemberPair},
    rpc_server::{wallets::WalletLibrary, RpcServer},
};
use rtos_api::{deserialize_boxed, ton::lite_server::NodeBuildRecords as AnswerEnum};
use rtos_block::base64_decode;
use std::sync::Arc;

macro_rules! vector {
    ($($name:tt)+) => {
        include_str!(concat!("../../network/node_build_record/tests/data/node-infos/", $($name)+))
    };
}

macro_rules! answered {
    ($name:literal) => {
        ($name, vector!(concat!($name, ".json")), Some(vector!(concat!($name, ".result.json"))))
    };
}

macro_rules! refused {
    ($name:literal) => {
        ($name, vector!(concat!($name, ".json")), None)
    };
}

/// Every stored case: the answer read, and the result or the error given.
const CASES: [(&str, &str, Option<&str>); 16] = [
    answered!("empty-cache"),
    answered!("incomplete-left-out"),
    answered!("incomplete-unlisted"),
    answered!("next-set-empty"),
    answered!("next-set-shares-a-transport-key"),
    answered!("not-yet-warm"),
    answered!("received-at-bounds"),
    answered!("sets-not-loaded"),
    answered!("three-states"),
    answered!("warm-at-660"),
    refused!("error-backend-not-ready"),
    refused!("error-backend-without-the-query"),
    refused!("error-received-at-61-after"),
    refused!("error-received-at-61-before"),
    refused!("error-set-over-member-limit"),
    refused!("error-summary-overflow"),
];

/// A node that gives the stored answer.
struct Node(Value);

impl EngineOperations for Node {
    fn node_build_records(&self) -> Result<NodeBuildRecords> {
        match self.0["error"]["code"].as_i64() {
            Some(651) => return Err(NotReady("node not synced").into()),
            Some(code) => rtos_block::fail!("query error {code}"),
            None => {}
        }
        let bytes = base64_decode(self.0["bytes"].as_str().expect("answer"))?;
        Ok(deserialize_boxed(&bytes)?.downcast::<AnswerEnum>().expect("answer type").only())
    }
}

#[tokio::test]
async fn stored_vectors_are_answered_byte_for_byte() -> Result<()> {
    let library = Arc::new(WalletLibrary::new()?);
    for (name, case, result) in CASES {
        let case: Value = serde_json::from_str(case)?;
        assert_eq!(case["request"]["method"], "getValidatorNodeInfos");
        let ctx = Ctx::new(Arc::new(Node(case["answer"].clone())), library.clone());
        let given = get(case["request"]["params"].clone(), ctx).await;
        match (given, result) {
            (Ok(given), Some(result)) => {
                assert!(case["error"].is_null(), "{name}");
                assert_eq!(given, result.trim_end_matches('\n'), "{name}");
            }
            (Err(error), None) => {
                let kind = error.downcast_ref::<ApiError>().expect("RPC failure").kind();
                let given = serde_json::json!({
                    "reason": kind.reason, "code": kind.code, "retryable": kind.retryable,
                });
                assert_eq!(given, case["error"], "{name}");
            }
            (given, _) => panic!("{name}: {given:?}"),
        }
    }
    Ok(())
}

/// Every call answers from the node, whatever its parameters are.
#[tokio::test]
async fn the_route_answers_and_ignores_parameters() -> Result<()> {
    let case: Value = serde_json::from_str(vector!("three-states.json"))?;
    let result = vector!("three-states.result.json").trim_end();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let node = Arc::new(Node(case["answer"].clone()));
    let server = Box::new(RpcServer::start_with_listener(listener, node).await?);
    let client = reqwest::Client::builder().no_proxy().build()?;
    let text = client.get(format!("{url}/getValidatorNodeInfos?seqno=x")).send().await?;
    assert!(text.text().await?.contains(result));
    for params in ["", r#","params":{}"#, r#","params":{"seqno":"x"}"#] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":3,"method":"getValidatorNodeInfos"{params}}}"#);
        let answer = client
            .post(format!("{url}/jsonRPC"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await?;
        assert!(answer.text().await?.contains(result), "{params}");
    }
    server.shutdown().await;
    Ok(())
}

#[test]
fn a_set_at_the_limit_is_listed_whole() -> Result<()> {
    let seats = |count: usize| {
        let pair = MemberPair { validator_id: [1; 32], adnl_id: [2; 32] };
        vec![Seat { member: Member { pair, weight: 1 }, record: None }; count]
    };
    assert_eq!(set_info(&seats(MAX_MEMBERS), 0)?.validators.len(), MAX_MEMBERS);
    assert!(set_info(&seats(MAX_MEMBERS + 1), 0).is_err());
    Ok(())
}
