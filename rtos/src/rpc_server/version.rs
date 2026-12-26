// SPDX-License-Identifier: GPL-3.0-only

use super::Ctx;
use rtos_block::Result;
use serde::Serialize;
use serde_json::Value;

/// The set of operator methods served: 2 stands for both `getBlockProduction`
/// and `getValidatorNodeInfos`. A server without one of them states none.
const RPC_API: u32 = 2;

#[derive(Serialize)]
struct Version<'a> {
    client: &'static str,
    commit: Option<&'a str>,
    commit_date: Option<&'a str>,
    rpc_api: Option<u32>,
    role: &'static str,
}

fn valid_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    bytes.len() == 25
        && bytes.iter().enumerate().all(|(i, byte)| match i {
            4 | 7 => *byte == b'-',
            10 | 19 => *byte == b' ',
            13 | 16 => *byte == b':',
            20 => matches!(byte, b'+' | b'-'),
            _ => byte.is_ascii_digit(),
        })
}

fn render(commit: Option<&str>, commit_date: Option<&str>, serves_all: bool) -> Result<String> {
    let commit = commit.filter(|commit| {
        commit.len() == 40
            && commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    Ok(serde_json::to_string(&Version {
        client: "rtos",
        commit,
        commit_date: commit_date.filter(|date| valid_date(date)),
        rpc_api: serves_all.then_some(RPC_API),
        role: "node",
    })?)
}

pub(super) async fn get(_params: Value, ctx: Ctx) -> Result<String> {
    render(
        option_env!("BUILD_GIT_COMMIT"),
        option_env!("BUILD_GIT_DATE"),
        ctx.block_production_served && ctx.node_infos_served,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_build_metadata() -> Result<()> {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let date = "2026-01-02 03:04:05 +0800";
        assert_eq!(
            render(Some(commit), Some(date), true)?,
            r#"{"client":"rtos","commit":"0123456789abcdef0123456789abcdef01234567","commit_date":"2026-01-02 03:04:05 +0800","rpc_api":2,"role":"node"}"#,
        );
        assert_eq!(
            render(Some("UNKNOWN"), Some("2026-01-02T03:04:05Z"), false)?,
            r#"{"client":"rtos","commit":null,"commit_date":null,"rpc_api":null,"role":"node"}"#,
        );
        Ok(())
    }
}
