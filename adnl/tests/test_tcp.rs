/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2019-2021 TON Labs. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
#![cfg(any(feature = "client", feature = "server"))]

include!("../../common/src/test.rs");

#[cfg(feature = "client")]
use adnl::client::{AdnlClient, AdnlClientConfig};
#[cfg(feature = "server")]
use adnl::server::{AdnlServer, AdnlServerConfig};
#[cfg(all(feature = "client", feature = "server"))]
use rtos_block::Result;
#[cfg(feature = "client")]
use std::time::Instant;
#[cfg(feature = "server")]
use std::{thread::sleep, time::Duration};

#[cfg(feature = "client")]
const ADNL_CLIENT_CONFIG: &str = r#"{
    "server_address": "127.0.0.1:0",
    "server_key": {
        "type_id": 1209251014,
        "pub_key": "BBKmgGAxz4ZofRgMO2qhYt+K1bGlGeowukPONVAkOcU="
    }
}"#;

#[cfg(feature = "server")]
const ADNL_SERVER_CONFIG: &str = r#"{
    "address": "127.0.0.1:0",
    "clients": {
        "any": null
    },
    "server_key": {
        "type_id": 1209251014,
        "pvt_key": "3CFeiTSlGkJf3D8w3ZXS4QS+6/0p+MFZGuv0XYMvMRo="
    }
}"#;

#[cfg(all(feature = "client", feature = "server"))]
async fn request_server(client: &mut AdnlClient) -> Result<()> {
    client.ping().await?;
    Ok(())
}

/// Client configuration aimed at `endpoint`. Every server in this file listens
/// on a port the OS assigns, so tests never contend for one fixed port.
#[cfg(feature = "client")]
fn client_config_for(config: &str, endpoint: std::net::SocketAddr) -> String {
    let mut config: serde_json::Value = serde_json::from_str(config).unwrap();
    config["server_address"] = endpoint.to_string().into();
    config.to_string()
}

#[cfg(all(feature = "client", feature = "server"))]
fn init_client(
    config: &str,
    endpoint: std::net::SocketAddr,
    rt: &mut tokio::runtime::Runtime,
) -> AdnlClient {
    let (_, config) = AdnlClientConfig::from_json(&client_config_for(config, endpoint)).unwrap();
    rt.block_on(AdnlClient::connect(&config)).unwrap()
}

#[cfg(all(feature = "client", feature = "server"))]
fn init_client_server_test(
    server: &str,
    client: &str,
) -> (tokio::runtime::Runtime, AdnlServer, AdnlClient) {
    let mut rt = init_test();
    let sv = init_server(server, &mut rt);
    let cl = init_client(client, sv.local_addr(), &mut rt);
    (rt, sv, cl)
}

#[cfg(feature = "server")]
fn init_server(config: &str, rt: &mut tokio::runtime::Runtime) -> AdnlServer {
    let config = AdnlServerConfig::from_json(config).unwrap();
    rt.block_on(AdnlServer::listen(
        config,
        vec![],
        #[cfg(feature = "telemetry")]
        "ADNL server",
    ))
    .unwrap()
}

#[cfg(feature = "server")]
#[test]
fn tcp_no_client() {
    let mut rt = init_test();
    let server = init_server(ADNL_SERVER_CONFIG, &mut rt);
    rt.block_on(async move {
        sleep(Duration::from_millis(500));
        server.shutdown().await;
        sleep(Duration::from_millis(500));
    })
}

#[cfg(feature = "client")]
#[test]
fn tcp_no_server() {
    // A port that was just free: nothing listens there.
    let endpoint = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (_, config) =
        AdnlClientConfig::from_json(&client_config_for(ADNL_CLIENT_CONFIG, endpoint)).unwrap();
    let start = Instant::now();
    let rt = init_test();
    assert!(rt.block_on(AdnlClient::connect(&config)).is_err());
    assert!(start.elapsed().as_secs() < 3);
}

#[cfg(all(feature = "client", feature = "server"))]
#[test]
fn tcp_session() {
    let (rt, server, mut client) = init_client_server_test(ADNL_SERVER_CONFIG, ADNL_CLIENT_CONFIG);
    rt.block_on(async move {
        request_server(&mut client).await.unwrap();
        request_server(&mut client).await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await;
        // Ensure server socket close
        sleep(Duration::from_millis(200));
    })
}

#[cfg(all(feature = "client", feature = "server"))]
#[test]
fn tcp_ephemeral_listener_reports_actual_endpoint_for_client() {
    let rt = init_test();
    rt.block_on(async {
        let mut server_config: serde_json::Value =
            serde_json::from_str(ADNL_SERVER_CONFIG).unwrap();
        server_config["address"] = "127.0.0.1:0".into();
        let server = AdnlServer::listen(
            AdnlServerConfig::from_json(&server_config.to_string()).unwrap(),
            vec![],
            #[cfg(feature = "telemetry")]
            "ephemeral test server",
        )
        .await
        .unwrap();
        let endpoint = server.local_addr();
        let result: Result<()> = async {
            assert_ne!(endpoint.port(), 0);
            assert!(std::net::TcpListener::bind(endpoint).is_err());
            let mut config: serde_json::Value = serde_json::from_str(ADNL_CLIENT_CONFIG).unwrap();
            config["server_address"] = endpoint.to_string().into();
            let (_, config) = AdnlClientConfig::from_json(&config.to_string())?;
            let mut client = AdnlClient::connect(&config).await?;
            let ping = request_server(&mut client).await;
            client.shutdown().await?;
            ping
        }
        .await;
        server.shutdown().await;
        result.unwrap();
    });
}

/// Whether the server closed `stream` at once instead of waiting for the
/// client's handshake.
#[cfg(feature = "server")]
async fn closed_at_once(stream: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

/// One source holds at most `MAX_CONNECTIONS_PER_SOURCE` connections; the
/// next is closed before anything is read from it. Other sources are served,
/// and a closed connection returns its slot.
#[cfg(feature = "server")]
#[test]
fn tcp_connections_are_bounded_per_source() {
    let rt = init_test();
    rt.block_on(async {
        let mut server_config: serde_json::Value =
            serde_json::from_str(ADNL_SERVER_CONFIG).unwrap();
        // The wildcard address, so a second loopback source can connect.
        server_config["address"] = "0.0.0.0:0".into();
        let server = AdnlServer::listen(
            AdnlServerConfig::from_json(&server_config.to_string()).unwrap(),
            vec![],
            #[cfg(feature = "telemetry")]
            "bounded test server",
        )
        .await
        .unwrap();
        let share = AdnlServer::MAX_CONNECTIONS_PER_SOURCE;
        let port = server.local_addr().port();
        let connect = |ip: &'static str| async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
            socket.connect(std::net::SocketAddr::from(([127, 0, 0, 1], port))).await.unwrap()
        };
        let mut held = Vec::new();
        for _ in 0..share {
            held.push(connect("127.0.0.1").await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut over = connect("127.0.0.1").await;
        let over_closed = closed_at_once(&mut over).await;
        let mut other = connect("127.0.0.2").await;
        let other_closed = closed_at_once(&mut other).await;
        let mut held_closed = 0;
        for stream in held.iter_mut().take(4) {
            if closed_at_once(stream).await {
                held_closed += 1;
            }
        }
        println!(
            "EVIDENCE adnl_tcp share={share} over_share_closed={over_closed} \
            other_source_closed={other_closed} held_closed={held_closed}"
        );
        held.truncate(share - 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut again = connect("127.0.0.1").await;
        let again_closed = closed_at_once(&mut again).await;
        println!("EVIDENCE adnl_tcp after_release_closed={again_closed}");
        drop(held);
        server.shutdown().await;
        assert!(over_closed, "the connection past the share is closed");
        assert!(!other_closed, "another source is served");
        assert_eq!(held_closed, 0);
        assert!(!again_closed, "a released slot is used again");
    });
}
