// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The ADNL stream refuses a packet longer than the reference limit as soon
//! as it has read the length prefix, before reading or allocating the body.
use super::*;

const NONCE: [u8; 160] = [0x42; 160];

fn receiving_end() -> AdnlStreamCrypto {
    AdnlStreamCrypto {
        cipher_recv: AdnlCryptoUtils::build_cipher_unsecure(&NONCE, 0..32, 64..80),
        cipher_send: AdnlCryptoUtils::build_cipher_unsecure(&NONCE, 32..64, 80..96),
        recv_state: RecvState::ReadingLength { pos: 0 },
    }
}

/// Sends only the encrypted length prefix `len`, then closes the connection,
/// and returns the receiving end's error.
async fn refusal_of_length(len: u32) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sender = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut cipher = AdnlCryptoUtils::build_cipher_unsecure(&NONCE, 0..32, 64..80);
        let mut prefix = len.to_le_bytes();
        cipher.apply_keystream(&mut prefix);
        socket.write_all(&prefix).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut stream = AdnlStream::from_stream_with_timeouts(tcp, &Timeouts::default());
    let mut crypto = receiving_end();
    let mut buf = Vec::new();
    let error = crypto.receive(&mut buf, &mut stream).await.expect_err("no packet was sent");
    sender.await.unwrap();
    assert!(
        buf.len() <= ADNL_STREAM_MAX_PACKET_BYTES,
        "the receive buffer grew to {} bytes",
        buf.len()
    );
    error.to_string()
}

#[tokio::test]
async fn adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body() {
    let limit = ADNL_STREAM_MAX_PACKET_BYTES as u32;
    let over = refusal_of_length(limit + 1).await;
    assert!(over.contains("exceeds the stream limit"), "{over}");
    let huge = refusal_of_length(u32::MAX).await;
    assert!(huge.contains("exceeds the stream limit"), "{huge}");
    // At the limit the length is admitted and the receiver waits for the body.
    let at = refusal_of_length(limit).await;
    assert!(at.contains("closed by remote side"), "{at}");
}
