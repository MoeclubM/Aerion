use super::*;

#[tokio::test]
async fn websocket_frame_roundtrip() -> Result<()> {
    let frame = build_frame(OPCODE_BINARY, b"hello", true)?;
    let decoded = read_frame(&mut frame.as_slice()).await?.context("frame")?;
    assert_eq!(decoded.opcode, OPCODE_BINARY);
    assert_eq!(decoded.payload, b"hello");
    Ok(())
}

#[tokio::test]
async fn websocket_backpressure_sends_each_frame_once() -> Result<()> {
    for role in [WebSocketRole::Client, WebSocketRole::Server] {
        let (stream, mut peer) = tokio::io::duplex(32);
        let mut stream = WebSocketStream::new(stream, role);
        let payload = (0..65536).map(|i| i as u8).collect::<Vec<_>>();
        let send = async {
            stream.write_all(&payload).await?;
            stream.write_all(b"next-frame").await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let receive = async {
            let mut received = Vec::new();
            while received.len() < payload.len() {
                let frame = read_frame(&mut peer).await?.context("data frame")?;
                assert_eq!(frame.opcode, OPCODE_BINARY);
                assert!(!frame.payload.is_empty());
                received.extend(frame.payload);
            }
            assert_eq!(received, payload);
            let second = read_frame(&mut peer).await?.context("second frame")?;
            assert_eq!(second.payload, b"next-frame");
            let close = read_frame(&mut peer).await?.context("close frame")?;
            assert_eq!(close.opcode, OPCODE_CLOSE);
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(send, receive)
        })
        .await??;
    }
    Ok(())
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/performance/websocket.rs"
));

#[tokio::test]
async fn ping_between_fragments_gets_a_mask_correct_pong() -> Result<()> {
    for role in [WebSocketRole::Client, WebSocketRole::Server] {
        let (io, mut peer) = tokio::io::duplex(16);
        let mut ws = WebSocketStream::new(io, role);
        let mask = matches!(role, WebSocketRole::Server);
        let mut first = build_frame(OPCODE_BINARY, b"a", mask)?;
        first[0] &= 0x7f;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(
                async {
                    peer.write_all(&first).await?;
                    peer.write_all(&build_frame(OPCODE_PING, b"ping", mask)?)
                        .await?;
                    let pong = read_frame(&mut peer).await?.context("pong")?;
                    assert_eq!(pong.opcode, OPCODE_PONG);
                    assert_eq!(pong.payload, b"ping");
                    assert_ne!(pong.masked, mask);
                    peer.write_all(&build_frame(OPCODE_CONTINUATION, b"b", mask)?)
                        .await?;
                    Ok::<_, anyhow::Error>(())
                },
                async {
                    let mut buf = [0; 2];
                    ws.read_exact(&mut buf).await?;
                    assert_eq!(&buf, b"ab");
                    Ok::<_, anyhow::Error>(())
                }
            )
        })
        .await??;
    }
    Ok(())
}

#[tokio::test]
async fn rejects_truncated_header_and_fragmented_ping() {
    for bytes in [&[0x82u8][..], &[0x09, 0], &[0x89, 126], &[0xc2, 0]] {
        assert!(read_frame(&mut &bytes[..]).await.is_err());
    }
    assert!(!vless_http::has_status("HTTP/1.1 1010 Bad", "101"));
}
