use super::*;

#[tokio::test]
async fn chunk_roundtrip() -> Result<()> {
    let mut encoded = Vec::new();
    append_chunk(&mut encoded, b"hello");
    encoded.extend_from_slice(b"0\r\n\r\n");
    let mut slice = encoded.as_slice();
    let decoded = read_chunk(&mut slice).await?.context("chunk")?;
    assert_eq!(decoded, b"hello");
    assert!(read_chunk(&mut slice).await?.is_none());
    Ok(())
}

#[test]
fn request_path_preserves_existing_query() {
    assert_eq!(
        request_path_with_padding("/x?a=b"),
        format!("/x?a=b&x_padding={}", "X".repeat(X_PADDING_LEN))
    );
}

#[tokio::test]
async fn backpressure_sends_each_chunk_once() -> Result<()> {
    for role in [XhttpRole::Client, XhttpRole::Server] {
        let (stream, mut peer) = tokio::io::duplex(32);
        let mut stream = XhttpStream::new(stream, role, false);
        let payload = (0..65536).map(|i| i as u8).collect::<Vec<_>>();
        let send = async {
            stream.write_all(&payload).await?;
            stream.write_all(b"next-chunk").await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let receive = async {
            if matches!(role, XhttpRole::Server) {
                vless_http::read_http_head(&mut peer).await?;
            }
            assert_eq!(
                read_chunk(&mut peer).await?.context("first chunk")?,
                payload
            );
            assert_eq!(
                read_chunk(&mut peer).await?.context("second chunk")?,
                b"next-chunk"
            );
            assert!(read_chunk(&mut peer).await?.is_none());
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(send, receive)
        })
        .await??;
    }
    Ok(())
}

#[tokio::test]
async fn dropping_idle_transport_releases_the_underlying_stream() -> Result<()> {
    let (stream, mut peer) = tokio::io::duplex(32);
    let stream = XhttpStream::new(stream, XhttpRole::Server, false);
    tokio::task::yield_now().await;
    drop(stream);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), peer.read(&mut [0; 1])).await??,
        0
    );
    Ok(())
}

#[tokio::test]
async fn split_modes_across_tcp_connections() -> Result<()> {
    use crate::vless_transport::{BoxedTransportStream, ServerTransport};
    use tokio::net::{TcpListener, TcpStream};
    for mode in ["stream-up", "packet-up"] {
        let config = VlessTransportConfig::xhttp(
            Some("/a/?key=value".into()),
            Some("example.org".into()),
            vec![],
            Some(mode.into()),
        )?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let transport = ServerTransport::new(config.clone());
        let server = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let (io, _) = listener.accept().await.unwrap();
                let tp = transport.clone();
                tasks.spawn(async move {
                    tp.serve(io, |mut stream| async move {
                        let mut buffer = vec![0; 8192];
                        loop {
                            let n = stream.read(&mut buffer).await?;
                            if n == 0 {
                                break;
                            }
                            stream.write_all(&buffer[..n]).await?;
                        }
                        Ok(())
                    })
                    .await
                });
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let stream = connect(&config, "example.org", move || async move {
                Ok(Box::new(TcpStream::connect(addr).await?) as BoxedTransportStream)
            })
            .await?;
            let (mut rx, mut tx) = split(stream);
            let data = (0..1_100_007).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let mut received = vec![0; data.len()];
            tokio::try_join!(
                async {
                    tx.write_all(&data).await?;
                    tx.flush().await
                },
                rx.read_exact(&mut received)
            )?;
            assert_eq!(received, data);
            tx.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        server.abort();
    }
    Ok(())
}

#[tokio::test]
async fn packet_posts_before_get_are_reordered_and_isolated() -> Result<()> {
    use std::time::Duration;
    let sessions = Sessions::default();
    let config = VlessTransportConfig::xhttp(
        Some("/path?foo=1".into()),
        None,
        vec![],
        Some("packet-up".into()),
    )?;
    for (seq, byte, valid) in [
        (1, "b", true),
        (1, "x", false),
        (30, "z", false),
        (0, "a", true),
    ] {
        let (mut peer, io) = tokio::io::duplex(1024);
        let head = format!(
            "POST /path/session/{seq}?foo=1 HTTP/1.1\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{byte}"
        );
        peer.write_all(head.as_bytes()).await?;
        let result = sessions
            .serve(Box::new(io), &config, |_| async {
                panic!("POST must not dispatch")
            })
            .await;
        assert_eq!(result.is_ok(), valid);
        if valid {
            assert!(vless_http::has_status(
                &vless_http::read_http_head(&mut peer).await?,
                "200"
            ));
        }
    }
    let (mut peer, io) = tokio::io::duplex(1024);
    peer.write_all(b"GET /path/session?foo=1 HTTP/1.1\r\nHost: host\r\n\r\n")
        .await?;
    tokio::time::timeout(
        Duration::from_secs(2),
        sessions.serve(Box::new(io), &config, |mut stream| async move {
            let mut bytes = [0; 2];
            stream.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"ab");
            stream.write_all(b"reply").await?;
            stream.shutdown().await?;
            Ok(())
        }),
    )
    .await??;
    ensure_response(&vless_http::read_http_head(&mut peer).await?)?;
    assert_eq!(read_chunk(&mut peer).await?.unwrap(), b"reply");
    Ok(())
}

#[tokio::test]
async fn rejects_truncation_ambiguous_framing_and_wrong_mode() -> Result<()> {
    for bytes in ["", "0\r\n", "1\r\na\r", "-1\r\n", "1\r\naXX"] {
        assert!(read_chunk(&mut bytes.as_bytes()).await.is_err());
    }
    let cfg = VlessTransportConfig::xhttp(Some("/x?k=v".into()), None, vec![], None)?;
    let good = "POST /x/?k=v HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    ensure_request(good, &cfg)?;
    assert!(ensure_request(&good.replace("/x/", "/x/session"), &cfg).is_err());
    assert!(
        ensure_request(
            &good.replace("chunked", "chunked\r\nContent-Length: 1"),
            &cfg
        )
        .is_err()
    );
    assert!(ensure_response("HTTP/1.1 2000\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    let split_cfg = VlessTransportConfig::xhttp(None, None, vec![], Some("stream-up".into()))?;
    let (io, _) = tokio::io::duplex(1024);
    assert!(client(io, &split_cfg, "test").await.is_err());
    Ok(())
}

#[tokio::test]
async fn stream_up_post_eof_preserves_get_tail_and_framing_errors() -> Result<()> {
    use std::sync::atomic::AtomicBool;
    let closing = AtomicBool::new(false);
    let ok = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..];
    let (down, mut peer) = tokio::io::duplex(128);
    let (tx, mut rx) = mpsc::channel(1);
    let receive = upload::receive_stream_up(ok, down, tx, &closing);
    tokio::pin!(receive);
    // The entire POST (including EOF) is available, but GET is still empty.
    tokio::select! {
        biased;
        early=&mut receive => panic!("POST cancelled GET: {early:?}"),
        _=std::future::ready(())=>{}
    }
    peer.write_all(b"4\r\ntail\r\n0\r\n\r\n").await?;
    receive.await?;
    assert_eq!(rx.recv().await.unwrap().unwrap().bytes, b"tail");
    let (tx, _rx) = mpsc::channel(1);
    let rejected = upload::receive_stream_up(
        &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
        &b"0\r\n\r\n"[..],
        tx.clone(),
        &closing,
    )
    .await
    .unwrap_err();
    assert!(rejected.to_string().contains("403"));
    let truncated = upload::receive_stream_up(ok, &b"4\r\nta"[..], tx, &closing)
        .await
        .unwrap_err();
    assert!(truncated.to_string().contains("read XHTTP body"));
    Ok(())
}
