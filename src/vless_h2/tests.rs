use super::*;

#[tokio::test]
async fn grpc_frame_roundtrip() -> Result<()> {
    let encoded = encode_grpc_frame(b"hello");
    let decoded = read_grpc_frame(&mut encoded.as_ref())
        .await?
        .context("frame")?;
    assert_eq!(decoded.as_ref(), b"hello");
    Ok(())
}

#[tokio::test]
async fn serves_reused_and_concurrent_h2_streams() -> Result<()> {
    for grpc in [false, true] {
        let (client_io, server_io) = duplex(4096);
        let transport = if grpc {
            VlessTransportConfig::grpc(Some("Echo".into()), None, vec![])
        } else {
            VlessTransportConfig::http2(Some("/echo".into()), None, vec![])
        };
        let config = transport.clone();
        let server = tokio::spawn(async move {
            serve(server_io, &config, |mut stream| async move {
                let mut payload = [0; 5];
                stream.read_exact(&mut payload).await?;
                stream.write_all(&payload).await?;
                stream.shutdown().await?;
                Ok(())
            })
            .await
        });
        let (mut client, connection) = h2::client::handshake(client_io).await?;
        let driver = tokio::spawn(connection);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for _ in 0..2 {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..4 {
                    client = client.ready().await?;
                    let (response, body) = client.send_request(
                        build_client_request("POST", "example.com", &transport, grpc)?,
                        false,
                    )?;
                    let mut stream = stream_from_client_parts(response, body, grpc);
                    tasks.spawn(async move {
                        stream.write_all(b"hello").await?;
                        let mut payload = [0; 5];
                        stream.read_exact(&mut payload).await?;
                        assert_eq!(&payload, b"hello");
                        Ok::<_, anyhow::Error>(())
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    result??;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        server.abort();
        driver.abort();
    }
    Ok(())
}

#[tokio::test]
async fn grpc_truncated_headers_and_overflow_are_errors() -> Result<()> {
    for size in 1..5 {
        assert!(read_grpc_frame(&mut &[0u8; 5][..size]).await.is_err());
    }
    let mut bad = vec![0xff; 9];
    bad.push(2);
    assert!(read_varint(&bad, &mut 0).is_err());
    assert!(read_grpc_frame(&mut &[][..]).await?.is_none());
    assert_ne!(normalize_host("[::1]:80"), normalize_host("[::2]:80"));
    Ok(())
}

#[tokio::test]
async fn h2_status_and_grpc_trailer_errors_reach_readers() -> Result<()> {
    for grpc in [false, true] {
        let (a, b) = duplex(1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(b).await?;
            let (request, mut respond) = connection.accept().await.context("request")??;
            if grpc {
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())?;
                let mut body = respond.send_response(response, false)?;
                body.send_data(encode_grpc_frame(b"data"), false)?;
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("13"));
                body.send_trailers(trailers)?;
            } else {
                respond.send_response(http::Response::builder().status(403).body(())?, true)?;
            }
            let _request = request;
            while connection.accept().await.is_some() {}
            Ok::<_, anyhow::Error>(())
        });
        let mut client = if grpc {
            grpc_client(a, &VlessTransportConfig::grpc(None, None, vec![]), "test").await?
        } else {
            client(a, &VlessTransportConfig::http2(None, None, vec![]), "test").await?
        };
        let mut data = Vec::new();
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            client.read_to_end(&mut data),
        )
        .await?
        .expect_err("expected protocol error");
        if grpc {
            assert_eq!(data, b"data");
            assert!(error.to_string().contains("13"), "{error}");
        } else {
            assert!(error.to_string().contains("403"), "{error}");
        }
        server.abort();
    }
    Ok(())
}

#[tokio::test]
async fn h2_and_grpc_transfer_beyond_the_initial_flow_control_window() -> Result<()> {
    for grpc in [false, true] {
        let (a, b) = duplex(2048);
        let cfg = if grpc {
            VlessTransportConfig::grpc(None, None, vec![])
        } else {
            VlessTransportConfig::http2(Some("/echo?q=1".into()), None, vec![])
        };
        let config = cfg.clone();
        let server = tokio::spawn(async move {
            serve(b, &config, |mut stream| async move {
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await?;
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
                Ok(())
            })
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            let mut stream = if grpc {
                grpc_client(a, &cfg, "test").await?
            } else {
                client(a, &cfg, "test").await?
            };
            let data = (0..400_000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            stream.write_all(&data).await?;
            stream.shutdown().await?;
            let mut result = Vec::new();
            stream.read_to_end(&mut result).await?;
            assert_eq!(result, data);
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        server.abort();
    }
    Ok(())
}
