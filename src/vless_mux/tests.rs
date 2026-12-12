use super::*;

#[tokio::test]
async fn mux_frame_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let bytes = encode_frame(
        7,
        STATUS_NEW,
        Some(&FrameTarget {
            network: TargetNetwork::Tcp,
            destination: target.clone(),
        }),
        b"abc",
        false,
    )?;
    let frame = read_frame(&mut bytes.as_slice()).await?.context("frame")?;
    assert_eq!(frame.session_id, 7);
    assert_eq!(frame.status, STATUS_NEW);
    assert_eq!(frame.payload, b"abc");
    assert_eq!(frame.target.expect("target").destination, target);
    Ok(())
}

#[tokio::test]
async fn mux_relay_supports_both_ip_families_and_idle_revocation() -> Result<()> {
    let core = crate::ProxyCore::from_credentials("test", &[]);
    let session = core.authenticate("test").await?;
    let (mut client, stream) = tokio::io::duplex(4096);
    let relay = tokio::spawn(relay_server(stream, session));
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        for (status, bind) in [(STATUS_NEW, "127.0.0.1:0"), (STATUS_KEEP, "[::1]:0")] {
            let echo = UdpSocket::bind(bind).await?;
            let target = FrameTarget {
                network: TargetNetwork::Udp,
                destination: ProxyTarget::Ip(echo.local_addr()?),
            };
            client
                .write_all(&encode_frame(1, status, Some(&target), b"ping", false)?)
                .await?;
            let mut packet = [0; 32];
            let (n, addr) = echo.recv_from(&mut packet).await?;
            assert_eq!(&packet[..n], b"ping");
            echo.send_to(b"pong", addr).await?;
            let reply = read_frame(&mut client)
                .await?
                .context("missing mux response")?;
            assert_eq!(reply.target, Some(target));
            assert_eq!(reply.payload, b"pong");
        }
        core.cancel_all_sessions();
        assert!(relay.await?.is_err());
        assert!(read_frame(&mut client).await?.is_none());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    assert!(read_frame(&mut &[0u8][..]).await.is_err());
    Ok(())
}

#[tokio::test]
async fn local_fin_sends_exactly_one_mux_end() -> Result<()> {
    let (mut peer, stream) = tokio::io::duplex(256);
    let (mut user, local) = tokio::io::duplex(256);
    let target = ProxyTarget::Ip("127.0.0.1:443".parse()?);
    let task = tokio::spawn(relay_single_tcp_client_counted(
        stream,
        local,
        target,
        CoreSession::disabled(),
    ));
    user.shutdown().await?;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert_eq!(read_frame(&mut peer).await?.unwrap().status, STATUS_NEW);
        assert_eq!(read_frame(&mut peer).await?.unwrap().status, STATUS_END);
        assert!(read_frame(&mut peer).await?.is_none());
        task.await??;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
