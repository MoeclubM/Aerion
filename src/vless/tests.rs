use super::*;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

#[tokio::test]
async fn revoked_idle_vision_closes_both_tcp_writers() -> Result<()> {
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let local = TcpStream::connect(incoming.local_addr()?).await?;
    let (stream, _) = incoming.accept().await?;
    let outgoing = TcpListener::bind("127.0.0.1:0").await?;
    let remote = TcpStream::connect(outgoing.local_addr()?).await?;
    let (mut target, _) = outgoing.accept().await?;
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vision_server_counted(
        stream,
        remote,
        session,
        parse_uuid(UUID)?,
        Arc::new(VisionControl::default()),
    ));
    core.cancel_all_sessions();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert!(relay.await?.is_err());
        let mut local = local;
        assert_eq!(local.read(&mut [0u8; 1]).await?, 0);
        assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn request_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    write_vless_request(&mut bytes, &parse_uuid(UUID)?, CMD_TCP, &target, "").await?;
    let request = read_vless_request(&mut bytes.as_slice()).await?;
    assert_eq!(request.user, parse_uuid(UUID)?);
    assert_eq!(request.command, CMD_TCP);
    assert_eq!(request.target, target);
    Ok(())
}

mod xray;

#[tokio::test]
async fn udp_does_not_require_one_reply_per_request() -> Result<()> {
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let target = ProxyTarget::Ip(udp.local_addr()?);
    let (mut client, stream) = tokio::io::duplex(256);
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vless_udp(stream, target, session));
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        write_vless_udp_frame(&mut client, b"first").await?;
        write_vless_udp_frame(&mut client, b"second").await?;
        let mut buf = [0; 32];
        let (n, peer) = udp.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], b"first");
        let (n, same) = udp.recv_from(&mut buf).await?;
        assert_eq!(same, peer);
        assert_eq!(&buf[..n], b"second");
        for data in [b"one", b"two", b"end"] {
            udp.send_to(data, peer).await?;
            assert_eq!(read_vless_udp_frame(&mut client).await?.unwrap(), data);
        }
        core.cancel_all_sessions();
        assert!(relay.await?.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 11);
    assert_eq!(stats[0].download_bytes, 9);
    assert!(read_vless_udp_frame(&mut &[0u8][..]).await.is_err());
    Ok(())
}
