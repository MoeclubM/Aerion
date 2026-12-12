use super::*;

#[test]
fn packet_fragments_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let payload = (0u8..90).collect::<Vec<_>>();
    let frames = encode_packet_fragments(7, 42, &target, &payload, 48)?;
    assert!(frames.len() > 1);

    let mut fragments = HashMap::new();
    let mut complete = None;
    for frame in frames {
        let packet = parse_packet_command(&frame)?;
        if packet.frag_id > 0 {
            assert!(packet.target.is_none());
        }
        complete = push_fragment(&mut fragments, packet)?;
    }

    let packet = complete.context("fragmented packet did not complete")?;
    assert_eq!(packet.assoc_id, 7);
    assert_eq!(packet.target, target);
    assert_eq!(packet.payload, payload);
    assert!(fragments.is_empty());
    Ok(())
}

#[test]
fn packet_parser_rejects_non_first_fragment_address() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let frame = encode_packet_command(7, 42, 2, 1, Some(&target), b"payload")?;
    let error = parse_packet_command(&frame).expect_err("non-first fragment must use none addr");
    assert!(error.to_string().contains("non-first packet fragment"));
    Ok(())
}

#[test]
fn fragment_buffer_rejects_duplicate_fragment() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let frame = encode_packet_command(7, 42, 2, 0, Some(&target), b"payload")?;
    let packet = parse_packet_command(&frame)?;
    let mut fragments = HashMap::new();
    assert!(push_fragment(&mut fragments, packet.clone())?.is_none());
    let error = push_fragment(&mut fragments, packet).expect_err("duplicate fragment must fail");
    assert!(error.to_string().contains("duplicate UDP fragment"));
    Ok(())
}

#[test]
fn heartbeat_zero_disables_interval() {
    assert!(heartbeat_interval(0).is_none());
    assert_eq!(heartbeat_interval(10), Some(Duration::from_secs(10)));
}

#[test]
fn fragment_map_is_capped() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let mut fragments = HashMap::new();
    for packet_id in 0..=MAX_PENDING_PACKETS as u16 {
        let frame = encode_packet_command(7, packet_id, 2, 0, Some(&target), b"p")?;
        let packet = parse_packet_command(&frame)?;
        if packet_id < MAX_PENDING_PACKETS as u16 {
            assert!(push_fragment(&mut fragments, packet)?.is_none());
        } else {
            let error =
                push_fragment(&mut fragments, packet).expect_err("fragment map must be capped");
            assert!(error.to_string().contains("fragment map exceeded"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn socks_udp_accounts_and_releases_both_tuic_modes() -> Result<()> {
    tls::init_crypto();
    for mode in ["native", "quic"] {
        tokio::time::timeout(Duration::from_secs(8), exercise_udp_association(mode))
            .await
            .with_context(|| format!("TUIC {mode} timed out"))??;
    }
    Ok(())
}

async fn exercise_udp_association(mode: &str) -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let uuid = "4315eff7-029b-403a-8766-bfc28d123456";
    let config = TuicServerConfig {
        listen: "127.0.0.1:0".parse()?,
        uuid: uuid.into(),
        password: "secret".into(),
        users: vec![],
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        certificates: vec![cert.cert.pem()],
        key: Some(cert.signing_key.serialize_pem()),
        udp: true,
        congestion_control: "cubic".into(),
        alpn_protocols: vec![],
        heartbeat_interval_secs: 0,
    };
    let endpoint = build_server_endpoint(&config)?;
    let server_core = ProxyCore::from_credentials(uuid, &[]);
    let users = tuic_user_map(&config)?;
    let server = tokio::spawn({
        let endpoint = endpoint.clone();
        let core = server_core.clone();
        async move {
            let connection = endpoint
                .accept()
                .await
                .context("TUIC endpoint closed")?
                .await?;
            handle_tuic_connection(connection, users, true, core).await
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_core = ProxyCore::from_credentials(uuid, &[]);
    let shared = Arc::new(SharedTuicClient::new(TuicClientConfig {
        listen: listener.local_addr()?,
        server_host: "127.0.0.1".into(),
        server_port: endpoint.local_addr()?.port(),
        uuid: uuid.into(),
        password: "secret".into(),
        sni: "localhost".into(),
        insecure: false,
        ca_cert_paths: vec![],
        ca_certificates: vec![cert.cert.pem()],
        disable_system_roots: true,
        pinned_cert_sha256: vec![],
        udp: true,
        udp_relay_mode: mode.into(),
        congestion_control: "cubic".into(),
        alpn_protocols: vec![],
        heartbeat_interval_secs: 0,
    }));
    let mut control = TcpStream::connect(listener.local_addr()?).await?;
    let (local, peer) = listener.accept().await?;
    let client = shared.get_or_connect().await?;
    // Keep a live ID across wraparound and ensure the SOCKS relay skips it.
    let (id, mut reserved) = client.register_udp_session().await?;
    client.inner.next_assoc_id.store(id, Ordering::Relaxed);
    let relay = tokio::spawn(handle_tuic_socks_client(
        local,
        shared,
        true,
        Some(client_core.clone()),
        peer,
    ));
    control.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await?;
    assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let addr = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
    assert_eq!(client.inner.udp_sessions.lock().await.len(), 2);
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(addr).await?;
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let data = vec![0x53; 2301];
    let packet = crate::uot::encode_socks_udp_packet(&ProxyTarget::Ip(echo.local_addr()?), &data)?;
    udp.send(&packet).await?;
    let mut buffer = [0u8; 4096];
    let (n, source) = echo.recv_from(&mut buffer).await?;
    assert_eq!(&buffer[..n], data.as_slice());
    echo.send_to(&buffer[..n], source).await?;
    let n = udp.recv(&mut buffer).await?;
    assert_eq!(&buffer[..n], packet.as_slice());
    assert!(matches!(
        reserved.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    for core in [&client_core, &server_core] {
        let usage = &core.snapshot().await[0];
        assert_eq!(usage.upload_bytes, data.len() as u64);
        assert_eq!(usage.download_bytes, data.len() as u64);
    }
    server_core.cancel_all_sessions();
    let reason = client.inner.connection.closed().await;
    assert!(
        matches!(reason, quinn::ConnectionError::ApplicationClosed(_)),
        "{reason:?}"
    );
    server.await??;
    assert_eq!(control.read(&mut [0; 1]).await?, 0);
    assert!(relay.await?.is_err());
    assert_eq!(client.inner.udp_sessions.lock().await.len(), 1);
    Ok(())
}
