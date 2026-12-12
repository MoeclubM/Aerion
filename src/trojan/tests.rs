use super::*;

#[tokio::test]
async fn udp_packet_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let encoded = encode_trojan_udp_packet(&target, b"abc")?;
    let decoded = read_trojan_udp_packet(&mut encoded.as_slice())
        .await?
        .expect("packet");
    assert_eq!(decoded.target, target);
    assert_eq!(decoded.payload, b"abc");
    Ok(())
}

#[test]
fn password_hash_uses_raw_bytes_and_accepts_hex_case() {
    let core = ProxyCore::from_credentials(" secret", &[]);
    let lower = trojan_auth_hex(" secret");
    let mut upper = lower;
    for byte in &mut upper {
        *byte = byte.to_ascii_uppercase();
    }
    assert_eq!(
        lookup_trojan_credential(&core, &lower).as_deref(),
        Some(" secret")
    );
    assert_eq!(
        lookup_trojan_credential(&core, &upper).as_deref(),
        Some(" secret")
    );
    assert!(lookup_trojan_credential(&core, &trojan_auth_hex("secret")).is_none());
}

#[test]
fn default_fallback_is_localhost_http() {
    assert_eq!(
        TrojanServerConfig::default_fallback(),
        "127.0.0.1:80".parse().unwrap()
    );
}

#[tokio::test]
async fn peer_updates_do_not_discard_partial_udp_frames() -> Result<()> {
    let sender = UdpSocket::bind("127.0.0.1:0").await?;
    let destination = UdpSocket::bind("127.0.0.1:0").await?;
    let (tx, rx) = watch::channel(None);
    let (mut writer, mut reader) = tokio::io::duplex(1);
    let target = ProxyTarget::Domain("example.com".into(), 53);
    let frame = encode_trojan_udp_packet(&target, b"reply")?;
    let session = CoreSession::disabled();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tokio::try_join!(
            forward_udp_responses(&mut reader, &sender, rx, &session),
            async {
                writer.write_all(&frame[..4]).await?;
                for _ in 0..20 {
                    tx.send_replace(Some(destination.local_addr()?));
                }
                writer.write_all(&frame[4..]).await?;
                writer.shutdown().await?;
                let mut buf = [0; 128];
                let (n, _) = destination.recv_from(&mut buf).await?;
                assert_eq!(&buf[..n], uot::encode_socks_udp_packet(&target, b"reply")?);
                Ok::<_, anyhow::Error>(())
            }
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}
