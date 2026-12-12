use super::*;

#[test]
fn transport_alpn_matches_wire_protocol() -> Result<()> {
    for (network, expected) in [
        ("tcp", Vec::new()),
        ("ws", vec![b"http/1.1".to_vec()]),
        ("httpupgrade", vec![b"http/1.1".to_vec()]),
        ("xhttp", vec![b"http/1.1".to_vec()]),
        ("h2", vec![b"h2".to_vec()]),
        ("grpc", vec![b"h2".to_vec()]),
    ] {
        let transport = VlessTransportConfig::from_network(network, None, None, vec![])?;
        assert_eq!(transport.alpn_protocols(), expected, "{network}");
    }
    Ok(())
}

#[test]
fn explicit_alpn_cannot_override_http_transport_protocol() -> Result<()> {
    let ws = VlessTransportConfig::websocket(None, None, vec![]);
    let http1 = vec![b"http/1.1".to_vec()];
    assert_eq!(ws.resolve_alpn_protocols(vec![])?, http1);
    assert_eq!(ws.resolve_alpn_protocols(http1.clone())?, http1);
    assert!(ws.resolve_alpn_protocols(vec![b"h2".to_vec()]).is_err());
    assert!(
        ws.resolve_alpn_protocols(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .is_err()
    );
    let raw = VlessTransportConfig::tcp();
    assert_eq!(
        raw.resolve_alpn_protocols(vec![b"custom".to_vec()])?,
        vec![b"custom".to_vec()]
    );
    Ok(())
}

#[test]
fn grpc_service_name_maps_to_tun_path() {
    let transport = VlessTransportConfig::grpc(Some("TunService".to_string()), None, vec![]);
    assert_eq!(transport.path, "/TunService/Tun");
}

#[test]
fn grpc_xray_style_path_uses_stream_before_pipe() {
    let transport =
        VlessTransportConfig::grpc(Some("/my/service/Tun|TunMulti".to_string()), None, vec![]);
    assert_eq!(transport.path, "/my/service/Tun");
}

#[test]
fn xhttp_accepts_auto_as_stream_one() -> Result<()> {
    let transport = VlessTransportConfig::xhttp(
        Some("x".to_string()),
        None,
        vec![],
        Some("auto".to_string()),
    )?;
    assert_eq!(transport.kind, VlessTransportKind::Xhttp);
    assert_eq!(transport.path, "/x");
    assert_eq!(transport.mode, "stream-one");
    Ok(())
}

#[test]
fn xhttp_requires_explicit_split_mode_and_rejects_unknown_modes() -> Result<()> {
    for mode in ["stream-up", "packet-up"] {
        let transport = VlessTransportConfig::xhttp(None, None, vec![], Some(mode.into()))?;
        assert!(transport.split_http());
        assert_eq!(transport.mode, mode);
    }
    assert!(normalize_xhttp_mode(Some("broken".into())).is_err());
    Ok(())
}

#[test]
fn splithttp_is_stream_one_xhttp_alias() -> Result<()> {
    let transport =
        VlessTransportConfig::from_network("splithttp", Some("/split".to_string()), None, vec![])?;
    assert_eq!(transport.kind, VlessTransportKind::Xhttp);
    assert_eq!(transport.path, "/split");
    assert_eq!(transport.mode, "stream-one");
    Ok(())
}
