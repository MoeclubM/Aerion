//! Cross-check both sides against the official executable pinned in CI.
//! All listeners and the actual relay destination stay on loopback.
use super::*;
use crate::vmess::{
    VmessClientConfig, VmessServerConfig, run_vmess_client_listener, run_vmess_server,
};
use serde_json::json;
use std::process::{Child, Command};
use tokio::time::{Duration, timeout};

struct Xray(Child);
impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn available_addr() -> Result<SocketAddr> {
    Ok(TcpListener::bind("127.0.0.1:0").await?.local_addr()?)
}

async fn wait_ready(addr: SocketAddr) -> Result<()> {
    timeout(Duration::from_secs(4), async {
        while TcpStream::connect(addr).await.is_err() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("listener did not start")
}

async fn exercise(mode: &str, xray_server: bool, vmess: bool) -> Result<()> {
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    let target = ProxyTarget::Ip(echo_addr);
    let endpoint = available_addr().await?;
    let transport =
        VlessTransportConfig::xhttp(Some("/transport".into()), None, vec![], Some(mode.into()))?;
    let settings = json!({"network":"xhttp","security":"none","xhttpSettings":{"mode":mode,"path":"/transport"}});
    let (protocol, inbound, user) = if vmess {
        (
            "vmess",
            json!({"clients":[{"id":UUID}]}),
            json!({"id":UUID,"security":"aes-128-gcm"}),
        )
    } else {
        (
            "vless",
            json!({"clients":[{"id":UUID}],"decryption":"none"}),
            json!({"id":UUID,"encryption":"none"}),
        )
    };
    let mut servers = tokio::task::JoinSet::new();
    let (config, local) = if xray_server {
        (
            json!({
                "inbounds":[{"listen":"127.0.0.1","port":endpoint.port(),"protocol":protocol,
                    "settings":inbound,"streamSettings":settings}],
                "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
                    {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo_addr.port()},
                    {"action":"block"}
                ]}}]
            }),
            endpoint,
        )
    } else {
        if vmess {
            servers.spawn(run_vmess_server(VmessServerConfig {
                listen: endpoint,
                user_id: UUID.into(),
                users: vec![],
                tls: false,
                cert_path: None,
                key_path: None,
                certificates: vec![],
                key: None,
                transport: transport.clone(),
                ech: None,
            }));
        } else {
            servers.spawn(run_vless_server(VlessServerConfig {
                listen: endpoint,
                user_id: UUID.into(),
                users: vec![],
                tls: false,
                cert_path: PathBuf::new(),
                key_path: PathBuf::new(),
                certificates: vec![],
                key: None,
                flow: String::new(),
                reality: None,
                transport: transport.clone(),
                ech: None,
            }));
        }
        wait_ready(endpoint).await?;
        let socks_addr = available_addr().await?;
        (
            json!({
                "inbounds":[{"listen":"127.0.0.1","port":socks_addr.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
                "outbounds":[{"protocol":protocol,"settings":{"vnext":[{"address":"127.0.0.1","port":endpoint.port(),
                    "users":[user]}]},"streamSettings":settings}]
            }),
            socks_addr,
        )
    };
    let tmp = tempfile::tempdir()?;
    let file = tmp.path().join("config.json");
    std::fs::write(&file, serde_json::to_vec(&config)?)?;
    let _xray = Xray(
        Command::new(std::env::var("XRAY_BIN")?)
            .args(["run", "-c"])
            .arg(&file)
            .spawn()?,
    );
    wait_ready(local).await?;
    // Always enter through the real SOCKS listener, including when Aerion
    // is the client. A direct protocol write would bypass its startup order.
    let socks_addr = if xray_server {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        if vmess {
            servers.spawn(run_vmess_client_listener(
                listener,
                VmessClientConfig {
                    listen: addr,
                    server_host: "127.0.0.1".into(),
                    server_port: local.port(),
                    user_id: UUID.into(),
                    security: "aes-128-gcm".into(),
                    packet_encoding: String::new(),
                    udp: false,
                    tls: false,
                    sni: String::new(),
                    insecure: false,
                    ca_cert_paths: vec![],
                    ca_certificates: vec![],
                    disable_system_roots: false,
                    pinned_cert_sha256: vec![],
                    client_fingerprint: None,
                    transport,
                },
            ));
        } else {
            let client = VlessClientConfig {
                listen: addr,
                server_host: "127.0.0.1".into(),
                server_port: local.port(),
                user_id: UUID.into(),
                tls: false,
                sni: String::new(),
                insecure: false,
                ca_cert_paths: vec![],
                ca_certificates: vec![],
                disable_system_roots: false,
                pinned_cert_sha256: vec![],
                flow: String::new(),
                packet_encoding: String::new(),
                mux: false,
                udp: false,
                client_fingerprint: None,
                reality: None,
                transport,
            };
            servers.spawn(run_vless_client_listener(listener, client, None));
        }
        addr
    } else {
        local
    };
    let exchange = async {
        let mut stream = socks::connect_tcp(socks_addr, &target).await?;
        let bytes = (0..320_017).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        let mut received = vec![0; bytes.len()];
        stream.read_exact(&mut received).await?;
        ensure!(received == bytes, "Xray loopback payload mismatch");
        Ok::<_, anyhow::Error>(())
    };
    let responder = async {
        let (mut socket, _) = echo.accept().await?;
        let mut data = vec![0; 320_017];
        socket.read_exact(&mut data).await?;
        socket.write_all(&data).await?;
        // Hold the destination open until the client confirms receipt.
        Ok::<_, anyhow::Error>(socket)
    };
    tokio::try_join!(exchange, responder)?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the pinned Xray executable from CI"]
async fn xray_split_interop() -> Result<()> {
    for vmess in [false, true] {
        let protocol = if vmess { "VMess" } else { "VLESS" };
        for mode in ["packet-up", "stream-up"] {
            for server in [true, false] {
                let case = format!("XHTTP {protocol} {mode} Xray server={server}");
                eprintln!("{case}");
                timeout(Duration::from_secs(20), exercise(mode, server, vmess))
                    .await
                    .with_context(|| format!("{case} timed out"))?
                    .context(case)?;
            }
        }
    }
    Ok(())
}
