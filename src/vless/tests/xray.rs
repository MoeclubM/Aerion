//! Cross-check both sides against the official executable pinned in CI.
//! All listeners and the actual relay destination stay on loopback.
use super::*;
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

async fn exercise(mode: &str, xray_server: bool) -> Result<()> {
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    let target = ProxyTarget::Ip(echo_addr);
    let endpoint = available_addr().await?;
    let transport =
        VlessTransportConfig::xhttp(Some("/transport".into()), None, vec![], Some(mode.into()))?;
    let settings = json!({"network":"xhttp","security":"none","xhttpSettings":{"mode":mode,"path":"/transport"}});
    let mut servers = tokio::task::JoinSet::new();
    let (config, local) = if xray_server {
        (
            json!({
                "inbounds":[{"listen":"127.0.0.1","port":endpoint.port(),"protocol":"vless",
                    "settings":{"clients":[{"id":UUID}],"decryption":"none"},"streamSettings":settings}],
                "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
                    {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo_addr.port()},
                    {"action":"block"}
                ]}}]
            }),
            endpoint,
        )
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
        wait_ready(endpoint).await?;
        let socks_addr = available_addr().await?;
        (
            json!({
                "inbounds":[{"listen":"127.0.0.1","port":socks_addr.port(),"protocol":"socks","settings":{"auth":"noauth"}}],
                "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":endpoint.port(),
                    "users":[{"id":UUID,"encryption":"none"}]}]},"streamSettings":settings}]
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
    let exchange = async {
        let mut stream: BoxedVlessStream = if xray_server {
            let client = VlessClientConfig {
                listen: local,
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
            let mut io = connect_vless_server(&client, None).await?;
            write_vless_request(&mut io, &parse_uuid(UUID)?, CMD_TCP, &target, "").await?;
            io
        } else {
            Box::new(socks::connect_tcp(local, &target).await?)
        };
        let bytes = (0..320_017).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        if xray_server {
            read_vless_response_header(&mut stream).await?;
        }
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
    for mode in ["packet-up", "stream-up"] {
        for server in [true, false] {
            eprintln!("XHTTP {mode} Xray server={server}");
            timeout(Duration::from_secs(20), exercise(mode, server)).await??;
        }
    }
    Ok(())
}
