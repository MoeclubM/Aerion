//! End-to-end tests through the actual SOCKS entrypoints. No public network
//! destinations. Reference executables and network profiles are supplied by CI.
use aerion::{
    ClientConfig, MieruClientConfig, MieruServerConfig, MieruTransport, ProxyCore, ServerConfig,
    padding::PaddingScheme, protocol::ProxyTarget,
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{
    net::SocketAddr,
    process::{Child, Command},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

const USER: &str = "loopback";
const PASS: &str = "loopback-test-only";
const LOCAL: &str = "127.0.0.1:0";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    AnyTls,
    MieruTcp,
    MieruUdp,
}
const LINKS: [Link; 3] = [Link::AnyTls, Link::MieruTcp, Link::MieruUdp];
impl Link {
    fn transport(self) -> MieruTransport {
        if self == Self::MieruUdp {
            MieruTransport::Udp
        } else {
            MieruTransport::Tcp
        }
    }
}

struct Fixture {
    socks: SocketAddr,
    tasks: JoinSet<Result<()>>,
    child: Option<Child>,
    temp: tempfile::TempDir,
    client: ProxyCore,
    server: ProxyCore,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reference {
    Neither,
    Client,
    Server,
}

impl Fixture {
    async fn start(link: Link, reference: Reference) -> Result<Self> {
        Self::start_with_loss(link, reference, false).await
    }

    async fn start_with_loss(link: Link, reference: Reference, drop_open: bool) -> Result<Self> {
        aerion::tls::init_crypto();
        let proxy_ip =
            if reference == Reference::Neither && std::env::var_os("NETWORK_PROFILE").is_some() {
                "127.0.0.2:0"
            } else {
                LOCAL
            };
        let listener = TcpListener::bind(LOCAL).await?;
        let socks = listener.local_addr()?;
        let mut fixture = Self {
            socks,
            tasks: JoinSet::new(),
            child: None,
            temp: tempfile::tempdir()?,
            client: ProxyCore::from_credentials(
                if link == Link::AnyTls { PASS } else { USER },
                &[],
            ),
            server: ProxyCore::from_credentials(PASS, &[]),
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let addr = if link == Link::AnyTls {
            let tcp = TcpListener::bind(proxy_ip).await?;
            let addr = tcp.local_addr()?;
            if reference != Reference::Server {
                fixture.tasks.spawn(aerion::run_server_listener_with_core(
                    tcp,
                    ServerConfig {
                        listen: addr,
                        password: PASS.into(),
                        users: vec![],
                        cert_path: Default::default(),
                        key_path: Default::default(),
                        certificates: vec![cert.cert.pem()],
                        key: Some(cert.signing_key.serialize_pem()),
                        padding_scheme: PaddingScheme::default_lines(),
                        heartbeat_interval_secs: 2,
                        ech: None,
                    },
                    fixture.server.clone(),
                ));
            }
            addr
        } else {
            let config = |addr| MieruServerConfig {
                listen: addr,
                username: USER.into(),
                password: PASS.into(),
                users: vec![],
                mtu: 1400,
                user_hint_mandatory: false,
                transport: link.transport(),
                traffic_pattern: None,
            };
            if link == Link::MieruUdp {
                let udp = UdpSocket::bind(proxy_ip).await?;
                let addr = udp.local_addr()?;
                if reference != Reference::Server {
                    fixture
                        .tasks
                        .spawn(aerion::run_mieru_packet_server_socket_with_core(
                            udp,
                            config(addr),
                            fixture.server.clone(),
                        ));
                }
                addr
            } else {
                let tcp = TcpListener::bind(proxy_ip).await?;
                let addr = tcp.local_addr()?;
                if reference != Reference::Server {
                    fixture
                        .tasks
                        .spawn(aerion::run_mieru_server_listener_with_core(
                            tcp,
                            config(addr),
                            fixture.server.clone(),
                        ));
                }
                addr
            }
        };
        let addr = if drop_open {
            ensure!(link == Link::MieruUdp && reference == Reference::Neither);
            let relay = UdpSocket::bind(LOCAL).await?;
            let listen = relay.local_addr()?;
            fixture.tasks.spawn(async move {
                let mut buf = vec![0; 65536];
                let mut client = None;
                let mut dropped = [false; 2];
                loop {
                    let (n, source) = relay.recv_from(&mut buf).await?;
                    let down = source == addr;
                    if !down {
                        client = Some(source);
                    }
                    let slot = &mut dropped[usize::from(down)];
                    // Drop the first encrypted datagram in each direction.
                    // All other packets pass through the real UDP underlay.
                    if !*slot {
                        *slot = true;
                        continue;
                    }
                    let destination = if down {
                        client.context("unknown client")?
                    } else {
                        addr
                    };
                    relay.send_to(&buf[..n], destination).await?;
                }
            });
            listen
        } else {
            addr
        };
        if reference == Reference::Client {
            drop(listener);
        } else if link == Link::AnyTls {
            fixture.tasks.spawn(aerion::run_client_listener(
                listener,
                ClientConfig {
                    listen: socks,
                    server_host: addr.ip().to_string(),
                    server_port: addr.port(),
                    password: PASS.into(),
                    sni: "localhost".into(),
                    // The reference CLI always generates a fresh, self-signed identity.
                    insecure: reference == Reference::Server,
                    client_fingerprint: None,
                    ca_cert_paths: vec![],
                    ca_certificates: vec![cert.cert.pem()],
                    disable_system_roots: true,
                    pinned_cert_sha256: vec![],
                    padding_scheme: PaddingScheme::default_lines(),
                    heartbeat_interval_secs: 2,
                },
                Some(fixture.client.clone()),
            ));
        } else {
            fixture
                .tasks
                .spawn(aerion::run_mieru_client_listener_with_core(
                    listener,
                    MieruClientConfig {
                        listen: socks,
                        server_host: addr.ip().to_string(),
                        server_port: addr.port(),
                        username: USER.into(),
                        password: PASS.into(),
                        hashed_password: None,
                        mtu: 1400,
                        transport: link.transport(),
                        traffic_pattern: None,
                    },
                    Some(fixture.client.clone()),
                ));
        }
        if reference != Reference::Neither {
            fixture.start_reference(link, reference, addr).await?;
        }
        Ok(fixture)
    }

    async fn start_reference(
        &mut self,
        link: Link,
        reference: Reference,
        addr: SocketAddr,
    ) -> Result<()> {
        let client = reference == Reference::Client;
        let bin = std::path::PathBuf::from(std::env::var("UNDERLAY_BIN")?);
        let listen = if client { self.socks } else { addr };
        let mut cmd = if link == Link::AnyTls {
            let mut c = Command::new(bin.join(if client {
                "anytls-client"
            } else {
                "anytls-server"
            }));
            c.args(["-l", &listen.to_string(), "-p", PASS]);
            if client {
                c.args(["-s", &addr.to_string(), "-sni", "localhost"]);
            }
            c
        } else {
            let binding =
                json!([{"port":addr.port(),"protocol":if link==Link::MieruUdp {"UDP"}else{"TCP"}}]);
            let cfg = if client {
                json!({"profiles":[{"profileName":"test","user":{"name":USER,"password":PASS},
                "servers":[{"ipAddress":addr.ip().to_string(),"portBindings":binding}]}],
                "activeProfile":"test","socks5Port":self.socks.port(),"advancedSettings":{"noCheckUpdate":true},"loggingLevel":"INFO"})
            } else {
                json!({"listenIPAddress":"127.0.0.1","portBindings":binding,"users":[{"name":USER,"password":PASS,"allowLoopbackIP":true}],"loggingLevel":"INFO"})
            };
            let path = self.temp.path().join("config.json");
            std::fs::write(&path, serde_json::to_vec(&cfg)?)?;
            let mut c = Command::new(bin.join(if client { "mieru" } else { "mita" }));
            c.arg("run")
                .env(
                    if client {
                        "MIERU_CONFIG_JSON_FILE"
                    } else {
                        "MITA_CONFIG_JSON_FILE"
                    },
                    path,
                )
                .env("MITA_UDS_PATH", self.temp.path().join("rpc.sock"))
                .env("MITA_INSECURE_UDS", "1");
            c
        };
        self.child = Some(cmd.current_dir(self.temp.path()).spawn()?);
        for _ in 0..100 {
            if let Some(code) = self.child.as_mut().unwrap().try_wait()? {
                anyhow::bail!("reference exited {code}");
            }
            if !client && link == Link::MieruUdp {
                if UdpSocket::bind(listen).await.is_err() {
                    return Ok(());
                }
            } else if TcpStream::connect(listen).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        anyhow::bail!("reference did not bind {listen}")
    }
}

// Keep the target open until the client has checked the final byte.
async fn exchange(socks: SocketAddr, sizes: &[usize]) -> Result<Vec<f64>> {
    let echo = TcpListener::bind(LOCAL).await?;
    let addr = echo.local_addr()?;
    let target = async {
        let (mut socket, _) = echo.accept().await?;
        socket.set_nodelay(true)?;
        let (mut r, mut w) = socket.split();
        tokio::io::copy(&mut r, &mut w).await?;
        Ok::<_, anyhow::Error>(())
    };
    let client = async {
        let mut sock = aerion::socks::connect_tcp(socks, &ProxyTarget::Ip(addr))
            .await
            .context("SOCKS connect")?;
        sock.set_nodelay(true)?;
        let mut samples = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            let data: Vec<_> = (0..size).map(|n| ((n * 31 + i) % 251) as u8).collect();
            let mut out = vec![0; size];
            let start = Instant::now();
            let (mut r, mut w) = sock.split();
            tokio::try_join!(w.write_all(&data), r.read_exact(&mut out))
                .with_context(|| format!("transfer {size}"))?;
            samples.push(start.elapsed().as_secs_f64() * 1000.);
            ensure!(out == data, "corruption at size {size}");
        }
        Ok::<_, anyhow::Error>(samples)
    };
    let (samples, _) = tokio::try_join!(client, target)?;
    Ok(samples)
}

const UDP_SIZES: [usize; 6] = [1, 64, 512, 1200, 1401, 4096];

async fn datagrams(socks: SocketAddr) -> Result<()> {
    datagram_sizes(socks, &UDP_SIZES).await
}

async fn datagram_sizes(socks: SocketAddr, sizes: &[usize]) -> Result<()> {
    let echo = UdpSocket::bind(LOCAL).await?;
    let addr = echo.local_addr()?;
    let assoc = aerion::socks::udp_associate(socks).await?;
    assoc.udp.connect(assoc.bind).await?;
    let mut buffer = vec![0; 65536];
    for &n in sizes {
        let bytes: Vec<u8> = (0..n).map(|i| ((i * 31 + n) % 251) as u8).collect();
        let packet = aerion::uot::encode_socks_udp_packet(&ProxyTarget::Ip(addr), &bytes)?;
        assoc.udp.send(&packet).await?;
        let (len, peer) = echo.recv_from(&mut buffer).await?;
        ensure!(buffer[..len] == bytes, "UDP upload changed at {n}");
        echo.send_to(&bytes, peer).await?;
        let len = assoc.udp.recv(&mut buffer).await?;
        let (source, body) = aerion::uot::parse_socks_udp_packet(&buffer[..len])?;
        ensure!(
            source == ProxyTarget::Ip(addr) && body == bytes,
            "UDP reply changed at {n} from {source:?}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the official upstream executables pinned in CI"]
async fn reference_interop() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .try_init();
    let mut failures = Vec::new();
    for link in LINKS {
        for side in [Reference::Server, Reference::Client] {
            let name = format!("{link:?} upstream={side:?}");
            eprintln!("BEGIN {name}");
            let result = timeout(Duration::from_secs(25), async {
                let f = Fixture::start(link, side).await?;
                exchange(f.socks, &[1, 64, 512, 1400, 16384, 32768, 65535, 131073])
                    .await
                    .context("TCP")?;
                eprintln!("TCP passed {name}");
                datagrams(f.socks).await.context("UDP")?;
                eprintln!("UDP passed {name}");
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("interop timeout")
            .and_then(|r| r);
            if let Err(e) = result {
                eprintln!("FAIL {name}: {e:#}");
                failures.push(name);
            }
        }
    }
    ensure!(failures.is_empty(), "failed cases {failures:?}");
    Ok(())
}

async fn parallel_streams(socks: SocketAddr) -> Result<()> {
    let mut jobs = JoinSet::new();
    for i in 0..4 {
        jobs.spawn(async move { exchange(socks, &[1, 1400 + i, 32768 + 17 * i]).await });
    }
    while let Some(job) = jobs.join_next().await {
        job??;
    }
    Ok(())
}

// Only the proxy endpoint uses 127.0.0.2. The application and echo target
// stay outside both netem queues. Every measurement checks the echoed bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated network namespace with the CI traffic controls"]
async fn network_matrix() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("aerion::mieru=debug")
        .with_ansi(false)
        .try_init();
    let profile = std::env::var("NETWORK_PROFILE")?;
    let bulk = match profile.as_str() {
        "local" => 8 * 1024 * 1024,
        "wan" => 1024 * 1024,
        "mobile" | "narrow" => 256 * 1024,
        _ => anyhow::bail!("unknown profile {profile}"),
    };
    for link in LINKS {
        timeout(Duration::from_secs(100), async {
            let f = Fixture::start(link, Reference::Neither).await?;
            let mut sizes = vec![1];
            sizes.extend([64; 20]);
            sizes.extend([512, 1400, 4096, 16384, 32768, 65535, 131073, bulk]);
            // Keep the first bulk sample comparable with earlier runs. Longer
            // repeats on this same connection include recovery stalls after loss.
            let steady_start=sizes.len();
            let block=if profile=="mobile"{1024*1024}else{bulk};
            sizes.extend([block;3]);
            let elapsed = exchange(f.socks, &sizes)
                .await
                .context("sized TCP transfers")?;
            let mut small = elapsed[1..21].to_vec();
            small.sort_by(f64::total_cmp);
            let mbps = (bulk as f64 * 8.) / (elapsed[steady_start-1] * 1000.);
            let steady_mbps=(block as f64*3.*8.) / (elapsed[steady_start..].iter().sum::<f64>()*1000.);
            let started = Instant::now();
            parallel_streams(f.socks).await.context("parallel TCP")?;
            let parallel_ms = started.elapsed().as_secs_f64() * 1000.;
            datagrams(f.socks).await.context("SOCKS UDP")?;
            println!("SAMPLES {profile} {link:?} bytes={sizes:?} ms={elapsed:?}");
            println!(
                "NETWORK {profile} {link:?} {:.6} {:.6} {mbps:.6} {parallel_ms:.6} {steady_mbps:.6}",
                (small[9] + small[10]) / 2.,
                small[18]
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| format!("{profile} {link:?} timeout"))??;
    }
    Ok(())
}

// Snapshot both ends independently. Framing, padding and retransmissions
// must never be charged to either user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_accounting_and_concurrent_streams() -> Result<()> {
    for link in LINKS {
        timeout(Duration::from_secs(45), async {
            let f = Fixture::start(link, Reference::Neither).await?;
            let sizes = [
                1, 511, 1400, 16383, 16384, 16385, 32767, 32768, 32769, 65534, 65535, 65536, 262145,
            ];
            exchange(f.socks, &sizes).await?;
            parallel_streams(f.socks).await?;
            datagrams(f.socks).await?;
            let parallel: usize = (0..4).map(|i| 1 + 1400 + i + 32768 + 17 * i).sum();
            let expected =
                (sizes.iter().sum::<usize>() + UDP_SIZES.iter().sum::<usize>() + parallel) as u64;
            for (side, core) in [("client", &f.client), ("server", &f.server)] {
                let totals = core.snapshot().await;
                ensure!(totals.len() == 1, "{side} users");
                let row = &totals[0];
                ensure!(
                    (row.upload_bytes, row.download_bytes) == (expected, expected),
                    "{link:?} {side} expected {expected}, up {} down {}",
                    row.upload_bytes,
                    row.download_bytes
                );
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| format!("{link:?} concurrent transfers timed out"))??;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_closes_idle_tcp_and_udp_in_both_directions() -> Result<()> {
    for link in LINKS {
        for client in [true, false] {
            timeout(Duration::from_secs(10), async {
                let f = Fixture::start(link, Reference::Neither).await?;
                let target = TcpListener::bind(LOCAL).await?;
                let mut local =
                    aerion::socks::connect_tcp(f.socks, &ProxyTarget::Ip(target.local_addr()?))
                        .await?;
                let (mut remote, _) = target.accept().await?;
                let mut udp = aerion::socks::udp_associate(f.socks).await?;
                if client {
                    f.client.cancel_all_sessions();
                } else {
                    f.server.cancel_all_sessions();
                }
                for stream in [&mut local, &mut remote, &mut udp.control] {
                    let mut byte = [0];
                    ensure!(
                        stream.read(&mut byte).await? == 0,
                        "unexpected data after revocation"
                    );
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .with_context(|| format!("idle {link:?} cancellation client={client}"))??;
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mieru_udp_recovers_after_loss_on_both_open_paths() -> Result<()> {
    timeout(Duration::from_secs(12), async {
        let fixture = Fixture::start_with_loss(Link::MieruUdp, Reference::Neither, true).await?;
        exchange(fixture.socks, &[1, 1400, 32768, 131073]).await?;
        datagrams(fixture.socks).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

// Hitting an admission limit must not cancel a prior stream or terminate
// the shared listener. Releasing the limit must permit new opens immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_rejected_session_does_not_interrupt_its_siblings() -> Result<()> {
    for link in LINKS {
        timeout(Duration::from_secs(12), async {
            let f = Fixture::start(link, Reference::Neither).await?;
            f.server
                .set_limits(
                    "default",
                    aerion::CoreUserLimits {
                        max_online_sessions: Some(1),
                        ..Default::default()
                    },
                )
                .await?;
            let listener = TcpListener::bind(LOCAL).await?;
            let target = ProxyTarget::Ip(listener.local_addr()?);
            let mut first = aerion::socks::connect_tcp(f.socks, &target).await?;
            let (mut remote, _) = listener.accept().await?;
            ensure!(
                aerion::socks::udp_associate(f.socks).await.is_err(),
                "{link:?} reported success for rejected association"
            );
            f.server.set_limits("default", Default::default()).await?;
            let mut message = [0; 4];
            first.write_all(b"ping").await?;
            remote.read_exact(&mut message).await?;
            ensure!(&message == b"ping");
            remote.write_all(b"pong").await?;
            first.read_exact(&mut message).await?;
            ensure!(&message == b"pong");
            exchange(f.socks, &[64, 65536]).await?;
            datagrams(f.socks).await?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        .with_context(|| format!("{link:?} admission isolation"))??;
    }
    Ok(())
}

// Linux allows a full IPv4 UDP payload (65,507 bytes), including the
// ten-byte SOCKS IPv4 header. Other platforms can set smaller socket limits.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_and_maximum_socks_datagrams_stay_separate() -> Result<()> {
    for link in LINKS {
        timeout(Duration::from_secs(20), async {
            let f = Fixture::start(link, Reference::Neither).await?;
            datagram_sizes(
                f.socks,
                &[0, 1, 8192, 16384, 32767, 32768, 32769, 65497, 64],
            )
            .await
        })
        .await
        .with_context(|| format!("{link:?} large UDP datagrams"))??;
    }
    Ok(())
}
