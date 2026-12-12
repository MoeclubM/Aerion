use crate::core::{CoreSession, ProxyCore};
use crate::padding::PaddingScheme;
use crate::protocol::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, Frame, ProxyTarget,
    decode_target, parse_settings, read_auth_preface_hash, read_frame, resolve_target_addr,
    target_length, target_name, write_frame, write_payload_chunks,
};
use crate::socket_protect;
use crate::task_abort::TaskAbort;
use crate::tls::{self, ServerTlsAcceptor, ServerTlsMaterial, ServerTlsStream, TlsEchServerKeys};
use crate::uot;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::io::{IoSlice, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::{Duration, interval};

const MAX_PENDING_UOT: usize = 256;
const MAX_SESSION_STREAMS: usize = 1024;
const MAX_PENDING_DIALS: usize = 32;
// One incomplete UOT packet (255-byte FQDN plus length fields and payload)
// can be followed by a full AnyTLS frame containing several more packets.
const MAX_UOT_BUFFER: usize =
    1 + 1 + 255 + 2 + 2 + u16::MAX as usize + crate::protocol::MAX_FRAME_PAYLOAD_LEN;

struct StreamControl {
    sender: mpsc::Sender<Vec<u8>>,
    abort: Arc<TaskAbort>,
}

struct ConnectionAbortGuard(Arc<TaskAbort>);

impl Drop for ConnectionAbortGuard {
    fn drop(&mut self) {
        self.0.trigger();
    }
}

impl Drop for StreamControl {
    fn drop(&mut self) {
        self.abort.trigger();
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub password: String,
    pub users: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub padding_scheme: Vec<String>,
    pub heartbeat_interval_secs: u64,
    pub ech: Option<TlsEchServerKeys>,
}

struct EarlyDataTlsStream {
    early_data: Vec<u8>,
    early_pos: usize,
    inner: ServerTlsStream,
}

impl EarlyDataTlsStream {
    fn new(inner: ServerTlsStream, early_data: Vec<u8>) -> Self {
        Self {
            early_data,
            early_pos: 0,
            inner,
        }
    }
}

impl AsyncRead for EarlyDataTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.early_pos < self.early_data.len() {
            let len = buf.remaining().min(self.early_data.len() - self.early_pos);
            let end = self.early_pos + len;
            buf.put_slice(&self.early_data[self.early_pos..end]);
            self.early_pos = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for EarlyDataTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn run_server(config: ServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.password, &config.users);
    run_server_with_core(config, core).await
}

pub async fn run_server_with_core(config: ServerConfig, core: ProxyCore) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Aerion server on {}", config.listen))?;
    run_server_listener_with_core(listener, config, core).await
}

pub async fn run_server_listener(listener: TcpListener, config: ServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.password, &config.users);
    run_server_listener_with_core(listener, config, core).await
}

pub async fn run_server_listener_with_core(
    listener: TcpListener,
    config: ServerConfig,
    core: ProxyCore,
) -> Result<()> {
    ensure!(
        config.heartbeat_interval_secs > 0,
        "AnyTLS heartbeat interval must be positive"
    );
    let tls_config = tls::build_server_tls_acceptor(&ServerTlsMaterial {
        cert_path: tls::present_path(&config.cert_path).map(PathBuf::from),
        key_path: tls::present_path(&config.key_path).map(PathBuf::from),
        certificates: config.certificates.clone(),
        key: config.key.clone(),
        label: "AnyTLS server TLS".to_string(),
        alpn_protocols: Vec::new(),
        early_data: false,
        ech: config.ech.clone(),
    })?;
    let acceptor = tls_config;
    let padding = PaddingScheme::from_lines(config.padding_scheme.clone())?;
    tracing::info!("server listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Aerion client")?;
        let _ = stream.set_nodelay(true);
        let acceptor = acceptor.clone();
        let padding = padding.clone();
        let core = core.clone();
        let heartbeat_interval_secs = config.heartbeat_interval_secs;
        tokio::spawn(async move {
            if let Err(error) = handle_client(
                stream,
                acceptor,
                padding,
                core,
                heartbeat_interval_secs,
                peer,
            )
            .await
            {
                tracing::warn!("client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_client(
    stream: TcpStream,
    acceptor: ServerTlsAcceptor,
    padding: PaddingScheme,
    core: ProxyCore,
    heartbeat_interval_secs: u64,
    peer: SocketAddr,
) -> Result<()> {
    let (tls_stream, session) = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, async {
        let mut tls_stream = acceptor.accept(stream).await.context("accept TLS client")?;
        let mut early_data = Vec::new();
        if let Some(mut data) = tls_stream.rustls_early_data() {
            data.read_to_end(&mut early_data)
                .context("read TLS early data")?;
        }
        let mut tls_stream = EarlyDataTlsStream::new(tls_stream, early_data);
        let hash = read_auth_preface_hash(&mut tls_stream).await?;
        let session = core.authenticate_password_hash_from(&hash, peer).await?;
        Ok::<_, anyhow::Error>((tls_stream, session))
    })
    .await
    .context("AnyTLS authentication timed out")??;
    let connection = ConnectionAbortGuard(Arc::new(TaskAbort::new()));
    tokio::select! {
        _ = session.cancelled() => bail!("core session cancelled"),
        result = serve_session(tls_stream, padding, session.clone(), heartbeat_interval_secs, connection.0.clone()) => result,
    }
}

async fn serve_session(
    tls_stream: EarlyDataTlsStream,
    padding: PaddingScheme,
    session: CoreSession,
    heartbeat_interval_secs: u64,
    connection_abort: Arc<TaskAbort>,
) -> Result<()> {
    let (mut reader, writer) = split(tls_stream);
    let writer = Arc::new(Mutex::new(writer));
    let mut received_settings = false;
    let mut pending = HashMap::<u32, Vec<u8>>::new();
    // A subset of pending SYNs, counted separately to keep the UOT limit.
    let mut pending_uot = HashSet::new();
    let mut streams: HashMap<u32, StreamControl> = HashMap::new();
    let dial_budget = Arc::new(Semaphore::new(MAX_PENDING_DIALS));
    let mut heartbeat = interval(Duration::from_secs(heartbeat_interval_secs));
    heartbeat.tick().await;

    loop {
        let frame = {
            let next_frame = read_frame(&mut reader);
            tokio::pin!(next_frame);
            loop {
                tokio::select! {
                    _ = session.cancelled() => bail!("core session cancelled"),
                    frame = &mut next_frame => break frame?,
                    _ = heartbeat.tick() => {
                        streams.retain(|_, control| !control.abort.is_triggered());
                        if received_settings {
                            let mut writer = writer.lock().await;
                            write_frame(&mut *writer, CMD_HEART_REQUEST, 0, &[]).await?;
                        }
                    }
                }
            }
        };
        match frame.cmd {
            CMD_SYN => {
                ensure!(
                    streams.len() + pending.len() < MAX_SESSION_STREAMS,
                    "AnyTLS session stream limit exceeded"
                );
                if !received_settings {
                    let mut writer = writer.lock().await;
                    write_frame(&mut *writer, CMD_ALERT, 0, b"client did not send settings")
                        .await?;
                    bail!("client did not send settings before SYN");
                }
                ensure!(
                    !streams.contains_key(&frame.stream_id)
                        && !pending.contains_key(&frame.stream_id),
                    "duplicate AnyTLS stream id"
                );
                pending.insert(frame.stream_id, Vec::new());
            }
            CMD_PSH if streams.contains_key(&frame.stream_id) => {
                let sender = streams
                    .get(&frame.stream_id)
                    .expect("stream key exists")
                    .sender
                    .clone();
                if sender.send(frame.payload).await.is_err() {
                    streams.remove(&frame.stream_id);
                }
            }
            CMD_PSH if pending.contains_key(&frame.stream_id) => {
                let stream_id = frame.stream_id;
                let mut payload = pending
                    .remove(&stream_id)
                    .expect("pending stream id exists");
                // PSH is a byte stream. A SOCKS address, the optional UOT
                // request, and the first application write can split anywhere.
                if payload.is_empty() {
                    payload = frame.payload;
                } else {
                    ensure!(
                        payload.len() + frame.payload.len() <= MAX_UOT_BUFFER,
                        "pending stream header buffer exceeded"
                    );
                    payload.extend_from_slice(&frame.payload);
                }
                let result = async {
                    if !target_length(&payload)?.is_some_and(|n| payload.len() >= n) {
                        pending.insert(stream_id, payload);
                        return Ok::<_, anyhow::Error>(None);
                    }
                    let (target, initial) = decode_target(&payload)?;
                    if uot::is_magic_target(&target)
                        && !uot::is_legacy_magic_target(&target)
                        && !uot::v2_request_complete(initial)?
                    {
                        pending_uot.insert(stream_id);
                        ensure!(
                            pending_uot.len() <= MAX_PENDING_UOT,
                            "pending UOT stream map exceeded"
                        );
                        pending.insert(stream_id, payload);
                        return Ok(None);
                    }
                    open_stream(
                        Frame {
                            cmd: CMD_PSH,
                            stream_id,
                            payload,
                        },
                        writer.clone(),
                        session.clone(),
                        connection_abort.clone(),
                        dial_budget.clone(),
                    )
                    .await
                    .map(Some)
                }
                .await;
                match result {
                    Ok(None) => continue,
                    Ok(Some((id, control))) => {
                        streams.insert(id, control);
                    }
                    Err(error) => {
                        // A malformed stream or failed UDP dial must not strand
                        // the opener or tear down unrelated streams.
                        let detail = format!("{error:#}");
                        let bytes = detail.as_bytes();
                        let mut writer = writer.lock().await;
                        write_frame(
                            &mut *writer,
                            CMD_SYNACK,
                            stream_id,
                            &bytes[..bytes.len().min(4096)],
                        )
                        .await?;
                    }
                }
                pending_uot.remove(&stream_id);
            }
            CMD_FIN => {
                streams.remove(&frame.stream_id);
                pending.remove(&frame.stream_id);
                pending_uot.remove(&frame.stream_id);
            }
            CMD_HEART_REQUEST => {
                let mut writer = writer.lock().await;
                write_frame(&mut *writer, CMD_HEART_RESPONSE, frame.stream_id, &[]).await?;
            }
            CMD_SETTINGS => {
                let settings = parse_settings(&frame.payload);
                received_settings = true;
                if settings.get("padding-md5").map(String::as_str) != Some(padding.md5()) {
                    let mut writer = writer.lock().await;
                    write_frame(
                        &mut *writer,
                        CMD_UPDATE_PADDING_SCHEME,
                        0,
                        padding.raw_text().as_bytes(),
                    )
                    .await?;
                }
                let mut writer = writer.lock().await;
                write_frame(&mut *writer, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
            }
            CMD_WASTE | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME => {}
            CMD_ALERT => {
                bail!("client alert: {}", String::from_utf8_lossy(&frame.payload));
            }
            _ => {}
        }
    }
}

async fn open_stream(
    frame: Frame,
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    dial_budget: Arc<Semaphore>,
) -> Result<(u32, StreamControl)> {
    let stream_id = frame.stream_id;
    let (target, initial_payload) = decode_target(&frame.payload)?;
    if uot::is_magic_target(&target) {
        return open_uot_stream(
            stream_id,
            &target,
            initial_payload,
            writer,
            session,
            connection_abort,
        )
        .await;
    }
    let (sender, receiver) = mpsc::channel::<Vec<u8>>(32);
    let abort = Arc::new(TaskAbort::new());
    if !initial_payload.is_empty() {
        sender
            .send(initial_payload.to_vec())
            .await
            .context("queue initial stream payload")?;
    }
    let task_abort = abort.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = run_tcp_stream(stream_id, target, writer, session, connection_abort.clone(), task_abort.clone(), receiver, dial_budget) => result,
        };
        task_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("open stream {stream_id} failed: {error:#}");
        }
    });
    Ok((stream_id, StreamControl { sender, abort }))
}

async fn run_tcp_stream(
    stream_id: u32,
    target: ProxyTarget,
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    abort: Arc<TaskAbort>,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    dial_budget: Arc<Semaphore>,
) -> Result<()> {
    let remote = match tokio::select! {
        biased;
        _ = abort.cancelled() => return Ok(()),
        remote = tokio::time::timeout(Duration::from_secs(15), async {
            let _permit = dial_budget.acquire_owned().await.context("AnyTLS dial budget closed")?;
            ensure!(!abort.is_triggered(), "AnyTLS stream cancelled");
            socket_protect::connect_proxy_target(&target).await
        }) => match remote {
            Ok(res) => res,
            Err(_) => {
                let err = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("AnyTLS dial {} timed out", target_name(&target)),
                );
                Err(err).context("AnyTLS dial timed out")
            }
        },
    } {
        Ok(remote) => remote,
        Err(error) => {
            let mut writer = tokio::select! {
                biased;
                _ = abort.cancelled() => return Ok(()),
                writer = writer.lock() => writer,
            };
            let detail = format!("{error:#}");
            let detail_bytes = &detail.as_bytes()[..detail.len().min(4096)];
            write_frame(&mut *writer, CMD_SYNACK, stream_id, detail_bytes).await?;
            return Err(error);
        }
    };
    let _ = remote.set_nodelay(true);
    {
        let mut writer = tokio::select! {
            biased;
            _ = abort.cancelled() => return Ok(()),
            writer = writer.lock() => writer,
        };
        write_frame(&mut *writer, CMD_SYNACK, stream_id, &[]).await?;
    }
    let (mut remote_reader, mut remote_writer) = remote.into_split();
    tracing::info!("opened stream {stream_id} to {}", target_name(&target));

    let sent_fin = Arc::new(AtomicBool::new(false));
    let downlink_writer = writer.clone();
    let downlink_sent_fin = sent_fin.clone();
    let downlink_session = session.clone();
    let downlink_abort = abort.clone();
    let downlink_connection_abort = connection_abort.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = downlink_connection_abort.cancelled() => Ok(()),
            result = async {
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let read = tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok::<(), anyhow::Error>(()),
                    read = remote_reader.read(&mut buffer) => match read {
                        Ok(read) => read,
                        Err(error) => {
                            if !downlink_sent_fin.swap(true, Ordering::AcqRel) {
                                let mut writer = downlink_writer.lock().await;
                                let _ = write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await;
                            }
                            return Err(error).context("read target payload");
                        }
                    }
                };
                if read == 0 {
                    if !downlink_sent_fin.swap(true, Ordering::AcqRel) {
                        let mut writer = downlink_writer.lock().await;
                        write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await?;
                    }
                    return Ok(());
                }
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_session.record_download(read) => result?,
                }
                {
                    let mut writer = tokio::select! {
                        _ = downlink_abort.cancelled() => return Ok(()),
                        writer = downlink_writer.lock() => writer,
                    };
                    // A stream FIN cannot cancel a partially written mux frame.
                    // Only closing the whole TLS connection may interrupt it.
                    write_payload_chunks(&mut *writer, stream_id, &buffer[..read]).await?;
                }
            }
            } => result,
        };
        downlink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("stream {stream_id} downlink failed: {error:?}");
        }
    });

    let uplink_session = session;
    let uplink_abort = abort.clone();
    let result = tokio::select! {
        _ = connection_abort.cancelled() => Ok(()),
        _ = uplink_abort.cancelled() => Ok(()),
        result = async {
        while let Some(payload) = receiver.recv().await {
            uplink_session.record_upload(payload.len()).await?;
            remote_writer
                .write_all(&payload)
                .await
                .context("write target payload")?;
        }
        Ok::<(), anyhow::Error>(())
        } => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
    uplink_abort.trigger();
    if let Err(error) = result {
        if !connection_abort.is_triggered() && !sent_fin.swap(true, Ordering::AcqRel) {
            let mut writer = writer.lock().await;
            let _ = write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await;
        }
        tracing::warn!("stream {stream_id} uplink failed: {error:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;

async fn open_uot_stream(
    stream_id: u32,
    target: &ProxyTarget,
    initial_payload: &[u8],
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
) -> Result<(u32, StreamControl)> {
    let (request, initial_packet) = uot::decode_request_for_target(target, initial_payload)?;
    let udp = socket_protect::bind_dual_stack_udp()
        .await
        .context("bind AnyTLS UOT UDP socket")?;
    if request.is_connect {
        let target = resolve_target_addr(&request.destination).await?;
        socket_protect::connect_dual_stack(&udp, target)
            .await
            .with_context(|| format!("connect UDP socket to {target}"))?;
    }
    {
        let mut writer = writer.lock().await;
        write_frame(&mut *writer, CMD_SYNACK, stream_id, &[]).await?;
    }
    let udp = Arc::new(udp);
    let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(32);
    let abort = Arc::new(TaskAbort::new());
    tracing::info!("opened UOT stream {stream_id}");
    let is_connect = request.is_connect;

    if !initial_packet.is_empty() {
        sender
            .send(initial_packet.to_vec())
            .await
            .context("queue initial legacy UOT packet")?;
    }

    let uplink_udp = udp.clone();
    let request = Arc::new(request);
    let uplink_session = session.clone();
    let uplink_abort = abort.clone();
    let uplink_connection_abort = connection_abort.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = uplink_connection_abort.cancelled() => Ok(()),
            _ = uplink_abort.cancelled() => Ok(()),
            result = async {
            let mut pending = bytes::BytesMut::new();
            loop {
                let packet = tokio::select! {
                    _ = uplink_abort.cancelled() => break,
                    packet = receiver.recv() => {
                        let Some(packet) = packet else {
                            break;
                        };
                        packet
                    }
                };
                ensure!(
                    pending.len() + packet.len() <= MAX_UOT_BUFFER,
                    "pending UOT buffer exceeded"
                );
                pending.extend_from_slice(&packet);
                while let Some((target, payload)) =
                    uot::next_stream_packet(&request, &mut pending)?
                {
                    uplink_session.record_upload(payload.len()).await?;
                    if request.is_connect {
                        let sent = uplink_udp
                            .send(&payload)
                            .await
                            .context("send connected UDP payload")?;
                        if sent != payload.len() {
                            bail!("short UDP send: expected {}, wrote {}", payload.len(), sent);
                        }
                    } else {
                        let target = resolve_target_addr(&target).await?;
                        let sent =
                            socket_protect::send_to_dual_stack(&uplink_udp, &payload, target)
                                .await
                                .with_context(|| format!("send UDP payload to {target}"))?;
                        if sent != payload.len() {
                            bail!("short UDP send: expected {}, wrote {}", payload.len(), sent);
                        }
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
            } => result,
        };
        uplink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("UOT stream {stream_id} uplink failed: {error:?}");
        }
    });

    let downlink_udp = udp.clone();
    let downlink_writer = writer.clone();
    let downlink_session = session;
    let downlink_abort = abort.clone();
    tokio::spawn(async move {
        let result: Result<()> = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = async {
            let mut buffer = vec![0u8; u16::MAX as usize];
            loop {
                let (read, source) = tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    received = async {
                        if is_connect {
                            let read = downlink_udp
                                .recv(&mut buffer)
                                .await
                                .context("receive connected UDP payload")?;
                            let source = downlink_udp.peer_addr().context("read UDP peer address")?;
                            Ok::<_, anyhow::Error>((read, source))
                        } else {
                            let (read, source) = downlink_udp
                                .recv_from(&mut buffer)
                                .await
                                .context("receive UDP payload")?;
                            Ok((read, source))
                        }
                    } => received?,
                };
                let packet = if is_connect {
                    uot::encode_connect_packet(&buffer[..read])?
                } else {
                    uot::encode_associate_packet(&ProxyTarget::Ip(source), &buffer[..read])?
                };
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_session.record_download(read) => result?,
                }
                {
                    let mut writer = tokio::select! {
                        _ = downlink_abort.cancelled() => return Ok(()),
                        writer = downlink_writer.lock() => writer,
                    };
                    write_payload_chunks(&mut *writer, stream_id, &packet).await?;
                }
            }
            } => result,
        };
        downlink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("UOT stream {stream_id} downlink failed: {error:?}");
        }
    });

    Ok((stream_id, StreamControl { sender, abort }))
}
