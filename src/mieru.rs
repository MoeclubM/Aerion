use crate::core::{CoreSession, CoreUser, ProxyCore, relay_bidirectional_counted};
use crate::protocol::{ProxyTarget, canonicalize_socket_addr, resolve_target_addr, target_name};
use crate::socket_protect;
use crate::task_abort::TaskAbort;
use crate::uot;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;

#[cfg(test)]
use wire::encode_mieru_packet_segment;
mod congestion;
mod crypto;
mod pattern;
mod socks;
mod wire;

use congestion::Cubic;
use crypto::{
    MieruCipher, check_user_from_hint, current_mieru_key, hash_mieru_password, mieru_key_epoch,
};
pub use pattern::{
    MieruNoncePattern, MieruNonceType, MieruPaddingPattern, MieruTcpFragment, MieruTrafficPattern,
};
use pattern::{random_padding, write_with_possible_fragment};
use socks::{
    SOCKS_CMD_CONNECT, SOCKS_CMD_UDP_ASSOCIATE, SOCKS_NO_ACCEPTABLE, SOCKS_NO_AUTH, SOCKS_VERSION,
    SocksRequest, read_packet_over_stream, read_socks_greeting, read_socks_request,
    read_socks_request_raw, read_socks_response_raw, write_packet_over_stream,
    write_socks_reply_with_bind,
};
use wire::{
    ACK_CLIENT_TO_SERVER, ACK_SERVER_TO_CLIENT, ACK_WINDOW_SIZE, CLOSE_CONN_REQUEST,
    CLOSE_CONN_RESPONSE, CLOSE_SESSION_REQUEST, CLOSE_SESSION_RESPONSE, DATA_CLIENT_TO_SERVER,
    DATA_SERVER_TO_CLIENT, MAX_PDU, MAX_SESSION_OPEN_PAYLOAD, MieruDataAckMetadata, MieruMetadata,
    MieruReplayCache, MieruSegment, MieruSessionMetadata, OPEN_SESSION_REQUEST,
    OPEN_SESSION_RESPONSE, PACKET_METADATA_LEN, PACKET_OVERHEAD, PACKET_RETRANSMIT_INTERVAL_MS,
    STATUS_OK, decode_mieru_packet_segment, decode_mieru_packet_segment_for_server,
    read_first_server_segment, read_mieru_segment,
};

pub const MIERU_DEFAULT_MTU: usize = 1400;
const DEFAULT_MTU: usize = MIERU_DEFAULT_MTU;
const NONCE_LEN: usize = 24;
const AEAD_OVERHEAD: usize = 16;
pub const MIERU_KEY_LEN: usize = 32;
const KEY_LEN: usize = MIERU_KEY_LEN;
const KEY_ITER: usize = 64;
const KEY_REFRESH_SECS: u64 = 120;
const MAX_PENDING_SEGMENTS: usize = 1024;
const SESSION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const SESSION_HEARTBEAT_JITTER_MS: i32 = 1000;
const SESSION_CLEAN_INTERVAL: Duration = Duration::from_secs(5);
const PACKET_TX_COUNT_LIMIT: u8 = 20;
const PACKET_SOCKET_BUFFER: usize = 4 * 1024 * 1024;
const MAX_PACKET_PEERS: usize = 1024;
const PACKET_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SESSION_RECEIVE_BYTES: usize = 1024 * 1024;
const RECEIVE_ITEM_OVERHEAD: usize = std::mem::size_of::<ReceivedPayload>() + 64;

#[derive(Clone, Debug)]
pub struct MieruUser {
    pub username: String,
    pub password: String,
    pub hashed_password: Option<[u8; MIERU_KEY_LEN]>,
}

#[derive(Clone, Debug)]
pub struct MieruClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub hashed_password: Option<[u8; MIERU_KEY_LEN]>,
    pub mtu: usize,
    pub transport: MieruTransport,
    pub traffic_pattern: Option<MieruTrafficPattern>,
}

#[derive(Clone, Debug)]
pub struct MieruServerConfig {
    pub listen: SocketAddr,
    pub username: String,
    pub password: String,
    pub users: Vec<MieruUser>,
    pub mtu: usize,
    pub user_hint_mandatory: bool,
    pub transport: MieruTransport,
    pub traffic_pattern: Option<MieruTrafficPattern>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MieruTransport {
    Tcp,
    Udp,
}

#[derive(Clone, Debug)]
struct MieruUserSecret {
    username: String,
    password: String,
    hashed_password: [u8; KEY_LEN],
}

struct MieruStreamWriter<W = OwnedWriteHalf> {
    inner: W,
    cipher: Option<MieruCipher>,
    traffic_pattern: Option<MieruTrafficPattern>,
    buffer: Vec<u8>,
}

struct MieruPacketWriter {
    socket: Arc<UdpSocket>,
    // Store the socket-ready address, including v4-mapped v6 when needed.
    // The receiver keeps the canonical address for candidate comparisons.
    wire_peer: Option<SocketAddr>,
    candidates: Vec<SocketAddr>,
    cipher: MieruCipher,
    mtu: usize,
    traffic_pattern: Option<MieruTrafficPattern>,
    family_fallback: bool,
    packet: Vec<u8>,
}

struct MieruPacketPeer {
    cipher: MieruCipher,
    user: MieruUserSecret,
    writer: Arc<Mutex<MieruAnyWriter>>,
    key_epoch: u64,
    last_rx: Instant,
}

impl MieruPacketPeer {
    fn decode(
        &mut self,
        packet: &[u8],
        key_epoch: u64,
        user_hint_mandatory: bool,
        replay: &MieruReplayCache,
    ) -> Result<MieruSegment> {
        ensure!(
            self.key_epoch == key_epoch,
            "Mieru cached key epoch expired"
        );
        ensure!(
            packet.len() >= PACKET_METADATA_LEN,
            "Mieru packet is too short"
        );
        ensure!(
            !user_hint_mandatory
                || check_user_from_hint(self.user.username.as_bytes(), &packet[..NONCE_LEN]),
            "Mieru UDP user hint did not match cached user"
        );
        let segment = decode_mieru_packet_segment(&mut self.cipher, packet)?;
        if segment.metadata.protocol() == OPEN_SESSION_REQUEST {
            replay.check_and_store(&packet[..PACKET_METADATA_LEN])?;
        }
        self.last_rx = Instant::now();
        Ok(segment)
    }
}

fn configure_mieru_packet_socket(socket: &UdpSocket) -> Result<()> {
    let socket = socket2::SockRef::from(socket);
    socket
        .set_recv_buffer_size(PACKET_SOCKET_BUFFER)
        .context("set Mieru UDP receive buffer")?;
    socket
        .set_send_buffer_size(PACKET_SOCKET_BUFFER)
        .context("set Mieru UDP send buffer")?;
    Ok(())
}

enum MieruAnyWriter {
    Stream(MieruStreamWriter),
    Packet(MieruPacketWriter),
}

pub struct MieruSession {
    inbound: mpsc::UnboundedReceiver<ReceivedPayload>,
    outbound: mpsc::UnboundedSender<SessionCommand>,
    read_buffer: Vec<u8>,
    read_pos: usize,
    read_permit: Option<OwnedSemaphorePermit>,
    receive_flow: Option<(Arc<ReceiveFlow>, u8)>,
    close_sent: bool,
    write_limit: usize,
    send_budget: Arc<Semaphore>,
    send_permit: Option<
        Pin<
            Box<
                dyn Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>> + Send,
            >,
        >,
    >,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckTiming {
    Delayed,
    Immediate,
    WindowReopened,
}

#[derive(Debug)]
enum SessionCommand {
    Data(Vec<u8>, OwnedSemaphorePermit),
    SendSegment(MieruSegment),
    SendAck {
        protocol: u8,
        timing: AckTiming,
    },
    PeerAck {
        un_ack_seq: u32,
        window_size: u16,
        piggyback: bool,
    },
    Close,
    // The remote already closed the session. Stop queued retransmissions
    // even if a local SOCKS task still holds a sender.
    PeerClosed,
}

#[derive(Clone)]
struct ClientUnderlay {
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    reliable: bool,
    closed: Arc<Mutex<Option<String>>>,
    had_session: Arc<AtomicBool>,
    abort: Arc<TaskAbort>,
}

struct SharedMieruClientSession {
    config: MieruClientConfig,
    underlay: Mutex<Option<ClientUnderlay>>,
}

#[derive(Clone)]
struct MieruSessionEntry {
    inbound: mpsc::UnboundedSender<ReceivedPayload>,
    outbound: mpsc::UnboundedSender<SessionCommand>,
    ordered: bool,
    recv: Arc<Mutex<MieruReceiveState>>,
    flow: Arc<ReceiveFlow>,
    writer: Arc<Mutex<MieruAnyWriter>>,
}

#[derive(Debug, Default)]
struct MieruReceiveState {
    next_seq: u32,
    pending: BTreeMap<u32, ReceivedPayload>,
}

#[derive(Debug)]
struct ReceivedPayload {
    payload: Vec<u8>,
    permit: OwnedSemaphorePermit,
}

struct ReceiveFlow {
    budget: Arc<Semaphore>,
    pending: AtomicU32,
    un_ack_seq: AtomicU32,
    window: AtomicU32,
    packet_size: usize,
    refresh_lock: std::sync::Mutex<()>,
}

impl ReceiveFlow {
    fn new(mtu: usize) -> Arc<Self> {
        let flow = Arc::new(Self {
            budget: Arc::new(Semaphore::new(SESSION_RECEIVE_BYTES)),
            pending: AtomicU32::new(0),
            un_ack_seq: AtomicU32::new(0),
            window: AtomicU32::new(0),
            packet_size: mtu.saturating_sub(PACKET_OVERHEAD).clamp(1, MAX_PDU)
                + AEAD_OVERHEAD
                + RECEIVE_ITEM_OVERHEAD,
            refresh_lock: std::sync::Mutex::new(()),
        });
        flow.refresh();
        flow
    }

    fn refresh(&self) -> (u32, u32) {
        let _guard = self
            .refresh_lock
            .lock()
            .expect("Mieru receive window lock poisoned");
        let window = (self.budget.available_permits() / self.packet_size).min(
            usize::from(ACK_WINDOW_SIZE)
                .saturating_sub(self.pending.load(Ordering::Relaxed) as usize),
        ) as u32;
        (self.window.swap(window, Ordering::Relaxed), window)
    }

    fn ack(&self, mut ack: MieruDataAckMetadata) -> MieruDataAckMetadata {
        ack.un_ack_seq = self.un_ack_seq.load(Ordering::Relaxed);
        ack.window_size = self.refresh().1 as u16;
        ack
    }

    fn reserve_packet(&self, payload: Vec<u8>, reordered: bool) -> Option<ReceivedPayload> {
        let bytes = u32::try_from(payload.capacity().checked_add(RECEIVE_ITEM_OVERHEAD)?).ok()?;
        // Keep room for a missing head packet. Otherwise a full reorder queue
        // could prevent the very packet needed to drain it from being accepted.
        let headroom = if reordered {
            (u16::MAX as usize + AEAD_OVERHEAD + RECEIVE_ITEM_OVERHEAD) as u32
        } else {
            0
        };
        let mut reservation = self
            .budget
            .clone()
            .try_acquire_many_owned(bytes + headroom)
            .ok()?;
        let permit = reservation.split(bytes as usize)?;
        Some(ReceivedPayload { payload, permit })
    }

    async fn reserve_stream(&self, payload: Vec<u8>) -> Result<ReceivedPayload> {
        let bytes = payload
            .capacity()
            .checked_add(RECEIVE_ITEM_OVERHEAD)
            .context("Mieru receive size overflow")?;
        ensure!(
            bytes <= SESSION_RECEIVE_BYTES,
            "Mieru receive payload exceeds buffer budget"
        );
        let permit = self
            .budget
            .clone()
            .acquire_many_owned(bytes as u32)
            .await
            .context("Mieru receive budget closed")?;
        Ok(ReceivedPayload { payload, permit })
    }
}

type MieruSessionMap = Arc<Mutex<HashMap<u32, MieruSessionEntry>>>;

impl MieruUser {
    pub fn password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            hashed_password: None,
        }
    }

    pub fn hashed_password(
        username: impl Into<String>,
        hashed_password: [u8; MIERU_KEY_LEN],
    ) -> Self {
        Self {
            username: username.into(),
            password: String::new(),
            hashed_password: Some(hashed_password),
        }
    }

    fn into_secret(self) -> MieruUserSecret {
        let username = self.username.trim().to_string();
        let password = self.password.trim().to_string();
        let hashed_password = self
            .hashed_password
            .unwrap_or_else(|| hash_mieru_password(password.as_bytes(), username.as_bytes()));
        MieruUserSecret {
            username,
            password,
            hashed_password,
        }
    }
}

impl MieruUserSecret {
    fn core_credential(&self) -> String {
        if self.password.is_empty() {
            hex::encode(self.hashed_password)
        } else {
            self.password.clone()
        }
    }
}

impl Default for MieruTransport {
    fn default() -> Self {
        Self::Tcp
    }
}

impl MieruTransport {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" | "stream" => Ok(Self::Tcp),
            "udp" | "packet" => Ok(Self::Udp),
            other => bail!("unsupported Mieru transport: {other}"),
        }
    }
}

impl MieruClientConfig {
    fn mtu(&self) -> usize {
        if self.mtu == 0 { DEFAULT_MTU } else { self.mtu }
    }

    fn hashed_password(&self) -> [u8; KEY_LEN] {
        self.hashed_password.unwrap_or_else(|| {
            hash_mieru_password(self.password.as_bytes(), self.username.as_bytes())
        })
    }
}

impl MieruServerConfig {
    fn mtu(&self) -> usize {
        if self.mtu == 0 { DEFAULT_MTU } else { self.mtu }
    }

    fn effective_users(&self) -> Vec<MieruUserSecret> {
        let mut users = Vec::new();
        if !self.password.trim().is_empty() {
            let username = if self.username.trim().is_empty() {
                "default".to_string()
            } else {
                self.username.trim().to_string()
            };
            users.push(MieruUser::password(username, self.password.trim()).into_secret());
        }
        for user in &self.users {
            users.push(user.clone().into_secret());
        }
        users
    }
}

impl SharedMieruClientSession {
    fn new(config: MieruClientConfig) -> Self {
        Self {
            config,
            underlay: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<(ClientUnderlay, bool)> {
        {
            let guard = self.underlay.lock().await;
            if let Some(underlay) = guard.as_ref() {
                if underlay.is_alive().await {
                    return Ok((underlay.clone(), true));
                }
            }
        }

        let mut guard = self.underlay.lock().await;
        if let Some(underlay) = guard.as_ref() {
            if underlay.is_alive().await {
                return Ok((underlay.clone(), true));
            }
            guard.take();
        }

        let underlay = connect_mieru_underlay(&self.config).await?;
        guard.replace(underlay.clone());
        Ok((underlay, false))
    }
}

impl<W: AsyncWrite + Unpin> MieruStreamWriter<W> {
    fn new(
        inner: W,
        cipher: Option<MieruCipher>,
        traffic_pattern: Option<MieruTrafficPattern>,
    ) -> Self {
        Self {
            inner,
            cipher,
            traffic_pattern,
            buffer: Vec::new(),
        }
    }

    fn set_cipher(&mut self, cipher: MieruCipher) {
        self.cipher = Some(cipher);
    }

    async fn write_segment(&mut self, mut segment: MieruSegment) -> Result<()> {
        let cipher = self
            .cipher
            .as_mut()
            .context("Mieru stream send cipher is not initialized")?;
        let padding = self
            .traffic_pattern
            .as_ref()
            .and_then(|pattern| pattern.padding.as_ref());
        let max_middle_padding_len = padding
            .and_then(|padding| padding.max_middle_padding_len)
            .unwrap_or(255)
            .clamp(0, 255) as usize;
        let max_end_padding_len = padding
            .and_then(|padding| padding.max_end_padding_len)
            .unwrap_or(255)
            .clamp(0, 255) as usize;
        let is_session = matches!(&segment.metadata, MieruMetadata::Session(_));
        let prefix_padding;
        let suffix_padding;
        match &mut segment.metadata {
            MieruMetadata::Session(metadata) => {
                ensure!(
                    segment.payload.len() <= u16::MAX as usize,
                    "Mieru session payload is too large"
                );
                prefix_padding = Vec::new();
                suffix_padding = random_padding(max_end_padding_len)?;
                metadata.payload_len = segment.payload.len() as u16;
                metadata.suffix_len = suffix_padding.len() as u8;
            }
            MieruMetadata::DataAck(metadata) => {
                ensure!(
                    segment.payload.len() <= u16::MAX as usize,
                    "Mieru data payload is too large"
                );
                prefix_padding = random_padding(max_middle_padding_len)?;
                suffix_padding = random_padding(max_end_padding_len)?;
                metadata.payload_len = segment.payload.len() as u16;
                metadata.prefix_len = prefix_padding.len() as u8;
                metadata.suffix_len = suffix_padding.len() as u8;
            }
        }
        let data_to_send = &mut self.buffer;
        data_to_send.clear();
        data_to_send.reserve(segment.payload.len() + NONCE_LEN + 2 * AEAD_OVERHEAD + 32 + 510);
        cipher.encrypt_into(&segment.metadata.marshal()?, data_to_send)?;
        data_to_send.extend_from_slice(&prefix_padding);
        if !segment.payload.is_empty() {
            cipher.encrypt_into(&segment.payload, data_to_send)?;
        }
        data_to_send.extend_from_slice(&suffix_padding);
        if is_session {
            write_with_possible_fragment(&mut self.inner, data_to_send, &self.traffic_pattern)
                .await
                .context("write Mieru stream segment")?;
        } else {
            self.inner
                .write_all(data_to_send)
                .await
                .context("write Mieru stream segment")?;
        }
        self.inner.flush().await.context("flush Mieru segment")
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await.context("shutdown Mieru writer")
    }
}

impl MieruPacketWriter {
    fn new(
        socket: Arc<UdpSocket>,
        wire_peer: Option<SocketAddr>,
        candidates: Vec<SocketAddr>,
        cipher: MieruCipher,
        mtu: usize,
        traffic_pattern: Option<MieruTrafficPattern>,
    ) -> Self {
        Self {
            socket,
            wire_peer,
            candidates,
            cipher,
            mtu,
            traffic_pattern,
            family_fallback: false,
            packet: Vec::new(),
        }
    }

    async fn write_segment(&mut self, segment: &MieruSegment) -> Result<()> {
        wire::encode_packet_into(
            &mut self.cipher,
            segment,
            self.mtu,
            self.traffic_pattern.as_ref(),
            &mut self.packet,
        )?;
        let packet = &self.packet;
        if let Some(peer) = self.wire_peer {
            self.socket
                .send_to(packet, peer)
                .await
                .with_context(|| format!("send Mieru UDP packet to {peer}"))?;
            return Ok(());
        }
        ensure!(
            !self.candidates.is_empty(),
            "Mieru UDP writer has no destination"
        );
        let prefer_v4 = self.candidates.iter().any(SocketAddr::is_ipv4);
        let destinations: Vec<SocketAddr> = if !self.family_fallback && prefer_v4 {
            self.family_fallback = true;
            self.candidates
                .iter()
                .copied()
                .filter(SocketAddr::is_ipv4)
                .collect()
        } else {
            self.candidates.clone()
        };
        let mut sent = false;
        let mut last_error = None;
        for peer in destinations {
            match socket_protect::send_to_dual_stack(&self.socket, packet, peer).await {
                Ok(_) => sent = true,
                Err(error) => last_error = Some(error),
            }
        }
        if sent {
            Ok(())
        } else {
            Err(last_error
                .map(Into::into)
                .unwrap_or_else(|| anyhow::anyhow!("send Mieru UDP packet failed")))
        }
    }
}

impl MieruAnyWriter {
    // Only UDP keeps the plaintext for selective retransmission.
    async fn write_packet_ref(&mut self, segment: &MieruSegment) -> Result<()> {
        match self {
            Self::Packet(writer) => writer.write_segment(segment).await,
            Self::Stream(_) => bail!("unexpected packet window on a TCP underlay"),
        }
    }

    fn set_cipher(&mut self, cipher: MieruCipher) {
        match self {
            Self::Stream(writer) => writer.set_cipher(cipher),
            Self::Packet(writer) => writer.cipher = cipher,
        }
    }

    fn lock_packet_peer(&mut self, wire_peer: SocketAddr) {
        if let Self::Packet(writer) = self {
            writer.wire_peer = Some(wire_peer);
        }
    }

    async fn write_segment(&mut self, segment: MieruSegment) -> Result<()> {
        match self {
            Self::Stream(writer) => writer.write_segment(segment).await,
            Self::Packet(writer) => writer.write_segment(&segment).await,
        }
    }

    async fn shutdown(&mut self) -> Result<()> {
        match self {
            Self::Stream(writer) => writer.shutdown().await,
            Self::Packet(_) => Ok(()),
        }
    }
}

impl MieruSession {
    fn new(
        inbound: mpsc::UnboundedReceiver<ReceivedPayload>,
        outbound: mpsc::UnboundedSender<SessionCommand>,
    ) -> Self {
        Self {
            inbound,
            outbound,
            read_buffer: Vec::new(),
            read_pos: 0,
            read_permit: None,
            receive_flow: None,
            close_sent: false,
            write_limit: MAX_PDU,
            send_budget: Arc::new(Semaphore::new(8)),
            send_permit: None,
        }
    }

    fn with_receive_flow(mut self, entry: &MieruSessionEntry, protocol: u8) -> Self {
        if entry.ordered {
            self.receive_flow = Some((entry.flow.clone(), protocol));
        }
        self
    }

    fn release_received_payload(&mut self) {
        self.read_permit.take();
        if let Some((flow, protocol)) = &self.receive_flow {
            let (previous, window) = flow.refresh();
            if previous == 0 && window > 0 {
                // Reopen a zero window without waiting for traffic from a
                // sender that is correctly waiting for receive credit.
                let _ = self.outbound.send(SessionCommand::SendAck {
                    protocol: *protocol,
                    timing: AckTiming::WindowReopened,
                });
            }
        }
    }
}

impl AsyncRead for MieruSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Coalesce already queued datagrams into the caller's buffer. Do
        // not wait for another packet once any application data is ready.
        let initial = buf.filled().len();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_pos < self.read_buffer.len() {
                let len = buf
                    .remaining()
                    .min(self.read_buffer.len().saturating_sub(self.read_pos));
                let end = self.read_pos + len;
                buf.put_slice(&self.read_buffer[self.read_pos..end]);
                self.read_pos = end;
                if self.read_pos == self.read_buffer.len() {
                    self.read_buffer.clear();
                    self.read_pos = 0;
                    self.release_received_payload();
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            match Pin::new(&mut self.inbound).poll_recv(cx) {
                Poll::Ready(Some(payload)) => {
                    if payload.payload.is_empty() {
                        continue;
                    }
                    self.read_buffer = payload.payload;
                    self.read_permit = Some(payload.permit);
                    self.read_pos = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending if buf.filled().len() != initial => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MieruSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.close_sent || self.outbound.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru session output closed",
            )));
        }
        // Only allocate a waiter when the bounded send queue is full.
        let permit = if self.send_permit.is_none()
            && let Ok(permit) = self.send_budget.clone().try_acquire_owned()
        {
            permit
        } else {
            if self.send_permit.is_none() {
                self.send_permit = Some(Box::pin(self.send_budget.clone().acquire_owned()));
            }
            let result = std::task::ready!(self.send_permit.as_mut().unwrap().as_mut().poll(cx));
            self.send_permit = None;
            result.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "Mieru send budget closed")
            })?
        };
        let n = buf.len().min(self.write_limit);
        self.outbound
            .send(SessionCommand::Data(buf[..n].to_vec(), permit))
            .map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "Mieru session output closed")
            })?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent {
            let _ = self.outbound.send(SessionCommand::Close);
            self.close_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MieruSession {
    fn drop(&mut self) {
        if !self.close_sent {
            let _ = self.outbound.send(SessionCommand::Close);
            self.close_sent = true;
        }
    }
}

pub async fn run_mieru_client(config: MieruClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Mieru SOCKS listener on {}", config.listen))?;
    run_mieru_client_listener(listener, config).await
}

pub async fn run_mieru_client_listener(
    listener: TcpListener,
    config: MieruClientConfig,
) -> Result<()> {
    run_mieru_client_listener_with_core(listener, config, None).await
}

pub async fn run_mieru_client_listener_with_core(
    listener: TcpListener,
    config: MieruClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    tracing::info!(
        "Mieru client listening on socks5://{}",
        listener.local_addr()?
    );
    let shared = Arc::new(SharedMieruClientSession::new(config));
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let shared = shared.clone();
        let core = core.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_mieru_socks_client(stream, shared, core, peer).await {
                tracing::warn!("Mieru SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_mieru_server(config: MieruServerConfig) -> Result<()> {
    let core_users = config
        .effective_users()
        .into_iter()
        .map(|user| CoreUser::password(user.username.clone(), user.core_credential()))
        .collect();
    let core = ProxyCore::new(core_users)?;
    run_mieru_server_with_core(config, core).await
}

pub async fn run_mieru_server_with_core(config: MieruServerConfig, core: ProxyCore) -> Result<()> {
    if config.transport == MieruTransport::Udp {
        let socket = socket_protect::bind_tunnel_udp(config.listen)
            .await
            .with_context(|| format!("bind Mieru UDP server on {}", config.listen))?;
        return run_mieru_packet_server_socket_with_core(socket, config, core).await;
    }
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Mieru server on {}", config.listen))?;
    run_mieru_server_listener_with_core(listener, config, core).await
}

pub async fn run_mieru_server_listener_with_core(
    listener: TcpListener,
    config: MieruServerConfig,
    core: ProxyCore,
) -> Result<()> {
    let users: Arc<[MieruUserSecret]> = config.effective_users().into();
    ensure!(!users.is_empty(), "Mieru server has no configured users");
    ensure!(
        config.transport != MieruTransport::Udp,
        "Mieru TCP listener requires TCP transport"
    );
    tracing::info!("Mieru server listening on {}", listener.local_addr()?);
    let replay = Arc::new(MieruReplayCache::new());
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Mieru client")?;
        let users = users.clone();
        let core = core.clone();
        let mtu = config.mtu();
        let user_hint_mandatory = config.user_hint_mandatory;
        let traffic_pattern = config.traffic_pattern.clone();
        let replay = replay.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_mieru_underlay_server(
                stream,
                users,
                core,
                mtu,
                user_hint_mandatory,
                traffic_pattern,
                peer,
                replay,
            )
            .await
            {
                tracing::warn!("Mieru underlay {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_mieru_packet_server_socket_with_core(
    socket: UdpSocket,
    config: MieruServerConfig,
    core: ProxyCore,
) -> Result<()> {
    let users = config.effective_users();
    ensure!(!users.is_empty(), "Mieru server has no configured users");
    ensure!(
        config.transport == MieruTransport::Udp,
        "Mieru UDP socket requires UDP transport"
    );
    run_mieru_packet_server(config, core, users, socket).await
}

pub fn parse_mieru_user(value: &str) -> Result<MieruUser> {
    let value = value.trim();
    ensure!(!value.is_empty(), "Mieru user entry is empty");
    if let Some((username, password)) = value.split_once(':').or_else(|| value.split_once('=')) {
        ensure!(!username.trim().is_empty(), "Mieru username is empty");
        ensure!(!password.trim().is_empty(), "Mieru user password is empty");
        return Ok(MieruUser::password(username.trim(), password.trim()));
    }
    Ok(MieruUser::password(value, value))
}

async fn handle_mieru_socks_client(
    mut local: TcpStream,
    shared: Arc<SharedMieruClientSession>,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let credential = if shared.config.username.is_empty() {
        shared.config.password.clone()
    } else {
        shared.config.username.clone()
    };
    let accounting = if let Some(core) = core.as_ref() {
        core.authenticate_from(&credential, peer).await?
    } else {
        CoreSession::disabled()
    };
    let negotiate = async {
        let greeting = read_socks_greeting(&mut local).await?;
        if !greeting[2..].contains(&SOCKS_NO_AUTH) {
            local
                .write_all(&[SOCKS_VERSION, SOCKS_NO_ACCEPTABLE])
                .await?;
            bail!("SOCKS client did not offer no-auth method");
        }
        local.write_all(&[SOCKS_VERSION, SOCKS_NO_AUTH]).await?;

        read_socks_request_raw(&mut local).await
    };
    let request = tokio::select! {
        _ = accounting.cancelled() => bail!("core session cancelled"),
        result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT,negotiate) =>
            result.context("Mieru local SOCKS negotiation timed out")??,
    };
    let command = request[1];
    let open = async {
        let mut attempt = 0u8;
        loop {
            let (underlay, reused) = shared.get_or_connect().await?;
            // Only retry if registration lost the race with idle shutdown.
            // After enqueueing CONNECT the target may already have seen it.
            match underlay.open_session(shared.config.mtu()).await {
                Ok(mut session) => {
                    let start = Instant::now();
                    session.write_all(&request).await?;
                    let response = read_socks_response_raw(&mut session).await?;
                    // The receiver authenticates an entire stream PDU before
                    // forwarding its first byte. Retain 8 KiB records when
                    // opening the remote target took appreciable time.
                    if !underlay.reliable && start.elapsed() >= Duration::from_millis(8) {
                        session.write_limit = 8 * 1024;
                    }
                    break Ok::<_, anyhow::Error>((session, response));
                }
                Err(_) if reused && attempt == 0 && !underlay.is_alive().await => attempt += 1,
                Err(error) => break Err(error),
            }
        }
    };
    // A silent peer must not keep a SOCKS handshake open indefinitely.
    let opened = tokio::select! {
        _ = accounting.cancelled() => bail!("core session cancelled"),
        result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, open) =>
            result.context("Mieru SOCKS handshake timed out").and_then(|r| r),
    };
    let (mut session, response) = match opened {
        Ok(pair) => pair,
        Err(error) => {
            let _ = write_socks_reply_with_bind(
                &mut local,
                crate::socks::reply_code_for_proxy_error(&error),
                unspecified_v4(),
            )
            .await;
            return Err(error);
        }
    };
    match command {
        SOCKS_CMD_CONNECT => {
            local.write_all(&response).await?;
            ensure!(response[1] == 0, "remote SOCKS CONNECT failed");
            relay_bidirectional_counted(&mut local, &mut session, accounting, "Mieru client").await
        }
        SOCKS_CMD_UDP_ASSOCIATE => {
            handle_mieru_client_udp(local, session, response, accounting).await
        }
        other => bail!("unsupported SOCKS command for Mieru client: {other:#x}"),
    }
}

async fn handle_mieru_client_udp(
    mut control: TcpStream,
    session: MieruSession,
    response: Vec<u8>,
    accounting: CoreSession,
) -> Result<()> {
    if response[1] != 0 {
        control.write_all(&response).await?;
        bail!("remote SOCKS UDP ASSOCIATE failed");
    }
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let udp = Arc::new(
        socket_protect::bind_udp(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind local Mieru UDP associate socket on {bind_ip}:0"))?,
    );
    write_socks_reply_with_bind(&mut control, 0, udp.local_addr()?).await?;

    let (mut session_reader, mut session_writer) = split(session);
    let (peer_tx, peer_rx) = tokio::sync::watch::channel(None);
    let udp_to_tunnel = {
        let udp = udp.clone();
        let accounting = accounting.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize + 32];
            loop {
                let (read, source) = match udp.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) if is_ignorable_udp_recv_error(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                let (_, body) = uot::parse_socks_udp_packet(&buffer[..read])?;
                peer_tx.send_replace(Some(source));
                accounting.record_upload(body.len()).await?;
                write_packet_over_stream(&mut session_writer, &buffer[..read]).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let tunnel_to_udp = {
        let udp = udp.clone();
        let accounting = accounting.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize + 32];
            loop {
                let read = read_packet_over_stream(&mut session_reader, &mut buffer).await?;
                let (_, body) = uot::parse_socks_udp_packet(&buffer[..read])?;
                accounting.record_download(body.len()).await?;
                let peer = (*peer_rx.borrow()).context("SOCKS UDP peer is not known yet")?;
                udp.send_to(&buffer[..read], peer).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let control_closed = async {
        let mut one = [0u8; 1];
        loop {
            if control.read(&mut one).await? == 0 {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    tokio::select! {
        _ = accounting.cancelled() => bail!("core session cancelled"),
        result = udp_to_tunnel => result,
        result = tunnel_to_udp => result,
        result = control_closed => result,
    }
}

async fn connect_mieru_underlay(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    if config.transport == MieruTransport::Udp {
        return connect_mieru_packet_underlay(config).await;
    }
    let stream =
        socket_protect::connect_tcp_host_port(config.server_host.as_str(), config.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect Mieru server {}:{}",
                    config.server_host, config.server_port
                )
            })?;
    let (reader, writer) = stream.into_split();
    let key = current_mieru_key(&config.hashed_password())?;
    let traffic_pattern = config.traffic_pattern.clone();
    let send = MieruCipher::new(key, true, config.username.clone(), traffic_pattern.as_ref());
    let recv = MieruCipher::new(key, true, config.username.clone(), traffic_pattern.as_ref());
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Stream(MieruStreamWriter::new(
        writer,
        Some(send),
        traffic_pattern,
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(Mutex::new(None));
    let had_session = Arc::new(AtomicBool::new(false));
    let abort = Arc::new(TaskAbort::new());
    tokio::spawn(run_mieru_client_read_loop(
        reader,
        recv,
        writer.clone(),
        sessions.clone(),
        closed.clone(),
        abort.clone(),
    ));
    tokio::spawn(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        Some(closed.clone()),
        abort.clone(),
        had_session.clone(),
    ));
    Ok(ClientUnderlay {
        writer,
        sessions,
        reliable: false,
        closed,
        had_session,
        abort,
    })
}

async fn connect_mieru_packet_underlay(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    let candidates = tokio::net::lookup_host((config.server_host.as_str(), config.server_port))
        .await
        .with_context(|| {
            format!(
                "resolve Mieru UDP server {}:{}",
                config.server_host, config.server_port
            )
        })?
        .map(canonicalize_socket_addr)
        .collect::<Vec<_>>();
    ensure!(
        !candidates.is_empty(),
        "Mieru UDP server resolved to no addresses: {}:{}",
        config.server_host,
        config.server_port
    );
    let socket = if candidates.iter().any(SocketAddr::is_ipv6) {
        Arc::new(socket_protect::bind_dual_stack_tunnel_udp().await?)
    } else {
        Arc::new(
            socket_protect::bind_tunnel_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .await?,
        )
    };
    configure_mieru_packet_socket(&socket)?;
    let key = current_mieru_key(&config.hashed_password())?;
    let send = MieruCipher::new(
        key,
        false,
        config.username.clone(),
        config.traffic_pattern.as_ref(),
    );
    let recv = MieruCipher::new(
        key,
        false,
        config.username.clone(),
        config.traffic_pattern.as_ref(),
    );
    let mtu = config.mtu();
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
        socket.clone(),
        None,
        candidates.clone(),
        send,
        mtu,
        config.traffic_pattern.clone(),
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(Mutex::new(None));
    let had_session = Arc::new(AtomicBool::new(false));
    let abort = Arc::new(TaskAbort::new());
    tokio::spawn(run_mieru_packet_client_read_loop(
        socket,
        candidates,
        recv,
        writer.clone(),
        sessions.clone(),
        closed.clone(),
        abort.clone(),
    ));
    tokio::spawn(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        Some(closed.clone()),
        abort.clone(),
        had_session.clone(),
    ));
    Ok(ClientUnderlay {
        writer,
        sessions,
        reliable: true,
        closed,
        had_session,
        abort,
    })
}

impl ClientUnderlay {
    async fn is_alive(&self) -> bool {
        !self.abort.is_triggered() && self.closed.lock().await.is_none()
    }

    async fn open_session(&self, mtu: usize) -> Result<MieruSession> {
        if self.abort.is_triggered() {
            bail!("Mieru underlay is closed");
        }
        if let Some(error) = self.closed.lock().await.clone() {
            bail!("Mieru underlay is closed: {error}");
        }
        // The cleaner decides to close an idle underlay under this same
        // lock. Reserve the id and publish the session atomically.
        let mut sessions = self.sessions.lock().await;
        ensure!(!self.abort.is_triggered(), "Mieru underlay is closed");
        let mut session_id = random_u32()?;
        while session_id == 0 || sessions.contains_key(&session_id) {
            session_id = random_u32()?;
        }
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let flow = ReceiveFlow::new(mtu);
        let receive_flow = flow.clone();
        let entry = MieruSessionEntry {
            inbound: inbound_tx,
            outbound: outbound_tx.clone(),
            ordered: self.reliable,
            recv: Arc::new(Mutex::new(MieruReceiveState::default())),
            flow,
            writer: self.writer.clone(),
        };
        let session = MieruSession::new(inbound_rx, outbound_tx)
            .with_receive_flow(&entry, ACK_CLIENT_TO_SERVER);
        sessions.insert(session_id, entry);
        self.had_session.store(true, Ordering::Relaxed);
        drop(sessions);
        tokio::spawn(run_mieru_session_output(
            session_id,
            true,
            false,
            self.writer.clone(),
            outbound_rx,
            self.reliable,
            mtu,
            receive_flow,
            self.sessions.clone(),
            Some(self.abort.clone()),
        ));
        Ok(session)
    }
}

async fn handle_mieru_underlay_server(
    stream: TcpStream,
    users: Arc<[MieruUserSecret]>,
    core: ProxyCore,
    mtu: usize,
    user_hint_mandatory: bool,
    traffic_pattern: Option<MieruTrafficPattern>,
    peer: SocketAddr,
    replay: Arc<MieruReplayCache>,
) -> Result<()> {
    let (reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Stream(MieruStreamWriter::new(
        writer,
        None,
        traffic_pattern.clone(),
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let abort = Arc::new(TaskAbort::new());
    let had_session = Arc::new(AtomicBool::new(false));
    let cleaner = tokio::spawn(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        None,
        abort.clone(),
        had_session.clone(),
    ));
    let result = run_mieru_server_read_loop(
        reader,
        writer.clone(),
        sessions.clone(),
        users,
        core,
        mtu,
        user_hint_mandatory,
        traffic_pattern,
        peer,
        replay,
        abort.clone(),
        had_session,
    )
    .await;
    abort.trigger();
    cleaner.abort();
    let _ = writer.lock().await.shutdown().await;
    sessions.lock().await.clear();
    result
}

async fn run_mieru_client_read_loop(
    reader: OwnedReadHalf,
    mut recv: MieruCipher,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    closed: Arc<Mutex<Option<String>>>,
    abort: Arc<TaskAbort>,
) {
    // Keep metadata and padding reads in one socket read for small PDUs.
    let mut reader = tokio::io::BufReader::with_capacity(8192, reader);
    let result: Result<()> = async {
        let mut first_read = true;
        loop {
            tokio::select! {
                _ = abort.cancelled() => {
                    return Ok(());
                }
                segment = read_mieru_segment(&mut reader, &mut recv, first_read) => {
                    let segment = segment?;
                    first_read = false;
                    match segment.metadata.protocol() {
                        OPEN_SESSION_RESPONSE | DATA_SERVER_TO_CLIENT => {
                            route_session_segment(&sessions, segment, None).await?;
                        }
                        CLOSE_SESSION_REQUEST => {
                            let session_id = segment.metadata.session_id();
                            write_close_response(&writer, session_id).await?;
                            close_mieru_session_entry(&sessions, session_id).await;
                        }
                        CLOSE_SESSION_RESPONSE => {
                            close_mieru_session_entry(&sessions, segment.metadata.session_id())
                                .await;
                        }
                        // TCP already handles delivery, nothing to retire here.
                        ACK_SERVER_TO_CLIENT => {}
                        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
                        other => bail!("unexpected Mieru client segment protocol {other}"),
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        let message = format!("{error:?}");
        *closed.lock().await = Some(message.clone());
        sessions.lock().await.clear();
        abort.trigger();
        tracing::debug!("Mieru client read loop stopped: {message}");
    } else {
        *closed.lock().await = Some("Mieru underlay closed".to_string());
        sessions.lock().await.clear();
    }
}

async fn run_mieru_server_read_loop(
    reader: OwnedReadHalf,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    users: Arc<[MieruUserSecret]>,
    core: ProxyCore,
    mtu: usize,
    user_hint_mandatory: bool,
    traffic_pattern: Option<MieruTrafficPattern>,
    peer: SocketAddr,
    replay: Arc<MieruReplayCache>,
    abort: Arc<TaskAbort>,
    had_session: Arc<AtomicBool>,
) -> Result<()> {
    // Keep metadata and padding reads in one socket read for small PDUs.
    let mut reader = tokio::io::BufReader::with_capacity(8192, reader);
    let mut recv = None::<MieruCipher>;
    let mut user = None::<MieruUserSecret>;
    loop {
        if recv.is_none() {
            let (cipher, matched_user, segment) = tokio::select! {
                _ = abort.cancelled() => return Ok(()),
                result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, read_first_server_segment(
                    &mut reader,
                    &users,
                    user_hint_mandatory,
                    traffic_pattern.as_ref(),
                    replay.as_ref(),
                )) => result.context("Mieru authentication timed out")??,
            };
            writer
                .lock()
                .await
                .set_cipher(cipher.clone_reset_implicit());
            recv = Some(cipher);
            user = Some(matched_user);
            handle_server_segment(
                segment,
                writer.clone(),
                sessions.clone(),
                core.clone(),
                user.clone().expect("Mieru user is set"),
                mtu,
                false,
                peer,
                Some(abort.clone()),
                Some(had_session.clone()),
            )
            .await?;
            continue;
        }
        let segment = tokio::select! {
            _ = abort.cancelled() => return Ok(()),
            result = read_mieru_segment(
                &mut reader,
                recv.as_mut().expect("Mieru receive cipher is set"),
                false,
            ) => result?,
        };
        handle_server_segment(
            segment,
            writer.clone(),
            sessions.clone(),
            core.clone(),
            user.clone().expect("Mieru user is set"),
            mtu,
            false,
            peer,
            Some(abort.clone()),
            Some(had_session.clone()),
        )
        .await?;
    }
}

async fn run_mieru_packet_client_read_loop(
    socket: Arc<UdpSocket>,
    candidates: Vec<SocketAddr>,
    mut recv: MieruCipher,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    closed: Arc<Mutex<Option<String>>>,
    abort: Arc<TaskAbort>,
) {
    let result: Result<()> = async {
        let mut buffer = vec![0u8; u16::MAX as usize];
        // Only this reader chooses the client peer. After the first valid
        // response, receiving ACKs need not contend with the packet writer.
        let mut selected_peer = None;
        loop {
            tokio::select! {
                _ = abort.cancelled() => {
                    return Ok(());
                }
                received = socket.recv_from(&mut buffer) => {
                    let (read, peer) = match received {
                        Ok(received) => received,
                        Err(error) if is_ignorable_udp_recv_error(&error) => continue,
                        Err(error) => {
                            return Err(error).context("receive Mieru UDP packet");
                        }
                    };
                    let peer = canonicalize_socket_addr(peer);
                    let allowed = match selected_peer {
                        Some(selected) => peer == selected,
                        None => candidates.contains(&peer),
                    };
                    if !allowed {
                        continue;
                    }
                    let segment = match decode_mieru_packet_segment(&mut recv, &buffer[..read]) {
                        Ok(segment) => segment,
                        Err(error) => {
                            tracing::debug!("drop undecodable Mieru UDP packet from {peer}: {error:?}");
                            continue;
                        }
                    };
                    if selected_peer.is_none() {
                        let wire_peer = socket_protect::dual_stack_dest(socket.local_addr()?, peer);
                        writer.lock().await.lock_packet_peer(wire_peer);
                        selected_peer = Some(peer);
                    }
                    match segment.metadata.protocol() {
                        OPEN_SESSION_RESPONSE | DATA_SERVER_TO_CLIENT => {
                            route_session_segment(&sessions, segment, Some(ACK_CLIENT_TO_SERVER))
                                .await?;
                        }
                        CLOSE_SESSION_REQUEST => {
                            let session_id = segment.metadata.session_id();
                            write_close_response(&writer, session_id).await?;
                            close_mieru_session_entry(&sessions, session_id).await;
                        }
                        CLOSE_SESSION_RESPONSE => {
                            close_mieru_session_entry(&sessions, segment.metadata.session_id())
                                .await;
                        }
                        ACK_SERVER_TO_CLIENT => {
                            ack_session_segments(
                                &sessions,
                                segment.metadata.session_id(),
                                segment.metadata.un_ack_seq().unwrap_or(0),
                                segment.metadata.window_size(),
                            )
                            .await;
                        }
                        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
                        other => bail!("unexpected Mieru UDP client segment protocol {other}"),
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        let message = format!("{error:?}");
        *closed.lock().await = Some(message.clone());
        sessions.lock().await.clear();
        abort.trigger();
        tracing::debug!("Mieru UDP client read loop stopped: {message}");
    } else {
        *closed.lock().await = Some("Mieru underlay closed".to_string());
        sessions.lock().await.clear();
    }
}

async fn run_mieru_packet_server(
    config: MieruServerConfig,
    core: ProxyCore,
    users: Vec<MieruUserSecret>,
    socket: UdpSocket,
) -> Result<()> {
    let mtu = config.mtu();
    ensure!(
        mtu > PACKET_OVERHEAD,
        "Mieru UDP packet MTU must be larger than {PACKET_OVERHEAD}"
    );
    configure_mieru_packet_socket(&socket)?;
    let socket = Arc::new(socket);
    let local_addr = socket.local_addr()?;
    tracing::info!("Mieru UDP server listening on {local_addr}");
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let replay = MieruReplayCache::new();
    let abort = Arc::new(TaskAbort::new());
    tokio::spawn(run_mieru_underlay_cleaner(
        sessions.clone(),
        None,
        None,
        abort,
        Arc::new(AtomicBool::new(false)),
    ));
    let mut buffer = vec![0u8; u16::MAX as usize];
    let mut peers = HashMap::<SocketAddr, MieruPacketPeer>::new();
    let mut clean_at = Instant::now() + SESSION_CLEAN_INTERVAL;
    loop {
        let (read, peer) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(error) if is_ignorable_udp_recv_error(&error) => continue,
            Err(error) => {
                return Err(error).context("receive Mieru UDP client packet");
            }
        };
        let peer = canonicalize_socket_addr(peer);
        let key_epoch = mieru_key_epoch()?;
        if Instant::now() >= clean_at {
            peers.retain(|_, cached| cached.last_rx.elapsed() < PACKET_PEER_IDLE_TIMEOUT);
            clean_at = Instant::now() + SESSION_CLEAN_INTERVAL;
        }
        if let Some(cached) = peers.get_mut(&peer)
            && let Ok(segment) = cached.decode(
                &buffer[..read],
                key_epoch,
                config.user_hint_mandatory,
                &replay,
            )
        {
            // Every packet still passes AEAD, timestamp, hint and replay checks.
            // Reuse the authenticated underlay key and writer until key rotation.
            if let Err(error) = handle_server_segment(
                segment,
                cached.writer.clone(),
                sessions.clone(),
                core.clone(),
                cached.user.clone(),
                mtu,
                true,
                peer,
                None,
                None,
            )
            .await
            {
                tracing::warn!("Mieru packet from {peer} failed: {error:#}");
            }
            continue;
        }
        let (segment, user, cipher) = match decode_mieru_packet_segment_for_server(
            &buffer[..read],
            &users,
            config.user_hint_mandatory,
            config.traffic_pattern.as_ref(),
            &replay,
        ) {
            Ok(decoded) => decoded,
            Err(error) => {
                tracing::debug!("drop undecodable Mieru UDP packet from {peer}: {error:?}");
                continue;
            }
        };
        let session_id = segment.metadata.session_id();
        let existing = {
            let sessions = sessions.lock().await;
            let entry: Option<&MieruSessionEntry> = sessions.get(&session_id);
            entry.map(|entry| entry.writer.clone())
        };
        let existing = existing.or_else(|| {
            peers
                .get(&peer)
                .filter(|cached| cached.user.hashed_password == user.hashed_password)
                .map(|cached| cached.writer.clone())
        });
        let wire_peer = socket_protect::dual_stack_dest(local_addr, peer);
        let writer = if let Some(existing) = existing {
            {
                let mut writer = existing.lock().await;
                writer.lock_packet_peer(wire_peer);
                writer.set_cipher(cipher.clone());
            }
            existing
        } else {
            Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
                socket.clone(),
                Some(wire_peer),
                Vec::new(),
                cipher.clone(),
                mtu,
                config.traffic_pattern.clone(),
            ))))
        };
        if peers.len() < MAX_PACKET_PEERS || peers.contains_key(&peer) {
            peers.insert(
                peer,
                MieruPacketPeer {
                    cipher,
                    user: user.clone(),
                    writer: writer.clone(),
                    key_epoch,
                    last_rx: Instant::now(),
                },
            );
        }
        if let Err(error) = handle_server_segment(
            segment,
            writer,
            sessions.clone(),
            core.clone(),
            user,
            mtu,
            true,
            peer,
            None,
            None,
        )
        .await
        {
            tracing::warn!("Mieru packet from {peer} failed: {error:#}");
        }
    }
}

async fn handle_server_segment(
    segment: MieruSegment,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    core: ProxyCore,
    user: MieruUserSecret,
    mtu: usize,
    reliable: bool,
    peer: SocketAddr,
    abort: Option<Arc<TaskAbort>>,
    had_session: Option<Arc<AtomicBool>>,
) -> Result<()> {
    match segment.metadata.protocol() {
        OPEN_SESSION_REQUEST => {
            let session_id = segment.metadata.session_id();
            ensure!(session_id != 0, "Mieru session ID 0 is reserved");
            if sessions.lock().await.contains_key(&session_id) {
                route_session_segment(&sessions, segment, reliable.then_some(ACK_SERVER_TO_CLIENT))
                    .await?;
                return Ok(());
            }
            // Admission limits apply to one logical session. Propagating
            // this error would stop a shared TCP stream or the UDP listener.
            let core_session = match core.authenticate_from(&user.core_credential(), peer).await {
                Ok(session) => session,
                Err(error) => {
                    tracing::warn!("Mieru session {session_id} admission rejected: {error:#}");
                    return writer
                        .lock()
                        .await
                        .write_segment(MieruSegment {
                            metadata: MieruMetadata::Session(MieruSessionMetadata {
                                protocol: CLOSE_SESSION_REQUEST,
                                session_id,
                                seq: 0,
                                status_code: wire::STATUS_QUOTA_EXHAUSTED,
                                payload_len: 0,
                                suffix_len: 0,
                            }),
                            payload: Vec::new(),
                        })
                        .await;
                }
            };
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
            let flow = ReceiveFlow::new(mtu);
            let receive_flow = flow.clone();
            let entry = MieruSessionEntry {
                inbound: inbound_tx.clone(),
                outbound: outbound_tx.clone(),
                ordered: reliable,
                recv: Arc::new(Mutex::new(MieruReceiveState::default())),
                flow,
                writer: writer.clone(),
            };
            let session = MieruSession::new(inbound_rx, outbound_tx.clone())
                .with_receive_flow(&entry, ACK_SERVER_TO_CLIENT);
            {
                let mut guard = sessions.lock().await;
                ensure!(
                    !abort.as_ref().is_some_and(|token| token.is_triggered()),
                    "Mieru underlay closed while registering stream"
                );
                guard.insert(session_id, entry);
                if let Some(had_session) = had_session.as_ref() {
                    had_session.store(true, Ordering::Relaxed);
                }
            }
            tokio::spawn(run_mieru_session_output(
                session_id,
                false,
                false,
                writer.clone(),
                outbound_rx,
                reliable,
                mtu,
                receive_flow,
                sessions.clone(),
                abort,
            ));
            if outbound_tx
                .send(SessionCommand::SendSegment(MieruSegment {
                    metadata: MieruMetadata::Session(MieruSessionMetadata {
                        protocol: OPEN_SESSION_RESPONSE,
                        session_id,
                        seq: 0,
                        status_code: STATUS_OK,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                }))
                .is_err()
            {
                bail!("Mieru session {session_id} output queue closed before open response");
            }
            route_session_segment(&sessions, segment, reliable.then_some(ACK_SERVER_TO_CLIENT))
                .await?;
            tokio::spawn(async move {
                if let Err(error) = handle_mieru_server_socks_session(session, core_session).await {
                    tracing::warn!("Mieru session {session_id} failed: {error:?}");
                }
            });
        }
        DATA_CLIENT_TO_SERVER => {
            route_session_segment(&sessions, segment, reliable.then_some(ACK_SERVER_TO_CLIENT))
                .await?;
        }
        CLOSE_SESSION_REQUEST => {
            let session_id = segment.metadata.session_id();
            write_close_response(&writer, session_id).await?;
            close_mieru_session_entry(&sessions, session_id).await;
        }
        CLOSE_SESSION_RESPONSE => {
            close_mieru_session_entry(&sessions, segment.metadata.session_id()).await;
        }
        ACK_CLIENT_TO_SERVER if !reliable => {}
        ACK_CLIENT_TO_SERVER => {
            ack_session_segments(
                &sessions,
                segment.metadata.session_id(),
                segment.metadata.un_ack_seq().unwrap_or(0),
                segment.metadata.window_size(),
            )
            .await;
        }
        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
        other => bail!("unexpected Mieru server segment protocol {other}"),
    }
    Ok(())
}

struct OutstandingSegment {
    segment: MieruSegment,
    attempts: u8,
    sent: Instant,
}

struct PacketSendWindow {
    peer_ack: u32,
    peer_window: usize,
    congestion: Cubic,
    duplicate_acks: u8,
    fast_retransmit: bool,
    recovery_until: Option<u32>,
    rto: Duration,
    srtt: Option<f64>,
    rtt_var: f64,
    min_rtt: f64,
    delay_limit: usize,
    adjust_at: Option<Instant>,
}

impl Default for PacketSendWindow {
    fn default() -> Self {
        Self {
            peer_ack: 0,
            peer_window: 32,
            congestion: Cubic::new(MAX_PENDING_SEGMENTS),
            duplicate_acks: 0,
            fast_retransmit: false,
            recovery_until: None,
            rto: Duration::from_millis(PACKET_RETRANSMIT_INTERVAL_MS),
            srtt: None,
            rtt_var: 0.0,
            min_rtt: f64::INFINITY,
            delay_limit: MAX_PENDING_SEGMENTS,
            adjust_at: None,
        }
    }
}

impl PacketSendWindow {
    fn can_send(&self, next_seq: u32, in_flight: usize) -> bool {
        in_flight < self.congestion.window().min(self.delay_limit)
            && next_seq.wrapping_sub(self.peer_ack) < self.peer_window as u32
    }

    fn ack(
        &mut self,
        ack: u32,
        window: u16,
        piggyback: bool,
        next_seq: u32,
        unacked: &mut BTreeMap<u32, OutstandingSegment>,
    ) -> usize {
        let advance = ack.wrapping_sub(self.peer_ack);
        if advance >= (1 << 31) || ack.wrapping_sub(next_seq) < (1 << 31) && ack != next_seq {
            return 0;
        }
        self.peer_window = usize::from(window).min(MAX_PENDING_SEGMENTS);
        // A burst of reverse DATA can legitimately repeat one cumulative
        // ACK for an entire RTT. Only standalone ACKs signal a missing packet.
        if advance == 0 && piggyback {
            return 0;
        }
        if advance == 0 && unacked.contains_key(&ack) {
            self.duplicate_acks = self.duplicate_acks.saturating_add(1);
            if self.duplicate_acks == 3 && unacked[&ack].attempts == 1 {
                self.fast_retransmit = true;
            }
        } else {
            self.duplicate_acks = 0;
            self.fast_retransmit = false;
        }
        let now = Instant::now();
        let flight = unacked.len();
        let window_limited = flight * 2 >= self.congestion.window();
        let mut acknowledged = 0;
        let mut sample = None;
        // Remove only the acknowledged prefix, including sequence wraparound.
        // Scanning all outstanding segments on every ACK is quadratic in flight size.
        while let Some((&seq, _)) = unacked
            .range(self.peer_ack..)
            .next()
            .or_else(|| unacked.first_key_value())
        {
            if ack.wrapping_sub(seq) == 0 || ack.wrapping_sub(seq) >= (1 << 31) {
                break;
            }
            let segment = unacked.remove(&seq).unwrap();
            acknowledged += 1;
            if segment.attempts == 1 {
                sample = Some(now.duration_since(segment.sent).as_secs_f64());
            }
        }
        self.peer_ack = ack;
        if let Some(end) = self.recovery_until {
            if ack.wrapping_sub(end) < (1 << 31) {
                self.recovery_until = None;
            } else if advance > 0
                && unacked
                    .get(&ack)
                    .is_some_and(|segment| segment.attempts == 1)
            {
                // A partial cumulative ACK exposes another hole in the same flight.
                self.fast_retransmit = true;
            }
        }
        if let Some(sample) = sample {
            if let Some(srtt) = self.srtt {
                self.rtt_var = 0.75 * self.rtt_var + 0.25 * (srtt - sample).abs();
                self.srtt = Some(0.875 * srtt + 0.125 * sample);
            } else {
                self.srtt = Some(sample);
                self.rtt_var = sample / 2.0;
            }
            self.adjust_flight(now, sample, flight);
            // Timer granularity and delayed ACKs must not make a stable RTT
            // expire its oldest segment just before the next ACK is handled.
            self.rto = Duration::from_secs_f64(
                (self.srtt.unwrap() + (4.0 * self.rtt_var).max(0.01) + 0.001).clamp(0.1, 3.0),
            );
        }
        if self.recovery_until.is_some() {
            return acknowledged;
        }
        let rtt = self.rtt();
        self.congestion.ack(acknowledged, rtt, now, window_limited);
        acknowledged
    }

    // Bound queue growth separately from loss-based CUBIC. Estimate the
    // in-flight packets needed at the current delivery rate, once per RTT.
    // Application-limited samples cannot shrink the window. As the queue
    // drains, probe for additional capacity without exceeding CUBIC or rwnd.
    fn adjust_flight(&mut self, now: Instant, sample: f64, flight: usize) {
        self.min_rtt = self.min_rtt.min(sample.max(0.001));
        let limit = self.delay_limit.min(self.congestion.window());
        if flight * 2 < limit || self.adjust_at.is_some_and(|at| now < at) {
            return;
        }
        let srtt = self.rtt();
        self.adjust_at = Some(now + srtt);
        let target = self.min_rtt + (self.min_rtt * 0.25).max(0.008);
        if srtt.as_secs_f64() > target {
            let bdp = (flight as f64 * target / srtt.as_secs_f64()).ceil() as usize;
            self.delay_limit = bdp.clamp(6, limit);
        } else {
            self.delay_limit =
                (self.delay_limit + self.delay_limit.div_ceil(4)).min(MAX_PENDING_SEGMENTS);
        }
    }

    fn rtt(&self) -> Duration {
        Duration::from_secs_f64(self.srtt.unwrap_or(0.1).max(0.001))
    }

    fn on_retransmit(&mut self, next_seq: u32, timeout: bool) {
        if self.recovery_until.is_none() {
            self.congestion.loss(timeout);
            self.recovery_until = Some(next_seq);
        }
        self.fast_retransmit = false;
    }
}

async fn run_mieru_session_output(
    session_id: u32,
    is_client: bool,
    close_underlay_on_close: bool,
    writer: Arc<Mutex<MieruAnyWriter>>,
    mut outbound: mpsc::UnboundedReceiver<SessionCommand>,
    reliable: bool,
    mtu: usize,
    receive_flow: Arc<ReceiveFlow>,
    sessions: MieruSessionMap,
    abort: Option<Arc<TaskAbort>>,
) {
    let mut flow = PacketSendWindow::default();
    let (mut data_packets, mut ack_packets, mut fast_retransmits, mut timeout_retransmits) =
        (0u64, 0u64, 0u64, 0u64);
    let result: Result<()> = async {
        let mut next_seq = if is_client { 0 } else { 1 };
        let mut opened = !is_client;
        let mut unacked = BTreeMap::<u32, OutstandingSegment>::new();
        let mut pending = VecDeque::<(Vec<u8>, OwnedSemaphorePermit, usize)>::new();
        let mut pending_ack: Option<MieruDataAckMetadata> = None;
        let mut ack_at = Instant::now();
        let mut closing = false;
        // Draw jitter once per heartbeat interval. Data packets only move
        // the idle deadline, without a random syscall for every datagram.
        let mut heartbeat_delay = heartbeat_interval()?;
        let mut heartbeat_at = Instant::now() + heartbeat_delay;
        loop {
            let oldest_seq = unacked.range(flow.peer_ack..).next()
                .or_else(|| unacked.first_key_value()).map(|(&seq, _)| seq);
            let retransmit_at = if flow.fast_retransmit { Instant::now() } else {
                oldest_seq.map(|seq| {
                    let segment = &unacked[&seq];
                    segment.sent + (flow.rto * (1u32 << segment.attempts.saturating_sub(1).min(4)))
                        .min(Duration::from_secs(3))
                }).unwrap_or(heartbeat_at)
            };
            if closing && pending.is_empty() && unacked.is_empty() && pending_ack.is_none() {
                let close = MieruSegment {
                    metadata: MieruMetadata::Session(MieruSessionMetadata {
                        protocol: CLOSE_SESSION_REQUEST, session_id, seq: next_seq,
                        status_code: STATUS_OK, payload_len: 0, suffix_len: 0,
                    }),
                    payload: Vec::new(),
                };
                if reliable {
                    close_packet_session(&writer, &sessions, &receive_flow, &mut outbound, &close, flow.rto).await?;
                } else {
                    writer.lock().await.write_segment(close).await?;
                }
                if close_underlay_on_close { let _ = writer.lock().await.shutdown().await; }
                return Ok::<(), anyhow::Error>(());
            }
            tokio::select! {
                command = outbound.recv() => {
                    let Some(command) = command else {
                        return Ok::<(), anyhow::Error>(());
                    };
                    match command {
                        SessionCommand::Data(payload, permit) => {
                            pending.push_back((payload, permit, 0));
                        }
                        SessionCommand::SendSegment(segment) => {
                            write_output_segment(&writer, segment, reliable, &mut unacked).await?;
                            heartbeat_at = Instant::now() + heartbeat_delay;
                        }
                        SessionCommand::SendAck {
                            protocol,
                            timing,
                        } => {
                            let ack = MieruDataAckMetadata {
                                protocol, session_id, seq: next_seq.wrapping_sub(1),
                                un_ack_seq: 0, window_size: 0, fragment: 0, prefix_len: 0, payload_len: 0, suffix_len: 0,
                            };
                            if timing != AckTiming::Delayed {
                                // Preserve duplicate ACKs for fast hole recovery.
                                pending_ack = None;
                                writer.lock().await.write_segment(MieruSegment {
                                    metadata: MieruMetadata::DataAck(receive_flow.ack(ack)), payload: Vec::new(),
                                }).await?;
                                ack_packets += 1;
                                // Repeat a newly opened window once at the RTO
                                // if no other frame advertises credit first.
                                heartbeat_at = Instant::now() + if timing == AckTiming::WindowReopened { flow.rto } else { heartbeat_delay };
                            } else {
                                if pending_ack.is_none() { ack_at = Instant::now() + Duration::from_millis(1); }
                                pending_ack = Some(ack);
                            }
                        }
                        SessionCommand::PeerAck { un_ack_seq, window_size, piggyback } => {
                            flow.ack(un_ack_seq, window_size, piggyback, next_seq, &mut unacked);
                        }
                        SessionCommand::Close => { closing = true; }
                        SessionCommand::PeerClosed => return Ok(()),

                    }
                }
                _ = tokio::time::sleep_until(ack_at), if pending_ack.is_some() => {
                    let ack = pending_ack.take().unwrap();
                    writer.lock().await.write_segment(MieruSegment {
                        metadata: MieruMetadata::DataAck(receive_flow.ack(ack)), payload: Vec::new(),
                    }).await?;
                    ack_packets += 1;
                    heartbeat_at = Instant::now() + heartbeat_delay;
                }
                _ = tokio::time::sleep_until(retransmit_at), if reliable && !unacked.is_empty() => {
                    // Cumulative ACKs mean retransmitting the first hole is
                    // enough. Never resend the whole in-flight window at once.
                    if let Some(outstanding) = oldest_seq.and_then(|seq| unacked.get_mut(&seq)) {
                        let timeout = flow.rto * (1u32 << outstanding.attempts.saturating_sub(1).min(4));
                        if flow.fast_retransmit || outstanding.sent.elapsed() >= timeout.min(Duration::from_secs(3)) {
                            ensure!(outstanding.attempts < PACKET_TX_COUNT_LIMIT,
                                "too many retransmissions of Mieru segment {}", outstanding.segment.metadata.seq());
                            if flow.fast_retransmit { fast_retransmits += 1; } else { timeout_retransmits += 1; }
                            let timeout = !flow.fast_retransmit;
                            writer.lock().await.write_packet_ref(&outstanding.segment).await?;
                            outstanding.attempts += 1;
                            outstanding.sent = Instant::now();
                            flow.on_retransmit(next_seq, timeout);
                            heartbeat_at = outstanding.sent + heartbeat_delay;
                        }
                    }
                }
                _ = std::future::ready(()), if !pending.is_empty() && (!reliable || flow.can_send(next_seq, unacked.len())) => {
                    // Amortize scheduling only on measured short paths. While
                    // opening, recovering or on a WAN, poll timers and ACKs
                    // between individual datagrams as before.
                    let batch = reliable && flow.rtt() < Duration::from_millis(8)
                        && flow.recovery_until.is_none() && !flow.fast_retransmit;
                    loop {
                        let (payload, _, offset) = pending.front_mut().unwrap();
                        let max_chunk = if reliable {
                            mtu.checked_sub(PACKET_OVERHEAD).filter(|size| *size > 0)
                                .context("Mieru UDP packet MTU is too small")?.min(MAX_PDU)
                        } else { MAX_PDU };
                        let open = is_client && !opened;
                        let n = if open && payload.len() > MAX_SESSION_OPEN_PAYLOAD.min(max_chunk) {
                            0
                        } else { (payload.len() - *offset).min(max_chunk) };
                        let metadata = if open {
                            MieruMetadata::Session(MieruSessionMetadata {
                                protocol: OPEN_SESSION_REQUEST, session_id, seq: next_seq,
                                status_code: STATUS_OK, payload_len: 0, suffix_len: 0,
                            })
                        } else {
                            MieruMetadata::DataAck(MieruDataAckMetadata {
                                protocol: if is_client { DATA_CLIENT_TO_SERVER } else { DATA_SERVER_TO_CLIENT },
                                session_id, seq: next_seq, un_ack_seq: receive_flow.un_ack_seq.load(Ordering::Relaxed),
                                window_size: receive_flow.refresh().1 as u16, fragment: 0, prefix_len: 0, payload_len: 0, suffix_len: 0,
                            })
                        };
                        let complete = *offset + n == payload.len();
                        // A whole TCP PDU or a single-packet data write can be
                        // moved directly from the bounded queue to the writer.
                        let bytes = if complete && *offset == 0 {
                            std::mem::take(payload)
                        } else { payload[*offset..*offset + n].to_vec() };
                        let segment = MieruSegment { metadata, payload:bytes };
                        if reliable {
                            let rtt = flow.rtt();
                            flow.congestion.sent(Instant::now(), unacked.len(), rtt);
                        }
                        write_output_segment(&writer, segment, reliable, &mut unacked).await?;
                        data_packets += 1;
                        // DATA carries the current cumulative ACK and receive window.
                        if !open { pending_ack = None; }
                        next_seq = next_seq.wrapping_add(1);
                        opened = true;
                        *offset += n;
                        if complete { pending.pop_front(); }
                        if !batch || data_packets % 8 == 0 || pending.is_empty()
                            || !outbound.is_empty() || !flow.can_send(next_seq, unacked.len())
                        {
                            break;
                        }
                    }
                    heartbeat_at = Instant::now() + heartbeat_delay;
                    // Let receive and relay tasks consume each bounded burst.
                    if reliable && data_packets % 8 == 0 { tokio::task::yield_now().await; }
                }
                _ = tokio::time::sleep_until(heartbeat_at), if opened => {
                    writer
                        .lock()
                        .await
                        .write_segment(MieruSegment {
                            metadata: MieruMetadata::DataAck(MieruDataAckMetadata {
                                protocol: if is_client {
                                    ACK_CLIENT_TO_SERVER
                                } else {
                                    ACK_SERVER_TO_CLIENT
                                },
                                session_id,
                                seq: next_seq.saturating_sub(1),
                                un_ack_seq: receive_flow.un_ack_seq.load(Ordering::Relaxed),
                                window_size: receive_flow.refresh().1 as u16,
                                fragment: 0,
                                prefix_len: 0,
                                payload_len: 0,
                                suffix_len: 0,
                            }),
                            payload: Vec::new(),
                        })
                        .await?;
                    heartbeat_delay = heartbeat_interval()?;
                    heartbeat_at = Instant::now() + heartbeat_delay;
                }
            }
        }
    }
    .await;
    if reliable {
        tracing::debug!(
            session_id,
            data_packets,
            ack_packets,
            fast_retransmits,
            timeout_retransmits,
            congestion_window = flow.congestion.window(),
            delay_limit = flow.delay_limit,
            rto_ms = flow.rto.as_secs_f64() * 1000.0,
            srtt_ms = flow.srtt.map(|rtt| rtt * 1000.0),
            "Mieru UDP transport stats"
        );
    }
    {
        // A late output task must not remove a newer use of the same id.
        let mut sessions = sessions.lock().await;
        if sessions
            .get(&session_id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.flow, &receive_flow))
        {
            sessions.remove(&session_id);
        }
    }
    if let Err(error) = result {
        tracing::debug!("Mieru session {session_id} output stopped: {error:?}");
        if !reliable {
            if let Some(abort) = abort {
                abort.trigger();
                let _ = writer.lock().await.shutdown().await;
            }
        }
    }
}

async fn write_output_segment(
    writer: &Arc<Mutex<MieruAnyWriter>>,
    segment: MieruSegment,
    reliable: bool,
    unacked: &mut BTreeMap<u32, OutstandingSegment>,
) -> Result<()> {
    let seq = segment.metadata.seq();
    let should_track = reliable
        && matches!(
            segment.metadata.protocol(),
            OPEN_SESSION_REQUEST
                | OPEN_SESSION_RESPONSE
                | DATA_CLIENT_TO_SERVER
                | DATA_SERVER_TO_CLIENT
        );
    if should_track {
        writer.lock().await.write_packet_ref(&segment).await?;
        unacked.insert(
            seq,
            OutstandingSegment {
                segment,
                attempts: 1,
                sent: Instant::now(),
            },
        );
    } else {
        writer.lock().await.write_segment(segment).await?;
    }
    Ok(())
}

async fn run_mieru_underlay_cleaner(
    sessions: MieruSessionMap,
    writer: Option<Arc<Mutex<MieruAnyWriter>>>,
    closed: Option<Arc<Mutex<Option<String>>>>,
    abort: Arc<TaskAbort>,
    had_session: Arc<AtomicBool>,
) {
    let mut ticker = tokio::time::interval_at(
        Instant::now() + SESSION_CLEAN_INTERVAL,
        SESSION_CLEAN_INTERVAL,
    );
    loop {
        tokio::select! {
            _ = abort.cancelled() => return,
            _ = ticker.tick() => {}
        }
        {
            let mut sessions = sessions.lock().await;
            sessions.retain(|_, entry| !entry.outbound.is_closed());
            if writer.is_none() || !had_session.load(Ordering::Relaxed) || !sessions.is_empty() {
                continue;
            }
            abort.trigger();
        }
        if let Some(closed) = closed.as_ref() {
            let mut guard = closed.lock().await;
            if guard.is_none() {
                *guard = Some("Mieru underlay closed on idle".to_string());
            }
        }
        if let Some(writer) = writer.as_ref() {
            let _ = writer.lock().await.shutdown().await;
        }
        return;
    }
}

// A lost UDP close would otherwise keep an idle target alive. A response
// removes the table entry and drops its command sender. Do not hold the
// shared writer across the bounded, exponentially backed off waits.
async fn close_packet_session(
    writer: &Arc<Mutex<MieruAnyWriter>>,
    sessions: &MieruSessionMap,
    flow: &Arc<ReceiveFlow>,
    outbound: &mut mpsc::UnboundedReceiver<SessionCommand>,
    close: &MieruSegment,
    rto: Duration,
) -> Result<()> {
    let id = close.metadata.session_id();
    writer.lock().await.write_packet_ref(close).await?;
    for delay in [rto, rto * 2] {
        if !owns_session(sessions, id, flow).await {
            break;
        }
        let deadline = Instant::now() + delay.min(Duration::from_secs(2));
        loop {
            match tokio::time::timeout_at(deadline, outbound.recv()).await {
                Ok(None | Some(SessionCommand::PeerClosed)) => return Ok(()),
                Ok(Some(_)) => continue,
                Err(_) => break,
            }
        }
        if !owns_session(sessions, id, flow).await {
            break;
        }
        writer.lock().await.write_packet_ref(close).await?;
    }
    Ok(())
}

async fn owns_session(
    sessions: &MieruSessionMap,
    session_id: u32,
    flow: &Arc<ReceiveFlow>,
) -> bool {
    sessions
        .lock()
        .await
        .get(&session_id)
        .is_some_and(|entry| Arc::ptr_eq(&entry.flow, flow))
}

async fn close_mieru_session_entry(sessions: &MieruSessionMap, session_id: u32) {
    if let Some(entry) = sessions.lock().await.remove(&session_id) {
        let _ = entry.outbound.send(SessionCommand::PeerClosed);
    }
}

fn jittered_heartbeat_interval_ms() -> Result<u64> {
    let jitter_ms = random_heartbeat_jitter_ms()?;
    Ok((SESSION_HEARTBEAT_INTERVAL.as_millis() as i64 + i64::from(jitter_ms)) as u64)
}

fn heartbeat_interval() -> Result<Duration> {
    Ok(Duration::from_millis(jittered_heartbeat_interval_ms()?))
}

fn random_heartbeat_jitter_ms() -> Result<i32> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).context("generate Mieru heartbeat jitter")?;
    let range = (SESSION_HEARTBEAT_JITTER_MS * 2 + 1) as u32;
    Ok((u32::from_le_bytes(bytes) % range) as i32 - SESSION_HEARTBEAT_JITTER_MS)
}

async fn route_session_segment(
    sessions: &MieruSessionMap,
    segment: MieruSegment,
    ack_protocol: Option<u8>,
) -> Result<()> {
    let session_id = segment.metadata.session_id();
    let seq = segment.metadata.seq();
    let payload = segment.payload;
    let entry = sessions.lock().await.get(&session_id).cloned();
    if let Some(entry) = entry {
        let (un_ack_seq, immediate) = if entry.ordered {
            // A data PDU also carries the peer's cumulative ACK. Route both
            // using the same table lookup. TCP has no retransmit window.
            if let Some(un_ack_seq) = segment.metadata.un_ack_seq() {
                let _ = entry.outbound.send(SessionCommand::PeerAck {
                    un_ack_seq,
                    window_size: segment.metadata.window_size(),
                    piggyback: true,
                });
            }
            let mut recv = entry.recv.lock().await;
            let mut immediate = seq != recv.next_seq;
            if seq == recv.next_seq {
                if let Some(payload) = entry.flow.reserve_packet(payload, false) {
                    deliver_session_payload(&entry.inbound, payload);
                    recv.next_seq = recv.next_seq.wrapping_add(1);
                    loop {
                        let next_seq = recv.next_seq;
                        let Some(payload) = recv.pending.remove(&next_seq) else {
                            break;
                        };
                        // The missing head arrived. Advertise the entire
                        // newly contiguous prefix without a delayed ACK.
                        immediate = true;
                        deliver_session_payload(&entry.inbound, payload);
                        recv.next_seq = recv.next_seq.wrapping_add(1);
                    }
                } else {
                    // Do not acknowledge bytes that could not be retained.
                    immediate = true;
                }
            } else if seq.wrapping_sub(recv.next_seq) < MAX_PENDING_SEGMENTS as u32 {
                // Keep the receive window bounded. Late packets are duplicates;
                // packets beyond it are retried after the cumulative ACK advances.
                if !recv.pending.contains_key(&seq)
                    && let Some(payload) = entry.flow.reserve_packet(payload, true)
                {
                    recv.pending.insert(seq, payload);
                }
            }
            entry
                .flow
                .pending
                .store(recv.pending.len() as u32, Ordering::Relaxed);
            entry.flow.refresh();
            (recv.next_seq, immediate)
        } else {
            let payload = entry.flow.reserve_stream(payload).await?;
            deliver_session_payload(&entry.inbound, payload);
            (seq.wrapping_add(1), false)
        };
        entry.flow.un_ack_seq.store(un_ack_seq, Ordering::Relaxed);
        if let Some(protocol) = ack_protocol {
            let _ = entry.outbound.send(SessionCommand::SendAck {
                protocol,
                timing: if immediate {
                    AckTiming::Immediate
                } else {
                    AckTiming::Delayed
                },
            });
        }
    }
    Ok(())
}

fn deliver_session_payload(
    sender: &mpsc::UnboundedSender<ReceivedPayload>,
    payload: ReceivedPayload,
) {
    if !payload.payload.is_empty() {
        let _ = sender.send(payload);
    }
}

async fn ack_session_segments(
    sessions: &MieruSessionMap,
    session_id: u32,
    un_ack_seq: u32,
    window_size: u16,
) {
    let entry = sessions.lock().await.get(&session_id).cloned();
    if let Some(entry) = entry {
        let _ = entry.outbound.send(SessionCommand::PeerAck {
            un_ack_seq,
            window_size,
            piggyback: false,
        });
    }
}

async fn write_close_response(writer: &Arc<Mutex<MieruAnyWriter>>, session_id: u32) -> Result<()> {
    writer
        .lock()
        .await
        .write_segment(MieruSegment {
            metadata: MieruMetadata::Session(MieruSessionMetadata {
                protocol: CLOSE_SESSION_RESPONSE,
                session_id,
                seq: 0,
                status_code: STATUS_OK,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
        })
        .await
}

async fn handle_mieru_server_socks_session(
    mut session: MieruSession,
    core_session: CoreSession,
) -> Result<()> {
    let request = tokio::select! {
        _ = core_session.cancelled() => bail!("core session cancelled"),
        result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, read_socks_request(&mut session)) =>
            result.context("Mieru SOCKS request timed out")??,
    };
    match request {
        SocksRequest::Connect(target) => {
            let connected = tokio::select! {
                _ = core_session.cancelled() => bail!("core session cancelled"),
                result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT,socket_protect::connect_proxy_target(&target)) =>
                    result.unwrap_or_else(|_|Err(io::Error::new(io::ErrorKind::TimedOut,"Mieru target connection timed out").into())),
            };
            let mut remote = match connected {
                Ok(remote) => remote,
                Err(error) => {
                    let _ = write_socks_reply_with_bind(
                        &mut session,
                        crate::socks::reply_code_for_error(&error),
                        unspecified_v4(),
                    )
                    .await;
                    let _ = session.shutdown().await;
                    return Err(error);
                }
            };
            let _ = remote.set_nodelay(true);
            let bind = remote.local_addr().unwrap_or_else(|_| unspecified_v4());
            write_socks_reply_with_bind(&mut session, 0, bind).await?;
            tracing::info!("Mieru opened {}", target_name(&target));
            relay_bidirectional_counted(&mut session, &mut remote, core_session, "Mieru").await
        }
        SocksRequest::UdpAssociate => handle_mieru_server_udp(session, core_session).await,
    }
}

async fn handle_mieru_server_udp(
    mut session: MieruSession,
    core_session: CoreSession,
) -> Result<()> {
    let udp = Arc::new(
        socket_protect::bind_dual_stack_udp()
            .await
            .context("bind Mieru UDP")?,
    );
    write_socks_reply_with_bind(&mut session, 0, udp.local_addr()?).await?;
    let (mut reader, mut writer) = split(session);
    let udp_to_remote = {
        let udp = udp.clone();
        let core_session = core_session.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize + 32];
            loop {
                let read = read_packet_over_stream(&mut reader, &mut buffer).await?;
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                let target = resolve_target_addr(&target).await?;
                core_session.record_upload(payload.len()).await?;
                socket_protect::send_to_dual_stack(&udp, payload, target).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };
    let remote_to_udp = {
        let core_session = core_session.clone();
        let udp = udp.clone();
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize];
            loop {
                let (read, source) = match udp.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) if is_ignorable_udp_recv_error(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                core_session.record_download(read).await?;
                let packet =
                    uot::encode_socks_udp_packet(&ProxyTarget::Ip(source), &buffer[..read])?;
                write_packet_over_stream(&mut writer, &packet).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };
    tokio::select! {
        _ = core_session.cancelled() => bail!("core session cancelled"),
        result = udp_to_remote => result,
        result = remote_to_udp => result,
    }
}

fn unspecified_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

fn is_ignorable_udp_recv_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        if error.raw_os_error() == Some(10054) {
            return true;
        }
    }
    false
}

fn random_u32() -> Result<u32> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).context("generate Mieru session ID")?;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests;
