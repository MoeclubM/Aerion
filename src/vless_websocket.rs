use crate::vless_http;
use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose};
use sha1::{Digest, Sha1};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, Waker, ready};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};
use tokio::sync::mpsc;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;
const MAX_WEBSOCKET_FRAME: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
enum WebSocketRole {
    Client,
    Server,
}

pub struct WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    reader: mpsc::Receiver<Result<WebSocketFrame, String>>,
    current: Vec<u8>,
    current_pos: usize,
    writer: WriteHalf<S>,
    role: WebSocketRole,
    pending_write: Vec<u8>,
    pending_pos: usize,
    pending_payload_len: Option<usize>,
    close_sent: bool,
    pong_pending: bool,
    write_waiter: Option<Waker>,
    read_waiter: Option<Waker>,
    read_task: tokio::task::JoinHandle<()>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for WebSocketStream<S> {
    fn drop(&mut self) {
        self.read_task.abort();
    }
}

struct WebSocketFrame {
    opcode: u8,
    masked: bool,
    fin: bool,
    payload: Vec<u8>,
}

pub async fn client<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let key = websocket_key()?;
    vless_http::write_upgrade_request(
        &mut stream,
        transport,
        default_host,
        &[
            ("Sec-WebSocket-Version", "13".to_string()),
            ("Sec-WebSocket-Key", key.clone()),
        ],
    )
    .await?;
    let response = vless_http::read_http_head(&mut stream).await?;
    ensure!(
        vless_http::has_status(&response, "101"),
        "VLESS WebSocket server returned non-101 response: {}",
        response.lines().next().unwrap_or_default()
    );
    vless_http::ensure_upgrade_headers(&response, "websocket")?;
    let accept = vless_http::header_value(&response, "Sec-WebSocket-Accept")
        .context("VLESS WebSocket response missing Sec-WebSocket-Accept")?;
    ensure!(
        accept == websocket_accept(&key),
        "VLESS WebSocket response has invalid Sec-WebSocket-Accept"
    );
    Ok(WebSocketStream::new(stream, WebSocketRole::Client))
}

pub async fn server<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = vless_http::read_http_head(&mut stream).await?;
    server_with_head(stream, transport, &request).await
}

pub(crate) async fn server_with_head<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    request: &str,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    vless_http::ensure_request_path(&request, &transport.path)?;
    vless_http::ensure_upgrade_headers(&request, "websocket")?;
    let key = vless_http::header_value(&request, "Sec-WebSocket-Key")
        .context("VLESS WebSocket request missing Sec-WebSocket-Key")?;
    ensure!(
        vless_http::header_value(request, "Sec-WebSocket-Version") == Some("13"),
        "unsupported WebSocket version"
    );
    ensure!(
        general_purpose::STANDARD.decode(key)?.len() == 16,
        "invalid WebSocket key length"
    );
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(key)
    );
    stream
        .write_all(response.as_bytes())
        .await
        .context("write VLESS WebSocket handshake response")?;
    stream
        .flush()
        .await
        .context("flush VLESS WebSocket handshake")?;
    Ok(WebSocketStream::new(stream, WebSocketRole::Server))
}

impl<S> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(stream: S, role: WebSocketRole) -> Self {
        let (reader, writer) = split(stream);
        let (tx, rx) = mpsc::channel(4);
        let read_task = tokio::spawn(async move {
            if let Err(error) = read_frames(reader, tx.clone(), role).await {
                let _ = tx.send(Err(format!("{error:?}"))).await;
            }
        });
        Self {
            reader: rx,
            current: Vec::new(),
            current_pos: 0,
            writer,
            role,
            pending_write: Vec::new(),
            pending_pos: 0,
            pending_payload_len: None,
            close_sent: false,
            pong_pending: false,
            write_waiter: None,
            read_waiter: None,
            read_task,
        }
    }

    // Pongs and data share the same frame buffer. A read can finish a
    // partially written data frame, but only poll_write may acknowledge it.
    fn poll_pending(
        &mut self,
        cx: &mut TaskContext<'_>,
        reading: bool,
    ) -> Poll<std::io::Result<()>> {
        let result = self.drain_frames(cx);
        let (own, other) = if reading {
            (&mut self.read_waiter, &mut self.write_waiter)
        } else {
            (&mut self.write_waiter, &mut self.read_waiter)
        };
        // The socket remembers only the last writer's waker. Wake the
        // opposite half as well when either side finishes the shared write.
        if result.is_pending() {
            // A short write can wake the same task hundreds of times.
            // Retain its registration instead of cloning on every retry.
            if let Some(waiter) = own {
                waiter.clone_from(cx.waker());
            } else {
                *own = Some(cx.waker().clone());
            }
        } else {
            *own = None;
            if let Some(waiter) = other.take() {
                waiter.wake();
            }
        }
        result
    }

    fn drain_frames(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending_write.len() {
            let n = ready!(
                Pin::new(&mut self.writer).poll_write(cx, &self.pending_write[self.pending_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += n;
        }
        self.pending_write.clear();
        self.pending_pos = 0;
        if self.pong_pending {
            ready!(Pin::new(&mut self.writer).poll_flush(cx))?;
            self.pong_pending = false;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.pong_pending {
                ready!(self.poll_pending(cx, true))?;
            }
            if self.current_pos < self.current.len() {
                let len = buf.remaining().min(self.current.len() - self.current_pos);
                let end = self.current_pos + len;
                buf.put_slice(&self.current[self.current_pos..end]);
                self.current_pos = end;
                if self.current_pos == self.current.len() {
                    self.current.clear();
                    self.current_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.reader).poll_recv(cx)) {
                Some(Ok(frame)) if frame.opcode == OPCODE_PING => {
                    if !self.close_sent {
                        let masked = matches!(self.role, WebSocketRole::Client);
                        append_frame(&mut self.pending_write, OPCODE_PONG, &frame.payload, masked)
                            .map_err(std::io::Error::other)?;
                        self.pong_pending = true;
                    }
                }
                Some(Ok(frame)) => {
                    self.current = frame.payload;
                    self.current_pos = 0;
                }
                Some(Err(error)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error,
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S> AsyncWrite for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.close_sent {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if self.pending_payload_len.is_none() {
            ready!(self.poll_pending(cx, false))?;
            let masked = matches!(self.role, WebSocketRole::Client);
            append_frame(&mut self.pending_write, OPCODE_BINARY, buf, masked)
                .map_err(std::io::Error::other)?;
            self.pending_payload_len = Some(buf.len());
        }
        // A resumed poll completes the existing frame and acknowledges it once.
        // Keep writes immediate for protocol handshakes that then await a reply.
        ready!(self.poll_pending(cx, false))?;
        Poll::Ready(Ok(self.pending_payload_len.take().unwrap()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_pending(cx, false))?;
        self.pending_payload_len = None;
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.poll_pending(cx, false))?;
        self.pending_payload_len = None;
        if !self.close_sent {
            let masked = matches!(self.role, WebSocketRole::Client);
            append_frame(&mut self.pending_write, OPCODE_CLOSE, &[], masked)
                .map_err(std::io::Error::other)?;
            self.close_sent = true;
        }
        ready!(self.poll_pending(cx, false))?;
        Pin::new(&mut self.writer).poll_flush(cx)
    }
}

async fn read_frames<S>(
    mut reader: ReadHalf<S>,
    sender: mpsc::Sender<Result<WebSocketFrame, String>>,
    role: WebSocketRole,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut fragmented = false;
    while let Some(frame) = read_frame(&mut reader).await? {
        ensure!(
            frame.masked == matches!(role, WebSocketRole::Server),
            "invalid WebSocket mask direction"
        );
        match frame.opcode {
            OPCODE_BINARY | OPCODE_TEXT | OPCODE_CONTINUATION => {
                ensure!(
                    fragmented == (frame.opcode == OPCODE_CONTINUATION),
                    "invalid WebSocket continuation"
                );
                fragmented = !frame.fin;
                if frame.payload.is_empty() {
                    continue;
                }
            }
            OPCODE_CLOSE => {
                ensure!(frame.payload.len() != 1, "invalid WebSocket close payload");
                return Ok(());
            }
            OPCODE_PING => {}
            OPCODE_PONG => continue,
            other => bail!("unsupported WebSocket opcode {other:#x}"),
        }
        if sender.send(Ok(frame)).await.is_err() {
            return Ok(());
        }
    }
    ensure!(!fragmented, "truncated fragmented WebSocket message");
    Ok(())
}

async fn read_frame<R>(reader: &mut R) -> Result<Option<WebSocketFrame>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .await
        .context("truncated WebSocket frame header")?;
    let opcode = header[0] & 0x0f;
    let fin = header[0] & 0x80 != 0;
    ensure!(header[0] & 0x70 == 0, "unexpected WebSocket RSV bits");
    ensure!(
        opcode < 8 || (fin && header[1] & 0x7f <= 125),
        "invalid WebSocket control frame"
    );
    let masked = header[1] & 0x80 != 0;
    let mut len = u64::from(header[1] & 0x7f);
    if len == 126 {
        let mut bytes = [0u8; 2];
        reader
            .read_exact(&mut bytes)
            .await
            .context("read WebSocket frame 16-bit length")?;
        len = u64::from(u16::from_be_bytes(bytes));
    } else if len == 127 {
        let mut bytes = [0u8; 8];
        reader
            .read_exact(&mut bytes)
            .await
            .context("read WebSocket frame 64-bit length")?;
        len = u64::from_be_bytes(bytes);
    }
    ensure!(
        len <= MAX_WEBSOCKET_FRAME as u64,
        "WebSocket frame length {len} exceeds {MAX_WEBSOCKET_FRAME}"
    );
    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .context("read WebSocket frame mask")?;
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        reader
            .read_exact(&mut payload)
            .await
            .context("read WebSocket frame payload")?;
    }
    if masked {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Some(WebSocketFrame {
        opcode,
        payload,
        masked,
        fin,
    }))
}

fn append_frame(frame: &mut Vec<u8>, opcode: u8, payload: &[u8], masked: bool) -> Result<()> {
    ensure!(
        payload.len() <= MAX_WEBSOCKET_FRAME,
        "WebSocket payload length {} exceeds {MAX_WEBSOCKET_FRAME}",
        payload.len()
    );
    frame.reserve(payload.len() + 14);
    frame.push(0x80 | opcode);
    let mask_bit = if masked { 0x80 } else { 0 };
    match payload.len() {
        0..=125 => frame.push(mask_bit | payload.len() as u8),
        126..=65535 => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    if masked {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).context("generate WebSocket mask")?;
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
    } else {
        frame.extend_from_slice(payload);
    }
    Ok(())
}

#[cfg(test)]
fn build_frame(opcode: u8, payload: &[u8], masked: bool) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    append_frame(&mut frame, opcode, payload, masked)?;
    Ok(frame)
}

fn websocket_key() -> Result<String> {
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).context("generate WebSocket key")?;
    Ok(general_purpose::STANDARD.encode(key))
}

fn websocket_accept(key: &str) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    general_purpose::STANDARD.encode(sha1.finalize())
}

#[cfg(test)]
mod tests;
