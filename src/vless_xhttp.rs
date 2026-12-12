mod sessions;
mod upload;
pub(crate) use sessions::Sessions;
pub(crate) use upload::connect;

use crate::vless_http;
use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context, Result, ensure};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, WriteHalf, split,
};
use tokio::sync::mpsc;

const X_PADDING_LEN: usize = 100;
const MAX_XHTTP_CHUNK: usize = 16 * 1024 * 1024;
const MAX_XHTTP_LINE: usize = 4096;

#[derive(Clone, Copy)]
enum XhttpRole {
    Client,
    Server,
}

// A packet keeps its listener-wide byte reservation until the application
// consumes the final byte or the transport is dropped, including channel time.
#[derive(Default)]
struct Payload {
    bytes: Vec<u8>,
    _permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
type Incoming = Result<Payload, String>;

pub struct XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    reader: mpsc::Receiver<Incoming>,
    current: Payload,
    current_pos: usize,
    writer: WriteHalf<S>,
    role: XhttpRole,
    response_head_sent: bool,
    pending_write: Vec<u8>,
    pending_pos: usize,
    pending_payload_len: Option<usize>,
    close_sent: bool,
    upload_closing: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    read_task: tokio::task::JoinHandle<()>,
}

impl<S> Drop for XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn drop(&mut self) {
        self.read_task.abort();
    }
}

pub async fn client<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ensure!(
        transport.mode == "stream-one",
        "split XHTTP requires a connection factory"
    );
    let path = session_path(&transport.path, "");
    let head = request_head(transport, default_host, &path, RequestBody::Stream)?;
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    Ok(XhttpStream::new(stream, XhttpRole::Client, true))
}

pub async fn server<S>(mut stream: S, transport: &VlessTransportConfig) -> Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ensure!(
        transport.mode == "stream-one",
        "split XHTTP requires a listener session table"
    );
    let request = vless_http::read_http_head(&mut stream).await?;
    ensure_request(&request, transport)?;
    Ok(XhttpStream::new(stream, XhttpRole::Server, false))
}

impl<S> XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(stream: S, role: XhttpRole, response_head_sent: bool) -> Self {
        let (reader, writer) = split(stream);
        let (tx, rx) = mpsc::channel(8);
        let read_task = tokio::spawn(async move {
            if let Err(error) = read_chunks(reader, tx.clone(), role).await {
                let _ = tx.send(Err(format!("{error:?}"))).await;
            }
        });
        Self::from_parts(writer, role, response_head_sent, rx, read_task)
    }

    fn from_parts(
        writer: WriteHalf<S>,
        role: XhttpRole,
        response_head_sent: bool,
        rx: mpsc::Receiver<Incoming>,
        read_task: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            reader: rx,
            current: Payload::default(),
            current_pos: 0,
            writer,
            role,
            response_head_sent,
            pending_write: Vec::new(),
            pending_pos: 0,
            pending_payload_len: None,
            close_sent: false,
            upload_closing: None,
            read_task,
        }
    }

    fn queue_payload(&mut self, payload: &[u8]) -> Result<()> {
        if matches!(self.role, XhttpRole::Server) && !self.response_head_sent {
            self.response_head_sent = true;
            self.pending_write
                .extend_from_slice(response_head().as_bytes());
        }
        append_chunk(&mut self.pending_write, payload);
        Ok(())
    }

    fn queue_close(&mut self) {
        if matches!(self.role, XhttpRole::Server) && !self.response_head_sent {
            self.response_head_sent = true;
            self.pending_write
                .extend_from_slice(response_head().as_bytes());
        }
        self.pending_write.extend_from_slice(b"0\r\n\r\n");
    }

    fn poll_pending(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Self {
            writer,
            pending_write,
            pending_pos,
            ..
        } = &mut *self;
        while *pending_pos < pending_write.len() {
            let start = *pending_pos;
            let written = ready!(Pin::new(&mut *writer).poll_write(cx, &pending_write[start..]))?;
            if written == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write xhttp chunk",
                )));
            }
            *pending_pos += written;
        }
        pending_write.clear();
        *pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for XhttpStream<S>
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
            if self.current_pos < self.current.bytes.len() {
                let len = buf
                    .remaining()
                    .min(self.current.bytes.len() - self.current_pos);
                let end = self.current_pos + len;
                buf.put_slice(&self.current.bytes[self.current_pos..end]);
                self.current_pos = end;
                if self.current_pos == self.current.bytes.len() {
                    self.current = Payload::default();
                    self.current_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.reader).poll_recv(cx)) {
                Some(Ok(payload)) if payload.bytes.is_empty() => continue,
                Some(Ok(payload)) => {
                    self.current = payload;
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

impl<S> AsyncWrite for XhttpStream<S>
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
        let buf = &buf[..buf.len().min(64 * 1024)];
        if self.pending_payload_len.is_none() {
            ready!(self.as_mut().poll_pending(cx))?;
            self.queue_payload(buf).map_err(std::io::Error::other)?;
            self.pending_payload_len = Some(buf.len());
        }
        ready!(self.as_mut().poll_pending(cx))?;
        Poll::Ready(Ok(self.pending_payload_len.take().unwrap()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_pending(cx))?;
        self.pending_payload_len = None;
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_pending(cx))?;
        self.pending_payload_len = None;
        if !self.close_sent {
            self.close_sent = true;
            if let Some(closing) = &self.upload_closing {
                closing.store(true, std::sync::atomic::Ordering::Release);
            }
            self.queue_close();
        }
        ready!(self.as_mut().poll_pending(cx))?;
        Pin::new(&mut self.writer).poll_flush(cx)
    }
}

enum RequestBody {
    Download,
    Stream,
    Packet(usize),
}

// Keep both the session and sequence in the URL path, before the original query.
fn session_path(path: &str, suffix: &str) -> String {
    let (base, query) = path.split_at(path.find('?').unwrap_or(path.len()));
    format!("{}/{}{}", base.trim_end_matches('/'), suffix, query)
}

fn request_head(
    transport: &VlessTransportConfig,
    default_host: &str,
    path: &str,
    body: RequestBody,
) -> Result<String> {
    let host = transport.request_host(default_host);
    ensure!(
        !host.contains(['\r', '\n']) && !path.bytes().any(|b| b.is_ascii_control() || b == b' '),
        "invalid XHTTP host or path"
    );
    let method = if matches!(body, RequestBody::Download) {
        "GET"
    } else {
        "POST"
    };
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\nCache-Control: no-store\r\n",
        request_path_with_padding(path)
    );
    match body {
        RequestBody::Stream => request.push_str("Transfer-Encoding: chunked\r\n"),
        RequestBody::Packet(n) => request.push_str(&format!("Content-Length: {n}\r\n")),
        RequestBody::Download => {}
    }
    for (key, value) in &transport.headers {
        http::header::HeaderName::from_bytes(key.as_bytes())?;
        http::HeaderValue::from_str(value)?;
        ensure!(
            !key.eq_ignore_ascii_case("content-length")
                && !key.eq_ignore_ascii_case("transfer-encoding"),
            "XHTTP header {key} conflicts with body framing"
        );
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(key);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
    }
    request.push_str("\r\n");
    Ok(request)
}

async fn read_chunks<R: AsyncRead + Unpin>(
    reader: R,
    sender: mpsc::Sender<Incoming>,
    role: XhttpRole,
) -> Result<()> {
    // Buffer only while we own the reader, including any bytes after the HTTP head.
    let mut reader = BufReader::new(reader);
    if matches!(role, XhttpRole::Client) {
        let response = vless_http::read_http_head(&mut reader).await?;
        ensure_response(&response)?;
    }
    while let Some(mut size) = chunk_size(&mut reader).await? {
        // Never allocate the advertised chunk in full or queue 16 MiB per slot.
        while size > 0 {
            let mut data = vec![0; size.min(64 * 1024)];
            reader
                .read_exact(&mut data)
                .await
                .context("read XHTTP body")?;
            size -= data.len();
            if size == 0 {
                chunk_end(&mut reader).await?;
            }
            if sender
                .send(Ok(Payload {
                    bytes: data,
                    _permit: None,
                }))
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn chunk_size<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<usize>> {
    let line = read_crlf_line(reader).await?;
    let hex = line.split(';').next().unwrap_or_default().trim();
    ensure!(
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid XHTTP chunk size"
    );
    let size = usize::from_str_radix(hex, 16)?;
    ensure!(size <= MAX_XHTTP_CHUNK, "XHTTP chunk too large");
    if size != 0 {
        return Ok(Some(size));
    }
    let mut total = 0;
    loop {
        let trailer = read_crlf_line(reader).await?;
        total += trailer.len() + 2;
        ensure!(total <= MAX_XHTTP_LINE, "XHTTP trailers too large");
        if trailer.is_empty() {
            return Ok(None);
        }
    }
}

async fn chunk_end<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut end = [0; 2];
    reader.read_exact(&mut end).await?;
    ensure!(end == *b"\r\n", "invalid XHTTP chunk terminator");
    Ok(())
}

#[cfg(test)]
async fn read_chunk<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let Some(size) = chunk_size(reader).await? else {
        return Ok(None);
    };
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).await?;
    chunk_end(reader).await?;
    Ok(Some(bytes))
}

async fn read_crlf_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let mut line = Vec::new();
    loop {
        line.push(
            reader
                .read_u8()
                .await
                .context("truncated XHTTP chunk line")?,
        );
        ensure!(line.len() <= MAX_XHTTP_LINE, "XHTTP chunk line too long");
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return String::from_utf8(line).context("decode XHTTP chunk line");
        }
    }
}

fn unique_header<'a>(head: &'a str, name: &str) -> Result<Option<&'a str>> {
    let mut values = head.lines().skip(1).filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    });
    let first = values.next();
    ensure!(values.next().is_none(), "duplicate XHTTP {name}");
    Ok(first)
}

fn ensure_chunked(head: &str) -> Result<()> {
    ensure!(
        unique_header(head, "Content-Length")?.is_none()
            && unique_header(head, "Transfer-Encoding")?
                .is_some_and(|v| v.eq_ignore_ascii_case("chunked")),
        "expected chunked XHTTP body"
    );
    Ok(())
}

fn request_parts<'a>(
    head: &'a str,
    transport: &VlessTransportConfig,
) -> Result<(&'a str, &'a str)> {
    let mut parts = head
        .lines()
        .next()
        .context("empty XHTTP request")?
        .split_ascii_whitespace();
    let method = parts.next().context("missing XHTTP method")?;
    let path = parts
        .next()
        .context("missing XHTTP path")?
        .split('?')
        .next()
        .unwrap_or_default();
    ensure!(
        parts.next() == Some("HTTP/1.1") && parts.next().is_none(),
        "invalid XHTTP request line"
    );
    if let Some(host) = transport
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ensure!(
            unique_header(head, "Host")?.is_some_and(|v| v.eq_ignore_ascii_case(host)),
            "unexpected XHTTP Host"
        );
    }
    let base = transport
        .path
        .split('?')
        .next()
        .unwrap_or_default()
        .trim_end_matches('/');
    let suffix = path.strip_prefix(base).context("unexpected XHTTP path")?;
    ensure!(
        suffix.is_empty() || suffix.starts_with('/'),
        "unexpected XHTTP path suffix"
    );
    Ok((method, suffix.strip_prefix('/').unwrap_or(suffix)))
}

fn ensure_request(head: &str, transport: &VlessTransportConfig) -> Result<()> {
    let (method, suffix) = request_parts(head, transport)?;
    ensure!(
        method == "POST" && suffix.is_empty(),
        "invalid stream-one request"
    );
    ensure_chunked(head)
}

fn ensure_response(head: &str) -> Result<()> {
    ensure!(
        vless_http::has_status(head, "200"),
        "unexpected XHTTP response: {}",
        head.lines().next().unwrap_or_default()
    );
    ensure_chunked(head)
}

fn response_head() -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nX-Padding: {}\r\nTransfer-Encoding: chunked\r\n\r\n",
        "X".repeat(X_PADDING_LEN)
    )
}

fn append_chunk(output: &mut Vec<u8>, payload: &[u8]) {
    use std::io::Write as _;
    write!(output, "{:X}\r\n", payload.len()).expect("in-memory chunk header");
    output.extend_from_slice(payload);
    output.extend_from_slice(b"\r\n");
}

fn request_path_with_padding(path: &str) -> String {
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}x_padding={}", "X".repeat(X_PADDING_LEN))
}

#[cfg(test)]
mod tests;
