use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context as _, Result, ensure};
use bytes::{Buf as _, Bytes};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};

const PIPE_CAPACITY: usize = 64 * 1024;
const COPY_BUFFER_LEN: usize = 16 * 1024;
const MAX_GRPC_FRAME: usize = 16 * 1024 * 1024;

pub struct H2TransportStream {
    reader: DuplexStream,
    receive: Option<tokio::task::JoinHandle<Result<()>>>,
    sender: h2::SendStream<Bytes>,
    grpc: bool,
    server: bool,
    closed: bool,
}

impl Drop for H2TransportStream {
    fn drop(&mut self) {
        // The receive pump may be idle waiting for the next remote DATA
        // frame or for response headers. Dropping the local pipe cannot wake it.
        if let Some(task) = self.receive.take() {
            task.abort();
        }
    }
}

impl AsyncRead for H2TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial = buf.filled().len();
        ready!(Pin::new(&mut self.reader).poll_read(cx, buf))?;
        if buf.filled().len() == initial
            && let Some(task) = &mut self.receive
        {
            // Drain all already accepted bytes before surfacing a transport error.
            let result = ready!(Pin::new(task).poll(cx));
            self.receive = None;
            result
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let want = buf.len().min(COPY_BUFFER_LEN);
        // Write directly into h2. Flow control gates every submission. A tiny
        // window can buffer at most one hunk's protobuf/gRPC header overhead.
        let overhead = if self.grpc { 9 } else { 0 };
        self.sender.reserve_capacity(want + overhead);
        let available = if self.sender.capacity() > 0 {
            self.sender.capacity()
        } else {
            match ready!(self.sender.poll_capacity(cx)) {
                Some(Ok(0)) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Some(Ok(n)) => n,
                Some(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
                None => return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            }
        };
        let n = want.min(if self.grpc {
            available.saturating_sub(9).max(1)
        } else {
            available
        });
        let data = if self.grpc {
            encode_grpc_frame(&buf[..n])
        } else {
            Bytes::copy_from_slice(&buf[..n])
        };
        self.sender
            .send_data(data, false)
            .map_err(std::io::Error::other)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        // No intermediate write pipe. Every accepted frame is already in h2.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.closed {
            // grpc-status is a response trailer, never a request trailer.
            if self.grpc && self.server {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                self.sender
                    .send_trailers(trailers)
                    .map_err(std::io::Error::other)?;
            } else {
                self.sender
                    .send_data(Bytes::new(), true)
                    .map_err(std::io::Error::other)?;
            }
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

pub async fn client<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<H2TransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client, connection) = h2::client::handshake(stream)
        .await
        .context("start VLESS HTTP/2 client connection")?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::warn!("VLESS HTTP/2 client connection failed: {error:?}");
        }
    });

    let host = transport.request_host(default_host);
    let request = build_client_request("POST", &host, transport, false)?;
    let (response, request_body) = client
        .send_request(request, false)
        .context("send VLESS HTTP/2 request")?;
    Ok(stream_from_client_parts(response, request_body, false))
}

pub async fn grpc_client<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<H2TransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client, connection) = h2::client::handshake(stream)
        .await
        .context("start VLESS gRPC client connection")?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::warn!("VLESS gRPC client connection failed: {error:?}");
        }
    });

    let host = transport.request_host(default_host);
    let request = build_client_request("POST", &host, transport, true)?;
    let (response, request_body) = client
        .send_request(request, false)
        .context("send VLESS gRPC request")?;
    Ok(stream_from_client_parts(response, request_body, true))
}

pub async fn serve<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    mut handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(H2TransportStream) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let grpc = transport.kind == crate::vless_transport::VlessTransportKind::Grpc;
    let mut connection = h2::server::Builder::new()
        .max_concurrent_streams(128)
        .handshake(stream)
        .await
        .context("accept proxy h2 connection")?;
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept() => {
                let Some(request) = request else { break };
                let (request, mut respond) = request.context("accept proxy h2 request")?;
                let (parts, body) = request.into_parts();
                let valid = if grpc {
                    ensure_grpc_request(&parts, transport)
                } else {
                    ensure_http2_request(&parts, transport)
                };
                if let Err(error) = valid {
                    tracing::debug!("reject proxy h2 request: {error:?}");
                    respond.send_response(http::Response::builder().status(404).body(())?, true)?;
                    continue;
                }
                let mut response = http::Response::builder().status(200);
                if grpc {
                    response = response.header("content-type", "application/grpc")
                        .header("trailer", "grpc-status, grpc-message");
                } else {
                    response = response.header("cache-control", "no-store");
                }
                let sender = respond.send_response(response.body(())?, false)?;
                tasks.spawn(handler(stream_from_h2_parts(body, sender, grpc)));
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(result) = result {
                    match result {
                        Ok(Ok(())) => {},
                        Ok(Err(error)) => tracing::debug!("proxy h2 stream failed: {error:?}"),
                        Err(error) => tracing::warn!("proxy h2 stream task failed: {error:?}"),
                    }
                }
            }
        }
    }
    // Dropping JoinSet cancels handlers when the physical connection closes.
    Ok(())
}

fn build_client_request(
    method: &str,
    host: &str,
    transport: &VlessTransportConfig,
    grpc: bool,
) -> Result<http::Request<()>> {
    let uri = format!("https://{}{}", host, transport.path)
        .parse::<http::Uri>()
        .with_context(|| format!("build VLESS HTTP/2 URI for host {host}"))?;
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::HOST, host);
    if grpc {
        builder = builder
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers");
    }
    for (key, value) in &transport.headers {
        if !key.eq_ignore_ascii_case("host") {
            builder = builder.header(key.as_str(), value.as_str());
        }
    }
    builder.body(()).context("build VLESS HTTP/2 request")
}

fn ensure_http2_request(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
) -> Result<()> {
    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    ensure!(
        path == transport.path,
        "unexpected VLESS HTTP/2 path {path}, expected {}",
        transport.path
    );
    ensure_request_host(parts, transport, "VLESS HTTP/2")
}

fn ensure_grpc_request(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
) -> Result<()> {
    ensure!(
        parts.method == http::Method::POST,
        "gRPC method must be POST"
    );
    let path = parts.uri.path();
    ensure!(
        path == transport.path,
        "unexpected gRPC path {path}, expected {}",
        transport.path
    );
    let content_type = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    ensure!(
        content_type.eq_ignore_ascii_case("application/grpc")
            || content_type
                .to_ascii_lowercase()
                .starts_with("application/grpc+"),
        "invalid gRPC content-type {content_type}"
    );
    ensure_request_host(parts, transport, "VLESS gRPC")
}

fn ensure_request_host(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
    name: &str,
) -> Result<()> {
    let Some(expected) = transport
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    else {
        return Ok(());
    };
    let host = parts
        .uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            parts
                .headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .unwrap_or_default();
    ensure!(
        normalize_host(host) == normalize_host(expected),
        "unexpected {name} host {host}, expected {expected}"
    );
    Ok(())
}

fn stream_from_h2_parts(
    body: h2::RecvStream,
    sender: h2::SendStream<Bytes>,
    grpc: bool,
) -> H2TransportStream {
    let (sink, reader) = duplex(PIPE_CAPACITY);
    let receive = tokio::spawn(async move {
        let body = H2BodyReader::new(body);
        if grpc {
            pump_grpc_body_to_pipe(body, sink, false).await
        } else {
            pump_h2_body_to_pipe(body, sink).await
        }
    });
    H2TransportStream {
        reader,
        receive: Some(receive),
        sender,
        grpc,
        server: true,
        closed: false,
    }
}

fn stream_from_client_parts(
    response: h2::client::ResponseFuture,
    sender: h2::SendStream<Bytes>,
    grpc: bool,
) -> H2TransportStream {
    let (sink, reader) = duplex(PIPE_CAPACITY);
    let receive = tokio::spawn(pump_client_response(response, sink, grpc));
    H2TransportStream {
        reader,
        receive: Some(receive),
        sender,
        grpc,
        server: false,
        closed: false,
    }
}

async fn pump_client_response(
    response: h2::client::ResponseFuture,
    sink: DuplexStream,
    grpc: bool,
) -> Result<()> {
    let response = response.await.context("read VLESS h2 response")?;
    ensure!(
        response.status().is_success(),
        "VLESS h2 server returned {}",
        response.status()
    );
    if grpc {
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        ensure!(
            content_type.eq_ignore_ascii_case("application/grpc")
                || content_type
                    .to_ascii_lowercase()
                    .starts_with("application/grpc+"),
            "VLESS gRPC response has invalid content-type {content_type}"
        );
        let header_status = grpc_status(response.headers())?;
        return pump_grpc_body_to_pipe(
            H2BodyReader::new(response.into_body()),
            sink,
            !header_status,
        )
        .await;
    }
    pump_h2_body_to_pipe(H2BodyReader::new(response.into_body()), sink).await
}

async fn pump_h2_body_to_pipe<R>(mut reader: R, mut sink: DuplexStream) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    tokio::io::copy(&mut reader, &mut sink)
        .await
        .context("copy VLESS HTTP/2 body")?;
    sink.shutdown().await.ok();
    Ok(())
}

fn grpc_status(headers: &http::HeaderMap) -> Result<bool> {
    let Some(status) = headers.get("grpc-status") else {
        return Ok(false);
    };
    ensure!(status == "0", "gRPC endpoint returned status {status:?}");
    Ok(true)
}

async fn pump_grpc_body_to_pipe(
    mut reader: H2BodyReader,
    mut sink: DuplexStream,
    require_status: bool,
) -> Result<()> {
    while let Some(payload) = read_grpc_frame(&mut reader).await? {
        sink.write_all(&payload)
            .await
            .context("write gRPC payload into pipe")?;
    }
    let trailers = reader.body.trailers().await.context("read gRPC trailers")?;
    let status = trailers
        .as_ref()
        .map(grpc_status)
        .transpose()?
        .unwrap_or(false);
    ensure!(!require_status || status, "missing gRPC response status");
    Ok(())
}

async fn read_grpc_frame<R>(reader: &mut R) -> Result<Option<Bytes>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .await
        .context("truncated gRPC frame header")?;
    ensure!(header[0] == 0, "compressed gRPC messages are not supported");
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    ensure!(
        length <= MAX_GRPC_FRAME,
        "gRPC frame length {length} exceeds {MAX_GRPC_FRAME}"
    );
    let mut message = vec![0u8; length];
    reader
        .read_exact(&mut message)
        .await
        .context("read gRPC frame payload")?;
    if message.is_empty() {
        return Ok(Some(Bytes::new()));
    }
    let mut cursor = 0usize;
    let key = read_varint(&message, &mut cursor).context("read gRPC hunk field key")?;
    ensure!(key == 0x0a, "unsupported gRPC hunk field key {key:#x}");
    let data_len = read_varint(&message, &mut cursor).context("read gRPC hunk length")?;
    let data_len = usize::try_from(data_len).context("gRPC hunk length does not fit usize")?;
    ensure!(
        data_len == message.len() - cursor,
        "invalid gRPC hunk payload length"
    );
    Ok(Some(Bytes::from(message).slice(cursor..)))
}

fn encode_grpc_frame(payload: &[u8]) -> Bytes {
    // Reserve the size prefix and fill it after encoding the hunk in place.
    let mut frame = Vec::with_capacity(payload.len() + 11);
    frame.extend_from_slice(&[0; 5]);
    frame.push(0x0a);
    write_varint(payload.len() as u64, &mut frame);
    frame.extend_from_slice(payload);
    let size = (frame.len() - 5) as u32;
    frame[1..5].copy_from_slice(&size.to_be_bytes());
    Bytes::from(frame)
}

fn read_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut value = 0u64;
    loop {
        ensure!(*cursor < bytes.len(), "truncated gRPC varint");
        let byte = bytes[*cursor];
        *cursor += 1;
        ensure!(shift != 63 || byte <= 1, "gRPC varint overflow");
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        ensure!(shift < 64, "gRPC varint is too large");
    }
}

fn write_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

struct H2BodyReader {
    body: h2::RecvStream,
    current: Option<Bytes>,
}

impl Unpin for H2BodyReader {}

impl H2BodyReader {
    fn new(body: h2::RecvStream) -> Self {
        Self {
            body,
            current: None,
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if let Some(current) = self.current.as_mut() {
                let take = current.len().min(buf.remaining());
                buf.put_slice(&current[..take]);
                current.advance(take);
                if current.is_empty() {
                    self.current = None;
                }
                return Poll::Ready(Ok(()));
            }
            match self.body.poll_data(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    self.body
                        .flow_control()
                        .release_capacity(bytes.len())
                        .map_err(std::io::Error::other)?;
                    if bytes.is_empty() {
                        continue;
                    }
                    self.current = Some(bytes);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(std::io::Error::other(error)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim();
    match host.parse::<http::uri::Authority>() {
        Ok(authority) => authority.host().trim_end_matches('.').to_ascii_lowercase(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests;
