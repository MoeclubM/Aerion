//! HTTP/1.1 split client. Every physical socket goes through the same
//! connector (including socket protection, TLS, ALPN and certificate checks).
use super::*;
use crate::vless_transport::BoxedTransportStream as Stream;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::Arc;
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant, timeout};

const WAIT: Duration = Duration::from_secs(30);
const PARALLEL: usize = 4;
const POST_SIZE: usize = 128 * 1024;
type Dial = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<Stream>> + Send>> + Send + Sync>;

pub(crate) async fn connect<F, Fut>(
    transport: &VlessTransportConfig,
    default_host: &str,
    dial: F,
) -> Result<Stream>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Stream>> + Send + 'static,
{
    let mut id = [0u8; 16];
    getrandom::fill(&mut id)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let hex = hex::encode(id);
    let id = format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    );
    let path = session_path(&transport.path, &id);
    let request = request_head(transport, default_host, &path, RequestBody::Download)?;
    let down = timeout(WAIT, async {
        let mut io: Stream = Box::new(BufReader::new(dial().await?));
        io.write_all(request.as_bytes()).await?;
        io.flush().await?;
        ensure_response(&vless_http::read_http_head(&mut io).await?)?;
        Ok::<_, anyhow::Error>(io)
    })
    .await
    .context("XHTTP GET timeout")??;
    let (tx, rx) = mpsc::channel(8);
    if transport.mode == "stream-up" {
        let request = request_head(transport, default_host, &path, RequestBody::Stream)?;
        let up = timeout(WAIT, async {
            let mut io = dial().await?;
            io.write_all(request.as_bytes()).await?;
            io.flush().await?;
            Ok::<_, anyhow::Error>(io)
        })
        .await
        .context("XHTTP stream-up timeout")??;
        let (responses, writer) = split(up);
        let closing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let upload_closing = closing.clone();
        let task = tokio::spawn(async move {
            let result = receive_stream_up(responses, down, tx.clone(), &upload_closing).await;
            if let Err(e) = result {
                let _ = tx.send(Err(format!("{e:#}"))).await;
            }
        });
        let mut stream = XhttpStream::from_parts(writer, XhttpRole::Client, true, rx, task);
        stream.upload_closing = Some(closing);
        return Ok(Box::new(stream));
    }
    ensure!(
        transport.mode == "packet-up",
        "unsupported split XHTTP mode"
    );
    let (reader, writer) = split(down);
    let (failed, mut errors) = mpsc::channel::<String>(1);
    let task = tokio::spawn(async move {
        let result = tokio::select! {
            result=read_chunks(reader,tx.clone(),XhttpRole::Server)=>result,
            Some(e)=errors.recv()=>Err(anyhow::anyhow!(e)),
        };
        if let Err(e) = result {
            let _ = tx.send(Err(format!("{e:#}"))).await;
        }
    });
    Ok(Box::new(PacketStream {
        download: XhttpStream::from_parts(writer, XhttpRole::Client, true, rx, task),
        dial: Arc::new(move || Box::pin(dial())),
        transport: transport.clone(),
        host: default_host.to_owned(),
        id,
        sequence: 0,
        posts: VecDeque::new(),
        idle: Vec::new(),
        failed,
        closed: false,
    }))
}

// A server closing its tunnel can drop the POST reader before the GET
// terminator reaches us. Only GET carries application bytes. Require a valid
// POST status, then drain GET even when POST closes without TLS close_notify.
pub(super) async fn receive_stream_up(
    mut responses: impl AsyncRead + Unpin,
    down: impl AsyncRead + Unpin,
    tx: mpsc::Sender<Incoming>,
    closing: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    let upload = async {
        let head = vless_http::read_http_head(&mut responses).await?;
        ensure!(
            vless_http::has_status(&head, "200"),
            "XHTTP stream-up rejected: {}",
            head.lines().next().unwrap_or_default()
        );
        Ok::<_, anyhow::Error>(tokio::io::copy(&mut responses, &mut tokio::io::sink()).await)
    };
    let download = read_chunks(down, tx, XhttpRole::Server);
    tokio::pin!(download);
    let post = tokio::select! {
        biased;
        result = upload => result?,
        result = &mut download => return result,
    };
    if closing.load(std::sync::atomic::Ordering::Acquire) {
        return download.await;
    }
    // Bound an abandoned GET after unsolicited termination of its companion.
    // A truncated GET is always an error, even with an accepted POST.
    timeout(WAIT, download).await.with_context(|| match post {
        Ok(_) => "XHTTP download timed out after upload EOF".to_owned(),
        Err(e) => format!("XHTTP download timed out after upload error: {e}"),
    })?
}

struct PacketStream {
    download: XhttpStream<Stream>,
    dial: Dial,
    transport: VlessTransportConfig,
    host: String,
    id: String,
    sequence: u64,
    posts: VecDeque<JoinHandle<Result<Option<Stream>>>>,
    idle: Vec<(Instant, Stream)>,
    failed: mpsc::Sender<String>,
    closed: bool,
}

impl Drop for PacketStream {
    fn drop(&mut self) {
        for post in &self.posts {
            post.abort();
        }
    }
}

async fn post_packet(
    dial: Dial,
    io: Option<Stream>,
    head: String,
    data: Vec<u8>,
) -> Result<Option<Stream>> {
    let mut io: Stream = match io {
        Some(io) => io,
        None => Box::new(BufReader::new(dial().await?)),
    };
    io.write_all(head.as_bytes()).await?;
    io.write_all(&data).await?;
    io.flush().await?;
    let response = vless_http::read_http_head(&mut io).await?;
    ensure!(
        vless_http::has_status(&response, "200"),
        "XHTTP packet upload rejected: {}",
        response.lines().next().unwrap_or_default()
    );
    // Reuse only unambiguously empty HTTP/1.1 responses. Never replay a
    // failed POST: the server might already have accepted its sequence.
    let reusable = response.starts_with("HTTP/1.1 ")
        && unique_header(&response, "Content-Length")? == Some("0")
        && unique_header(&response, "Transfer-Encoding")?.is_none()
        && !vless_http::header_value(&response, "Connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
    Ok(reusable.then_some(io))
}

impl PacketStream {
    fn poll_posts(&mut self, cx: &mut TaskContext<'_>, flush: bool) -> Poll<io::Result<()>> {
        // Retire in submission order. This bounds the gap even when the first
        // request stalls and later connections complete immediately.
        while let Some(post) = self.posts.front_mut() {
            let result = match Pin::new(post).poll(cx) {
                Poll::Ready(result) => result,
                Poll::Pending if !flush && self.posts.len() < PARALLEL => break,
                Poll::Pending => return Poll::Pending,
            };
            self.posts.pop_front();
            match result.map_err(anyhow::Error::from).and_then(|r| r) {
                Ok(Some(io)) => self.idle.push((Instant::now(), io)),
                Ok(None) => {}
                Err(e) => {
                    self.closed = true;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for PacketStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.download).poll_read(cx, buf)
    }
}

impl AsyncWrite for PacketStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_posts(cx, false))?;
        let n = buf.len().min(POST_SIZE);
        let path = session_path(
            &self.transport.path,
            &format!("{}/{}", self.id, self.sequence),
        );
        let head = request_head(&self.transport, &self.host, &path, RequestBody::Packet(n))
            .map_err(io::Error::other)?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
        self.idle
            .retain(|(when, _)| when.elapsed() < Duration::from_secs(5));
        let io = self.idle.pop().map(|(_, io)| io);
        let post = post_packet(self.dial.clone(), io, head, buf[..n].to_vec());
        let failed = self.failed.clone();
        self.posts.push_back(tokio::spawn(async move {
            let result = timeout(WAIT, post)
                .await
                .context("XHTTP packet POST timeout")
                .and_then(|r| r);
            if let Err(e) = &result {
                let _ = failed.try_send(format!("{e:#}"));
            }
            result
        }));
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_posts(cx, true)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        ready!(self.poll_posts(cx, true))?;
        self.idle.clear();
        Pin::new(&mut self.download.writer).poll_shutdown(cx)
    }
}
