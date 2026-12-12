//! A table belongs to one listening endpoint. A GET owns one logical
//! transport, while POSTs can arrive first and on different connections.
use super::*;
use crate::vless_transport::BoxedTransportStream as Stream;
use anyhow::bail;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Duration, timeout};

const MAX_SESSIONS: usize = 1024;
const MAX_POST: usize = 1_000_000;
const WINDOW: u64 = 30;
const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct Sessions {
    table: Arc<Mutex<HashMap<String, Arc<Session>>>>,
    budget: Arc<Semaphore>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            table: Default::default(),
            budget: Arc::new(Semaphore::new(64 * 1024 * 1024)),
        }
    }
}

#[derive(Default)]
struct Session {
    state: Mutex<State>,
    ready: Notify,
}

#[derive(Default)]
struct State {
    bound: bool,
    closed: bool,
    stream_claimed: bool,
    stream: Option<Stream>,
    next: u64,
    packets: BTreeMap<u64, (Vec<u8>, OwnedSemaphorePermit)>,
}

struct Binding<'a> {
    sessions: &'a Sessions,
    id: &'a str,
}

impl Drop for Binding<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.sessions.table.lock().unwrap().remove(self.id) {
            session.state.lock().unwrap().closed = true;
        }
    }
}

impl Sessions {
    fn lookup(&self, id: &str, download: bool) -> Result<Arc<Session>> {
        let mut table = self.table.lock().unwrap();
        let session = if let Some(session) = table.get(id) {
            session.clone()
        } else {
            ensure!(table.len() < MAX_SESSIONS, "XHTTP session limit reached");
            let session = Arc::new(Session::default());
            table.insert(id.to_owned(), session.clone());
            if !download {
                // Expire orphan POSTs even when this listener receives no more requests.
                let table = Arc::downgrade(&self.table);
                let entry = Arc::downgrade(&session);
                let id = id.to_owned();
                tokio::spawn(async move {
                    tokio::time::sleep(WAIT).await;
                    if let (Some(table), Some(entry)) = (table.upgrade(), entry.upgrade()) {
                        let mut table = table.lock().unwrap();
                        if table.get(&id).is_some_and(|s| Arc::ptr_eq(s, &entry))
                            && !entry.state.lock().unwrap().bound
                        {
                            entry.state.lock().unwrap().closed = true;
                            table.remove(&id);
                        }
                    }
                });
            }
            session
        };
        if download {
            let mut state = session.state.lock().unwrap();
            ensure!(!state.bound, "duplicate XHTTP download");
            state.bound = true;
        }
        Ok(session)
    }

    pub(crate) async fn serve<F, Fut>(
        &self,
        io: Stream,
        config: &VlessTransportConfig,
        mut handler: F,
    ) -> Result<()>
    where
        F: FnMut(Stream) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        // Keep prefetched payload and subsequent keep-alive requests together.
        let mut io: Stream = Box::new(BufReader::new(io));
        let mut reused = false;
        loop {
            let head = match timeout(WAIT, vless_http::read_http_head(&mut io)).await {
                Ok(Ok(head)) => head,
                Ok(Err(e))
                    if reused
                        && e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof) =>
                {
                    return Ok(());
                }
                Err(_) if reused => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(e) => return Err(e.into()),
            };
            let (method, suffix) = request_parts(&head, config)?;
            let (id, seq) = match suffix.split_once('/') {
                Some((id, seq)) => (id, Some(seq)),
                None => (suffix, None),
            };
            ensure!(
                !id.is_empty()
                    && id.len() <= 128
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "invalid XHTTP session ID"
            );
            if method == "GET" {
                ensure!(
                    seq.is_none()
                        && unique_header(&head, "Transfer-Encoding")?.is_none()
                        && unique_header(&head, "Content-Length")?.is_none_or(|n| n == "0"),
                    "invalid XHTTP download"
                );
                let session = self.lookup(id, true)?;
                let _binding = Binding { sessions: self, id };
                io.write_all(response_head().as_bytes()).await?;
                io.flush().await?;
                let (mut reader, writer) = split(io);
                let (tx, rx) = mpsc::channel(8);
                let packet = config.mode == "packet-up";
                let task = tokio::spawn(async move {
                    if let Err(e) = session.forward(packet, &tx).await {
                        let _ = tx.send(Err(format!("{e:#}"))).await;
                    }
                });
                let stream = XhttpStream::from_parts(writer, XhttpRole::Server, true, rx, task);
                // Packet mode has no end-of-upload POST. The GET socket
                // therefore owns both the queue and the lifetime of the handler.
                let mut byte = [0];
                return tokio::select! {
                    result=handler(Box::new(stream))=>result,
                    result=reader.read(&mut byte)=>{
                        ensure!(result?==0,"unexpected data after XHTTP GET");
                        Ok(())
                    }
                };
            }
            ensure!(method == "POST", "invalid XHTTP method");
            if config.mode == "stream-up" {
                ensure!(seq.is_none(), "unexpected stream-up sequence");
                ensure_chunked(&head)?;
                let session = self.lookup(id, false)?;
                {
                    let mut state = session.state.lock().unwrap();
                    ensure!(!state.closed, "XHTTP session closed");
                    ensure!(!state.stream_claimed, "duplicate XHTTP upload stream");
                    state.stream_claimed = true;
                    state.stream = Some(io);
                }
                session.ready.notify_one();
                return Ok(());
            }
            let seq = seq.context("missing XHTTP packet sequence")?;
            ensure!(
                !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit()),
                "invalid XHTTP packet sequence"
            );
            let seq = seq.parse::<u64>()?;
            ensure!(
                unique_header(&head, "Transfer-Encoding")?.is_none(),
                "packet POST requires Content-Length"
            );
            let n = unique_header(&head, "Content-Length")?
                .context("missing XHTTP packet length")?
                .parse::<usize>()?;
            ensure!((1..=MAX_POST).contains(&n), "invalid XHTTP packet length");
            // Reserve before allocating or reading the body. The permit follows
            // the packet through reordering and application consumption.
            let permit = self
                .budget
                .clone()
                .try_acquire_many_owned(n as u32)
                .context("XHTTP upload memory limit")?;
            let session = self.lookup(id, false)?;
            let mut data = vec![0; n];
            timeout(WAIT, io.read_exact(&mut data)).await??;
            session.push(seq, data, permit)?;
            io.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n",
            )
            .await?;
            io.flush().await?;
            if vless_http::header_value(&head, "Connection")
                .is_some_and(|h| h.eq_ignore_ascii_case("close"))
            {
                return Ok(());
            }
            reused = true;
        }
    }
}

impl Session {
    fn push(&self, seq: u64, data: Vec<u8>, permit: OwnedSemaphorePermit) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        ensure!(!state.closed, "XHTTP session closed");
        ensure!(
            seq >= state.next && seq - state.next < WINDOW,
            "XHTTP packet outside receive window"
        );
        ensure!(!state.packets.contains_key(&seq), "duplicate XHTTP packet");
        state.packets.insert(seq, (data, permit));
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    async fn forward(&self, packet: bool, tx: &mpsc::Sender<Incoming>) -> Result<()> {
        if !packet {
            let mut io = timeout(WAIT, async {
                loop {
                    if let Some(io) = self.state.lock().unwrap().stream.take() {
                        break io;
                    }
                    self.ready.notified().await;
                }
            })
            .await
            .context("waiting for XHTTP stream-up")?;
            io.write_all(response_head().as_bytes()).await?;
            io.flush().await?;
            read_chunks(&mut io, tx.clone(), XhttpRole::Server).await?;
            io.write_all(b"0\r\n\r\n").await?;
            io.flush().await?;
            return Ok(());
        }
        let mut deadline = None;
        loop {
            // A gap has a deadline, an established idle tunnel does not.
            let (item, waiting) = {
                let mut state = self.state.lock().unwrap();
                let seq = state.next;
                let item = state.packets.remove(&seq);
                if item.is_some() {
                    state.next = seq
                        .checked_add(1)
                        .context("XHTTP packet sequence overflow")?;
                }
                (item, seq == 0 || !state.packets.is_empty())
            };
            if let Some((bytes, permit)) = item {
                deadline = None;
                if tx
                    .send(Ok(Payload {
                        bytes,
                        _permit: Some(permit),
                    }))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            } else if waiting {
                let end = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + WAIT);
                if tokio::time::timeout_at(end, self.ready.notified())
                    .await
                    .is_err()
                {
                    bail!("missing XHTTP upload packet");
                }
            } else {
                self.ready.notified().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listener_scope_disconnect_and_budget_cover_queued_payloads() -> Result<()> {
        let first = Sessions::default();
        let second = Sessions::default();
        let id = "shared-test-session";
        let one = first.lookup(id, true)?;
        let binding = Binding {
            sessions: &first,
            id,
        };
        let other = second.lookup(id, true)?;
        assert!(!Arc::ptr_eq(&one, &other));
        assert!(first.lookup(id, true).is_err());
        let budget = Arc::new(Semaphore::new(3));
        one.push(0, vec![1, 2, 3], budget.clone().try_acquire_many_owned(3)?)?;
        let (tx, mut rx) = mpsc::channel(1);
        let session = one.clone();
        let task = tokio::spawn(async move { session.forward(true, &tx).await });
        let data = timeout(Duration::from_secs(2), rx.recv())
            .await?
            .context("payload")?
            .map_err(anyhow::Error::msg)?;
        assert_eq!(data.bytes, [1, 2, 3]);
        assert_eq!(budget.available_permits(), 0);
        drop(data);
        assert_eq!(budget.available_permits(), 3);
        task.abort();
        drop(binding);
        assert!(first.table.lock().unwrap().is_empty());
        assert!(one.push(1, vec![4], budget.try_acquire_owned()?).is_err());
        assert!(second.lookup(id, true).is_err());
        Ok(())
    }
}
