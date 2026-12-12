//! SOCKS per-target UDP tunnels shared by VLESS and VMess.
//! One target that stops replying must not block other destinations.
use crate::{core::CoreSession, protocol::ProxyTarget, uot};
use anyhow::{Context, Result, bail};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::{Notify, mpsc},
    task::JoinSet,
};

const MAX_TUNNELS: usize = 64;
const QUEUE: usize = 16;
const IDLE: Duration = Duration::from_secs(120);

pub(crate) struct Replies {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    pub target: ProxyTarget,
    session: CoreSession,
    active: Arc<Notify>,
}

impl Replies {
    pub async fn send(&self, data: &[u8]) -> Result<()> {
        self.active.notify_one();
        self.session.record_download(data.len()).await?;
        let packet = uot::encode_socks_udp_packet(&self.target, data)?;
        self.socket
            .send_to(&packet, self.peer)
            .await
            .context("send SOCKS UDP response")?;
        Ok(())
    }
}

pub(crate) async fn associate<F, Fut>(
    mut control: TcpStream,
    udp: Arc<UdpSocket>,
    session: CoreSession,
    open: F,
) -> Result<()>
where
    F: Fn(Replies, mpsc::Receiver<Vec<u8>>) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let mut tasks = JoinSet::<((SocketAddr, ProxyTarget), Result<()>)>::new();
    let mut tunnels = HashMap::<(SocketAddr, ProxyTarget), mpsc::Sender<Vec<u8>>>::new();
    let mut buf = vec![0; u16::MAX as usize + 1];
    let mut control_buf = [0; 1];
    loop {
        // Reap before looking up a writer, even under sustained receive load.
        let packet = tokio::select! {
            biased;
            _ = session.cancelled() => bail!("core session cancelled"),
            result = control.read(&mut control_buf) => {
                if result? == 0 { return Ok(()); }
                continue;
            },
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                let (key, status) = result?;
                tunnels.remove(&key);
                if let Err(e) = status { tracing::warn!("UDP tunnel {key:?} closed: {e:#}"); }
                continue;
            },
            result = udp.recv_from(&mut buf) => result?,
        };
        let (n, peer) = packet;
        let (target, data) = uot::parse_socks_udp_packet(&buf[..n])?;
        let key = (peer, target);
        if !tunnels.contains_key(&key) {
            if tunnels.len() >= MAX_TUNNELS {
                tracing::debug!("SOCKS UDP tunnel limit reached");
                continue;
            }
            let (tx, rx) = mpsc::channel(QUEUE);
            let active = Arc::new(Notify::new());
            let tunnel = open(
                Replies {
                    socket: udp.clone(),
                    peer,
                    target: key.1.clone(),
                    session: session.clone(),
                    active: active.clone(),
                },
                rx,
            );
            tunnels.insert(key.clone(), tx);
            let worker_key = key.clone();
            tasks.spawn(async move {
                let expired =
                    async { while tokio::time::timeout(IDLE, active.notified()).await.is_ok() {} };
                let status = tokio::select! {
                    result = tunnel => result,
                    _ = expired => Ok(()),
                };
                (worker_key, status)
            });
        }
        // Waiting for queue space here would stall the entire association.
        match tunnels[&key].try_reserve() {
            Ok(slot) => slot.send(data.to_vec()),
            Err(e) => tracing::debug!("SOCKS UDP queue unavailable: {e}"),
        }
    }
}

pub(crate) async fn next_packet(
    rx: &mut mpsc::Receiver<Vec<u8>>,
    replies: &Replies,
) -> Result<Option<Vec<u8>>> {
    let data = rx.recv().await;
    if let Some(data) = &data {
        replies.active.notify_one();
        replies.session.record_upload(data.len()).await?;
    }
    Ok(data)
}
