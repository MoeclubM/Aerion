use crate::core::CoreSession;
use anyhow::{Context, Result};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Combine already decrypted records in the existing relay buffer. Never
/// wait on a second record or discard a good record when the next one fails.
pub(crate) struct ReadyRecords<R> {
    reader: R,
    terminal: Option<io::Result<()>>,
}

impl<R> ReadyRecords<R> {
    pub(crate) fn new(reader: R) -> Self {
        Self {
            reader,
            terminal: None,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ReadyRecords<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(result) = self.terminal.take() {
            return Poll::Ready(result);
        }
        let start = buf.filled().len();
        // Bound work for tiny records. With two full AEAD records in the
        // 32 KiB buffer, avoid splitting the next record just to fill its tail.
        for _ in 0..4 {
            let first = buf.filled().len() == start;
            let mut part = ReadBuf::new(buf.initialize_unfilled());
            match Pin::new(&mut self.reader).poll_read(cx, &mut part) {
                Poll::Ready(Ok(())) if !part.filled().is_empty() => {
                    let n = part.filled().len();
                    buf.advance(n);
                    if buf.remaining() < 1024 {
                        break;
                    }
                }
                result if first => return result,
                Poll::Pending => break,
                Poll::Ready(result) => {
                    self.terminal = Some(result);
                    break;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

pub async fn relay_bidirectional_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_counted(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
    )
    .await
}

pub async fn relay_split_counted<LR, LW, RR, RW>(
    left_reader: LR,
    left_writer: LW,
    right_reader: RR,
    right_writer: RW,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    relay_split_with_close_mode::<32768, _, _, _, _>(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        false,
    )
    .await
}

// Sudoku's record and mux transports expose directional FIN. Drain the other
// direction after FIN, while retaining cancellation, limits and accounting.
pub(crate) async fn relay_bidirectional_half_closed_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_with_close_mode::<32768, _, _, _, _>(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        true,
    )
    .await
}

pub(crate) async fn relay_split_with_close_mode<const UP: usize, LR, LW, RR, RW>(
    mut left_reader: LR,
    mut left_writer: LW,
    mut right_reader: RR,
    mut right_writer: RW,
    session: CoreSession,
    label: &str,
    half_close: bool,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let uplink_session = session.clone();
    let uplink = async {
        let mut buffer = vec![0u8; UP];
        loop {
            let read = left_reader
                .read(&mut buffer)
                .await
                .with_context(|| format!("read {label} uplink"))?;
            if read == 0 {
                if half_close {
                    right_writer.shutdown().await?;
                }
                return Ok::<(), anyhow::Error>(());
            }
            uplink_session.record_upload(read).await?;
            right_writer
                .write_all(&buffer[..read])
                .await
                .with_context(|| format!("write {label} uplink"))?;
            right_writer
                .flush()
                .await
                .with_context(|| format!("flush {label} uplink"))?;
        }
    };
    let downlink = async {
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let read = right_reader
                .read(&mut buffer)
                .await
                .with_context(|| format!("read {label} downlink"))?;
            if read == 0 {
                if half_close {
                    left_writer.shutdown().await?;
                }
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            left_writer
                .write_all(&buffer[..read])
                .await
                .with_context(|| format!("write {label} downlink"))?;
            left_writer
                .flush()
                .await
                .with_context(|| format!("flush {label} downlink"))?;
        }
    };
    let forwarding = async {
        if half_close {
            tokio::try_join!(uplink, downlink).map(|_| ())
        } else {
            tokio::select! {
                result = uplink => result,
                result = downlink => result,
            }
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = forwarding => result,
    };
    let reset = result
        .as_ref()
        .is_err_and(crate::socket_protect::is_connection_reset_error);
    if !reset {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let _ = tokio::join!(right_writer.shutdown(), left_writer.shutdown());
        })
        .await;
    }
    result
}

#[cfg(test)]
mod tests;
