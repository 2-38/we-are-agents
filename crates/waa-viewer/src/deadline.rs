//! A connection wrapper that gives up on writes which stop making progress.
//!
//! hyper bounds reading a request head (`header_read_timeout`) but has no write timeout: a
//! client that pipelines requests and never reads would park its connection, and its
//! connection slot, forever. Reads are left alone: the header timer, the login body timeout
//! and hyper's drain-or-close of ignored bodies bound them, and hyper also reads while a
//! handler is busy (to notice a closed connection), which must not count as a stall.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

/// Fails a write, flush or shutdown with [`io::ErrorKind::TimedOut`] once the write side has
/// been blocked for `timeout` without progress: the deadline starts when an operation first
/// returns pending and is cleared whenever one completes.
pub(crate) struct WriteDeadline<T> {
    inner: T,
    timeout: Duration,
    /// Armed while the write side is blocked.
    stall: Option<Pin<Box<Sleep>>>,
}

impl<T> WriteDeadline<T> {
    pub(crate) fn new(inner: T, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            stall: None,
        }
    }
}

impl<T: Unpin> WriteDeadline<T> {
    fn guard<R>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if let Poll::Ready(result) = operation(Pin::new(&mut self.inner), cx) {
            self.stall = None;
            return Poll::Ready(result);
        }
        let timeout = self.timeout;
        let stall = self.stall.get_or_insert_with(|| Box::pin(sleep(timeout)));
        ready!(stall.as_mut().poll(cx));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the client stopped reading",
        )))
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteDeadline<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .guard(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .guard(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().guard(cx, |inner, cx| inner.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .guard(cx, |inner, cx| inner.poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const TIMEOUT: Duration = Duration::from_millis(300);

    #[tokio::test]
    async fn a_write_blocked_past_the_deadline_fails() {
        let (near, _far) = duplex(64);
        let mut stream = WriteDeadline::new(near, TIMEOUT);
        let started = Instant::now();
        let error = stream.write_all(&[0; 256]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let waited = started.elapsed();
        assert!(waited >= TIMEOUT && waited < TIMEOUT * 10, "{waited:?}");
    }

    #[tokio::test]
    async fn the_deadline_counts_from_the_last_progress() {
        let (near, mut far) = duplex(64);
        let mut stream = WriteDeadline::new(near, TIMEOUT);
        // A reader that drains slowly but steadily: every write progresses well within the
        // deadline although the whole transfer takes about two deadlines.
        const SIZE: usize = 64 * 20;
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut chunk = [0u8; 64];
            while received.len() < SIZE {
                tokio::time::sleep(TIMEOUT / 10).await;
                let n = far.read(&mut chunk).await.unwrap();
                received.extend_from_slice(&chunk[..n]);
            }
            received.len()
        });
        let started = Instant::now();
        stream.write_all(&[7; SIZE]).await.unwrap();
        stream.flush().await.unwrap();
        assert!(
            started.elapsed() > TIMEOUT,
            "the transfer outlived one deadline"
        );
        assert_eq!(reader.await.unwrap(), SIZE);
    }

    #[tokio::test]
    async fn idle_reads_never_time_out() {
        let (near, mut far) = duplex(64);
        let mut stream = WriteDeadline::new(near, TIMEOUT);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(TIMEOUT * 2).await;
            far.write_all(b"late").await.unwrap();
        });
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"late");
        writer.await.unwrap();
    }
}
