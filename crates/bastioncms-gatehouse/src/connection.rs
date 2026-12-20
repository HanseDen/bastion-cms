//! Connections: a deadline for each request and a limit on open connections (Slowloris).
//!
//! # Security
//!
//! The HTTP server of axum has no header-read timeout, so a client sending its headers a byte
//! at a time would hold a connection and a task forever. Every connection therefore gets a
//! deadline that starts when it is accepted and again after each response byte written:
//!
//! - Reading does not move the deadline. A client must send a complete request head within
//!   it, however slowly the bytes trickle in; an idle keep-alive connection is closed after it.
//! - Once the head is complete (an empty line, `\n\n` or `\n\r\n`), the request is in
//!   flight: hyper keeps reading while the handler runs, so the header deadline would cut off
//!   a page that is still being rendered (review P0-16, H1). Until the first response byte the
//!   bound is [`IN_FLIGHT_LIMIT`] instead, longer than [`crate::REQUEST_TIMEOUT`]. Delivery
//!   reads no request bodies, so nothing after the head is needed. Empty lines before the
//!   request line do not count (hyper skips them). A connection therefore goes at most
//!   [`CONNECTION_DEADLINE`] plus [`IN_FLIGHT_LIMIT`] without a server write; body bytes of
//!   a request that hyper discards after the response can open one more in-flight window per
//!   response (re-review P0-16, R1).
//! - Writing that makes progress moves it, so a long response is not cut off; a client that
//!   stops reading is cut off once the deadline passes without progress.
//! - After the shutdown signal, running connections get [`DRAIN_LIMIT`] to finish; then
//!   [`crate::serve`] stops waiting for them. The connection tasks end with the runtime (the
//!   binary shuts it down with a short timeout), not with `serve` (re-review P0-16, R2).
//!
//! At most [`MAX_CONNECTIONS`] connections are open; beyond that, new connections wait in the
//! kernel's accept queue instead of costing memory and tasks. Without new dependencies: the
//! listener and stream wrappers use only Tokio and axum's `Listener` trait.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::status::Usage;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::{Instant, Sleep};

/// Time a connection has for a complete request, counted from accepting it or from the last
/// response byte written.
pub const CONNECTION_DEADLINE: Duration = Duration::from_secs(10);
/// Most connections open at once.
pub const MAX_CONNECTIONS: usize = 1024;
/// Most connections open at once on the health listener: probes come from the kubelet only,
/// so a small limit suffices and keeps the second port from adding load (P0-22).
pub const MAX_HEALTH_CONNECTIONS: usize = 16;
/// Deadline of a health connection: a probe is one short request, so slow clients on the
/// health port give up their slot after this, long before the kubelet gives up on the probe
/// (review P0-22, M1).
pub const HEALTH_DEADLINE: Duration = Duration::from_secs(2);
/// Time a request has from its complete head to the first response byte; longer than
/// [`crate::REQUEST_TIMEOUT`], which bounds the handler itself.
pub const IN_FLIGHT_LIMIT: Duration = Duration::from_secs(10);
/// Time running connections get after the shutdown signal.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(15);

const _: () = assert!(IN_FLIGHT_LIMIT.as_millis() > crate::REQUEST_TIMEOUT.as_millis());
const _: () = assert!(DRAIN_LIMIT.as_millis() >= IN_FLIGHT_LIMIT.as_millis());

/// Deadline and connection limit of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionLimits {
    deadline: Duration,
    max_connections: usize,
    drain: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self::new(CONNECTION_DEADLINE, MAX_CONNECTIONS)
    }
}

impl ConnectionLimits {
    /// Limits of the health listener: [`HEALTH_DEADLINE`] and at most
    /// [`MAX_HEALTH_CONNECTIONS`] connections.
    pub(crate) fn health() -> Self {
        Self::new(HEALTH_DEADLINE, MAX_HEALTH_CONNECTIONS)
    }

    /// Most connections open at once.
    #[cfg(test)]
    pub(crate) const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Limits that can only be as loose as the defaults: a longer deadline or more
    /// connections than the defaults are cut down to them (invariant I9).
    pub(crate) fn new(deadline: Duration, max_connections: usize) -> Self {
        Self {
            deadline: deadline.min(CONNECTION_DEADLINE),
            max_connections: max_connections.clamp(1, MAX_CONNECTIONS),
            drain: DRAIN_LIMIT,
        }
    }

    /// Tightens the time running connections get after the shutdown signal (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_drain(mut self, drain: Duration) -> Self {
        self.drain = self.drain.min(drain);
        self
    }

    /// The time running connections get after the shutdown signal.
    pub(crate) const fn drain(&self) -> Duration {
        self.drain
    }
}

/// A TCP listener that holds back connections beyond the limit and gives each a deadline.
#[derive(Debug)]
pub(crate) struct GuardedListener {
    inner: TcpListener,
    permits: Arc<Semaphore>,
    deadline: Duration,
    max_connections: usize,
    open: Arc<AtomicUsize>,
}

impl GuardedListener {
    pub(crate) fn new(inner: TcpListener, limits: ConnectionLimits) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(limits.max_connections)),
            deadline: limits.deadline,
            max_connections: limits.max_connections,
            open: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// How many connections are open (health status, P0-26). Counted per stream, not from
    /// the semaphore: the waiting `accept` already holds a permit.
    pub(crate) fn usage(&self) -> Usage {
        Usage::new(Arc::clone(&self.open), self.max_connections)
    }
}

impl axum::serve::Listener for GuardedListener {
    type Io = GuardedStream<TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // The semaphore is never closed; should it be, accept nothing rather than everything.
        let Ok(permit) = Arc::clone(&self.permits).acquire_owned().await else {
            return std::future::pending().await;
        };
        // axum's listener retries failed accepts itself (and backs off on resource limits).
        let (stream, address) = axum::serve::Listener::accept(&mut self.inner).await;
        let mut guarded = GuardedStream::new(stream, permit, self.deadline);
        guarded.open = Some(OpenConnection::new(&self.open));
        (guarded, address)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A connection with a deadline; holds one connection permit until it is dropped.
#[derive(Debug)]
pub(crate) struct GuardedStream<S> {
    inner: S,
    deadline: Duration,
    in_flight_limit: Duration,
    timer: Pin<Box<Sleep>>,
    head: HeadEnd,
    in_flight: bool,
    _permit: Option<OwnedSemaphorePermit>,
    open: Option<OpenConnection>,
}

/// One open connection in the count of its listener; leaves the count when dropped.
#[derive(Debug)]
pub(crate) struct OpenConnection(Arc<AtomicUsize>);

impl OpenConnection {
    pub(crate) fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(count))
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Finds the end of a request head (an empty line) across reads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum HeadEnd {
    /// Before the request line: empty lines are skipped there, as hyper does (re-review
    /// P0-16, R1).
    #[default]
    Start,
    /// Inside a line.
    Line,
    /// Right after `\n`.
    LineFeed,
    /// Right after `\n\r`.
    LineFeedReturn,
}

impl HeadEnd {
    /// Feeds `bytes`; true once an empty line has been seen.
    fn feed(&mut self, bytes: &[u8]) -> bool {
        for byte in bytes {
            *self = match (*self, byte) {
                (Self::Start, b'\r' | b'\n') => Self::Start,
                (Self::LineFeed | Self::LineFeedReturn, b'\n') => return true,
                (Self::LineFeed, b'\r') => Self::LineFeedReturn,
                (_, b'\n') => Self::LineFeed,
                _ => Self::Line,
            };
        }
        false
    }
}

impl<S> GuardedStream<S> {
    fn new(inner: S, permit: OwnedSemaphorePermit, deadline: Duration) -> Self {
        Self::with_permit(inner, Some(permit), deadline)
    }

    fn with_permit(inner: S, permit: Option<OwnedSemaphorePermit>, deadline: Duration) -> Self {
        Self {
            inner,
            deadline,
            in_flight_limit: IN_FLIGHT_LIMIT,
            timer: Box::pin(tokio::time::sleep(deadline)),
            head: HeadEnd::default(),
            in_flight: false,
            _permit: permit,
            open: None,
        }
    }

    /// Moves the deadline to `after` from now; an instant beyond the clock's range keeps the
    /// old one (fail closed).
    fn restart(&mut self, after: Duration) {
        if let Some(next) = Instant::now().checked_add(after) {
            self.timer.as_mut().reset(next);
        }
    }

    /// `Err(TimedOut)` once the deadline has passed; otherwise registers the waker for it.
    fn check_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.timer.as_mut().poll(cx).is_ready() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection deadline",
            ))
        } else {
            Ok(())
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check_deadline(cx) {
            return Poll::Ready(Err(error));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if !this.in_flight
            && let Poll::Ready(Ok(())) = result
            && this
                .head
                .feed(buf.filled().get(before..).unwrap_or_default())
        {
            this.in_flight = true;
            this.restart(this.in_flight_limit);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    // the response has begun: the next request head gets a fresh deadline
                    this.in_flight = false;
                    this.head = HeadEnd::default();
                    this.restart(this.deadline);
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => match this.check_deadline(cx) {
                Ok(()) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            },
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => match this.check_deadline(cx) {
                Ok(()) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            },
            ready @ Poll::Ready(_) => ready,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // bounded as well, for wrappers whose shutdown writes (review P0-16, L2)
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => match this.check_deadline(cx) {
                Ok(()) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
            },
            ready @ Poll::Ready(_) => ready,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const SHORT: Duration = Duration::from_millis(200);

    #[tokio::test]
    async fn reading_does_not_move_the_deadline() {
        let (client, server) = tokio::io::duplex(64);
        let mut guarded = GuardedStream::with_permit(server, None, SHORT);
        let mut client = client;
        let trickle = tokio::spawn(async move {
            for _ in 0..10 {
                if client.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            client
        });
        let mut buffer = [0_u8; 8];
        let started = Instant::now();
        let error = loop {
            match guarded.read(&mut buffer).await {
                Ok(0) => panic!("end of stream before the deadline"),
                Ok(_) => {}
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(450));
        drop(trickle.await);
    }

    #[tokio::test]
    async fn writing_moves_the_deadline() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut guarded = GuardedStream::with_permit(server, None, SHORT);
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            guarded.write_all(b"response").await.unwrap();
        }
        client.write_all(b"next").await.unwrap();
        let mut buffer = [0_u8; 4];
        guarded.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"next");
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_is_cut_off() {
        let (_client, server) = tokio::io::duplex(16);
        let mut guarded = GuardedStream::with_permit(server, None, SHORT);
        // the pipe holds 16 bytes; nobody reads them
        let error = guarded.write_all(&[0_u8; 1024]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn the_end_of_a_head_is_found_across_reads() {
        let mut head = HeadEnd::default();
        assert!(!head.feed(b"GET / HTTP/1.1\r\nHost: a\r"));
        assert!(!head.feed(b"\n"));
        assert!(!head.feed(b"\r"));
        assert!(head.feed(b"\n"));
        for complete in [&b"GET /\n\n"[..], b"x\r\n\r\n", b"x\n\r\n"] {
            assert!(HeadEnd::default().feed(complete), "{complete:?}");
        }
        // leading empty lines are skipped by hyper, they end no head (re-review P0-16, R1)
        assert!(HeadEnd::default().feed(b"\r\nGET / HTTP/1.1\r\n\r\n"));
        for incomplete in [
            &b"x\r\nHost: a\r\n"[..],
            b"x\r\r\n",
            b"\n\rx\n",
            b"",
            b"\r\n\r\n",
            b"\n\n",
            b"\r\n\n\r\n\r\n",
        ] {
            assert!(!HeadEnd::default().feed(incomplete), "{incomplete:?}");
        }
    }

    #[tokio::test]
    async fn a_complete_head_gets_the_in_flight_limit_but_no_more() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut guarded = GuardedStream::with_permit(server, None, SHORT);
        guarded.in_flight_limit = SHORT * 4;
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buffer = [0_u8; 64];
        let read = guarded.read(&mut buffer).await.unwrap();
        assert!(read > 0);
        // past the header deadline, reading still waits instead of failing
        let waited = tokio::time::timeout(SHORT * 2, guarded.read(&mut buffer)).await;
        assert!(waited.is_err(), "cut off in flight: {waited:?}");
        // the in-flight limit still applies
        let error = tokio::time::timeout(SHORT * 8, guarded.read(&mut buffer))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// A stream whose flush and shutdown never complete (e.g. a TLS close that cannot be
    /// written to a peer that does not read).
    struct Stalled;

    impl AsyncWrite for Stalled {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn stalled_flush_and_shutdown_end_at_the_deadline() {
        // review P0-16, L2
        let mut guarded = GuardedStream::with_permit(Stalled, None, SHORT);
        guarded.write_all(b"response").await.unwrap();
        let flushed = tokio::time::timeout(SHORT * 4, guarded.flush())
            .await
            .unwrap();
        assert_eq!(flushed.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut guarded = GuardedStream::with_permit(Stalled, None, SHORT);
        let closed = tokio::time::timeout(SHORT * 4, guarded.shutdown())
            .await
            .unwrap();
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn write_errors_are_passed_on_unchanged() {
        let (client, server) = tokio::io::duplex(16);
        drop(client);
        let mut guarded = GuardedStream::with_permit(server, None, SHORT);
        let error = guarded.write_all(b"response").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn the_listener_reports_its_address() {
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = inner.local_addr().unwrap();
        let listener = GuardedListener::new(inner, ConnectionLimits::default());
        assert_eq!(
            axum::serve::Listener::local_addr(&listener).unwrap(),
            address
        );
    }

    #[test]
    fn limits_cannot_be_loosened() {
        let loose = ConnectionLimits::new(Duration::from_hours(1), usize::MAX);
        assert_eq!(loose, ConnectionLimits::default());
        let none = ConnectionLimits::new(Duration::ZERO, 0);
        assert_eq!(none.max_connections, 1);
        assert_eq!(none.deadline, Duration::ZERO);
        let drain = ConnectionLimits::default().with_drain(Duration::from_hours(1));
        assert_eq!(drain.drain(), DRAIN_LIMIT);
    }
}
