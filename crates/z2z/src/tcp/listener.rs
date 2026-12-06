//! Inbound connections with a pending-handshake cap, a per-IP rate limit
//! and the handshake deadline.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use super::limit::RateLimiter;
use super::{Connection, TcpConfig};
use crate::error::Error;
use crate::handshake::{respond_untimed, with_deadline};
use crate::identity::Signer;

/// Pause after a failed `accept` (e.g. out of file descriptors).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// A TCP listener that hands out authenticated [`Connection`]s.
///
/// A background task accepts sockets and runs handshakes concurrently.
/// Sockets over the per-IP limit or the pending-handshake cap are closed at
/// once without a reply. Dropping the listener stops the task and every
/// pending handshake.
pub struct Listener {
    local: SocketAddr,
    rx: mpsc::Receiver<Connection>,
    task: JoinHandle<()>,
}

impl Listener {
    /// Bind with the default [`TcpConfig`].
    pub async fn bind(addr: SocketAddr, signer: Arc<dyn Signer>) -> Result<Self, Error> {
        Self::bind_with(addr, signer, TcpConfig::default()).await
    }

    /// Bind with custom limits.
    pub async fn bind_with(
        addr: SocketAddr,
        signer: Arc<dyn Signer>,
        config: TcpConfig,
    ) -> Result<Self, Error> {
        config.validate()?;
        let tcp = TcpListener::bind(addr)
            .await
            .map_err(Error::io("binding"))?;
        let local = tcp
            .local_addr()
            .map_err(Error::io("reading local address"))?;
        let (tx, rx) = mpsc::channel(config.accept_queue);
        let limiter = RateLimiter::new(
            config.handshakes_per_ip,
            config.rate_window,
            config.max_tracked_ips,
        );
        let task = tokio::spawn(
            AcceptLoop {
                tcp,
                signer,
                config,
                tx,
                limiter,
                pending: JoinSet::new(),
            }
            .run(),
        );
        Ok(Self { local, rx, task })
    }

    /// The bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The next authenticated inbound connection.
    pub async fn accept(&mut self) -> Result<Connection, Error> {
        self.rx.recv().await.ok_or(Error::Closed)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

struct AcceptLoop {
    tcp: TcpListener,
    signer: Arc<dyn Signer>,
    config: TcpConfig,
    tx: mpsc::Sender<Connection>,
    limiter: RateLimiter,
    pending: JoinSet<()>,
}

impl AcceptLoop {
    async fn run(mut self) {
        loop {
            match self.tcp.accept().await {
                Ok((stream, remote)) => self.admit(stream, remote),
                Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            }
        }
    }

    /// Start a handshake for `stream`, or drop it if a limit is hit.
    fn admit(&mut self, stream: TcpStream, remote: SocketAddr) {
        while self.pending.try_join_next().is_some() {}
        if !self.limiter.allow(remote.ip(), Instant::now()) {
            return;
        }
        if self.pending.len() >= self.config.max_pending_handshakes {
            return;
        }
        self.pending.spawn(handshake(
            stream,
            remote,
            Arc::clone(&self.signer),
            self.config.clone(),
            self.tx.clone(),
        ));
    }
}

async fn handshake(
    mut stream: TcpStream,
    remote: SocketAddr,
    signer: Arc<dyn Signer>,
    config: TcpConfig,
    tx: mpsc::Sender<Connection>,
) {
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let attempt = respond_untimed(&mut stream, signer.as_ref());
    let Ok(session) = with_deadline(config.handshake_timeout, attempt).await else {
        return;
    };
    let conn = Connection::new(stream, session, remote, config.rekey);
    // Holds the pending slot until the application accepts (backpressure).
    let _ = tx.send(conn).await;
}
