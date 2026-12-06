//! The TCP transport: [`dial`], [`Listener`] and [`Connection`].

mod limit;
mod listener;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{lookup_host, TcpStream};

use crate::addr::{Addr, Host};
use crate::error::Error;
use crate::handshake::{initiate_untimed, with_deadline, Session};
use crate::identity::{NodeId, Signer};
use crate::record::{RecordReader, RecordWriter, RekeyLimits};
use crate::{HANDSHAKES_PER_IP, HANDSHAKE_RATE_WINDOW, HANDSHAKE_TIMEOUT, MAX_PENDING_HANDSHAKES};

pub use listener::Listener;

/// At most this many resolved addresses are tried per dial.
const MAX_RESOLVED: usize = 4;

/// Transport limits. [`Default`] gives the spec constants.
#[derive(Clone, Debug)]
pub struct TcpConfig {
    /// Deadline for connect plus handshake (dial) or the handshake (accept).
    pub handshake_timeout: Duration,
    /// Concurrent inbound handshakes, including finished ones waiting in the
    /// accept queue.
    pub max_pending_handshakes: usize,
    /// Inbound handshakes per remote IP per `rate_window`.
    pub handshakes_per_ip: u32,
    /// Window of the per-IP limit.
    pub rate_window: Duration,
    /// Remote IPs tracked by the per-IP limit.
    pub max_tracked_ips: usize,
    /// Established connections waiting for [`Listener::accept`].
    pub accept_queue: usize,
    /// Rekey limits for every connection.
    pub rekey: RekeyLimits,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_pending_handshakes: MAX_PENDING_HANDSHAKES,
            handshakes_per_ip: HANDSHAKES_PER_IP,
            rate_window: HANDSHAKE_RATE_WINDOW,
            max_tracked_ips: 4096,
            accept_queue: 32,
            rekey: RekeyLimits::default(),
        }
    }
}

impl TcpConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.max_pending_handshakes == 0
            || self.handshakes_per_ip == 0
            || self.max_tracked_ips == 0
            || self.accept_queue == 0
        {
            return Err(Error::Config("listener limits must be at least 1"));
        }
        Ok(())
    }
}

/// An authenticated, encrypted connection to one peer.
pub struct Connection {
    reader: RecordReader<OwnedReadHalf>,
    writer: RecordWriter<OwnedWriteHalf>,
    peer: NodeId,
    peer_key: Vec<u8>,
    remote: SocketAddr,
}

impl Connection {
    fn new(stream: TcpStream, session: Session, remote: SocketAddr, rekey: RekeyLimits) -> Self {
        let peer = session.peer();
        let peer_key = session.peer_key().to_vec();
        let (r, w) = stream.into_split();
        let (reader, writer) = session.into_records(r, w, rekey);
        Self {
            reader,
            writer,
            peer,
            peer_key,
            remote,
        }
    }

    /// Send one message (at most [`crate::MAX_MESSAGE`] bytes).
    pub async fn send(&mut self, protocol: u16, bytes: &[u8]) -> Result<(), Error> {
        self.writer.send(protocol, bytes).await
    }

    /// Receive the next message as `(protocol, bytes)`. Not cancel-safe.
    pub async fn recv(&mut self) -> Result<(u16, Vec<u8>), Error> {
        self.reader.recv().await
    }

    /// The peer's node id.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The peer's encoded ML-DSA-87 verifying key.
    pub fn peer_key(&self) -> &[u8] {
        &self.peer_key
    }

    /// The remote socket address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Split into independent receiving and sending halves.
    pub fn into_split(self) -> (RecordReader<OwnedReadHalf>, RecordWriter<OwnedWriteHalf>) {
        (self.reader, self.writer)
    }
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("peer", &self.peer)
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

/// Dial a direct address with the default [`TcpConfig`].
pub async fn dial(addr: &Addr, signer: &dyn Signer) -> Result<Connection, Error> {
    dial_with(addr, signer, &TcpConfig::default()).await
}

/// Dial a direct address: connect, run the handshake as initiator and refuse
/// any responder whose node id differs from the address.
pub async fn dial_with(
    addr: &Addr,
    signer: &dyn Signer,
    config: &TcpConfig,
) -> Result<Connection, Error> {
    let Addr::Direct { node, host, port } = addr else {
        return Err(Error::Unsupported(
            "relayed addresses need the relay client",
        ));
    };
    let attempt = async {
        let mut stream = connect(host, *port).await?;
        let remote = stream
            .peer_addr()
            .map_err(Error::io("reading peer address"))?;
        stream
            .set_nodelay(true)
            .map_err(Error::io("setting TCP_NODELAY"))?;
        let session = initiate_untimed(&mut stream, signer, *node).await?;
        Ok(Connection::new(stream, session, remote, config.rekey))
    };
    with_deadline(config.handshake_timeout, attempt).await
}

async fn connect(host: &Host, port: u16) -> Result<TcpStream, Error> {
    let name = match host {
        Host::Ip(ip) => {
            return TcpStream::connect((*ip, port))
                .await
                .map_err(Error::io("connecting"))
        }
        Host::Dns(name) => name,
    };
    let addrs = lookup_host((name.as_str(), port))
        .await
        .map_err(Error::io("resolving host"))?;
    let mut last = None;
    for a in addrs.take(MAX_RESOLVED) {
        match TcpStream::connect(a).await {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        Some(e) => Error::io("connecting")(e),
        None => Error::Resolve(name.clone()),
    })
}
