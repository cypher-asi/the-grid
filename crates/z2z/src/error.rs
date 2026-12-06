//! The one error type of the crate.

use crate::identity::NodeId;
use crate::reqres::Refusal;

/// Everything that can go wrong in z2z. Any error on a connection closes it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An I/O operation failed.
    #[error("i/o error while {context}: {source}")]
    Io {
        /// What was being done.
        context: &'static str,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A deadline passed.
    #[error("timed out during {0}")]
    Timeout(&'static str),
    /// A value had the wrong exact length.
    #[error("{what}: expected {expected} bytes, got {got}")]
    BadLength {
        /// What was being decoded.
        what: &'static str,
        /// Required length.
        expected: usize,
        /// Actual length.
        got: usize,
    },
    /// A value exceeded its hard limit.
    #[error("{what}: {got} bytes exceeds the limit of {max}")]
    TooLong {
        /// What was too long.
        what: &'static str,
        /// The limit.
        max: usize,
        /// Actual length.
        got: usize,
    },
    /// The peer offered a suite this build does not implement.
    #[error("unknown suite {0}")]
    UnknownSuite(u8),
    /// AEAD decryption failed (tampering, replay, reordering or a wrong key).
    #[error("decryption failed: {0}")]
    Decrypt(&'static str),
    /// AEAD encryption failed.
    #[error("encryption failed: {0}")]
    Encrypt(&'static str),
    /// The responder's key does not match the node id that was dialed.
    #[error("dialed {expected} but the peer is {got}")]
    WrongPeer {
        /// The node id the dialer expected.
        expected: NodeId,
        /// The node id the peer proved.
        got: NodeId,
    },
    /// A signature did not verify or was malformed.
    #[error("bad signature: {0}")]
    BadSignature(&'static str),
    /// A key was malformed or non-canonical.
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),
    /// The signer failed.
    #[error("signing failed: {0}")]
    Signing(String),
    /// OS randomness was unavailable.
    #[error("randomness unavailable: {0}")]
    Randomness(String),
    /// A node id string was malformed.
    #[error("invalid node id: {0}")]
    InvalidNodeId(&'static str),
    /// An address string was malformed.
    #[error("invalid address {input:?}: {reason}")]
    InvalidAddr {
        /// The offending input (truncated).
        input: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The peer broke the wire protocol.
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// The connection or listener is closed (possibly by an earlier error).
    #[error("connection closed")]
    Closed,
    /// The operation is not supported by this transport.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// A configuration value is out of range.
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    /// A DNS name did not resolve to any address.
    #[error("could not resolve {0}")]
    Resolve(String),
    /// There is no connection to this peer.
    #[error("not connected to {0}")]
    NotConnected(NodeId),
    /// The peer answered a request with an error response.
    #[error("request refused: {0:?}")]
    Refused(Refusal),
    /// A local limit was hit (connections, requests in flight, caches).
    #[error("limit reached: {0}")]
    Limit(&'static str),
    /// The peer is temporarily banned.
    #[error("peer {0} is banned")]
    Banned(NodeId),
}

impl Clone for Error {
    /// Clones every variant; an I/O source is rebuilt from its kind and
    /// message (`std::io::Error` is not `Clone`).
    fn clone(&self) -> Self {
        match self {
            Self::Io { context, source } => Self::Io {
                context,
                source: std::io::Error::new(source.kind(), source.to_string()),
            },
            Self::Timeout(s) => Self::Timeout(s),
            Self::BadLength {
                what,
                expected,
                got,
            } => Self::BadLength {
                what,
                expected: *expected,
                got: *got,
            },
            Self::TooLong { what, max, got } => Self::TooLong {
                what,
                max: *max,
                got: *got,
            },
            Self::UnknownSuite(s) => Self::UnknownSuite(*s),
            Self::Decrypt(s) => Self::Decrypt(s),
            Self::Encrypt(s) => Self::Encrypt(s),
            Self::WrongPeer { expected, got } => Self::WrongPeer {
                expected: *expected,
                got: *got,
            },
            Self::BadSignature(s) => Self::BadSignature(s),
            Self::InvalidKey(s) => Self::InvalidKey(s),
            Self::Signing(s) => Self::Signing(s.clone()),
            Self::Randomness(s) => Self::Randomness(s.clone()),
            Self::InvalidNodeId(s) => Self::InvalidNodeId(s),
            Self::InvalidAddr { input, reason } => Self::InvalidAddr {
                input: input.clone(),
                reason,
            },
            Self::Protocol(s) => Self::Protocol(s),
            Self::Closed => Self::Closed,
            Self::Unsupported(s) => Self::Unsupported(s),
            Self::Config(s) => Self::Config(s),
            Self::Resolve(s) => Self::Resolve(s.clone()),
            Self::NotConnected(n) => Self::NotConnected(*n),
            Self::Refused(r) => Self::Refused(*r),
            Self::Limit(s) => Self::Limit(s),
            Self::Banned(n) => Self::Banned(*n),
        }
    }
}

impl Error {
    /// Wrap an I/O error with what was being done.
    pub(crate) fn io(context: &'static str) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Io { context, source }
    }
}
