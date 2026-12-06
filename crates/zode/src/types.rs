use std::collections::HashMap;
use std::fmt;

use crate::metrics::MetricsSnapshot;

/// Produce a short display form of a Zode ID showing the last 6
/// characters of the unique portion (after the common `Zx12D3KooW`
/// multicodec prefix shared by all libp2p PeerIds).
fn short_zode_id(id: &str) -> String {
    const PREFIX: &str = "Zx12D3KooW";
    if let Some(unique) = id.strip_prefix(PREFIX) {
        let n = 6.min(unique.len());
        format!("Zx..{}", &unique[unique.len() - n..])
    } else if id.len() > 10 {
        format!("{}..{}", &id[..4], &id[id.len() - 6..])
    } else {
        id.to_string()
    }
}

/// Structured log events emitted by the Zode for UI consumption.
#[derive(Debug, Clone)]
pub enum LogEvent {
    /// Zode started and is serving.
    Started { listen_addr: String },
    /// A new peer connected.
    PeerConnected(String),
    /// A peer disconnected.
    PeerDisconnected(String),
    /// A new peer was discovered via DHT.
    PeerDiscovered(String),
    /// A sector append request was processed.
    SectorAppendProcessed {
        program_id: String,
        sector_id: String,
        index: Option<u64>,
        accepted: bool,
    },
    /// A sector read-log request was processed.
    SectorReadLogProcessed {
        program_id: String,
        sector_id: String,
        entries: usize,
    },
    /// A gossip sector append was received and stored (or rejected).
    GossipSectorReceived {
        sender: Option<String>,
        program_id: String,
        sector_id: String,
        result: GossipAppendResult,
    },
    /// The RPC server has started listening.
    RpcStarted {
        bind_addr: String,
        /// File holding the RPC bearer token (owner-only permissions).
        token_path: String,
    },
    /// An RPC request was processed.
    RpcRequest { method: String, success: bool },
    /// Relay circuit listener started.
    RelayReady { circuit_addr: String },
    /// Relay circuit listener failed.
    RelayFailed { circuit_addr: String, error: String },
    /// An outgoing dial / connection attempt failed.
    ConnectionFailed { peer: String, error: String },
    /// Kademlia DHT bootstrap started.
    KademliaReady,
    /// The Zode is shutting down.
    ShuttingDown,
}

impl fmt::Display for LogEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started { listen_addr } => write!(f, "[STARTED] listening on {listen_addr}"),
            Self::PeerConnected(peer) => write!(f, "[PEER+] {peer}"),
            Self::PeerDisconnected(peer) => write!(f, "[PEER-] {peer}"),
            Self::PeerDiscovered(peer) => write!(f, "[DHT] discovered {peer}"),
            Self::SectorAppendProcessed {
                program_id,
                sector_id,
                index,
                accepted,
            } => {
                let status = if *accepted { "OK" } else { "REJECT" };
                let idx = index.map(|i| format!(" idx={i}")).unwrap_or_default();
                write!(
                    f,
                    "[SECTOR APPEND {status}] prog={} sid={}{}",
                    &program_id[..8.min(program_id.len())],
                    &sector_id[..8.min(sector_id.len())],
                    idx,
                )
            }
            Self::SectorReadLogProcessed {
                program_id,
                sector_id,
                entries,
            } => {
                write!(
                    f,
                    "[SECTOR READ] prog={} sid={} entries={entries}",
                    &program_id[..8.min(program_id.len())],
                    &sector_id[..8.min(sector_id.len())],
                )
            }
            Self::GossipSectorReceived {
                sender,
                program_id,
                sector_id,
                result,
            } => {
                let prog = &program_id[..8.min(program_id.len())];
                let sid = &sector_id[..8.min(sector_id.len())];
                let from = sender
                    .as_deref()
                    .map(short_zode_id)
                    .unwrap_or_else(|| "unknown".into());
                match result {
                    GossipAppendResult::Stored => {
                        write!(f, "[GOSSIP STORED] from={from} prog={prog} sid={sid}")
                    }
                    GossipAppendResult::Duplicate => {
                        write!(f, "[GOSSIP DUP] from={from} prog={prog} sid={sid}")
                    }
                    GossipAppendResult::Rejected(reason) => {
                        write!(
                            f,
                            "[GOSSIP REJECT] from={from} prog={prog} sid={sid}: {reason}"
                        )
                    }
                }
            }
            Self::RpcStarted {
                bind_addr,
                token_path,
            } => {
                write!(
                    f,
                    "[RPC STARTED] listening on {bind_addr}, token in {token_path}"
                )
            }
            Self::RpcRequest { method, success } => {
                let status = if *success { "OK" } else { "ERR" };
                write!(f, "[RPC] {method} {status}")
            }
            Self::RelayReady { circuit_addr } => {
                write!(f, "[RELAY] listening via {circuit_addr}")
            }
            Self::RelayFailed {
                circuit_addr,
                error,
            } => {
                write!(f, "[RELAY ERR] failed {circuit_addr}: {error}")
            }
            Self::ConnectionFailed { peer, error } => {
                const MAX_ERR_LEN: usize = 300;
                if error.len() > MAX_ERR_LEN {
                    let truncated: String = error.chars().take(MAX_ERR_LEN).collect();
                    write!(f, "[DIAL ERR] {peer}: {truncated}... (truncated)")
                } else {
                    write!(f, "[DIAL ERR] {peer}: {error}")
                }
            }
            Self::KademliaReady => write!(f, "[DHT] kademlia bootstrap started"),
            Self::ShuttingDown => write!(f, "[SHUTDOWN] ZODE shutting down"),
        }
    }
}

/// Outcome of a gossip sector append.
#[derive(Debug, Clone)]
pub enum GossipAppendResult {
    /// The entry was stored successfully.
    Stored,
    /// The entry already existed at this index (idempotent no-op).
    Duplicate,
    /// The entry was rejected.
    Rejected(GossipRejectReason),
}

impl GossipAppendResult {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Stored | Self::Duplicate)
    }
}

/// Why a gossip sector append was rejected.
#[derive(Debug, Clone)]
pub enum GossipRejectReason {
    /// The program ID is not in the subscribed topic set.
    ProgramNotSubscribed,
    /// The sector ID is filtered out by the sector policy.
    SectorFiltered,
    /// The payload exceeds the maximum entry size.
    EntryTooLarge { size: usize, max: u64 },
    /// A shape proof is required but was not included.
    ProofMissing,
    /// The ciphertext in the payload could not be parsed for hashing.
    CiphertextMalformed,
    /// The ciphertext hash in the proof does not match the payload.
    CiphertextHashMismatch,
    /// The STARK shape proof did not verify.
    ProofVerificationFailed { detail: String },
    /// The program is at its per-program storage quota.
    QuotaExceeded { used: u64, max: u64 },
    /// The append carries no writer signature.
    WriterMissing,
    /// The writer key or signature is malformed or does not verify.
    WriterSignatureInvalid,
    /// The program's write policy does not let this writer write here.
    WriterNotAllowed,
    /// The program does not allow the append's channel mode.
    ModeNotAllowed,
    /// The entry carries a shape proof the program does not take: public
    /// entries are checked against the field schema instead, and programs
    /// without a proof system accept no proofs.
    ProofNotAllowed,
    /// A public entry does not match the program's schema or record format.
    SchemaViolation { detail: String },
    /// Writing to storage failed.
    StorageError { detail: String },
}

impl fmt::Display for GossipRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProgramNotSubscribed => write!(f, "program not subscribed"),
            Self::SectorFiltered => write!(f, "sector filtered by policy"),
            Self::EntryTooLarge { size, max } => {
                write!(f, "entry too large ({size} bytes, max {max})")
            }
            Self::ProofMissing => write!(f, "shape proof required but missing"),
            Self::CiphertextMalformed => write!(f, "ciphertext malformed for hash"),
            Self::CiphertextHashMismatch => write!(f, "ciphertext hash mismatch"),
            Self::ProofVerificationFailed { detail } => {
                write!(f, "proof verification failed: {detail}")
            }
            Self::QuotaExceeded { used, max } => {
                write!(
                    f,
                    "program storage quota exceeded ({used} of {max} bytes used)"
                )
            }
            Self::WriterMissing => write!(f, "writer signature missing"),
            Self::WriterSignatureInvalid => write!(f, "writer signature invalid"),
            Self::WriterNotAllowed => write!(f, "writer not allowed by write policy"),
            Self::ModeNotAllowed => write!(f, "channel mode not allowed"),
            Self::ProofNotAllowed => write!(f, "shape proof not accepted for this entry"),
            Self::SchemaViolation { detail } => write!(f, "schema violation: {detail}"),
            Self::StorageError { detail } => write!(f, "storage error: {detail}"),
        }
    }
}

/// Severity / category for a formatted log line, used by UI crates to pick
/// colours without duplicating prefix-matching logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Reject,
    Gossip,
    Discovery,
    PeerConnect,
    PeerDisconnect,
    Relay,
    DialError,
    Rpc,
    Shutdown,
    Normal,
}

impl LogLevel {
    pub const ALL: [LogLevel; 10] = [
        Self::Normal,
        Self::PeerConnect,
        Self::PeerDisconnect,
        Self::Discovery,
        Self::Gossip,
        Self::Reject,
        Self::Relay,
        Self::DialError,
        Self::Rpc,
        Self::Shutdown,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Reject => "Reject",
            Self::Gossip => "Gossip",
            Self::Discovery => "Discovery",
            Self::PeerConnect => "Peer Connect",
            Self::PeerDisconnect => "Peer Disconnect",
            Self::Relay => "Relay",
            Self::DialError => "Dial Error",
            Self::Rpc => "RPC",
            Self::Shutdown => "Shutdown",
            Self::Normal => "Normal",
        }
    }

    pub fn from_log_line(line: &str) -> Self {
        if line.starts_with("[SECTOR APPEND REJECT")
            || line.starts_with("[REJECT")
            || line.starts_with("[GOSSIP REJECT")
        {
            Self::Reject
        } else if line.starts_with("[GOSSIP") {
            Self::Gossip
        } else if line.starts_with("[DHT") {
            Self::Discovery
        } else if line.starts_with("[PEER+") {
            Self::PeerConnect
        } else if line.starts_with("[PEER-") {
            Self::PeerDisconnect
        } else if line.starts_with("[RELAY ERR") || line.starts_with("[DIAL ERR") {
            Self::DialError
        } else if line.starts_with("[RELAY") {
            Self::Relay
        } else if line.starts_with("[RPC") {
            Self::Rpc
        } else if line.starts_with("[SHUTDOWN") {
            Self::Shutdown
        } else {
            Self::Normal
        }
    }
}

/// Status snapshot of the running Zode.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ZodeStatus {
    /// The local Zode ID.
    pub zode_id: String,
    /// Number of connected Zodes.
    pub peer_count: u64,
    /// Connected Zode IDs.
    pub connected_peers: Vec<String>,
    /// Subscribed program topics.
    pub topics: Vec<String>,
    /// Metrics snapshot.
    pub metrics: MetricsSnapshot,
    /// Whether the RPC server is enabled and running.
    pub rpc_enabled: bool,
    /// RPC server bind address (e.g. "127.0.0.1:4690"), if running.
    pub rpc_addr: Option<String>,
    /// Whether the RPC server requires API key authentication.
    pub rpc_auth_required: bool,
    /// Mapping of Zode ID to IP address string for connected peers.
    pub peer_ips: HashMap<String, String>,
    /// Mapping of Zode ID to milliseconds since last packet exchange.
    pub peer_last_activity: HashMap<String, u64>,
}
