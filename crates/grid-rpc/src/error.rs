use std::net::SocketAddr;

use thiserror::Error;

/// Errors from the RPC server.
#[derive(Debug, Error)]
pub enum RpcError {
    /// Failed to bind the TCP listener.
    #[error("RPC bind error: {0}")]
    Bind(#[source] std::io::Error),
    /// The bind address is not a loopback address. The RPC server only
    /// listens on loopback.
    #[error("RPC server must bind to a loopback address, got {0}")]
    NonLoopbackBind(SocketAddr),
    /// The configured API key is too short to be safe.
    #[error("RPC API key is too short: at least 16 characters required")]
    WeakApiKey,
    /// The OS random number generator failed while generating a token.
    #[error("failed to generate RPC API token: {0}")]
    TokenGeneration(String),
}
