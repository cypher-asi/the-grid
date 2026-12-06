#![forbid(unsafe_code)]
//! JSON-RPC 2.0 HTTP server for The Grid.
//!
//! Provides external (non-P2P) clients access to sector operations via a
//! simple HTTP POST endpoint at `/rpc`. The server uses axum and speaks
//! JSON-RPC 2.0 over the existing `SectorRequest`/`SectorResponse` types.
//!
//! The server binds to loopback only, requires `Authorization: Bearer
//! <token>` on every route and refuses any request carrying an `Origin`
//! header. KV methods are not exposed; KV is for in-process services only.

mod config;
mod dispatch;
mod error;
mod server;

pub use config::RpcConfig;
pub use error::RpcError;
pub use server::{validate_bind_addr, RpcServer};

use grid_core::{SectorRequest, SectorResponse};

/// Trait for dispatching sector requests, implemented by the Zode's
/// `SectorRequestHandler` to avoid a circular crate dependency.
pub trait SectorDispatch: Send + Sync + 'static {
    fn dispatch(&self, req: &SectorRequest) -> SectorResponse;
}

/// Trait for querying node status, implemented by the Zode to expose
/// health/connectivity info via the `node.status` RPC method.
pub trait NodeStatus: Send + Sync + 'static {
    fn status(&self) -> serde_json::Value;
}
