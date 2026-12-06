#![forbid(unsafe_code)]
//! Zode — ties together storage, network, and programs.
//!
//! The Zode is the storage node: it runs the post-quantum z2z transport via
//! `grid-net`, subscribes to program topics (z2z public channels), persists
//! sectors in RocksDB via `grid-storage`, and enforces local storage policy.
//!
//! # Usage
//!
//! ```rust,no_run
//! # async fn example() -> Result<(), zode::ZodeError> {
//! use zode::{Zode, ZodeConfig};
//!
//! let config = ZodeConfig::default();
//! let zode = Zode::start(config).await?;
//! let status = zode.status();
//! println!("peer count: {}", status.peer_count);
//! zode.shutdown().await;
//! # Ok(())
//! # }
//! ```

mod config;
mod error;
mod event_loop;
mod gossip;
mod gossip_policy;
mod local_writer;
mod metrics;
mod offload;
mod peers;
mod rpc_token;
mod sector_handler;
mod startup;
mod types;
mod zode;

pub use config::{default_program_ids, DEFAULT_MAX_PER_PROGRAM_BYTES};
pub use config::{
    default_program_rules, AllowedModes, DefaultProgramsConfig, DefaultServicesConfig,
    ProgramRules, SectorFilter, SectorLimitsConfig, ServiceRegistryConfig, WritePolicy, ZodeConfig,
};
pub use error::ZodeError;
pub use grid_rpc::{validate_bind_addr, RpcConfig};
pub use metrics::{MetricsSnapshot, ZodeMetrics};
pub use sector_handler::{RequestOrigin, SectorRequestHandler};
pub use types::{GossipAppendResult, GossipRejectReason, LogEvent, LogLevel, ZodeStatus};
pub use zode::Zode;
