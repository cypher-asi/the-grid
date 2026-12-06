use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use grid_core::ProgramId;
use grid_net::{Addr, NetworkConfig};
use grid_storage::StorageConfig;
use serde::{Deserialize, Serialize};
use zode::{DefaultProgramsConfig, RpcConfig, ZodeConfig};

/// Default TCP listen address of the z2z transport.
const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:3690";

/// Persisted portion of settings (everything except transient UI input buffers).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PersistedSettings {
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_relay: bool,
    #[serde(default)]
    pub relay_peers: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_zid: bool,
    #[serde(default = "default_true")]
    pub enable_interlink: bool,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub enable_rpc: bool,
    #[serde(default = "default_rpc_bind")]
    pub rpc_bind_addr: String,
    #[serde(default)]
    pub rpc_api_key: String,
    /// Peers seen in previous sessions, merged into bootstrap on next start.
    #[serde(default)]
    pub known_peers: Vec<String>,
    /// Per-service configuration keyed by service name (e.g. `"ZEPHYR"`).
    #[serde(default)]
    pub service_configs: HashMap<String, serde_json::Value>,
}

fn default_data_dir() -> String {
    ".zode/data".into()
}
fn default_listen_addr() -> String {
    DEFAULT_LISTEN_ADDR.into()
}
fn default_true() -> bool {
    true
}
fn default_rpc_bind() -> String {
    "127.0.0.1:4690".into()
}

pub(crate) struct Settings {
    pub data_dir: String,
    pub listen_addr: String,
    pub bootstrap_input: String,
    pub bootstrap_peers: Vec<String>,
    pub enable_relay: bool,
    pub relay_input: String,
    pub relay_peers: Vec<String>,
    pub enable_zid: bool,
    pub enable_interlink: bool,
    pub topic_input: String,
    pub topics: Vec<String>,
    pub enable_rpc: bool,
    pub rpc_bind_addr: String,
    pub rpc_api_key: String,
    /// Peers from previous sessions.
    pub known_peers: Vec<String>,
    /// Per-service configuration keyed by service name (e.g. `"ZEPHYR"`).
    pub service_configs: HashMap<String, serde_json::Value>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            data_dir: ".zode/data".into(),
            listen_addr: DEFAULT_LISTEN_ADDR.into(),
            bootstrap_input: String::new(),
            bootstrap_peers: Vec::new(),
            enable_relay: true,
            relay_input: String::new(),
            relay_peers: Vec::new(),
            enable_zid: true,
            enable_interlink: true,
            topic_input: String::new(),
            topics: Vec::new(),
            enable_rpc: false,
            rpc_bind_addr: "127.0.0.1:4690".into(),
            rpc_api_key: String::new(),
            known_peers: Vec::new(),
            service_configs: HashMap::new(),
        }
    }
}

impl Settings {
    pub fn to_persisted(&self) -> PersistedSettings {
        PersistedSettings {
            data_dir: self.data_dir.clone(),
            listen_addr: self.listen_addr.clone(),
            bootstrap_peers: self.bootstrap_peers.clone(),
            enable_relay: self.enable_relay,
            relay_peers: self.relay_peers.clone(),
            enable_zid: self.enable_zid,
            enable_interlink: self.enable_interlink,
            topics: self.topics.clone(),
            enable_rpc: self.enable_rpc,
            rpc_bind_addr: self.rpc_bind_addr.clone(),
            rpc_api_key: self.rpc_api_key.clone(),
            known_peers: self.known_peers.clone(),
            service_configs: self.service_configs.clone(),
        }
    }

    /// Apply persisted settings. Entries left over from the libp2p era (a
    /// multiaddr listen address, multiaddr peers) are replaced or dropped
    /// with a warning.
    pub fn apply_persisted(&mut self, p: PersistedSettings) {
        self.data_dir = p.data_dir;
        self.listen_addr = if p.listen_addr.parse::<SocketAddr>().is_ok() {
            p.listen_addr
        } else {
            tracing::warn!(
                listen_addr = %p.listen_addr,
                "listen address is not a socket address; using {DEFAULT_LISTEN_ADDR}"
            );
            DEFAULT_LISTEN_ADDR.into()
        };
        self.bootstrap_peers = retain_valid_addrs(p.bootstrap_peers, "bootstrap");
        self.enable_relay = p.enable_relay;
        self.relay_peers = retain_valid_addrs(p.relay_peers, "relay");
        self.enable_zid = p.enable_zid;
        self.enable_interlink = p.enable_interlink;
        self.topics = p.topics;
        self.enable_rpc = p.enable_rpc;
        self.rpc_bind_addr = p.rpc_bind_addr;
        self.rpc_api_key = p.rpc_api_key;
        self.known_peers = retain_valid_addrs(p.known_peers, "known peer");
        self.service_configs = p.service_configs;
    }

    /// Load persisted settings from a JSON file. Returns default if the file
    /// does not exist or cannot be parsed.
    pub fn load_from(path: &Path) -> Self {
        let mut s = Self::default();
        if let Ok(data) = std::fs::read_to_string(path) {
            if let Ok(p) = serde_json::from_str::<PersistedSettings>(&data) {
                s.apply_persisted(p);
            }
        }
        s
    }

    /// Persist current settings to a JSON file.
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create settings dir: {e}"))?;
        }
        let json = serde_json::to_string_pretty(&self.to_persisted())
            .map_err(|e| format!("serialize settings: {e}"))?;
        std::fs::write(path, json).map_err(|e| format!("write settings: {e}"))
    }

    /// Merge currently connected peers into `known_peers` for next startup.
    /// Deduplicates by (Zode id, host) so that NAT port rotations replace old
    /// entries instead of accumulating stale addresses across sessions.
    pub fn remember_peers(&mut self, connected: &[String]) {
        for peer in connected {
            let Some(sanitized) = canonical_addr(peer) else {
                tracing::warn!(raw = %peer, "not remembering invalid peer address");
                continue;
            };
            if let Some(key) = peer_host_key(&sanitized) {
                self.known_peers
                    .retain(|existing| peer_host_key(existing).as_ref() != Some(&key));
            }
            self.known_peers.push(sanitized);
        }
        const MAX_KNOWN: usize = 200;
        if self.known_peers.len() > MAX_KNOWN {
            let excess = self.known_peers.len() - MAX_KNOWN;
            self.known_peers.drain(..excess);
        }
    }
}

impl Settings {
    pub fn build_config(&self) -> Result<ZodeConfig, String> {
        let listen: SocketAddr = self
            .listen_addr
            .trim()
            .parse()
            .map_err(|e| format!("Bad listen address (expected host:port): {e}"))?;

        let mut bootstrap = parse_addrs(&self.bootstrap_peers, "bootstrap");
        for addr in parse_addrs(&self.known_peers, "known peer") {
            if !bootstrap.contains(&addr) {
                bootstrap.push(addr);
            }
        }
        let relays = if self.enable_relay {
            parse_addrs(&self.relay_peers, "relay")
        } else {
            Vec::new()
        };
        let topic_set = self.parse_topics()?;

        let network = NetworkConfig::new(vec![listen])
            .with_bootstrap_peers(bootstrap)
            .with_relays(relays);
        let storage = StorageConfig::new(PathBuf::from(&self.data_dir));

        let rpc = if self.enable_rpc {
            let bind_addr = self
                .rpc_bind_addr
                .parse()
                .map_err(|e| format!("Bad RPC bind address: {e}"))?;
            zode::validate_bind_addr(bind_addr)
                .map_err(|e| format!("Bad RPC bind address: {e}"))?;
            RpcConfig {
                enabled: true,
                bind_addr,
                api_key: if self.rpc_api_key.is_empty() {
                    None
                } else {
                    Some(self.rpc_api_key.clone())
                },
            }
        } else {
            RpcConfig::default()
        };

        Ok(ZodeConfig {
            storage,
            default_programs: DefaultProgramsConfig {
                zid: self.enable_zid,
                interlink: self.enable_interlink,
            },
            topics: topic_set,
            sector_limits: Default::default(),
            sector_filter: Default::default(),
            network,
            rpc,
            services: Default::default(),
            service_configs: self.service_configs.clone(),
        })
    }

    fn parse_topics(&self) -> Result<HashSet<ProgramId>, String> {
        self.topics
            .iter()
            .map(|hex| ProgramId::from_hex(hex).map_err(|e| format!("Bad topic '{hex}': {e}")))
            .collect()
    }
}

/// Parse z2z address strings, logging a warning for (and skipping) each
/// invalid entry. Duplicates are dropped.
pub(crate) fn parse_addrs(entries: &[String], kind: &str) -> Vec<Addr> {
    let mut out: Vec<Addr> = Vec::with_capacity(entries.len());
    for s in entries {
        match grid_net::parse_addr(s) {
            Ok(addr) => {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
            Err(e) => tracing::warn!(raw = %s, error = %e, "skipping invalid {kind} address"),
        }
    }
    out
}

/// Keep only entries that parse as z2z addresses (drops pre-z2z multiaddrs).
fn retain_valid_addrs(entries: Vec<String>, kind: &str) -> Vec<String> {
    entries
        .into_iter()
        .filter(|s| match grid_net::parse_addr(s) {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(raw = %s, error = %e, "dropping invalid {kind} address");
                false
            }
        })
        .collect()
}

const MAX_CACHED_PEERS: usize = 200;

/// Deduplication key of a peer address: (Zode id, host it is reached at).
/// For a relayed address the host is the relay's.
fn peer_host_key(s: &str) -> Option<(String, String)> {
    match grid_net::parse_addr(s).ok()? {
        Addr::Direct { node, host, .. } => Some((node.to_string(), host.to_string())),
        Addr::Relayed { target, host, .. } => Some((target.to_string(), host.to_string())),
    }
}

/// Parse and reserialize a peer address in canonical form (bare hex ids);
/// `None` if it is not a z2z address.
fn canonical_addr(s: &str) -> Option<String> {
    grid_net::parse_addr(s).ok().map(|addr| addr.to_string())
}

/// Load peer addresses from a JSON cache file (best-effort).
pub(crate) fn load_peer_cache(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|data| serde_json::from_str::<Vec<String>>(&data).ok())
        .unwrap_or_default()
}

/// Persist peer addresses to a JSON cache file, capped at [`MAX_CACHED_PEERS`].
/// Only entries that parse as z2z addresses are written, in canonical form.
pub(crate) fn save_peer_cache(path: &Path, peers: &[String]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create peer cache dir: {e}"))?;
    }
    let sanitized: Vec<String> = peers.iter().filter_map(|s| canonical_addr(s)).collect();
    let start = sanitized.len().saturating_sub(MAX_CACHED_PEERS);
    let json = serde_json::to_string_pretty(&sanitized[start..])
        .map_err(|e| format!("serialize peer cache: {e}"))?;
    std::fs::write(path, json).map_err(|e| format!("write peer cache: {e}"))
}
