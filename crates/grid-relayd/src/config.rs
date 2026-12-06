//! Relay configuration: CLI flags and `GRID_RELAY_*` environment variables.
//!
//! A CLI flag overrides its environment variable, which overrides the
//! default. Every value is validated here so the relay fails fast at startup
//! with an error naming the offending variable.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use z2z::{Addr, Host, RelayServerConfig};

const ENV_LISTEN: &str = "GRID_RELAY_LISTEN";
const ENV_PUBLIC_HOST: &str = "GRID_RELAY_PUBLIC_HOST";
const ENV_LOG: &str = "GRID_RELAY_LOG";
const ENV_KEY_FILE: &str = "GRID_RELAY_KEY_FILE";
const ENV_MAX_RESERVATIONS: &str = "GRID_RELAY_MAX_RESERVATIONS";
const ENV_MAX_CIRCUITS: &str = "GRID_RELAY_MAX_CIRCUITS";
const ENV_MAX_CIRCUIT_SECS: &str = "GRID_RELAY_MAX_CIRCUIT_SECS";
const ENV_MAX_CIRCUIT_BYTES: &str = "GRID_RELAY_MAX_CIRCUIT_BYTES";
const DEFAULT_LISTEN: &str = "0.0.0.0:3691";
const DEFAULT_KEY_FILE: &str = "/var/lib/grid-relayd/keypair";

/// Upper bound for the reservation and circuit count limits.
const MAX_CONFIG_VALUE: usize = 100_000;

/// Default lifetime of one relayed circuit: 1 hour.
const DEFAULT_MAX_CIRCUIT_SECS: u64 = 60 * 60;
/// Longest circuit lifetime an operator may configure: 24 hours.
const MAX_MAX_CIRCUIT_SECS: u64 = 24 * 60 * 60;
/// Default byte budget of one relayed circuit: 1 GiB.
const DEFAULT_MAX_CIRCUIT_BYTES: u64 = 1 << 30;
/// Largest circuit byte budget an operator may configure: 16 GiB.
const MAX_MAX_CIRCUIT_BYTES: u64 = 16 << 30;

/// Inbound connections the relay accepts at least, whatever the limits.
const MIN_INBOUND: usize = 64;

#[derive(Parser, Debug, Clone)]
#[command(name = "grid-relayd", version, about)]
pub(crate) struct Cli {
    /// TCP socket address to listen on, e.g. 0.0.0.0:3691 or [::]:3691
    /// (CLI overrides GRID_RELAY_LISTEN; default 0.0.0.0:3691).
    #[arg(long)]
    pub(crate) listen: Option<String>,

    /// Public IP or DNS name zodes use to reach the relay; used to build the
    /// relay's z2z address (CLI overrides GRID_RELAY_PUBLIC_HOST).
    #[arg(long)]
    pub(crate) public_host: Option<String>,

    /// Log filter override (falls back to GRID_RELAY_LOG, then RUST_LOG).
    #[arg(long)]
    pub(crate) log: Option<String>,

    /// Path of the relay's key file: a 32-byte ML-DSA-87 seed that fixes the
    /// relay's node id (CLI overrides GRID_RELAY_KEY_FILE).
    #[arg(long)]
    pub(crate) key_file: Option<String>,

    /// Max relay reservations, 1 to 100000; default 128 (CLI overrides
    /// GRID_RELAY_MAX_RESERVATIONS).
    #[arg(long)]
    pub(crate) max_reservations: Option<usize>,

    /// Max open relay circuits, 1 to 100000; default 256 (CLI overrides
    /// GRID_RELAY_MAX_CIRCUITS).
    #[arg(long)]
    pub(crate) max_circuits: Option<usize>,

    /// Max lifetime of one relayed circuit in seconds, 1 to 86400; default
    /// 3600 (CLI overrides GRID_RELAY_MAX_CIRCUIT_SECS).
    #[arg(long)]
    pub(crate) max_circuit_secs: Option<u64>,

    /// Max bytes relayed over one circuit, 1 to 17179869184 (16 GiB); default
    /// 1073741824 (1 GiB) (CLI overrides GRID_RELAY_MAX_CIRCUIT_BYTES).
    #[arg(long)]
    pub(crate) max_circuit_bytes: Option<u64>,

    /// Print the node id and z2z address for the existing key file, then
    /// exit without starting the relay.
    #[arg(long)]
    pub(crate) print_addr: bool,
}

/// Validated relay settings.
#[derive(Debug, Clone)]
pub(crate) struct RelaydConfig {
    pub(crate) listen: SocketAddr,
    pub(crate) public_host: Option<Host>,
    pub(crate) log_filter: Option<String>,
    pub(crate) key_file: PathBuf,
    pub(crate) max_reservations: Option<usize>,
    pub(crate) max_circuits: Option<usize>,
    pub(crate) max_circuit_duration: Duration,
    pub(crate) max_circuit_bytes: u64,
}

impl RelaydConfig {
    /// The z2z relay server limits.
    pub(crate) fn server_config(&self) -> RelayServerConfig {
        let defaults = RelayServerConfig::default();
        RelayServerConfig {
            max_reservations: self.max_reservations.unwrap_or(defaults.max_reservations),
            max_circuits: self.max_circuits.unwrap_or(defaults.max_circuits),
            circuit_max_bytes: self.max_circuit_bytes,
            circuit_max_duration: self.max_circuit_duration,
            ..defaults
        }
    }

    /// Inbound connections to accept: room for every reservation plus one
    /// dialer per circuit, and never fewer than the z2z default.
    pub(crate) fn max_inbound(&self) -> usize {
        let s = self.server_config();
        s.max_reservations
            .saturating_add(s.max_circuits)
            .max(MIN_INBOUND)
    }
}

/// Resolve the relay settings from CLI flags and the environment.
pub(crate) fn parse_config(cli: &Cli, env: &HashMap<String, String>) -> Result<RelaydConfig> {
    let listen_raw = cli
        .listen
        .clone()
        .or_else(|| env.get(ENV_LISTEN).cloned())
        .unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    let listen: SocketAddr = listen_raw.parse().map_err(|e| {
        anyhow::anyhow!(
            "{ENV_LISTEN}: invalid socket address '{listen_raw}' (expected host:port, \
             e.g. 0.0.0.0:3691 or [::]:3691): {e}"
        )
    })?;

    let public_host = cli
        .public_host
        .clone()
        .or_else(|| env.get(ENV_PUBLIC_HOST).cloned())
        .map(|raw| parse_public_host(&raw))
        .transpose()?;

    let log_filter = cli.log.clone().or_else(|| env.get(ENV_LOG).cloned());
    let key_file = PathBuf::from(
        cli.key_file
            .clone()
            .or_else(|| env.get(ENV_KEY_FILE).cloned())
            .unwrap_or_else(|| DEFAULT_KEY_FILE.to_string()),
    );
    let max_reservations = parse_usize(
        cli.max_reservations,
        env.get(ENV_MAX_RESERVATIONS),
        ENV_MAX_RESERVATIONS,
    )?;
    let max_circuits = parse_usize(
        cli.max_circuits,
        env.get(ENV_MAX_CIRCUITS),
        ENV_MAX_CIRCUITS,
    )?;
    let max_circuit_secs = parse_bounded_u64(
        cli.max_circuit_secs,
        env.get(ENV_MAX_CIRCUIT_SECS),
        ENV_MAX_CIRCUIT_SECS,
        DEFAULT_MAX_CIRCUIT_SECS,
        MAX_MAX_CIRCUIT_SECS,
    )?;
    let max_circuit_bytes = parse_bounded_u64(
        cli.max_circuit_bytes,
        env.get(ENV_MAX_CIRCUIT_BYTES),
        ENV_MAX_CIRCUIT_BYTES,
        DEFAULT_MAX_CIRCUIT_BYTES,
        MAX_MAX_CIRCUIT_BYTES,
    )?;

    Ok(RelaydConfig {
        listen,
        public_host,
        log_filter,
        key_file,
        max_reservations,
        max_circuits,
        max_circuit_duration: Duration::from_secs(max_circuit_secs),
        max_circuit_bytes,
    })
}

/// Parse the public host: an IP literal (IPv6 with or without brackets) or
/// a DNS name, checked by the z2z address parser.
fn parse_public_host(raw: &str) -> Result<Host> {
    let bare = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if ip.is_unspecified() {
            anyhow::bail!("{ENV_PUBLIC_HOST}: '{raw}' is unspecified; give the public address");
        }
        return Ok(Host::Ip(ip));
    }
    let probe = format!("z2z://{}@{raw}:1", "0".repeat(64));
    match probe.parse::<Addr>() {
        Ok(Addr::Direct { host, .. }) => Ok(host),
        _ => anyhow::bail!("{ENV_PUBLIC_HOST}: invalid IP address or DNS name '{raw}'"),
    }
}

/// Resolve an optional count limit in `1..=MAX_CONFIG_VALUE`.
pub(crate) fn parse_usize(
    cli: Option<usize>,
    env: Option<&String>,
    name: &str,
) -> Result<Option<usize>> {
    let value = match (cli, env) {
        (Some(v), _) => Some(v),
        (None, Some(raw)) => Some(
            raw.parse::<usize>()
                .map_err(|e| anyhow::anyhow!("{name}: invalid unsigned integer '{raw}': {e}"))?,
        ),
        (None, None) => None,
    };
    if let Some(v) = value {
        if v == 0 {
            anyhow::bail!("{name}: value must be at least 1");
        }
        if v > MAX_CONFIG_VALUE {
            anyhow::bail!("{name}: value {v} exceeds maximum {MAX_CONFIG_VALUE}");
        }
    }
    Ok(value)
}

/// Resolve a required limit in `1..=max`, falling back to `default`.
///
/// Zero is rejected: a zero byte cap or duration would end every circuit at
/// once, and the z2z relay server refuses zero limits.
fn parse_bounded_u64(
    cli: Option<u64>,
    env: Option<&String>,
    name: &str,
    default: u64,
    max: u64,
) -> Result<u64> {
    let value = match (cli, env) {
        (Some(v), _) => v,
        (None, Some(raw)) => raw
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("{name}: invalid unsigned integer '{raw}': {e}"))?,
        (None, None) => default,
    };
    if value == 0 {
        anyhow::bail!("{name}: value must be at least 1");
    }
    if value > max {
        anyhow::bail!("{name}: value {value} exceeds maximum {max}");
    }
    Ok(value)
}

pub(crate) fn current_env() -> HashMap<String, String> {
    std::env::vars().collect()
}

#[cfg(test)]
mod tests;
