#![forbid(unsafe_code)]
//! `grid-relayd`: a standalone z2z relay for zodes behind NAT.

mod config;
mod identity;
mod service;

use anyhow::{Context, Result};
use clap::Parser;
use tracing::info;

use crate::config::{current_env, parse_config, Cli};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let env_map = current_env();
    let config = parse_config(&cli, &env_map)?;

    if cli.print_addr {
        print!("{}", service::print_addr_text(&config)?);
        return Ok(());
    }

    let log_filter = config
        .log_filter
        .clone()
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".to_string());

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_new(&log_filter)
                .context("invalid effective log filter")?,
        )
        .init();

    info!(
        listen = %config.listen,
        public_host = ?config.public_host.as_ref().map(ToString::to_string),
        key_file = %config.key_file.display(),
        log_filter = %log_filter,
        "starting grid-relayd"
    );

    service::run(config, None, service::shutdown_signal()).await
}
