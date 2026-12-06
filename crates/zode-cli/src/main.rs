#![forbid(unsafe_code)]

mod app;
mod ui;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use grid_core::ProgramId;
use ratatui::prelude::CrosstermBackend;
use ratatui::Terminal;
use zode::{
    validate_bind_addr, DefaultProgramsConfig, RpcConfig, SectorLimitsConfig, Zode, ZodeConfig,
};

use crate::app::{App, Screen};

/// ZODE CLI — console-only ZODE with TUI.
#[derive(Parser, Debug)]
#[command(name = "zode-cli", version, about)]
struct Cli {
    /// Path to the ZODE configuration file (TOML).
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Storage data directory.
    #[arg(long, default_value = ".zode/data")]
    data_dir: PathBuf,

    /// TCP socket address to listen on (repeatable), e.g. `0.0.0.0:3690`.
    #[arg(long, value_name = "SOCKET_ADDR", default_value = "0.0.0.0:3690")]
    listen: Vec<SocketAddr>,

    /// Bootstrap peer address (repeatable): `z2z://<zode id>@<host>:<port>`
    /// (the id may carry the `Zx` prefix).
    #[arg(long, value_name = "Z2Z_ADDR")]
    bootstrap: Vec<String>,

    /// Relay to reserve a slot on (repeatable): `z2z://<zode id>@<host>:<port>`.
    /// No relay is used by default.
    #[arg(long, value_name = "Z2Z_ADDR")]
    relay: Vec<String>,

    /// Disable the default ZID (Zero Identity) program.
    #[arg(long)]
    no_zid: bool,

    /// Disable the default Interlink program.
    #[arg(long)]
    no_interlink: bool,

    /// Additional program IDs (hex) to subscribe to (repeatable).
    #[arg(long)]
    topic: Vec<String>,

    /// Enable the JSON-RPC HTTP server.
    #[arg(long)]
    rpc: bool,

    /// RPC server bind address (requires --rpc). Must be a loopback address.
    #[arg(long, default_value = "127.0.0.1:4690")]
    rpc_bind: String,

    /// API key for RPC authentication (requires --rpc), at least 16
    /// characters. Omit to generate a random token, written to
    /// `<data-dir>/rpc.token`.
    #[arg(long)]
    rpc_api_key: Option<String>,

    /// Maximum bytes of sector entries stored per program (default 1 GiB).
    /// 0 disables the quota.
    #[arg(long)]
    max_program_bytes: Option<u64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let config = build_config(&cli)?;
    let zode = Zode::start(config).await.context("failed to start ZODE")?;

    let result = run_tui(&zode).await;

    zode.shutdown().await;

    result
}

fn build_config(cli: &Cli) -> Result<ZodeConfig> {
    let bootstrap_peers = parse_addrs(&cli.bootstrap, "--bootstrap")?;
    let relays = parse_addrs(&cli.relay, "--relay")?;

    let topics: HashSet<ProgramId> = cli
        .topic
        .iter()
        .map(|hex| ProgramId::from_hex(hex).map_err(|e| anyhow::anyhow!("{e}")))
        .collect::<Result<_>>()?;

    let network = grid_net::NetworkConfig::new(cli.listen.clone())
        .with_bootstrap_peers(bootstrap_peers)
        .with_relays(relays);

    let storage = grid_storage::StorageConfig::new(cli.data_dir.clone());

    let rpc = if cli.rpc {
        let bind_addr = cli.rpc_bind.parse().context("invalid --rpc-bind address")?;
        validate_bind_addr(bind_addr).context("invalid --rpc-bind address")?;
        RpcConfig {
            enabled: true,
            bind_addr,
            api_key: cli.rpc_api_key.clone(),
        }
    } else {
        RpcConfig::default()
    };

    Ok(ZodeConfig {
        storage,
        default_programs: DefaultProgramsConfig {
            zid: !cli.no_zid,
            interlink: !cli.no_interlink,
        },
        topics,
        sector_limits: sector_limits(cli.max_program_bytes),
        sector_filter: Default::default(),
        network,
        rpc,
        services: Default::default(),
        service_configs: Default::default(),
    })
}

/// Parse `z2z://` addresses given to `flag`.
fn parse_addrs(raw: &[String], flag: &str) -> Result<Vec<grid_net::Addr>> {
    raw.iter()
        .map(|s| grid_net::parse_addr(s).with_context(|| format!("invalid {flag} address {s:?}")))
        .collect()
}

fn sector_limits(max_program_bytes: Option<u64>) -> SectorLimitsConfig {
    let defaults = SectorLimitsConfig::default();
    SectorLimitsConfig {
        max_per_program_bytes: match max_program_bytes {
            Some(0) => None,
            Some(max) => Some(max),
            None => defaults.max_per_program_bytes,
        },
        ..defaults
    }
}

async fn run_tui(zode: &Zode) -> Result<()> {
    enable_raw_mode().context("failed to enable raw mode")?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen).context("failed to enter alternate screen")?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("failed to create terminal")?;

    let mut app = App::new(zode);

    let result = event_loop(&mut terminal, &mut app).await;

    disable_raw_mode().context("failed to disable raw mode")?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)
        .context("failed to leave alternate screen")?;
    terminal.show_cursor().context("failed to show cursor")?;

    result
}

async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App<'_>,
) -> Result<()> {
    loop {
        app.refresh().await;

        terminal.draw(|frame| ui::render(frame, app))?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Tab => app.next_screen(),
                    KeyCode::BackTab => app.prev_screen(),
                    KeyCode::Char('1') => app.screen = Screen::Status,
                    KeyCode::Char('2') => app.screen = Screen::Traverse,
                    KeyCode::Char('3') => app.screen = Screen::Peers,
                    KeyCode::Char('4') => app.screen = Screen::Log,
                    KeyCode::Char('5') => app.screen = Screen::Info,
                    KeyCode::Up | KeyCode::Char('k') => app.scroll_up(),
                    KeyCode::Down | KeyCode::Char('j') => app.scroll_down(),
                    KeyCode::Enter => app.select(),
                    KeyCode::Backspace => app.back(),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0101010101010101010101010101010101010101010101010101010101010101";

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("zode-cli").chain(args.iter().copied()))
            .expect("valid flags")
    }

    #[test]
    fn defaults_listen_on_3690_without_peers_or_relays() {
        let config = build_config(&parse(&[])).expect("config");
        let expected: SocketAddr = "0.0.0.0:3690".parse().expect("socket addr");
        assert_eq!(config.network.listen, vec![expected]);
        assert!(config.network.bootstrap.is_empty());
        assert!(config.network.relays.is_empty());
        assert!(config.network.gossip_policy.is_none());
    }

    #[test]
    fn parses_repeated_listen_bootstrap_and_relay() {
        let boot = format!("z2z://Zx{ID}@10.0.0.1:3690");
        let relay = format!("z2z://{ID}@relay.example.org:3690");
        let cli = parse(&[
            "--listen",
            "127.0.0.1:4000",
            "--listen",
            "[::1]:4001",
            "--bootstrap",
            &boot,
            "--relay",
            &relay,
        ]);
        let config = build_config(&cli).expect("config");
        assert_eq!(config.network.listen.len(), 2);
        assert_eq!(
            config.network.bootstrap,
            vec![grid_net::parse_addr(&boot).expect("addr")]
        );
        assert_eq!(config.network.relays[0].to_string(), relay);
    }

    #[test]
    fn rejects_invalid_addresses() {
        assert!(Cli::try_parse_from(["zode-cli", "--listen", "/ip4/0.0.0.0/udp/1"]).is_err());
        let cli = parse(&["--bootstrap", "/ip4/1.2.3.4/tcp/1"]);
        assert!(build_config(&cli).is_err());
        let cli = parse(&["--relay", "z2z://nothex@1.2.3.4:1"]);
        assert!(build_config(&cli).is_err());
    }
}
