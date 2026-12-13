use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use arc_swap::ArcSwap;
use atur_proxy::help::config::{default_config_path, AturConf};
use atur_proxy::help::{daemon, shutdown};
use atur_proxy::net::egress::EgressPlan;
use atur_proxy::net::listen::start_http_proxy;
use atur_proxy::AturError;
use clap::{Parser, ValueEnum};
use tokio_util::sync::CancellationToken;
use tracing::info;

/// Atur proxy server
///
/// Examples:
///   atur-proxy --config atur.toml
///   atur-proxy --config /etc/atur/atur.toml --hotreload
///   atur-proxy --log debug --background
///   atur-proxy --foreground
#[derive(Debug, Parser)]
#[command(name = "atur-proxy", version, about, long_about = None)]
struct Cli {
    /// Path to the TOML config file
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value_os_t = default_config_path()
    )]
    config: PathBuf,

    /// Reload config automatically when the file changes
    #[arg(long)]
    hotreload: bool,

    /// Detach and run as a background daemon
    #[arg(long, conflicts_with = "foreground")]
    background: bool,

    /// Attach to a background daemon: stream logs and stop it with Ctrl+C
    #[arg(long, conflicts_with = "background")]
    foreground: bool,

    /// Log level
    #[arg(long, value_enum, default_value_t = LogLevel::Info)]
    log: LogLevel,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
enum LogLevel {
    #[default]
    Info,
    Warn,
    Error,
    Debug,
}

impl LogLevel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Debug => "debug",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Double-fork *before* building the tokio runtime. POSIX fork only
    // duplicates the calling thread; forking after `#[tokio::main]` would leave
    // the child with a broken multi-thread runtime (deadlocks / panics).
    if cli.background {
        if let Err(err) = daemonize_sync() {
            err.report();
            return ExitCode::FAILURE;
        }
    }

    match tokio_main(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            err.report();
            ExitCode::FAILURE
        }
    }
}

fn daemonize_sync() -> Result<(), AturError> {
    daemon::daemonize()?;
    daemon::write_pid()?;
    Ok(())
}

fn rebuild_egress(conf: &AturConf, egress: &Arc<ArcSwap<EgressPlan>>) -> Result<(), AturError> {
    let plan = EgressPlan::from_policy(&conf.http_proxy.policy)?;
    egress.store(Arc::new(plan));
    Ok(())
}

/// Coordinator runtime only (signals / config). Dataplane workers each build
/// their own `current_thread` runtime so tasks cannot steal across cores.
#[tokio::main(flavor = "current_thread")]
async fn tokio_main(cli: Cli) -> Result<(), AturError> {
    if cli.foreground {
        return daemon::run_foreground().await;
    }

    let _log_guard = atur_proxy::help::logger::init(cli.log.as_str(), !cli.background);

    let shutdown = shutdown::install(CancellationToken::new());

    let egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));

    let conf = if cli.hotreload {
        info!(path = %cli.config.display(), "loading config with hot reload");
        let egress_bg = Arc::clone(&egress);
        AturConf::load_hot_reload(&cli.config, move |c| {
            if let Err(e) = rebuild_egress(c, &egress_bg) {
                tracing::warn!(error = %e, "egress plan rebuild failed on reload");
            }
        })
        .await?
    } else {
        info!(path = %cli.config.display(), "loading config");
        let loaded = AturConf::load_from_path(&cli.config).await?;
        Arc::new(ArcSwap::from_pointee(loaded))
    };
    // Always resolve egress from the loaded snapshot (fail startup on bad iface/parent).
    rebuild_egress(&conf.load(), &egress)?;

    {
        let snap = conf.load();
        let eg = egress.load();
        info!(
            background = cli.background,
            hotreload = cli.hotreload,
            log = cli.log.as_str(),
            listen = %snap.http_proxy.listen,
            workers = snap.http_proxy.workers,
            allow_hosts = snap.http_proxy.policy.allow_hosts.len(),
            deny_hosts = snap.http_proxy.policy.deny_hosts.len(),
            outbound_iface = eg.iface.as_deref().unwrap_or(""),
            parent_proxy = eg.parent.as_ref().map(|p| p.addr.to_string()).unwrap_or_default(),
            "Atur Proxy started"
        );
    }

    // One shutdown token shared by workers (accept-loop only; not per connection).
    let workers = start_http_proxy(Arc::clone(&conf), Arc::clone(&egress), shutdown.clone())?;

    shutdown::cancelled(&shutdown).await;

    // Cancel has been signalled; wait for pinned workers to exit.
    workers.join();

    if cli.background {
        daemon::remove_pid();
    }

    info!("Atur Proxy stopped");
    Ok(())
}
