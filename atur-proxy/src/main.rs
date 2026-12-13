use std::path::PathBuf;
use std::process::ExitCode;

use atur_proxy::help::config::{default_config_path, AturConf};
use atur_proxy::help::{daemon, shutdown};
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

#[tokio::main(flavor = "multi_thread")]
async fn tokio_main(cli: Cli) -> Result<(), AturError> {
    if cli.foreground {
        return daemon::run_foreground().await;
    }

    let _log_guard = atur_proxy::help::logger::init(cli.log.as_str(), !cli.background);

    let shutdown = shutdown::install(CancellationToken::new());

    let _hot_conf = if cli.hotreload {
        info!(path = %cli.config.display(), "loading config with hot reload");
        Some(AturConf::load_hot_reload(&cli.config).await?)
    } else {
        info!(path = %cli.config.display(), "loading config");
        AturConf::load_from_path(&cli.config).await?;
        None
    };

    info!(
        background = cli.background,
        hotreload = cli.hotreload,
        log = cli.log.as_str(),
        "Atur Proxy started"
    );

    // Workers should take `shutdown.child_token()` and select on `.cancelled()`.
    shutdown::cancelled(&shutdown).await;

    if cli.background {
        daemon::remove_pid();
    }

    info!("Atur Proxy stopped");
    Ok(())
}
