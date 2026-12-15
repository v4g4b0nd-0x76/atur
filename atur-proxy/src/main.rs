use std::process::ExitCode;
use std::sync::Arc;

use arc_swap::ArcSwap;
use atur_proxy::AturError;
use atur_proxy::help::cli::write_completions;
use atur_proxy::help::cli::{Cli, Command, ConfigCmd, ServeArgs};
use atur_proxy::help::cli::{print_dim, print_header, print_ok, println_cmd_example};
use atur_proxy::help::config::{AturConf, SAMPLE_CONFIG_TOML, write_sample_config};
use atur_proxy::help::detector_cmd;
use atur_proxy::help::detector_runtime;
use atur_proxy::help::dns_cmd;
use atur_proxy::help::dns_runtime;
use atur_proxy::help::node_cmd;
use atur_proxy::help::scan_cmd;
use atur_proxy::help::system::EgressPlan;
use atur_proxy::help::tor_cmd;
use atur_proxy::help::vpn_cmd;
use atur_proxy::help::{daemon, relay_cmd, shutdown, sysproxy, traffic_relay};
use atur_proxy::net::listen::{ProxyWorkers, start_http_proxy, start_socks_proxy};
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing::info;

fn main() -> ExitCode {
    traffic_relay::install_crypto();
    let cli = Cli::parse();

    match cli.command {
        Some(Command::Completions {
            shell,
            install,
            out,
        }) => {
            let result = if install {
                let shell = shell.unwrap_or_else(atur_proxy::help::cli::detect_shell);
                atur_proxy::help::cli::install_completions(shell, "atur-proxy")
            } else {
                let Some(shell) = shell else {
                    atur_proxy::AturError::config_with_hint(
                        "missing shell",
                        "atur-proxy completions zsh\n  \
                         atur-proxy completions install\n  \
                         atur-proxy completions install --shell bash",
                    )
                    .report();
                    return ExitCode::FAILURE;
                };
                write_completions(shell.into(), "atur-proxy", out)
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Sysproxy(sys)) => match run_sysproxy(sys) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                err.report();
                ExitCode::FAILURE
            }
        },
        Some(Command::Config(cfg)) => match run_config(cfg.cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                err.report();
                ExitCode::FAILURE
            }
        },
        Some(Command::Detector(det)) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    atur_proxy::AturError::process(format!("runtime build failed: {e}")).report();
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(detector_cmd::run(det)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Scan(scan)) => match scan_cmd::run(scan) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                err.report();
                ExitCode::FAILURE
            }
        },
        Some(Command::Dns(dns)) => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    atur_proxy::AturError::process(format!("runtime build failed: {e}")).report();
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(dns_cmd::run(dns)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Node(node)) => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    atur_proxy::AturError::process(format!("runtime build failed: {e}")).report();
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(node_cmd::run(node)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Relay(relay)) => match relay_cmd::run(relay) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                err.report();
                ExitCode::FAILURE
            }
        },
        Some(Command::Tor(tor)) => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    atur_proxy::AturError::process(format!("runtime build failed: {e}")).report();
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(tor_cmd::run(tor)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Vpn(vpn)) => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    atur_proxy::AturError::process(format!("runtime build failed: {e}")).report();
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(vpn_cmd::run(vpn)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    err.report();
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Serve(serve)) => dispatch_serve(serve),
        None => dispatch_serve(cli.serve),
    }
}

fn run_config(cmd: ConfigCmd) -> Result<(), AturError> {
    match cmd {
        ConfigCmd::Sample => {
            print!("{}", SAMPLE_CONFIG_TOML);
            Ok(())
        }
        ConfigCmd::Init { out, force } => {
            let path = out.unwrap_or_else(|| std::path::PathBuf::from("atur.toml"));
            write_sample_config(&path, force)?;
            print_ok(format!("wrote sample config → {}", path.display()));
            print_header("next");
            print_dim("edit and run:");
            println_cmd_example(format!("atur-proxy --config {}", path.display()));
            println_cmd_example(format!(
                "atur-proxy --config {} --hotreload",
                path.display()
            ));
            Ok(())
        }
    }
}

fn dispatch_serve(serve: ServeArgs) -> ExitCode {
    // Double-fork *before* building the tokio runtime. POSIX fork only
    // duplicates the calling thread; forking after `#[tokio::main]` would leave
    // the child with a broken multi-thread runtime (deadlocks / panics).
    if serve.background {
        if let Err(err) = daemonize_sync() {
            err.report();
            return ExitCode::FAILURE;
        }
    }

    match tokio_main(serve) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            err.report();
            ExitCode::FAILURE
        }
    }
}

fn run_sysproxy(sys: atur_proxy::help::sysproxy::SysproxyCli) -> Result<(), AturError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AturError::process(format!("runtime build failed: {e}")))?;
    rt.block_on(sysproxy::run(sys))
}

fn daemonize_sync() -> Result<(), AturError> {
    daemon::daemonize()?;
    daemon::write_pid()?;
    Ok(())
}

fn rebuild_egress(
    conf: &AturConf,
    http_egress: &Arc<ArcSwap<EgressPlan>>,
    socks_egress: &Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    let mut http = EgressPlan::from_policy(&conf.http_proxy.policy)?;
    let mut socks = EgressPlan::from_policy(&conf.socks_proxy.policy)?;
    http.detector_active = conf.detector.enabled;
    socks.detector_active = conf.detector.enabled;
    http_egress.store(Arc::new(http));
    socks_egress.store(Arc::new(socks));
    Ok(())
}

/// Coordinator runtime only (signals / config). Dataplane workers each build
/// their own `current_thread` runtime so tasks cannot steal across cores.
#[tokio::main(flavor = "current_thread")]
async fn tokio_main(cli: ServeArgs) -> Result<(), AturError> {
    if cli.foreground {
        return daemon::run_foreground().await;
    }

    let _log_guard = atur_proxy::help::logger::init(cli.log.as_str(), !cli.background);

    let shutdown = shutdown::install(CancellationToken::new());
    let http_egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));
    let socks_egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));
    let overrides = cli.overrides();

    let conf = if cli.hotreload {
        let path = match cli.config.as_deref() {
            Some(p) => p.to_path_buf(),
            None => {
                let soft = atur_proxy::help::config::default_config_path();
                if soft.is_file() {
                    soft
                } else {
                    return Err(AturError::config_with_hint(
                        "--hotreload requires a config file",
                        "atur-proxy --config atur.toml --hotreload\n  \
                         or create ./atur.toml and re-run with --hotreload",
                    ));
                }
            }
        };
        info!(path = %path.display(), "loading config with hot reload");
        let http_bg = Arc::clone(&http_egress);
        let socks_bg = Arc::clone(&socks_egress);
        AturConf::load_hot_reload(&path, overrides, move |c| {
            detector_runtime::reload_from_config(&c.detector);
            let dns_cfg = c.dns.clone();
            tokio::spawn(async move {
                dns_runtime::reload_from_config(&dns_cfg).await;
            });
            traffic_relay::install(&c.relay);
            if let Err(e) = rebuild_egress(c, &http_bg, &socks_bg) {
                tracing::warn!(error = %e, "egress plan rebuild failed on reload");
            }
        })
        .await?
    } else {
        let (loaded, path) = AturConf::resolve(cli.config.as_deref(), &overrides).await?;
        match path {
            Some(p) => info!(path = %p.display(), "config ready"),
            None => info!("config ready (built-in defaults + CLI)"),
        }
        Arc::new(ArcSwap::from_pointee(loaded))
    };
    {
        let snap = conf.load();
        detector_runtime::install_global(detector_runtime::init_detector(&snap.detector));
        dns_runtime::install_global(dns_runtime::init_resolver(&snap.dns).await);
        traffic_relay::install(&snap.relay);
        if snap.dns.enabled && snap.dns.local_doh.enabled {
            let dns_cfg = snap.dns.clone();
            let shutdown_doh = shutdown.clone();
            tokio::spawn(async move {
                if let Some(res) = dns_runtime::current() {
                    let bind = dns_cfg.local_doh.bind.clone();
                    tokio::select! {
                        r = atur_dns::local_doh::serve_http(&bind, res) => {
                            if let Err(e) = r {
                                tracing::warn!(error = %e, "local DoH stopped");
                            }
                        }
                        _ = shutdown_doh.cancelled() => {}
                    }
                }
            });
        }
    }
    rebuild_egress(&conf.load(), &http_egress, &socks_egress)?;

    {
        let snap = conf.load();
        let he = http_egress.load();
        info!(
            background = cli.background,
            hotreload = cli.hotreload,
            log = cli.log.as_str(),
            http_listen = %snap.http_proxy.listen,
            http_workers = snap.http_proxy.workers,
            socks_listen = %snap.socks_proxy.listen,
            socks_workers = snap.socks_proxy.workers,
            socks_disabled = snap.socks_proxy.disabled,
            allow_hosts = snap.http_proxy.policy.allow_hosts.len(),
            deny_hosts = snap.http_proxy.policy.deny_hosts.len(),
            outbound_iface = he.iface.as_deref().unwrap_or(""),
            parent_proxy = he
                .parent
                .as_ref()
                .map(|p| p.addr.to_string())
                .unwrap_or_default(),
            "Atur Proxy started"
        );
    }

    let snap = conf.load();
    if !snap.http_enabled() && !snap.socks_enabled() {
        return Err(AturError::config_with_hint(
            "both HTTP and SOCKS listeners are disabled",
            "omit --no-http/--no-socks, or set http_proxy.listen / socks_proxy.listen",
        ));
    }

    let mut workers = Vec::new();
    if snap.http_enabled() {
        workers.push(start_http_proxy(
            Arc::clone(&conf),
            Arc::clone(&http_egress),
            shutdown.clone(),
        )?);
    }
    if snap.socks_enabled() {
        workers.push(start_socks_proxy(
            Arc::clone(&conf),
            Arc::clone(&socks_egress),
            shutdown.clone(),
        )?);
    }

    shutdown::cancelled(&shutdown).await;
    ProxyWorkers::join_all(workers);

    if cli.background {
        daemon::remove_pid();
    }

    info!("Atur Proxy stopped");
    Ok(())
}
