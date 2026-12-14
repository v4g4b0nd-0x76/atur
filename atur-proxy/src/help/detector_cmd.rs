//! `atur-proxy detector …` subcommands.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::AturError;
use crate::help::cli::{
    clap_styles, dry_run, print_dim, print_header, print_ok, print_warn, println_kv,
};
use crate::help::config::AturConf;
use atur_detector::browser::{self, BrowserApp, InstallOpts};
use atur_detector::{DEFAULT_FEED_URL, Detector, DetectorConfig, update};

#[derive(Debug, Args)]
#[command(
    name = "detector",
    about = "Asset pack update, explain, and browser companion",
    styles = clap_styles(),
    after_help = "Examples:\n  \
        atur-proxy detector update\n  \
        atur-proxy detector status\n  \
        atur-proxy detector explain аmazon.com\n  \
        atur-proxy detector browser install\n"
)]
pub struct DetectorCli {
    #[command(subcommand)]
    pub cmd: DetectorCmd,
}

#[derive(Debug, Subcommand)]
pub enum DetectorCmd {
    /// Pull latest pack from GitHub detector-latest (or configured feed)
    Update {
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        #[arg(long, value_name = "DIR")]
        assets: Option<PathBuf>,
    },
    /// Show pack version, sha256, categories
    Status {
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        #[arg(long, value_name = "DIR")]
        assets: Option<PathBuf>,
    },
    /// Explain why a host would be allowed or denied
    Explain {
        host: String,
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        #[arg(long, value_name = "DIR")]
        assets: Option<PathBuf>,
    },
    /// Install / uninstall / status for browser filters & userscripts
    Browser {
        #[command(subcommand)]
        cmd: BrowserCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum BrowserCmd {
    Status {
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    Install {
        #[arg(long, value_enum, default_value_t = BrowserAppArg::All)]
        app: BrowserAppArg,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        open: bool,
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    Uninstall {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum BrowserAppArg {
    #[default]
    All,
    Firefox,
    Chrome,
}

impl From<BrowserAppArg> for BrowserApp {
    fn from(v: BrowserAppArg) -> Self {
        match v {
            BrowserAppArg::All => BrowserApp::All,
            BrowserAppArg::Firefox => BrowserApp::Firefox,
            BrowserAppArg::Chrome => BrowserApp::Chrome,
        }
    }
}

pub async fn run(cli: DetectorCli) -> Result<(), AturError> {
    match cli.cmd {
        DetectorCmd::Update { config, assets } => {
            let cfg = load_detector_config(config.as_deref(), assets.as_deref()).await?;
            print_header("detector update");
            let result = update::update_from_feed(&cfg)
                .map_err(|e| AturError::io(format!("detector update failed: {e}")))?;
            println_kv("pack_version", &result.pack_version);
            println_kv("sha256", &result.sha256);
            println_kv("cache", result.cache_dir.display());
            println_kv("changed", result.changed);
            print_ok(if result.changed {
                "pack updated"
            } else {
                "already up to date"
            });
            Ok(())
        }
        DetectorCmd::Status { config, assets } => {
            let cfg = load_detector_config(config.as_deref(), assets.as_deref()).await?;
            let mut cfg = cfg;
            cfg.enabled = true;
            let det = Detector::from_config(cfg)
                .map_err(|e| AturError::io(format!("detector load: {e}")))?;
            print_header("detector status");
            for line in det.status_lines() {
                if let Some((k, v)) = line.split_once(": ") {
                    println_kv(k, v);
                } else {
                    print_dim(&line);
                }
            }
            Ok(())
        }
        DetectorCmd::Explain {
            host,
            config,
            assets,
        } => {
            let cfg = load_detector_config(config.as_deref(), assets.as_deref()).await?;
            let mut cfg = cfg;
            cfg.enabled = true;
            let det = Detector::from_config(cfg)
                .map_err(|e| AturError::io(format!("detector load: {e}")))?;
            print_header(format!("explain {host}"));
            println!("{}", det.explain(&host));
            Ok(())
        }
        DetectorCmd::Browser { cmd } => run_browser(cmd).await,
    }
}

async fn run_browser(cmd: BrowserCmd) -> Result<(), AturError> {
    match cmd {
        BrowserCmd::Status { config } => {
            let cfg = load_detector_config(config.as_deref(), None).await?;
            let opts = install_opts_from_cfg(&cfg, BrowserApp::All, false, false);
            let st = browser::status(&opts);
            print_header("detector browser status");
            println_kv("subscribe_url", &st.subscribe_url);
            if let Some(p) = &st.filter_path {
                println_kv("local_filter", p.display());
            }
            println_kv("userscripts", st.userscripts_installed.len());
            println_kv("managed_policies", st.managed_policy_paths.len());
            for n in &st.notes {
                print_dim(n);
            }
            Ok(())
        }
        BrowserCmd::Install {
            app,
            dry_run: dry,
            open,
            config,
        } => {
            let cfg = load_detector_config(config.as_deref(), None).await?;
            let opts = install_opts_from_cfg(&cfg, app.into(), dry, open);
            if dry {
                dry_run("browser install");
            }
            let st = browser::install(&opts)
                .map_err(|e| AturError::io(format!("browser install: {e}")))?;
            print_header("detector browser install");
            for n in &st.notes {
                print_dim(n);
            }
            print_ok("done — restart browser / enable uBO subscription if needed");
            Ok(())
        }
        BrowserCmd::Uninstall {
            dry_run: dry,
            config,
        } => {
            let cfg = load_detector_config(config.as_deref(), None).await?;
            let opts = install_opts_from_cfg(&cfg, BrowserApp::All, dry, false);
            let done = browser::uninstall(&opts)
                .map_err(|e| AturError::io(format!("browser uninstall: {e}")))?;
            print_header("detector browser uninstall");
            if done.is_empty() {
                print_warn("nothing to remove");
            } else {
                for d in done {
                    print_dim(d);
                }
                print_ok("removed marked companion files");
            }
            Ok(())
        }
    }
}

fn install_opts_from_cfg(
    cfg: &DetectorConfig,
    app: BrowserApp,
    dry_run: bool,
    open: bool,
) -> InstallOpts {
    let feed = cfg
        .feed_url
        .clone()
        .unwrap_or_else(|| DEFAULT_FEED_URL.into());
    let pack_root = cfg
        .asset_dir
        .as_ref()
        .map(|d| atur_detector::detector::expand_tilde(d))
        .or_else(|| {
            let cache = atur_detector::pack::default_cache_dir();
            cache.is_dir().then_some(cache)
        });
    InstallOpts {
        app,
        dry_run,
        open_subscribe: open || cfg.browser.open_subscribe,
        userscripts: cfg.browser.userscripts,
        managed_policy: cfg.browser.managed_policy,
        feed_base: feed,
        pack_root,
    }
}

async fn load_detector_config(
    config: Option<&std::path::Path>,
    assets: Option<&std::path::Path>,
) -> Result<DetectorConfig, AturError> {
    let overrides = crate::help::config::ConfOverrides::default();
    let (conf, _) = AturConf::resolve(config, &overrides).await?;
    let mut cfg = conf.detector;
    if let Some(dir) = assets {
        cfg.asset_dir = Some(dir.display().to_string());
    }
    Ok(cfg)
}
