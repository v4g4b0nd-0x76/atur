//! `atur-proxy scan …` — browser ingest + optional MITM app scan.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use atur_tracker::browser::{self, BrowserKind, LaunchOpts};
use atur_tracker::export::{ExportFormat, export_session};
use atur_tracker::filter::EventFilter;
use atur_tracker::fingerprint::{self, IdentityProfile};
use atur_tracker::ingest::start_ingest;
use atur_tracker::mitm::{self, CaPaths};
use atur_tracker::store::{SessionStore, default_base_dir};
use atur_tracker::view::{format_detail, format_event_line};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, print_warn, println_cmd_example, println_kv,
};

#[derive(Debug, Args)]
#[command(
    name = "scan",
    about = "Request scan journal (browser companion, then opt-in MITM)",
    styles = clap_styles(),
    after_help = "Examples:\n  \
        atur-proxy scan with list\n  \
        atur-proxy scan with youtube\n  \
        atur-proxy scan with vscode\n  \
        atur-proxy scan with slack\n  \
        atur-proxy scan with cursor\n  \
        atur-proxy scan with code -- /path/to/project\n  \
        atur-proxy scan howto\n"
)]
pub struct ScanCli {
    #[command(subcommand)]
    pub cmd: ScanCmd,
}

#[derive(Debug, Subcommand)]
pub enum ScanCmd {
    /// Start scan session (ingest + optional MITM proxy)
    Start(ScanStartArgs),
    /// Stop background scan session
    Stop,
    /// Show active scan session
    Status,
    /// View persisted events
    View {
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        #[arg(long)]
        follow: bool,
        #[arg(long, value_name = "N", default_value_t = 50)]
        last: usize,
        #[arg(long)]
        detail: bool,
    },
    /// Export session to jsonl/html
    Export {
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        #[arg(long, default_value = "jsonl")]
        format: String,
        #[arg(short = 'o', long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Browser companion install / launch
    Browser {
        #[command(subcommand)]
        cmd: ScanBrowserCmd,
    },
    /// MITM CA tooling
    Ca {
        #[command(subcommand)]
        cmd: ScanCaCmd,
    },
    /// Anti-fingerprint identity packs
    Identity {
        #[command(subcommand)]
        cmd: ScanIdentityCmd,
    },
    /// Run a command with proxy + CA env for MITM scan
    App {
        #[command(subcommand)]
        cmd: ScanAppCmd,
    },
    /// Wireshark-style NIC list / capture helpers
    Iface {
        #[command(subcommand)]
        cmd: ScanIfaceCmd,
    },
    /// One-shot recipes: Chrome/YouTube or Cursor → live logs
    With(ScanWithArgs),
    /// Print short how-to for everyday scan workflows
    Howto,
}

#[derive(Debug, Args)]
pub struct ScanStartArgs {
    #[arg(long, default_value = "browser", value_enum)]
    pub mode: ScanMode,
    #[arg(long, default_value_t = 18080)]
    pub port: u16,
    #[arg(long, default_value = "127.0.0.1:18765")]
    pub ingest: String,
    #[arg(long, value_name = "REGEX")]
    pub r#match: Option<String>,
    #[arg(long = "origin-regex", value_name = "REGEX")]
    pub origin_regex: Option<String>,
    #[arg(long = "deny-regex", value_name = "REGEX")]
    pub deny_regex: Option<String>,
    #[arg(long, value_name = "FILE")]
    pub ca: Option<PathBuf>,
    #[arg(long, value_name = "NAME")]
    pub identity: Option<String>,
    #[arg(long)]
    pub foreground: bool,
    #[arg(long, value_name = "ID")]
    pub session: Option<String>,
    /// Capture traffic on this NIC (Wireshark-style AF_PACKET; needs CAP_NET_RAW)
    #[arg(long = "interface", visible_alias = "iface", value_name = "IFACE")]
    pub interface: Option<String>,
    /// Only emit iface events involving these TCP/UDP ports (comma-separated)
    #[arg(long = "iface-ports", value_name = "PORTS", value_delimiter = ',')]
    pub iface_ports: Vec<u16>,
    /// Run scan in a background process (then use `scan view` / `scan stop`)
    #[arg(long)]
    pub detach: bool,
}

#[derive(Debug, Args)]
pub struct ScanWithArgs {
    /// App preset or any installed app: youtube|chrome|firefox|cursor|list|<name>
    /// Examples: vscode, code, slack, spotify, discord (see `scan with list`)
    pub target: String,
    #[arg(long, default_value_t = 18080)]
    pub port: u16,
    #[arg(long, default_value = "127.0.0.1:18765")]
    pub ingest: String,
    /// Open this URL (youtube defaults to https://www.youtube.com)
    #[arg(long)]
    pub url: Option<String>,
    /// Fresh temp browser profile
    #[arg(long)]
    pub clean: bool,
    /// Do not tail logs (scan stays detached)
    #[arg(long)]
    pub no_follow: bool,
    #[arg(long, value_name = "REGEX")]
    pub r#match: Option<String>,
    /// Filter browser events to this tab-origin regex
    #[arg(long = "origin-regex")]
    pub origin_regex: Option<String>,
    /// Max rows for `scan with list` (default 80)
    #[arg(long, default_value_t = 80)]
    pub limit: usize,
    /// Extra argv for the app after `--` (e.g. scan with code -- ~/proj)
    #[arg(last = true)]
    pub argv: Vec<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ScanMode {
    Browser,
    Mitm,
    /// NIC sniff only (no local proxy unless --port still wanted — proxy skipped)
    Iface,
}

#[derive(Debug, Subcommand)]
pub enum ScanBrowserCmd {
    Install {
        #[arg(long, default_value = "http://127.0.0.1:18765/ingest")]
        ingest: String,
    },
    Uninstall,
    Status,
    Launch {
        #[arg(long, conflicts_with = "chrome")]
        firefox: bool,
        #[arg(long)]
        chrome: bool,
        #[arg(long)]
        clean: bool,
        #[arg(long)]
        reuse_profile: bool,
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        #[arg(long, default_value_t = 18080)]
        proxy_port: u16,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScanCaCmd {
    /// Generate a local scan MITM CA (offers install next)
    Init {
        #[arg(long = "ca-dir", value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Also run trust-store install after generate
        #[arg(long)]
        install: bool,
        #[arg(long)]
        no_system: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Install CA into NSS (Chrome) / Firefox / system trust (asks sudo if needed)
    Install {
        #[arg(long = "ca-dir", value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Only system CA store (used when re-exec'd under sudo)
        #[arg(long)]
        system_only: bool,
        /// Skip system trust store
        #[arg(long)]
        no_system: bool,
        /// Skip user NSS (~/.pki/nssdb)
        #[arg(long)]
        no_nss: bool,
        /// Skip Firefox profiles
        #[arg(long)]
        no_firefox: bool,
        /// Assume yes for sudo / prompts
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Remove CA from trust stores (asks sudo for system)
    Uninstall {
        #[arg(long = "ca-dir", value_name = "DIR")]
        dir: Option<PathBuf>,
        #[arg(long)]
        system_only: bool,
        #[arg(long)]
        no_system: bool,
        #[arg(long)]
        keep_files: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    Status {
        #[arg(long = "ca-dir", value_name = "DIR")]
        dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScanIdentityCmd {
    Suggest {
        #[arg(long, default_value_t = 3)]
        n: usize,
    },
    List,
}

#[derive(Debug, Subcommand)]
pub enum ScanAppCmd {
    /// Spawn argv with HTTP(S)_PROXY + SSL_CERT_FILE for scan MITM
    Run {
        #[arg(long, default_value_t = 18080)]
        port: u16,
        #[arg(long, value_name = "FILE")]
        ca: Option<PathBuf>,
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ScanIfaceCmd {
    /// List network interfaces (like Wireshark's capture interface picker)
    List,
    /// Capture on a NIC: `scan iface enp4s0` (needs sudo / CAP_NET_RAW)
    #[command(external_subcommand)]
    Capture(Vec<String>),
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct ScanState {
    pid: u32,
    session_id: String,
    mode: String,
    port: u16,
    ingest: String,
    store_root: String,
}

fn state_path() -> PathBuf {
    default_base_dir().join("scan-state.json")
}

fn write_state(st: &ScanState) -> Result<(), AturError> {
    fs::create_dir_all(default_base_dir()).map_err(|e| AturError::io(e.to_string()))?;
    fs::write(
        state_path(),
        serde_json::to_string_pretty(st).map_err(|e| AturError::io(e.to_string()))?,
    )
    .map_err(|e| AturError::io(e.to_string()))
}

fn read_state() -> Result<Option<ScanState>, AturError> {
    let p = state_path();
    if !p.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(p).map_err(|e| AturError::io(e.to_string()))?;
    Ok(Some(
        serde_json::from_str(&raw).map_err(|e| AturError::io(e.to_string()))?,
    ))
}

fn clear_state() {
    let _ = fs::remove_file(state_path());
}

pub fn run(cli: ScanCli) -> Result<(), AturError> {
    match cli.cmd {
        ScanCmd::Start(args) => start(args),
        ScanCmd::Stop => stop(),
        ScanCmd::Status => status(),
        ScanCmd::View {
            session,
            follow,
            last,
            detail,
        } => view(session, follow, last, detail),
        ScanCmd::Export {
            session,
            format,
            out,
        } => export(session, &format, &out),
        ScanCmd::Browser { cmd } => browser_cmd(cmd),
        ScanCmd::Ca { cmd } => ca_cmd(cmd),
        ScanCmd::Identity { cmd } => identity_cmd(cmd),
        ScanCmd::App { cmd } => app_cmd(cmd),
        ScanCmd::Iface { cmd } => iface_cmd(cmd),
        ScanCmd::With(args) => with_recipe(args),
        ScanCmd::Howto => {
            print_howto();
            Ok(())
        }
    }
}

fn print_howto() {
    print_header("scan howto");
    println!();
    print_header("Any installed app");
    println_cmd_example("atur-proxy scan with list");
    println_cmd_example("atur-proxy scan with vscode");
    println_cmd_example("atur-proxy scan with slack");
    println_cmd_example("atur-proxy scan with code -- ~/projects/foo");
    print_dim("starts MITM, launches the app with HTTP(S)_PROXY + SSL_CERT_FILE, tails logs");
    println!();
    print_header("Browser presets (HTTPS paths via companion)");
    println_cmd_example("atur-proxy scan with youtube");
    println_cmd_example("atur-proxy scan with chrome");
    println_cmd_example("atur-proxy scan with firefox");
    println!();
    print_header("Cursor / Electron");
    println_cmd_example("atur-proxy scan ca init --install   # once");
    println_cmd_example("atur-proxy scan with cursor");
    print_dim("Electron may ignore env proxy or pin TLS — restart the app after launch.");
    println!();
    print_header("No certutil?");
    print_dim("Browsers: companion works without CA. Apps: curl-style trust via SSL_CERT_FILE;");
    println_cmd_example("sudo apt install libnss3-tools && atur-proxy scan ca install");
}

fn with_recipe(args: ScanWithArgs) -> Result<(), AturError> {
    let follow = !args.no_follow;
    let target = args.target.trim().to_ascii_lowercase();
    match target.as_str() {
        "list" | "apps" | "ls" => with_list(args.limit),
        "youtube" | "chrome" | "firefox" => with_browser(args, follow, &target),
        "cursor" => with_named_app(args, follow, "cursor", true),
        other => with_named_app(args, follow, other, false),
    }
}

fn with_list(limit: usize) -> Result<(), AturError> {
    print_header("scan with list — installed apps");
    let apps = atur_tracker::apps::list_desktop_apps().map_err(|e| AturError::io(e.to_string()))?;
    println!(
        "{}",
        atur_tracker::apps::format_app_table(&apps, Some(limit))
    );
    print_dim(format!(
        "{} apps — launch any: atur-proxy scan with <id-or-name>",
        apps.len()
    ));
    println_cmd_example("atur-proxy scan with vscode");
    println_cmd_example("atur-proxy scan with slack");
    Ok(())
}

fn with_browser(args: ScanWithArgs, follow: bool, target: &str) -> Result<(), AturError> {
    let ingest_url = if args.ingest.contains("://") {
        format!("{}/ingest", args.ingest.trim_end_matches('/'))
    } else {
        format!("http://{}/ingest", args.ingest.trim_end_matches('/'))
    };
    let is_youtube = target == "youtube";
    let is_firefox = target == "firefox";
    let origin = if is_youtube {
        Some(
            args.origin_regex
                .clone()
                .unwrap_or_else(|| r"youtube\.com|googlevideo\.com|ytimg\.com|ggpht\.com".into()),
        )
    } else {
        args.origin_regex.clone()
    };
    let url = args
        .url
        .clone()
        .or_else(|| is_youtube.then(|| "https://www.youtube.com".into()));
    let match_re = args.r#match.clone().or_else(|| {
        is_youtube.then(|| r"youtube|googlevideo|ytimg|ggpht|googleads|doubleclick|pagead".into())
    });

    print_header(format!("scan with {target}"));

    stop_quiet();

    start(ScanStartArgs {
        mode: ScanMode::Browser,
        port: args.port,
        ingest: args.ingest.clone(),
        r#match: match_re,
        origin_regex: origin,
        deny_regex: None,
        ca: None,
        identity: None,
        foreground: false,
        session: None,
        interface: None,
        iface_ports: vec![],
        detach: true,
    })?;

    wait_ingest_health(&args.ingest, Duration::from_secs(8))?;

    print_ok("installing companion extension pack");
    let _ = browser_cmd(ScanBrowserCmd::Install { ingest: ingest_url });

    print_ok(if is_firefox {
        "launching dedicated scan Firefox profile"
    } else {
        "launching dedicated scan Chrome (separate profile — not your daily Chrome)"
    });
    browser_cmd(ScanBrowserCmd::Launch {
        firefox: is_firefox,
        chrome: !is_firefox,
        clean: args.clean,
        reuse_profile: !args.clean,
        url,
        proxy_port: args.port,
    })?;

    thread::sleep(Duration::from_millis(800));
    if let Ok(store) = open_store(None) {
        if let Ok(evs) = store.read_all() {
            if evs.is_empty() {
                print_warn("no events yet — use the NEW scan browser window");
            } else {
                print_ok(format!("{} event(s) already captured", evs.len()));
            }
        }
    }

    print_header("watching");
    print_dim("browse in the scan window — Ctrl+C stops.");
    print_dim("CONNECT lines = host only; companion adds full HTTPS paths when loaded.");
    if follow {
        view_until_ctrlc(None)?;
        let _ = stop();
    } else {
        print_ok("detached — run: atur-proxy scan view --follow");
    }
    Ok(())
}

fn with_named_app(
    args: ScanWithArgs,
    follow: bool,
    name: &str,
    prefer_sysproxy_hint: bool,
) -> Result<(), AturError> {
    print_header(format!("scan with {name}"));

    let (bin, mut extra) =
        atur_tracker::apps::resolve_launch(name).map_err(|e| AturError::config(e.to_string()))?;
    extra.extend(args.argv.clone());

    let ca = CaPaths::in_dir(mitm::default_ca_dir());
    atur_tracker::ca_trust::ensure_ca(&ca).map_err(|e| AturError::io(e.to_string()))?;
    print_ok(format!("CA → {}", ca.cert.display()));
    print_dim("app traffic uses MITM; install CA into OS trust for fewer TLS errors:");
    println_cmd_example("atur-proxy scan ca install");

    stop_quiet();

    start(ScanStartArgs {
        mode: ScanMode::Mitm,
        port: args.port,
        ingest: args.ingest.clone(),
        r#match: args.r#match.clone(),
        origin_regex: None,
        deny_regex: None,
        ca: Some(ca.cert.clone()),
        identity: None,
        foreground: false,
        session: None,
        interface: None,
        iface_ports: vec![],
        detach: true,
    })?;

    wait_ingest_health(&args.ingest, Duration::from_secs(8))?;

    let proxy = format!("http://127.0.0.1:{}", args.port);
    println_kv("bin", bin.display());
    println_kv("proxy", &proxy);
    println_kv("SSL_CERT_FILE", ca.cert.display());

    // Best-effort env + system proxy for Electron apps already running
    let exe = std::env::current_exe().map_err(|e| AturError::io(e.to_string()))?;
    let _ = Command::new(&exe)
        .args([
            "sysproxy", "app", "set", "env", "--http", &proxy, "--https", &proxy,
        ])
        .status();
    if prefer_sysproxy_hint {
        let _ = Command::new(&exe)
            .args([
                "sysproxy", "app", "set", "chrome", "--http", &proxy, "--https", &proxy,
            ])
            .status();
        print_warn("if the app is already open, restart it to pick up the proxy");
    }

    print_ok(format!("launching {} …", bin.display()));
    let mut child = Command::new(&bin);
    child
        .args(&extra)
        .env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("http_proxy", &proxy)
        .env("https_proxy", &proxy)
        .env("ALL_PROXY", &proxy)
        .env("SSL_CERT_FILE", &ca.cert)
        .env("CURL_CA_BUNDLE", &ca.cert)
        .env("NODE_EXTRA_CA_CERTS", &ca.cert)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match child.spawn() {
        Ok(c) => {
            print_ok(format!("started pid {}", c.id()));
            // detach child — do not wait
            std::mem::forget(c);
        }
        Err(e) => {
            return Err(AturError::process(format!(
                "failed to launch {}: {e}",
                bin.display()
            )));
        }
    }

    print_header("watching");
    print_dim("use the app normally — MITM HTTPS paths appear below. Ctrl+C stops scan.");
    print_warn(
        "apps that pin certificates or ignore proxies will show mitm_skipped / CONNECT only",
    );
    if follow {
        view_until_ctrlc(None)?;
        let _ = stop();
        print_dim("optional cleanup:");
        println_cmd_example("atur-proxy sysproxy app unset env");
    } else {
        print_ok("detached — run: atur-proxy scan view --follow");
    }
    Ok(())
}

fn stop_quiet() {
    if let Ok(Some(st)) = read_state() {
        #[cfg(unix)]
        {
            let _ = Command::new("kill").arg(st.pid.to_string()).status();
        }
        clear_state();
        let _ = st;
    }
}

fn wait_ingest_health(ingest: &str, budget: Duration) -> Result<(), AturError> {
    let hostport = ingest
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .trim_end_matches("/ingest");
    let url = format!("http://{hostport}/health");
    let start = std::time::Instant::now();
    while start.elapsed() < budget {
        if let Ok(resp) = std::net::TcpStream::connect(hostport) {
            drop(resp);
            // tiny_http health via curl-less: try HTTP GET with std only is hard;
            // TCP connect to ingest port is enough once start wrote state.
            if read_state()?.is_some() {
                // give ingest thread a beat
                thread::sleep(Duration::from_millis(150));
                let _ = url;
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(AturError::io(format!(
        "scan did not become ready at {hostport} — check scan-daemon.log"
    )))
}

fn view_until_ctrlc(session: Option<String>) -> Result<(), AturError> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    let _ = ctrlc::set_handler(move || {
        stop2.store(true, Ordering::SeqCst);
    });
    let mut shown = 0usize;
    while !stop.load(Ordering::SeqCst) {
        let store = match open_store(session.clone()) {
            Ok(s) => s,
            Err(_) => {
                thread::sleep(Duration::from_millis(400));
                continue;
            }
        };
        if let Ok(events) = store.read_all() {
            for ev in events.iter().skip(shown) {
                println!("{}", format_event_line(ev));
            }
            shown = events.len();
        }
        thread::sleep(Duration::from_millis(400));
    }
    Ok(())
}

fn iface_cmd(cmd: ScanIfaceCmd) -> Result<(), AturError> {
    match cmd {
        ScanIfaceCmd::List => {
            print_header("scan iface list");
            let ifaces =
                atur_tracker::iface::list_interfaces().map_err(|e| AturError::io(e.to_string()))?;
            println!("{}", atur_tracker::iface::format_iface_table(&ifaces));
            print_dim("capture: sudo atur-proxy scan iface enp4s0");
            print_dim("needs CAP_NET_RAW (sudo or setcap)");
            Ok(())
        }
        ScanIfaceCmd::Capture(args) => {
            let iface = args
                .first()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AturError::config_with_hint(
                        "missing interface name",
                        "atur-proxy scan iface list",
                    )
                })?;
            // Optional: scan iface enp4s0 --ports 80,443
            let mut ports = Vec::new();
            let mut follow = true;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--no-follow" => follow = false,
                    "--ports" | "--iface-ports" => {
                        i += 1;
                        if let Some(p) = args.get(i) {
                            for part in p.split(',') {
                                if let Ok(n) = part.trim().parse::<u16>() {
                                    ports.push(n);
                                }
                            }
                        }
                    }
                    other if other.starts_with('-') => {
                        return Err(AturError::config(format!("unknown flag: {other}")));
                    }
                    _ => {}
                }
                i += 1;
            }

            print_header(format!("scan iface {iface}"));
            print_dim("sees TLS SNI, DNS names, cleartext HTTP — not full HTTPS paths");
            #[cfg(unix)]
            {
                if unsafe { libc::geteuid() } != 0 {
                    return Err(AturError::config_with_hint(
                        format!("capturing `{iface}` needs root (CAP_NET_RAW)"),
                        format!("sudo ./target/debug/atur-proxy scan iface {iface}"),
                    ));
                }
            }

            stop_quiet();
            start(ScanStartArgs {
                mode: ScanMode::Iface,
                port: 18080,
                ingest: "127.0.0.1:18765".into(),
                r#match: None,
                origin_regex: None,
                deny_regex: None,
                ca: None,
                identity: None,
                foreground: false,
                session: None,
                interface: Some(iface.to_string()),
                iface_ports: ports,
                detach: true,
            })?;

            if let Err(e) = wait_ingest_health("127.0.0.1:18765", Duration::from_secs(8)) {
                let log = default_base_dir().join("scan-daemon.log");
                if let Ok(t) = fs::read_to_string(&log) {
                    if t.contains("Operation not permitted") || t.contains("CAP_NET_RAW") {
                        return Err(AturError::io_with_hint(
                            "iface capture denied",
                            format!("sudo atur-proxy scan iface {iface}"),
                        ));
                    }
                }
                return Err(e);
            }
            print_ok(format!("capturing on {iface}"));
            if follow {
                print_dim("live logs — Ctrl+C stops");
                view_until_ctrlc(None)?;
                let _ = stop();
            } else {
                println_cmd_example("atur-proxy scan view --follow");
                println_cmd_example("atur-proxy scan stop");
            }
            Ok(())
        }
    }
}

fn start(args: ScanStartArgs) -> Result<(), AturError> {
    if args.detach {
        return start_detached(args);
    }

    let base = default_base_dir();
    let store = SessionStore::create(&base, args.session.clone())
        .map_err(|e| AturError::io(format!("session store: {e}")))?;
    let filter = EventFilter::new(
        args.r#match.as_deref(),
        args.origin_regex.as_deref(),
        args.deny_regex.as_deref(),
    )
    .map_err(|e| AturError::config(format!("filter regex: {e}")))?;

    let ingest_addr: SocketAddr = args
        .ingest
        .parse()
        .map_err(|e| AturError::config(format!("bad --ingest: {e}")))?;

    let identity = load_identity(args.identity.as_deref())?;

    let ca_paths = match &args.ca {
        Some(p) => {
            let dir = p
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(mitm::default_ca_dir);
            CaPaths {
                dir,
                cert: p.clone(),
                key: p.with_file_name("ca.key.pem"),
            }
        }
        None => CaPaths::in_dir(mitm::default_ca_dir()),
    };

    if matches!(args.mode, ScanMode::Mitm) && (!ca_paths.cert.is_file() || !ca_paths.key.is_file())
    {
        return Err(AturError::config_with_hint(
            "MITM CA missing",
            "run: atur-proxy scan ca init",
        ));
    }

    if matches!(args.mode, ScanMode::Iface)
        && args
            .interface
            .as_ref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    {
        return Err(AturError::config_with_hint(
            "iface mode requires --interface NAME",
            "atur-proxy scan iface list",
        ));
    }

    print_header("scan start");
    println_kv("session", &store.session_id);
    println_kv("mode", format!("{:?}", args.mode).to_ascii_lowercase());
    println_kv("ingest", ingest_addr);
    println_kv("proxy_port", args.port);
    println_kv("store", store.root.display());
    if let Some(ref iface) = args.interface {
        println_kv("interface", iface);
    }

    let st = ScanState {
        pid: std::process::id(),
        session_id: store.session_id.clone(),
        mode: match args.mode {
            ScanMode::Browser => "browser".into(),
            ScanMode::Mitm => "mitm".into(),
            ScanMode::Iface => "iface".into(),
        },
        port: args.port,
        ingest: ingest_addr.to_string(),
        store_root: store.root.display().to_string(),
    };
    write_state(&st)?;

    let ingest = start_ingest(ingest_addr, store.clone(), filter.clone())
        .map_err(|e| AturError::io(format!("ingest: {e}")))?;
    print_ok(format!("ingest listening on http://{ingest_addr}/ingest"));

    let mitm_mode = matches!(args.mode, ScanMode::Mitm);
    let run_proxy = !matches!(args.mode, ScanMode::Iface);
    let listen = SocketAddr::from(([127, 0, 0, 1], args.port));

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = Arc::clone(&stop);
    ctrlc::set_handler(move || {
        stop2.store(true, Ordering::SeqCst);
        clear_state();
    })
    .map_err(|e| AturError::process(format!("ctrlc: {e}")))?;

    let mut iface_thread = None;
    if let Some(iface) = args.interface.clone() {
        let cap_stop = Arc::clone(&stop);
        let handle = atur_tracker::iface::start_capture(
            atur_tracker::iface::CaptureOpts {
                iface: iface.clone(),
                bpf_hint: None,
                ports: args.iface_ports.clone(),
            },
            store.clone(),
            filter,
            cap_stop,
        )
        .map_err(|e| AturError::io(format!("iface capture: {e}")))?;
        print_ok(format!(
            "capturing on {iface} (SNI / cleartext HTTP / DNS → session store)"
        ));
        print_dim(
            "Wireshark-style AF_PACKET — encrypted HTTPS paths need MITM or browser companion",
        );
        iface_thread = Some(handle);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| AturError::process(format!("runtime: {e}")))?;

    if !args.foreground {
        print_dim(
            "running in foreground of this process (Ctrl+C to stop); use a terminal multiplexer for detach",
        );
    }

    let store2 = store.clone();
    let ca_paths2 = ca_paths.clone();
    let identity2 = identity.clone();

    rt.block_on(async move {
        let proxy = if run_proxy {
            let h = spawn_scan_proxy(listen, store2, mitm_mode, ca_paths2, identity2).await?;
            info!(%listen, mitm = mitm_mode, "scan proxy up");
            print_ok(format!("scan proxy on {listen}"));
            if mitm_mode {
                print_warn("MITM enabled — only for traffic that trusts the scan CA");
                print_dim(
                    "QUIC/UDP 443 may bypass TCP MITM; block UDP 443 for target apps if needed",
                );
            }
            Some(h)
        } else {
            print_dim("proxy listener skipped (mode=iface)");
            None
        };
        while !stop.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Some(p) = proxy {
            p.abort();
        }
        ingest.stop();
        clear_state();
        print_ok("scan stopped");
        Ok::<(), AturError>(())
    })?;

    if let Some(h) = iface_thread {
        let _ = h.join();
    }

    Ok(())
}

fn start_detached(args: ScanStartArgs) -> Result<(), AturError> {
    let exe = std::env::current_exe().map_err(|e| AturError::io(e.to_string()))?;
    fs::create_dir_all(default_base_dir()).map_err(|e| AturError::io(e.to_string()))?;
    let log_path = default_base_dir().join("scan-daemon.log");
    let log = fs::File::create(&log_path).map_err(|e| AturError::io(e.to_string()))?;
    let log_err = log.try_clone().map_err(|e| AturError::io(e.to_string()))?;

    let mut cmd = Command::new(&exe);
    cmd.arg("scan").arg("start");
    cmd.arg("--mode").arg(match args.mode {
        ScanMode::Browser => "browser",
        ScanMode::Mitm => "mitm",
        ScanMode::Iface => "iface",
    });
    cmd.arg("--port").arg(args.port.to_string());
    cmd.arg("--ingest").arg(&args.ingest);
    if let Some(m) = &args.r#match {
        cmd.arg("--match").arg(m);
    }
    if let Some(o) = &args.origin_regex {
        cmd.arg("--origin-regex").arg(o);
    }
    if let Some(d) = &args.deny_regex {
        cmd.arg("--deny-regex").arg(d);
    }
    if let Some(ca) = &args.ca {
        cmd.arg("--ca").arg(ca);
    }
    if let Some(id) = &args.identity {
        cmd.arg("--identity").arg(id);
    }
    if let Some(s) = &args.session {
        cmd.arg("--session").arg(s);
    }
    if let Some(iface) = &args.interface {
        cmd.arg("--interface").arg(iface);
    }
    for p in &args.iface_ports {
        cmd.arg("--iface-ports").arg(p.to_string());
    }
    // no --detach
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                // new session so terminal Ctrl+C on parent doesn't kill child until we want
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let child = cmd.spawn().map_err(|e| AturError::process(e.to_string()))?;
    print_header("scan start --detach");
    println_kv("pid", child.id());
    println_kv("log", log_path.display());
    print_ok("scanner launching in background");
    print_dim("atur-proxy scan view --follow");
    print_dim("atur-proxy scan stop");

    // Wait briefly for state file from child
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok(Some(st)) = read_state() {
            println_kv("session", &st.session_id);
            println_kv("ingest", &st.ingest);
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    print_warn("state file not ready yet — check scan-daemon.log");
    Ok(())
}

async fn spawn_scan_proxy(
    listen: SocketAddr,
    store: SessionStore,
    mitm_mode: bool,
    ca: CaPaths,
    identity: Option<IdentityProfile>,
) -> Result<tokio::task::JoinHandle<()>, AturError> {
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| AturError::io(format!("bind {listen}: {e}")))?;

    let mitm_ctx = if mitm_mode {
        let (cert, key) = mitm::load_ca(&ca).map_err(|e| AturError::io(e.to_string()))?;
        Some(Arc::new(atur_tracker::mitm_tunnel::MitmSessionCtx {
            store: store.clone(),
            ca_cert_pem: cert,
            ca_key_pem: key,
            identity,
            host_allow: Some(regex::Regex::new(".*").unwrap()),
        }))
    } else {
        None
    };

    let handle = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                continue;
            };
            let store = store.clone();
            let mitm_ctx = mitm_ctx.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_scan_client(client, store, mitm_ctx).await {
                    warn!(error = %e, "scan client error");
                }
            });
        }
    });
    Ok(handle)
}

async fn handle_scan_client(
    mut client: TcpStream,
    store: SessionStore,
    mitm_ctx: Option<Arc<atur_tracker::mitm_tunnel::MitmSessionCtx>>,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = client.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err("head too large".into());
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|e| e.to_string())?;
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(target);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;

        // Host-only event for browser mode / always
        let mut ev = atur_tracker::TrackEvent::new(
            &store.session_id,
            atur_tracker::Source::MitmConnect,
            format!("https://{host}:{port}/"),
        );
        ev.method = Some("CONNECT".into());
        let _ = store.append(ev);

        let upstream = dns_connect_host(&host, port)
            .await
            .map_err(|e| format!("upstream connect: {e}"))?;

        if let Some(ctx) = mitm_ctx {
            atur_tracker::mitm_tunnel::handle_connect_after_200(
                client, upstream, &host, port, &ctx,
            )
            .await;
        } else {
            relay_tcp(client, upstream).await;
        }
        return Ok(());
    }

    // Cleartext absolute-form HTTP
    let url = if target.starts_with("http://") {
        target.to_string()
    } else {
        format!("http://{target}")
    };
    let mut ev =
        atur_tracker::TrackEvent::new(&store.session_id, atur_tracker::Source::ClearHttp, url);
    ev.method = Some(method.to_string());
    let _ = store.append(ev);

    // Minimal forward
    let (host, port, path) = parse_absolute_http(target);
    let mut upstream = dns_connect_host(&host, port).await?;
    let origin_req =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    // Prefer original head rewritten — for simplicity send reconstructed
    let _ = origin_req;
    upstream
        .write_all(&buf[..header_end])
        .await
        .map_err(|e| e.to_string())?;
    if buf.len() > header_end {
        upstream
            .write_all(&buf[header_end..])
            .await
            .map_err(|e| e.to_string())?;
    }
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let c2u = async {
        tokio::io::copy(&mut cr, &mut uw).await.ok();
    };
    let u2c = async {
        tokio::io::copy(&mut ur, &mut cw).await.ok();
    };
    tokio::join!(c2u, u2c);
    Ok(())
}

async fn relay_tcp(client: TcpStream, upstream: TcpStream) {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let c2u = async {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
    };
    let u2c = async {
        let _ = tokio::io::copy(&mut ur, &mut cw).await;
    };
    tokio::select! {
        _ = c2u => {}
        _ = u2c => {}
    }
}

fn parse_host_port(target: &str) -> (String, u16) {
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse() {
            return (h.to_string(), port);
        }
    }
    (target.to_string(), 443)
}

fn parse_absolute_http(target: &str) -> (String, u16, String) {
    let rest = target.strip_prefix("http://").unwrap_or(target);
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = hp.rsplit_once(':') {
        (h.to_string(), p.parse().unwrap_or(80))
    } else {
        (hp.to_string(), 80)
    };
    (host, port, path.to_string())
}

fn stop() -> Result<(), AturError> {
    match read_state()? {
        None => {
            print_warn("no active scan state");
            Ok(())
        }
        Some(st) => {
            print_header("scan stop");
            println_kv("session", &st.session_id);
            println_kv("pid", st.pid);
            #[cfg(unix)]
            {
                let _ = Command::new("kill").arg(st.pid.to_string()).status();
            }
            clear_state();
            print_ok("signaled stop / cleared state");
            Ok(())
        }
    }
}

fn status() -> Result<(), AturError> {
    print_header("scan status");
    match read_state()? {
        None => {
            print_dim("no active scan");
            let base = default_base_dir();
            if let Ok(latest) = SessionStore::latest(&base) {
                println_kv("latest_session", &latest.session_id);
            }
        }
        Some(st) => {
            println_kv("session", &st.session_id);
            println_kv("mode", &st.mode);
            println_kv("pid", st.pid);
            println_kv("port", st.port);
            println_kv("ingest", &st.ingest);
            println_kv("store", &st.store_root);
        }
    }
    Ok(())
}

fn open_store(session: Option<String>) -> Result<SessionStore, AturError> {
    let base = default_base_dir();
    match session {
        Some(id) => SessionStore::open(&base, &id).map_err(|e| AturError::io(e.to_string())),
        None => {
            if let Some(st) = read_state()? {
                SessionStore::open(&base, &st.session_id).map_err(|e| AturError::io(e.to_string()))
            } else {
                SessionStore::latest(&base).map_err(|e| AturError::io(e.to_string()))
            }
        }
    }
}

fn view(session: Option<String>, follow: bool, last: usize, detail: bool) -> Result<(), AturError> {
    let store = open_store(session)?;
    print_header(format!("scan view {}", store.session_id));
    let mut shown = 0usize;
    loop {
        let events = store.read_all().map_err(|e| AturError::io(e.to_string()))?;
        let start = events.len().saturating_sub(if follow {
            events.len().saturating_sub(shown)
        } else {
            last.min(events.len())
        });
        // On first pass without follow, show last N
        let slice_start = if follow && shown == 0 {
            events.len().saturating_sub(last)
        } else if follow {
            shown
        } else {
            events.len().saturating_sub(last)
        };
        let _ = start;
        for ev in events.iter().skip(slice_start) {
            if detail {
                println!("{}", format_detail(ev));
                println!("---");
            } else {
                println!("{}", format_event_line(ev));
            }
        }
        shown = events.len();
        if !follow {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

fn export(session: Option<String>, format: &str, out: &Path) -> Result<(), AturError> {
    let store = open_store(session)?;
    let fmt = ExportFormat::parse(format).map_err(|e| AturError::config(e.to_string()))?;
    let n = export_session(&store, fmt, out).map_err(|e| AturError::io(e.to_string()))?;
    print_ok(format!("exported {n} events → {}", out.display()));
    Ok(())
}

fn browser_cmd(cmd: ScanBrowserCmd) -> Result<(), AturError> {
    match cmd {
        ScanBrowserCmd::Install { ingest } => {
            print_header("scan browser install");
            let report =
                browser::install_companion(&ingest).map_err(|e| AturError::io(e.to_string()))?;
            for n in report.notes {
                print_dim(n);
            }
            print_ok(format!("extension → {}", report.extension_dir.display()));
            Ok(())
        }
        ScanBrowserCmd::Uninstall => {
            let done = browser::uninstall_companion().map_err(|e| AturError::io(e.to_string()))?;
            for d in done {
                print_dim(d);
            }
            print_ok("companion removed");
            Ok(())
        }
        ScanBrowserCmd::Status => {
            print_header("scan browser status");
            let ext = browser::share_dir().join("extension");
            println_kv("extension_dir", ext.display());
            println_kv("present", ext.is_dir());
            Ok(())
        }
        ScanBrowserCmd::Launch {
            firefox,
            chrome,
            clean,
            reuse_profile,
            url,
            proxy_port,
        } => {
            let kind = if chrome {
                BrowserKind::Chrome
            } else {
                // Default Firefox when neither/both flags unset (`--firefox` or bare launch).
                let _ = firefox;
                BrowserKind::Firefox
            };
            let msg = browser::launch(&LaunchOpts {
                kind,
                clean: clean || !reuse_profile,
                proxy: Some(format!("http://127.0.0.1:{proxy_port}")),
                url,
            })
            .map_err(|e| AturError::io(e.to_string()))?;
            print_ok(msg);
            Ok(())
        }
    }
}

fn ca_cmd(cmd: ScanCaCmd) -> Result<(), AturError> {
    use atur_tracker::ca_trust::{self, InstallOpts};

    let paths = |dir: Option<PathBuf>| CaPaths::in_dir(dir.unwrap_or_else(mitm::default_ca_dir));
    match cmd {
        ScanCaCmd::Init {
            dir,
            install,
            no_system,
            yes,
        } => {
            let p = paths(dir);
            mitm::ca_init(&p).map_err(|e| AturError::io(e.to_string()))?;
            print_ok(format!("CA written → {}", p.cert.display()));
            print_dim(format!("private key → {}", p.key.display()));
            print_warn("anyone with this CA can decrypt scan MITM traffic");
            if install {
                return run_ca_install(
                    &p,
                    InstallOpts {
                        system: !no_system,
                        ask_sudo: !no_system,
                        yes,
                        ..InstallOpts::default()
                    },
                );
            }
            print_header("next");
            println_cmd_example("atur-proxy scan ca install");
            print_dim("installs into Chrome NSS + Firefox + system store (asks for sudo)");
            Ok(())
        }
        ScanCaCmd::Install {
            dir,
            system_only,
            no_system,
            no_nss,
            no_firefox,
            yes,
        } => {
            let p = paths(dir);
            if system_only {
                print_header("scan ca install (system-only)");
                let msgs =
                    ca_trust::install_system_only(&p).map_err(|e| AturError::io(e.to_string()))?;
                for m in msgs {
                    print_ok(m);
                }
                return Ok(());
            }
            run_ca_install(
                &p,
                InstallOpts {
                    nss_user: !no_nss,
                    firefox: !no_firefox,
                    system: !no_system,
                    ask_sudo: !no_system,
                    yes,
                },
            )
        }
        ScanCaCmd::Uninstall {
            dir,
            system_only,
            no_system,
            keep_files,
            yes,
        } => {
            let p = paths(dir);
            print_header("scan ca uninstall");
            if system_only {
                let msgs =
                    ca_trust::uninstall_system_only().map_err(|e| AturError::io(e.to_string()))?;
                for m in msgs {
                    print_ok(m);
                }
                return Ok(());
            }
            let report = ca_trust::uninstall(
                &p,
                InstallOpts {
                    nss_user: true,
                    firefox: true,
                    system: !no_system,
                    ask_sudo: !no_system,
                    yes,
                },
            )
            .map_err(|e| AturError::io(e.to_string()))?;
            print_trust_report(&report);
            if !keep_files && p.dir.is_dir() {
                let _ = fs::remove_dir_all(&p.dir);
                print_ok(format!("removed local CA files → {}", p.dir.display()));
            }
            Ok(())
        }
        ScanCaCmd::Status { dir } => {
            let p = paths(dir);
            print_header("scan ca status");
            print_dim(mitm::ca_status(&p));
            println_kv("cert", p.cert.display());
            for h in mitm::ca_install_hint(&p) {
                print_dim(h);
            }
            Ok(())
        }
    }
}

fn run_ca_install(
    paths: &CaPaths,
    opts: atur_tracker::ca_trust::InstallOpts,
) -> Result<(), AturError> {
    print_header("scan ca install");
    print_dim(format!("CA → {}", paths.cert.display()));
    let report =
        atur_tracker::ca_trust::install(paths, opts).map_err(|e| AturError::io(e.to_string()))?;
    print_trust_report(&report);
    if report.ok.is_empty() {
        print_warn("no trust store updated yet");
        print_dim(
            "install browser helper: sudo apt install libnss3-tools   # or: dnf install nss-tools",
        );
        print_dim(format!(
            "curl can use: SSL_CERT_FILE={}",
            paths.cert.display()
        ));
        if let Some(h) = &report.need_sudo_hint {
            println_cmd_example(h);
        }
        // CA files exist — not a hard failure; user can sudo / install certutil.
        return Ok(());
    }
    print_ok("CA ready for MITM scan (curl/Chrome/Firefox where trust applied)");
    Ok(())
}

fn print_trust_report(report: &atur_tracker::ca_trust::InstallReport) {
    for s in &report.steps {
        print_dim(s);
    }
    for s in &report.ok {
        print_ok(s);
    }
    for s in &report.warn {
        print_warn(s);
    }
    if let Some(h) = &report.need_sudo_hint {
        print_dim(h);
        println_cmd_example(h);
    }
}

fn identity_cmd(cmd: ScanIdentityCmd) -> Result<(), AturError> {
    match cmd {
        ScanIdentityCmd::Suggest { n } => {
            print_header("scan identity suggest");
            for p in fingerprint::suggest(n) {
                println_kv(&p.name, &p.rationale);
            }
            print_dim("limits: header rewrites only on MITM; no JA3/TLS mimic in v1");
            Ok(())
        }
        ScanIdentityCmd::List => {
            let profiles = fingerprint::load_profiles_dir(&fingerprint::profiles_dir())
                .map_err(|e| AturError::io(e.to_string()))?;
            print_header("scan identity list");
            for p in profiles {
                println_kv(&p.name, &p.rationale);
            }
            Ok(())
        }
    }
}

fn app_cmd(cmd: ScanAppCmd) -> Result<(), AturError> {
    match cmd {
        ScanAppCmd::Run { port, ca, argv } => {
            if argv.is_empty() {
                return Err(AturError::config("missing command after --"));
            }
            let ca_path = ca.unwrap_or_else(|| mitm::default_ca_dir().join("ca.pem"));
            let proxy = format!("http://127.0.0.1:{port}");
            print_header("scan app run");
            println_kv("proxy", &proxy);
            println_kv("SSL_CERT_FILE", ca_path.display());
            println_kv("cmd", argv.join(" "));
            print_dim(
                "Electron/Cursor often ignore env proxies and may pin certs — prefer sysproxy; expect fail-open",
            );
            let mut c = Command::new(&argv[0]);
            c.args(&argv[1..])
                .env("HTTP_PROXY", &proxy)
                .env("HTTPS_PROXY", &proxy)
                .env("http_proxy", &proxy)
                .env("https_proxy", &proxy)
                .env("SSL_CERT_FILE", &ca_path)
                .env("CURL_CA_BUNDLE", &ca_path)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            let status = c.status().map_err(|e| AturError::process(e.to_string()))?;
            if status.success() {
                Ok(())
            } else {
                Err(AturError::process(format!("exit {status}")))
            }
        }
    }
}

fn load_identity(name: Option<&str>) -> Result<Option<IdentityProfile>, AturError> {
    let Some(name) = name else {
        return Ok(None);
    };
    let profiles = fingerprint::load_profiles_dir(&fingerprint::profiles_dir())
        .map_err(|e| AturError::io(e.to_string()))?;
    Ok(Some(
        fingerprint::pick(name, &profiles).map_err(|e| AturError::config(e.to_string()))?,
    ))
}

async fn dns_connect_host(host: &str, port: u16) -> Result<TcpStream, String> {
    if let Some(res) = crate::help::dns_runtime::try_lookup(host, port).await {
        let addr = res.map_err(|e| e.to_string())?;
        return TcpStream::connect(addr).await.map_err(|e| e.to_string());
    }
    TcpStream::connect((host, port))
        .await
        .map_err(|e| e.to_string())
}
