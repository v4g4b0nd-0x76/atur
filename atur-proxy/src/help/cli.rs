//! CLI: clap command tree, ANSI styles, and shell tab-completions.

use std::fmt::{Display, Formatter, Result as FmtResult};
use std::io::{self, Write};
use std::path::PathBuf;

use anstyle::{AnsiColor, Color, Style};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{Shell, generate};

use crate::AturError;
use crate::help::config::{ConfOverrides, UpstreamProxyKind};
use crate::help::detector_cmd::DetectorCli;
use crate::help::dns_cmd::DnsCli;
use crate::help::scan_cmd::ScanCli;
use crate::help::sysproxy::SysproxyCli;

pub fn header() -> Style {
    Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
}

pub fn cmd() -> Style {
    Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Cyan)))
}

pub fn ok() -> Style {
    Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Green)))
}

pub fn warn() -> Style {
    Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
}

pub fn key() -> Style {
    Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Blue)))
}

pub fn dim() -> Style {
    Style::new().dimmed()
}

pub fn value() -> Style {
    Style::new().fg_color(Some(Color::Ansi(AnsiColor::BrightWhite)))
}

/// Clap help / usage styles (colored command names, flags, errors).
pub fn clap_styles() -> clap::builder::Styles {
    use clap::builder::styling::{AnsiColor as C, Effects, Styles};
    Styles::styled()
        .header(C::Yellow.on_default() | Effects::BOLD)
        .usage(C::Green.on_default() | Effects::BOLD)
        .literal(C::Cyan.on_default() | Effects::BOLD)
        .placeholder(C::BrightBlue.on_default())
        .error(C::Red.on_default() | Effects::BOLD)
        .valid(C::Green.on_default() | Effects::BOLD)
        .invalid(C::Yellow.on_default() | Effects::BOLD)
}

pub struct Painted<T> {
    style: Style,
    value: T,
}

impl<T: Display> Display for Painted<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(
            f,
            "{}{}{}",
            self.style,
            self.value,
            self.style.render_reset()
        )
    }
}

pub fn paint<T: Display>(style: Style, value: T) -> Painted<T> {
    Painted { style, value }
}

pub fn print_header(title: impl Display) {
    anstream::println!("{}", paint(header(), title));
}

pub fn print_ok(msg: impl Display) {
    anstream::println!("{}", paint(ok(), msg));
}

pub fn print_warn(msg: impl Display) {
    anstream::println!("{}", paint(warn(), msg));
}

pub fn print_dim(msg: impl Display) {
    anstream::println!("{}", paint(dim(), msg));
}

pub fn println_kv(k: impl Display, v: impl Display) {
    anstream::println!("  {} {}", paint(key(), format!("{k}:")), paint(value(), v));
}

pub fn println_cmd_example(line: impl Display) {
    anstream::println!("  {}", paint(cmd(), line));
}

pub fn dry_run(msg: impl Display) {
    anstream::println!("{}: {}", paint(warn(), "dry-run"), paint(dim(), msg));
}

/// Emit a completion script for `shell` to stdout (or `--out` file).
pub fn write_completions(
    shell: Shell,
    bin_name: &str,
    out: Option<PathBuf>,
) -> Result<(), AturError> {
    let mut cmd = Cli::command();
    cmd.set_bin_name(bin_name);

    let mut buf = Vec::new();
    generate(shell, &mut cmd, bin_name, &mut buf);

    match out {
        None => {
            io::stdout()
                .write_all(&buf)
                .map_err(|e| AturError::io(format!("write completions to stdout: {e}")))?;
        }
        Some(path) => {
            std::fs::write(&path, &buf).map_err(|e| {
                AturError::io(format!("write completions to {}: {e}", path.display()))
            })?;
            print_ok(format!("wrote {shell} completions → {}", path.display()));
            print_install_hint(shell, bin_name);
        }
    }
    Ok(())
}

fn print_install_hint(shell: Shell, bin_name: &str) {
    print_header("install");
    match shell {
        Shell::Bash => {
            print_dim("add to ~/.bashrc:");
            println_cmd_example(format!("eval \"$({bin_name} completions bash)\""));
            print_dim("or install system-wide:");
            println_cmd_example(format!(
                "{bin_name} completions bash | sudo tee /etc/bash_completion.d/{bin_name} > /dev/null"
            ));
        }
        Shell::Zsh => {
            print_dim("generate into a fpath directory, then restart zsh:");
            println_cmd_example(format!("mkdir -p ~/.local/share/zsh/site-functions"));
            println_cmd_example(format!(
                "{bin_name} completions zsh > ~/.local/share/zsh/site-functions/_{bin_name}"
            ));
            print_dim("ensure ~/.zshrc contains:");
            println_cmd_example("fpath=(~/.local/share/zsh/site-functions $fpath)");
            println_cmd_example("autoload -Uz compinit && compinit");
        }
        Shell::Fish => {
            println_cmd_example(format!(
                "{bin_name} completions fish > ~/.config/fish/completions/{bin_name}.fish"
            ));
        }
        Shell::Elvish => {
            println_cmd_example(format!(
                "{bin_name} completions elvish > ~/.config/elvish/lib/{bin_name}.elv"
            ));
        }
        Shell::PowerShell => {
            print_dim("add to your PowerShell profile:");
            println_cmd_example(format!(
                "{bin_name} completions powershell | Out-String | Invoke-Expression"
            ));
        }
        _ => {
            print_dim(format!("{bin_name} completions {shell}"));
        }
    }
}

/// Clap value enum so `--help` / tab-completion list shells.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Elvish,
    Fish,
    Powershell,
    Zsh,
}

impl From<CompletionShell> for Shell {
    fn from(value: CompletionShell) -> Self {
        match value {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Elvish => Shell::Elvish,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::Powershell => Shell::PowerShell,
            CompletionShell::Zsh => Shell::Zsh,
        }
    }
}

impl std::fmt::Display for CompletionShell {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Bash => "bash",
            Self::Elvish => "elvish",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
            Self::Zsh => "zsh",
        };
        f.write_str(s)
    }
}

/// Atur proxy server and system/app proxy helpers
///
/// Examples:
///   atur-proxy
///   atur-proxy --listen 127.0.0.1:8080 --workers 4
///   atur-proxy --config atur.toml --hotreload
///   atur-proxy sysproxy app set browser --http http://127.0.0.1:8080
///   atur-proxy completions zsh
#[derive(Debug, Parser)]
#[command(
    name = "atur-proxy",
    version,
    about = "HTTP + SOCKS5 forward proxy — defaults :8080 / :1080",
    long_about = None,
    styles = clap_styles(),
    propagate_version = true,
    after_help = "Examples:\n  \
        atur-proxy\n  \
        atur-proxy --listen 127.0.0.1:8080 --workers 2\n  \
        atur-proxy --deny-host evil.example --outbound-interface eth1\n  \
        atur-proxy --upstream 127.0.0.1:9050 --upstream-kind socks5\n  \
        atur-proxy --config atur.toml --hotreload\n"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub serve: ServeArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the HTTP proxy dataplane (default when no subcommand is given)
    Serve(ServeArgs),
    /// Set / clear OS or application HTTP(S) proxy settings
    #[command(name = "sysproxy")]
    Sysproxy(SysproxyCli),
    /// Generate or print a commented sample config
    Config(ConfigCli),
    /// Detector pack update / explain / browser companion
    Detector(DetectorCli),
    /// Request scan journal (browser companion + optional MITM)
    Scan(ScanCli),
    /// Secure DNS (DoH, Worker relay, autotune, local DoH bind)
    Dns(DnsCli),
    /// Print shell tab-completion script (bash/zsh/fish/…)
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: CompletionShell,
        /// Write to file instead of stdout
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// Sample / documented TOML helpers
#[derive(Debug, Args)]
#[command(
    about = "Generate a commented sample config (atur.toml)",
    styles = clap_styles(),
    after_help = "Examples:\n  \
        atur-proxy config init\n  \
        atur-proxy config init -o ~/.config/atur/atur.toml\n  \
        atur-proxy config init --force\n  \
        atur-proxy config sample\n"
)]
pub struct ConfigCli {
    #[command(subcommand)]
    pub cmd: ConfigCmd,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Write a commented sample config file (default: ./atur.toml)
    Init {
        /// Output path [default: atur.toml]
        #[arg(short = 'o', long = "out", value_name = "FILE")]
        out: Option<PathBuf>,
        /// Overwrite if the file already exists
        #[arg(long)]
        force: bool,
    },
    /// Print the commented sample config to stdout
    Sample,
}

/// Dataplane server options (config file optional — defaults + CLI flags are enough)
#[derive(Debug, Clone, Parser)]
pub struct ServeArgs {
    /// Optional TOML config (if omitted: use `atur.toml` / `$ATUR_CONFIG` when present, else defaults)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// HTTP proxy listen address [default: 0.0.0.0:8080]
    #[arg(short = 'l', long, value_name = "ADDR")]
    pub listen: Option<String>,

    /// SOCKS5 proxy listen address [default: 0.0.0.0:1080]
    #[arg(long, value_name = "ADDR")]
    pub socks_listen: Option<String>,

    /// Pinned HTTP worker threads; also used for SOCKS unless `--socks-workers` [default: 1]
    #[arg(short = 'w', long, value_name = "N")]
    pub workers: Option<usize>,

    /// Pinned SOCKS5 worker threads [default: same as `--workers`]
    #[arg(long, value_name = "N")]
    pub socks_workers: Option<usize>,

    /// CPU cores to pin HTTP workers (comma-separated); also SOCKS unless `--socks-cores`
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    pub cores: Vec<usize>,

    /// CPU cores to pin SOCKS5 workers (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "IDS")]
    pub socks_cores: Vec<usize>,

    /// Allow-list host (repeatable). Applies to HTTP and SOCKS. Non-empty = allow-list.
    #[arg(long = "allow-host", value_name = "HOST")]
    pub allow_hosts: Vec<String>,

    /// Deny-list host (repeatable; wins over allow). Applies to HTTP and SOCKS.
    #[arg(long = "deny-host", value_name = "HOST")]
    pub deny_hosts: Vec<String>,

    /// Bind outbound sockets to this NIC (e.g. eth1 / en0) for HTTP and SOCKS
    #[arg(long, value_name = "IFACE")]
    pub outbound_interface: Option<String>,

    /// Parent proxy `host:port` (client → atur → parent → dest) for HTTP and SOCKS
    #[arg(long, value_name = "ADDR")]
    pub upstream: Option<String>,

    /// Parent proxy kind (used with `--upstream`)
    #[arg(long, value_enum, default_value_t = UpstreamKindArg::Http)]
    pub upstream_kind: UpstreamKindArg,

    /// Clear any parent proxy from config
    #[arg(long, conflicts_with = "upstream")]
    pub no_upstream: bool,

    /// Do not start the HTTP listener
    #[arg(long)]
    pub no_http: bool,

    /// Do not start the SOCKS5 listener
    #[arg(long)]
    pub no_socks: bool,

    /// Reload config automatically when the file changes (requires a config file)
    #[arg(long)]
    pub hotreload: bool,

    /// Detach and run as a background daemon
    #[arg(long, conflicts_with = "foreground")]
    pub background: bool,

    /// Attach to a background daemon: stream logs and stop it with Ctrl+C
    #[arg(long, conflicts_with = "background")]
    pub foreground: bool,

    /// Log level
    #[arg(long, value_enum, default_value_t = LogLevel::Info)]
    pub log: LogLevel,

    /// Enable atur-detector host firewall (categories / homograph / typosquat)
    #[arg(long)]
    pub detector: bool,

    /// Local detector pack directory (skips GitHub feed)
    #[arg(long, value_name = "DIR")]
    pub detector_assets: Option<PathBuf>,

    /// Enable detector category (repeatable), e.g. malware,ads_trackers,phishing
    #[arg(long = "block-category", value_name = "CAT")]
    pub block_categories: Vec<String>,

    /// Enable atur-dns for egress hostname resolution
    #[arg(long)]
    pub dns: bool,

    /// DNS profile: iran | china | secure
    #[arg(long = "dns-profile", value_name = "PROFILE")]
    pub dns_profile: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum UpstreamKindArg {
    #[default]
    Http,
    Socks5,
}

impl From<UpstreamKindArg> for UpstreamProxyKind {
    fn from(value: UpstreamKindArg) -> Self {
        match value {
            UpstreamKindArg::Http => UpstreamProxyKind::Http,
            UpstreamKindArg::Socks5 => UpstreamProxyKind::Socks5,
        }
    }
}

impl ServeArgs {
    pub fn overrides(&self) -> ConfOverrides {
        ConfOverrides {
            listen: self.listen.clone(),
            socks_listen: self.socks_listen.clone(),
            workers: self.workers,
            socks_workers: self.socks_workers,
            cores: (!self.cores.is_empty()).then(|| self.cores.clone()),
            socks_cores: (!self.socks_cores.is_empty()).then(|| self.socks_cores.clone()),
            allow_hosts: (!self.allow_hosts.is_empty()).then(|| self.allow_hosts.clone()),
            deny_hosts: (!self.deny_hosts.is_empty()).then(|| self.deny_hosts.clone()),
            outbound_interface: self.outbound_interface.clone(),
            upstream_addr: self.upstream.clone(),
            upstream_kind: self
                .upstream
                .is_some()
                .then_some(UpstreamProxyKind::from(self.upstream_kind)),
            upstream_disabled: self.no_upstream,
            no_http: self.no_http,
            no_socks: self.no_socks,
            detector_enabled: self.detector.then_some(true),
            detector_assets: self
                .detector_assets
                .as_ref()
                .map(|p| p.display().to_string()),
            block_categories: (!self.block_categories.is_empty())
                .then(|| self.block_categories.clone()),
            homograph: None,
            typosquat: None,
            dns_enabled: self.dns.then_some(true),
            dns_profile: self.dns_profile.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum LogLevel {
    #[default]
    Info,
    Warn,
    Error,
    Debug,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Debug => "debug",
        }
    }
}
