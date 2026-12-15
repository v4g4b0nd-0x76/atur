use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use serde::Deserialize;
use tracing::{info, warn};

use crate::AturError;

const DEFAULT_CONFIG_PATH: &str = "atur.toml";
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

pub const DEFAULT_HTTP_LISTEN: &str = "0.0.0.0:8080";
pub const DEFAULT_SOCKS_LISTEN: &str = "0.0.0.0:1080";

/// Documented sample TOML (also emitted by `atur-proxy config init`).
pub const SAMPLE_CONFIG_TOML: &str = include_str!("../../conf.sample.toml");

/// Write [`SAMPLE_CONFIG_TOML`] to `path`.
///
/// Refuses to overwrite an existing file unless `force` is set.
pub fn write_sample_config(path: &Path, force: bool) -> Result<(), AturError> {
    if path.exists() && !force {
        return Err(AturError::config_with_hint(
            format!("refusing to overwrite existing `{}`", path.display()),
            format!(
                "atur-proxy config init --force -o {}\n  \
                 or choose another path with -o / --out",
                path.display()
            ),
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AturError::io(format!(
                    "could not create directory `{}`: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    std::fs::write(path, SAMPLE_CONFIG_TOML)
        .map_err(|e| AturError::io(format!("could not write `{}`: {e}", path.display())))?;
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AturConf {
    #[serde(default)]
    pub http_proxy: HttpProxyConf,
    #[serde(default)]
    pub socks_proxy: SocksProxyConf,
    /// ROBERT-style host detector (categories, homograph, typosquat).
    #[serde(default)]
    pub detector: atur_detector::DetectorConfig,
    /// Secure DNS (DoH / Worker / local DoH bind).
    #[serde(default)]
    pub dns: atur_dns::DnsConfig,
    /// Traffic relay (Cloudflare Worker TCP tunnel + optional Apps Script hop).
    #[serde(default)]
    pub relay: RelayConf,
}

/// Saved by `atur-proxy relay setup` and read when the proxy starts.
#[derive(Debug, Clone, Deserialize)]
pub struct RelayConf {
    /// `auto` (Worker, else Apps Script), `cf`, or `chain`.
    #[serde(default = "default_relay_mode")]
    pub mode: String,
    #[serde(default)]
    pub worker_url: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub script_urls: Vec<String>,
    /// Google frontend IP for YouTube/Google passthrough and the script hop.
    #[serde(default = "default_front_ip")]
    pub front_ip: String,
    /// Hosts that always dial clearnet (exact or leading-dot suffix).
    #[serde(default)]
    pub direct: Vec<String>,
    /// Send Google/YouTube to `front_ip` instead of the relay.
    #[serde(default = "default_true")]
    pub sni_front: bool,
    /// TLS SNI used when dialing the Apps Script hop through `front_ip`.
    #[serde(default = "default_front_sni")]
    pub front_sni: String,
    /// Set only by `--relay`. Saved URL and key stay unused until then.
    #[serde(default)]
    pub enabled: bool,
}

fn default_relay_mode() -> String {
    "auto".into()
}

fn default_front_ip() -> String {
    "216.239.38.120".into()
}

fn default_front_sni() -> String {
    "www.google.com".into()
}

impl Default for RelayConf {
    fn default() -> Self {
        Self {
            mode: default_relay_mode(),
            worker_url: String::new(),
            key: String::new(),
            script_urls: Vec::new(),
            front_ip: default_front_ip(),
            direct: Vec::new(),
            sni_front: true,
            front_sni: default_front_sni(),
            enabled: false,
        }
    }
}

impl RelayConf {
    pub fn has_credentials(&self) -> bool {
        !self.worker_url.trim().is_empty() && !self.key.trim().is_empty()
    }

    /// Credentials in the file are not enough. `--relay` must set `enabled`.
    pub fn active(&self) -> bool {
        self.enabled && self.has_credentials()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpProxyConf {
    /// Bind address, e.g. `0.0.0.0:8080`
    #[serde(default = "default_http_listen")]
    pub listen: String,
    /// Number of pinned worker threads (each with its own current-thread runtime).
    #[serde(default = "default_http_workers")]
    pub workers: usize,
    /// Optional CPU core IDs to pin workers to (round-robin if shorter than workers).
    #[serde(default)]
    pub cores: Vec<usize>,
    /// Per-request host allow/deny policy (live-reloaded via [`AturConf::load_hot_reload`]).
    #[serde(default)]
    pub policy: ProxyPolicyConf,
}

impl Default for HttpProxyConf {
    fn default() -> Self {
        Self {
            listen: default_http_listen(),
            workers: default_http_workers(),
            cores: Vec::new(),
            policy: ProxyPolicyConf::default(),
        }
    }
}

/// Host-level ACL and egress options evaluated before any upstream connect.
///
/// - `deny_hosts` always wins.
/// - If `allow_hosts` is non-empty, only listed hosts are permitted.
/// - Empty allow + empty deny = allow all (default forwarder behavior).
/// - `outbound_interface`: empty = system default route; else bind outbound to that iface
///   (resolved once at config load, not per request).
/// - `upstream_proxy`: optional parent HTTP/SOCKS5 hop (client → us → parent → dest).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProxyPolicyConf {
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    /// Network interface name for outbound traffic (e.g. `eth1`). Empty = default.
    #[serde(default)]
    pub outbound_interface: String,
    #[serde(default)]
    pub upstream_proxy: Option<UpstreamProxyConf>,
}

impl ProxyPolicyConf {
    /// True when host allow/deny lists are non-empty (per-request ACL required).
    #[inline]
    pub fn has_host_rules(&self) -> bool {
        !self.allow_hosts.is_empty() || !self.deny_hosts.is_empty()
    }
}

/// Parent proxy used to forward (bypass) traffic after it hits atur.
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamProxyConf {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub kind: UpstreamProxyKind,
    /// `host:port` of the parent proxy.
    pub addr: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProxyKind {
    #[default]
    Http,
    Socks5,
}

/// Default worker count when `http_proxy.workers` is omitted from TOML / CLI.
pub fn default_http_workers() -> usize {
    1
}

fn default_http_listen() -> String {
    DEFAULT_HTTP_LISTEN.into()
}

fn default_socks_listen() -> String {
    DEFAULT_SOCKS_LISTEN.into()
}

/// Normalize a configured worker count (numeric `http_proxy.workers`).
///
/// Values below 1 are treated as 1.
pub fn resolve_worker_count(workers: usize) -> usize {
    workers.max(1)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SocksProxyConf {
    #[serde(default = "default_socks_listen")]
    pub listen: String,
    /// Number of pinned SOCKS worker threads (default: same as HTTP when unset via CLI).
    #[serde(default = "default_http_workers")]
    pub workers: usize,
    #[serde(default)]
    pub cores: Vec<usize>,
    /// Host ACL + egress for SOCKS CONNECT targets.
    #[serde(default)]
    pub policy: ProxyPolicyConf,
    /// When true, SOCKS listener is not started.
    #[serde(default)]
    pub disabled: bool,
}

impl Default for SocksProxyConf {
    fn default() -> Self {
        Self {
            listen: default_socks_listen(),
            workers: default_http_workers(),
            cores: Vec::new(),
            policy: ProxyPolicyConf::default(),
            disabled: false,
        }
    }
}

/// CLI / env overrides applied after defaults and optional TOML.
#[derive(Debug, Clone, Default)]
pub struct ConfOverrides {
    pub listen: Option<String>,
    pub socks_listen: Option<String>,
    pub workers: Option<usize>,
    pub socks_workers: Option<usize>,
    pub cores: Option<Vec<usize>>,
    pub socks_cores: Option<Vec<usize>>,
    pub allow_hosts: Option<Vec<String>>,
    pub deny_hosts: Option<Vec<String>>,
    pub outbound_interface: Option<String>,
    pub upstream_addr: Option<String>,
    pub upstream_kind: Option<UpstreamProxyKind>,
    pub upstream_disabled: bool,
    pub no_http: bool,
    pub no_socks: bool,
    pub detector_enabled: Option<bool>,
    pub detector_assets: Option<String>,
    pub block_categories: Option<Vec<String>>,
    pub homograph: Option<bool>,
    pub typosquat: Option<bool>,
    pub dns_enabled: Option<bool>,
    pub dns_profile: Option<String>,
    pub relay_mode: Option<String>,
    pub relay_worker_url: Option<String>,
    pub relay_key: Option<String>,
    pub relay_script_urls: Option<Vec<String>>,
    pub relay_front_ip: Option<String>,
    pub relay_front_sni: Option<String>,
    pub relay_direct: Option<Vec<String>>,
    pub relay_no_sni_front: bool,
    /// True only when the process was started with `--relay`.
    pub relay_enabled: bool,
}

impl AturConf {
    pub async fn load() -> Result<Self, AturError> {
        Self::load_from_path(&default_config_path()).await
    }

    pub async fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AturError> {
        let path = path.as_ref();
        let content = tokio::fs::read_to_string(path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AturError::config_with_hint(
                    format!("config file not found: `{}`", path.display()),
                    format!(
                        "omit `--config` to run with built-in defaults, or create a file\n           \
                         example: atur-proxy\n           example: atur-proxy --config {}",
                        path.display()
                    ),
                )
            } else {
                AturError::config_with_hint(
                    format!("could not read config `{}`: {e}", path.display()),
                    "check file permissions and that the path points to a regular file",
                )
            }
        })?;

        toml::from_str(&content).map_err(|e| {
            AturError::config_with_hint(
                format!("invalid TOML in `{}`: {e}", path.display()),
                "fix the syntax, or compare against `conf.sample.toml`",
            )
        })
    }

    /// Resolve config without requiring a file.
    ///
    /// 1. Built-in defaults  
    /// 2. Optional TOML (`--config`, else `atur.toml` / `$ATUR_CONFIG` if present)  
    /// 3. CLI overrides (only fields the user set)
    ///
    /// Returns `(conf, path_used)` — `path_used` is `None` when running on defaults only.
    pub async fn resolve(
        config_arg: Option<&Path>,
        overrides: &ConfOverrides,
    ) -> Result<(Self, Option<PathBuf>), AturError> {
        let (mut conf, path_used) = match config_arg {
            Some(path) => {
                let conf = Self::load_from_path(path).await?;
                (conf, Some(path.to_path_buf()))
            }
            None => {
                let soft = default_config_path();
                if soft.is_file() {
                    let conf = Self::load_from_path(&soft).await?;
                    info!(
                        path = %soft.display(),
                        "loaded config (pass --config to pin a path; omit file for defaults)"
                    );
                    (conf, Some(soft))
                } else {
                    info!(
                        listen = DEFAULT_HTTP_LISTEN,
                        workers = default_http_workers(),
                        "no config file — using built-in defaults (override with CLI flags)"
                    );
                    (Self::default(), None)
                }
            }
        };
        conf.apply_overrides(overrides);
        Ok((conf, path_used))
    }

    pub fn apply_overrides(&mut self, o: &ConfOverrides) {
        if let Some(listen) = &o.listen {
            self.http_proxy.listen = listen.clone();
        }
        if let Some(listen) = &o.socks_listen {
            self.socks_proxy.listen = listen.clone();
        }
        if let Some(workers) = o.workers {
            let n = resolve_worker_count(workers);
            self.http_proxy.workers = n;
            // SOCKS inherits `--workers` unless `--socks-workers` is set.
            if o.socks_workers.is_none() {
                self.socks_proxy.workers = n;
            }
        }
        if let Some(workers) = o.socks_workers {
            self.socks_proxy.workers = resolve_worker_count(workers);
        }
        if let Some(cores) = &o.cores {
            self.http_proxy.cores = cores.clone();
            if o.socks_cores.is_none() {
                self.socks_proxy.cores = cores.clone();
            }
        }
        if let Some(cores) = &o.socks_cores {
            self.socks_proxy.cores = cores.clone();
        }
        // ACL / egress CLI flags apply to both HTTP and SOCKS policies.
        if let Some(hosts) = &o.allow_hosts {
            self.http_proxy.policy.allow_hosts = hosts.clone();
            self.socks_proxy.policy.allow_hosts = hosts.clone();
        }
        if let Some(hosts) = &o.deny_hosts {
            self.http_proxy.policy.deny_hosts = hosts.clone();
            self.socks_proxy.policy.deny_hosts = hosts.clone();
        }
        if let Some(iface) = &o.outbound_interface {
            self.http_proxy.policy.outbound_interface = iface.clone();
            self.socks_proxy.policy.outbound_interface = iface.clone();
            // DNS DoH/Worker HTTP clients follow the same iface when set.
            self.dns.bind_iface = iface.clone();
        }
        if o.upstream_disabled {
            self.http_proxy.policy.upstream_proxy = None;
            self.socks_proxy.policy.upstream_proxy = None;
        } else if let Some(addr) = &o.upstream_addr {
            let kind = o.upstream_kind.unwrap_or_default();
            let up = UpstreamProxyConf {
                enabled: true,
                kind,
                addr: addr.clone(),
            };
            self.http_proxy.policy.upstream_proxy = Some(up.clone());
            self.socks_proxy.policy.upstream_proxy = Some(up);
        }
        if o.no_socks {
            self.socks_proxy.disabled = true;
        }
        if o.no_http {
            // Empty listen disables HTTP start in main.
            self.http_proxy.listen.clear();
        }
        if let Some(en) = o.detector_enabled {
            self.detector.enabled = en;
        }
        if let Some(dir) = &o.detector_assets {
            self.detector.asset_dir = Some(dir.clone());
        }
        if let Some(cats) = &o.block_categories {
            self.detector.categories = cats.clone();
        }
        if let Some(h) = o.homograph {
            self.detector.homograph = h;
        }
        if let Some(t) = o.typosquat {
            self.detector.typosquat = t;
        }
        if let Some(en) = o.dns_enabled {
            self.dns.enabled = en;
        }
        if let Some(profile) = &o.dns_profile {
            self.dns.profile = profile.clone();
        }
        self.relay.enabled = o.relay_enabled;
        if let Some(mode) = &o.relay_mode {
            self.relay.mode = mode.clone();
        }
        if let Some(url) = &o.relay_worker_url {
            self.relay.worker_url = url.clone();
        }
        if let Some(key) = &o.relay_key {
            self.relay.key = key.clone();
        }
        if let Some(urls) = &o.relay_script_urls {
            self.relay.script_urls = urls.clone();
        }
        if let Some(ip) = &o.relay_front_ip {
            self.relay.front_ip = ip.clone();
        }
        if let Some(sni) = &o.relay_front_sni {
            self.relay.front_sni = sni.clone();
        }
        if let Some(hosts) = &o.relay_direct {
            self.relay.direct = hosts.clone();
        }
        if o.relay_no_sni_front {
            self.relay.sni_front = false;
        }
    }

    pub fn http_enabled(&self) -> bool {
        !self.http_proxy.listen.trim().is_empty()
    }

    pub fn socks_enabled(&self) -> bool {
        !self.socks_proxy.disabled && !self.socks_proxy.listen.trim().is_empty()
    }

    /// Load config into an [`ArcSwap`] and spawn a background task that reloads
    /// when the file's mtime changes.
    ///
    /// `on_reload` is invoked after each successful parse (including the initial
    /// load) so callers can rebuild derived state such as [`crate::help::system::EgressPlan`].
    /// CLI overrides are re-applied after every reload.
    pub async fn load_hot_reload(
        path: impl AsRef<Path>,
        overrides: ConfOverrides,
        mut on_reload: impl FnMut(&AturConf) + Send + 'static,
    ) -> Result<Arc<ArcSwap<Self>>, AturError> {
        let path = path.as_ref().to_path_buf();
        let mut conf = Self::load_from_path(&path).await?;
        conf.apply_overrides(&overrides);
        on_reload(&conf);
        let swap = Arc::new(ArcSwap::from_pointee(conf));

        let swap_bg = Arc::clone(&swap);
        tokio::spawn(async move {
            let mut last_mtime = file_mtime(&path).await;
            let mut interval = tokio::time::interval(RELOAD_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                interval.tick().await;
                let mtime = file_mtime(&path).await;
                if mtime.is_none() || mtime == last_mtime {
                    continue;
                }
                last_mtime = mtime;

                match AturConf::load_from_path(&path).await {
                    Ok(mut conf) => {
                        conf.apply_overrides(&overrides);
                        on_reload(&conf);
                        swap_bg.store(Arc::new(conf));
                        info!(path = %path.display(), "config reloaded");
                    }
                    Err(e) => warn!(error = %e, path = %path.display(), "config reload failed"),
                }
            }
        });

        Ok(swap)
    }
}

pub fn default_config_path() -> PathBuf {
    std::env::var_os("ATUR_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

async fn file_mtime(path: &Path) -> Option<SystemTime> {
    tokio::fs::metadata(path)
        .await
        .ok()
        .and_then(|meta| meta.modified().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_workers_is_one() {
        assert_eq!(default_http_workers(), 1);
        assert_eq!(HttpProxyConf::default().workers, 1);
    }

    #[test]
    fn resolve_worker_count_clamps_zero() {
        assert_eq!(resolve_worker_count(0), 1);
        assert_eq!(resolve_worker_count(1), 1);
        assert_eq!(resolve_worker_count(8), 8);
    }

    #[test]
    fn deserializes_numeric_workers_from_toml() {
        let conf: AturConf = toml::from_str(
            r#"
            [http_proxy]
            listen = "127.0.0.1:8080"
            workers = 3
            cores = [1, 2]

            [socks_proxy]
            listen = "127.0.0.1:1080"
            "#,
        )
        .unwrap();
        assert_eq!(conf.http_proxy.workers, 3);
        assert_eq!(conf.http_proxy.cores, vec![1, 2]);
        assert_eq!(conf.http_proxy.listen, "127.0.0.1:8080");
        assert!(conf.http_proxy.policy.allow_hosts.is_empty());
        assert!(conf.http_proxy.policy.deny_hosts.is_empty());
    }

    #[test]
    fn deserializes_policy_hosts() {
        let conf: AturConf = toml::from_str(
            r#"
            [http_proxy]
            listen = "127.0.0.1:8080"
            [http_proxy.policy]
            allow_hosts = ["ok.test"]
            deny_hosts = ["evil.test"]

            [socks_proxy]
            listen = "127.0.0.1:1080"
            "#,
        )
        .unwrap();
        assert_eq!(conf.http_proxy.policy.allow_hosts, vec!["ok.test"]);
        assert_eq!(conf.http_proxy.policy.deny_hosts, vec!["evil.test"]);
    }

    #[test]
    fn deserializes_egress_policy() {
        let conf: AturConf = toml::from_str(
            r#"
            [http_proxy]
            listen = "127.0.0.1:8080"
            [http_proxy.policy]
            outbound_interface = "eth1"
            [http_proxy.policy.upstream_proxy]
            enabled = true
            kind = "socks5"
            addr = "127.0.0.1:9050"

            [socks_proxy]
            listen = "127.0.0.1:1080"
            "#,
        )
        .unwrap();
        assert_eq!(conf.http_proxy.policy.outbound_interface, "eth1");
        let up = conf.http_proxy.policy.upstream_proxy.unwrap();
        assert!(up.enabled);
        assert!(matches!(up.kind, UpstreamProxyKind::Socks5));
        assert_eq!(up.addr, "127.0.0.1:9050");
    }

    #[test]
    fn omitted_workers_defaults_to_one() {
        let conf: AturConf = toml::from_str(
            r#"
            [http_proxy]
            listen = "0.0.0.0:8080"

            [socks_proxy]
            listen = "0.0.0.0:1080"
            "#,
        )
        .unwrap();
        assert_eq!(conf.http_proxy.workers, 1);
        assert!(conf.http_proxy.cores.is_empty());
    }

    #[tokio::test]
    async fn load_from_path_reads_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atur.toml");
        std::fs::write(
            &path,
            r#"
            [http_proxy]
            listen = "127.0.0.1:9090"
            workers = 2

            [socks_proxy]
            listen = "127.0.0.1:1080"
            "#,
        )
        .unwrap();

        let conf = AturConf::load_from_path(&path).await.unwrap();
        assert_eq!(conf.http_proxy.listen, "127.0.0.1:9090");
        assert_eq!(conf.http_proxy.workers, 2);
    }

    #[tokio::test]
    async fn load_from_path_missing_file_errors() {
        let err = AturConf::load_from_path("/tmp/atur-does-not-exist-xyz.toml")
            .await
            .unwrap_err();
        assert!(matches!(err.kind(), crate::AturErrorKind::Config));
        assert!(err.hint().is_some());
    }

    #[tokio::test]
    async fn resolve_without_file_uses_defaults() {
        let _guard = EnvGuard::set("ATUR_CONFIG", "/tmp/atur-missing-for-resolve-xyz.toml");
        let (conf, path) = AturConf::resolve(None, &ConfOverrides::default())
            .await
            .unwrap();
        assert!(path.is_none());
        assert_eq!(conf.http_proxy.listen, DEFAULT_HTTP_LISTEN);
        assert_eq!(conf.http_proxy.workers, 1);
        assert_eq!(conf.socks_proxy.listen, DEFAULT_SOCKS_LISTEN);
    }

    #[tokio::test]
    async fn resolve_applies_cli_overrides() {
        let _guard = EnvGuard::set("ATUR_CONFIG", "/tmp/atur-missing-for-resolve-xyz.toml");
        let o = ConfOverrides {
            listen: Some("127.0.0.1:9999".into()),
            workers: Some(4),
            deny_hosts: Some(vec!["evil.test".into()]),
            ..ConfOverrides::default()
        };
        let (conf, _) = AturConf::resolve(None, &o).await.unwrap();
        assert_eq!(conf.http_proxy.listen, "127.0.0.1:9999");
        assert_eq!(conf.http_proxy.workers, 4);
        assert_eq!(conf.socks_proxy.workers, 4, "socks inherits --workers");
        assert_eq!(conf.http_proxy.policy.deny_hosts, vec!["evil.test"]);
        assert_eq!(conf.socks_proxy.policy.deny_hosts, vec!["evil.test"]);
    }

    #[test]
    fn relay_stays_off_until_flag() {
        let raw = "\
[relay]\nworker_url = \"https://relay.example.com\"\nkey = \"abc\"\nenabled = true\n";
        let mut conf: AturConf = toml::from_str(raw).unwrap();
        assert!(conf.relay.has_credentials());
        conf.apply_overrides(&ConfOverrides::default());
        assert!(!conf.relay.active());
        let mut on = ConfOverrides::default();
        on.relay_enabled = true;
        on.relay_mode = Some("cf".into());
        conf.apply_overrides(&on);
        assert!(conf.relay.active());
        assert_eq!(conf.relay.mode, "cf");
    }

    #[test]
    fn empty_toml_deserializes_to_defaults() {
        let conf: AturConf = toml::from_str("").unwrap();
        assert_eq!(conf.http_proxy.listen, DEFAULT_HTTP_LISTEN);
        assert_eq!(conf.socks_proxy.listen, DEFAULT_SOCKS_LISTEN);
        assert_eq!(conf.http_proxy.workers, 1);
    }

    #[test]
    fn sample_config_toml_parses() {
        let conf: AturConf = toml::from_str(SAMPLE_CONFIG_TOML).expect("sample parses");
        assert_eq!(conf.http_proxy.listen, DEFAULT_HTTP_LISTEN);
        assert_eq!(conf.socks_proxy.listen, DEFAULT_SOCKS_LISTEN);
        assert_eq!(conf.http_proxy.workers, 1);
        assert_eq!(conf.socks_proxy.workers, 1);
    }

    #[test]
    fn write_sample_config_respects_force() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("atur.toml");
        write_sample_config(&path, false).unwrap();
        assert!(path.is_file());
        let err = write_sample_config(&path, false).unwrap_err();
        assert!(matches!(err.kind(), crate::AturErrorKind::Config));
        write_sample_config(&path, true).unwrap();
    }

    #[test]
    fn default_config_path_honors_env() {
        let _guard = EnvGuard::set("ATUR_CONFIG", "/tmp/custom-atur.toml");
        assert_eq!(
            default_config_path(),
            PathBuf::from("/tmp/custom-atur.toml")
        );
    }

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, value) };
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }
}
