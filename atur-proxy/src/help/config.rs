use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use serde::Deserialize;
use tracing::{info, warn};

use crate::AturError;

const DEFAULT_CONFIG_PATH: &str = "atur.toml";
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AturConf {
    pub http_proxy: HttpProxyConf,
    pub socks_proxy: SocksProxyConf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HttpProxyConf {
    /// Bind address, e.g. `0.0.0.0:8080`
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
            listen: "0.0.0.0:8080".into(),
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

/// Default worker count when `http_proxy.workers` is omitted from TOML.
pub fn default_http_workers() -> usize {
    1
}

/// Normalize a configured worker count (numeric `http_proxy.workers`).
///
/// Values below 1 are treated as 1.
pub fn resolve_worker_count(workers: usize) -> usize {
    workers.max(1)
}

#[derive(Debug, Clone, Deserialize)]
pub struct SocksProxyConf {
    pub listen: String,
}

impl Default for SocksProxyConf {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:1080".into(),
        }
    }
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
                        "create one (see `conf.sample.toml`) or pass `--config <path>`\n           example: atur-proxy --config {}",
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

    /// Load config into an [`ArcSwap`] and spawn a background task that reloads
    /// when the file's mtime changes.
    ///
    /// `on_reload` is invoked after each successful parse (including the initial
    /// load) so callers can rebuild derived state such as [`crate::net::egress::EgressPlan`].
    pub async fn load_hot_reload(
        path: impl AsRef<Path>,
        mut on_reload: impl FnMut(&AturConf) + Send + 'static,
    ) -> Result<Arc<ArcSwap<Self>>, AturError> {
        let path = path.as_ref().to_path_buf();
        let conf = Self::load_from_path(&path).await?;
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
                    Ok(conf) => {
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
