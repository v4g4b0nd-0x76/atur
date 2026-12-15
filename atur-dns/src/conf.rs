//! DNS configuration schema for atur.toml `[dns]`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_FEED_URL: &str =
    "https://github.com/v4g4b0nd-0x76/atur/releases/download/dns-latest";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub secure_only: bool,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub client_subnet: String,
    #[serde(default)]
    pub overrides: Vec<String>,
    #[serde(default = "default_doh")]
    pub doh: Vec<String>,
    #[serde(default = "default_feed")]
    pub feed_url: String,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub detected_country: Option<String>,
    #[serde(default)]
    pub tuned_at: Option<String>,
    #[serde(default)]
    pub local_doh: LocalDohConfig,
    #[serde(default)]
    pub relays: Vec<RelayConfig>,
    /// Optional local pack / assets directory.
    #[serde(default)]
    pub assets_dir: Option<PathBuf>,
    /// Bind DoH/Worker HTTP client sockets to this interface
    /// (Linux `SO_BINDTODEVICE`, macOS `IP_BOUND_IF` + local address).
    #[serde(default)]
    pub bind_iface: String,
}

fn default_true() -> bool {
    true
}
fn default_profile() -> String {
    "secure".into()
}
fn default_doh() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".into(),
        "https://8.8.8.8/dns-query".into(),
        "https://9.9.9.9/dns-query".into(),
    ]
}
fn default_feed() -> String {
    DEFAULT_FEED_URL.into()
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            secure_only: true,
            profile: default_profile(),
            client_subnet: String::new(),
            overrides: Vec::new(),
            doh: default_doh(),
            feed_url: default_feed(),
            auto_update: true,
            detected_country: None,
            tuned_at: None,
            local_doh: LocalDohConfig::default(),
            relays: Vec::new(),
            assets_dir: None,
            bind_iface: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDohConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    /// Prefer TLS; HTTP loopback still accepted for VPN clients that allow it.
    #[serde(default)]
    pub tls: bool,
}

fn default_bind() -> String {
    "127.0.0.1:8453".into()
}
fn default_hostname() -> String {
    "atur-dns.local".into()
}

impl Default for LocalDohConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_bind(),
            hostname: default_hostname(),
            tls: false, // HTTP by default for easiest Windscribe paste
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    #[serde(default = "default_transport")]
    pub transport: String,
    pub url: String,
    pub key: String,
    #[serde(default = "default_true")]
    pub resolve_manual: bool,
}

fn default_transport() -> String {
    "direct".into()
}

impl DnsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.secure_only && self.doh.is_empty() && self.relays.is_empty() {
            return Err("secure_only requires at least one doh URL or relay".into());
        }
        for r in &self.relays {
            if r.url.is_empty() || r.key.is_empty() {
                return Err("relay needs url and key".into());
            }
            let t = r.transport.as_str();
            if t != "direct" && t != "apps_script" && t != "google_chained" {
                return Err(format!("unknown relay transport `{t}`"));
            }
        }
        if self.local_doh.bind.ends_with(":53") || self.local_doh.bind.ends_with(":53/") {
            return Err("local_doh must not bind port 53".into());
        }
        Ok(())
    }
}
