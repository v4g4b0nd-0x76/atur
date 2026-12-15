//! Persisted node + subscription store (`~/.config/atur/nodes.toml`).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vmess,
    Vless,
    Shadowsocks,
    Trojan,
    Socks,
    Hysteria2,
    Wireguard,
    Custom,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Shadowsocks => "shadowsocks",
            Self::Trojan => "trojan",
            Self::Socks => "socks",
            Self::Hysteria2 => "hysteria2",
            Self::Wireguard => "wireguard",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "vmess" => Some(Self::Vmess),
            "vless" => Some(Self::Vless),
            "ss" | "shadowsocks" => Some(Self::Shadowsocks),
            "trojan" => Some(Self::Trojan),
            "socks" | "socks5" => Some(Self::Socks),
            "hy2" | "hysteria2" | "hysteria" => Some(Self::Hysteria2),
            "wg" | "wireguard" => Some(Self::Wireguard),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Xray,
    SingBox,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "xray" | "xray-core" => Some(Self::Xray),
            "sing-box" | "singbox" | "sb" => Some(Self::SingBox),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineMap {
    #[serde(default = "default_xray")]
    pub vmess: String,
    #[serde(default = "default_xray")]
    pub vless: String,
    #[serde(default = "default_xray")]
    pub shadowsocks: String,
    #[serde(default = "default_xray")]
    pub trojan: String,
    #[serde(default = "default_xray")]
    pub socks: String,
    #[serde(default = "default_singbox")]
    pub hysteria2: String,
    #[serde(default = "default_singbox")]
    pub wireguard: String,
    #[serde(default = "default_xray")]
    pub custom: String,
    #[serde(default)]
    pub xray_bin: String,
    #[serde(default)]
    pub singbox_bin: String,
    /// Force engine outbound onto this NIC (e.g. `enp4s0`) so traffic
    /// bypasses a foreign TUN (v2rayN/sing-box system mode). Empty = auto.
    #[serde(default)]
    pub egress_iface: String,
}

fn default_xray() -> String {
    "xray".into()
}
fn default_singbox() -> String {
    "sing-box".into()
}

impl Default for EngineMap {
    fn default() -> Self {
        Self {
            vmess: default_xray(),
            vless: default_xray(),
            shadowsocks: default_xray(),
            trojan: default_xray(),
            socks: default_xray(),
            hysteria2: default_singbox(),
            wireguard: default_singbox(),
            custom: default_xray(),
            xray_bin: String::new(),
            singbox_bin: String::new(),
            egress_iface: String::new(),
        }
    }
}

impl EngineMap {
    pub fn for_protocol(&self, p: &Protocol) -> EngineKind {
        let s = match p {
            Protocol::Vmess => &self.vmess,
            Protocol::Vless => &self.vless,
            Protocol::Shadowsocks => &self.shadowsocks,
            Protocol::Trojan => &self.trojan,
            Protocol::Socks => &self.socks,
            Protocol::Hysteria2 => &self.hysteria2,
            Protocol::Wireguard => &self.wireguard,
            Protocol::Custom => &self.custom,
        };
        EngineKind::parse(s).unwrap_or(EngineKind::Xray)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeConf {
    #[serde(default = "default_isolated")]
    pub default: String,
    #[serde(default = "default_true")]
    pub system_requires_flag: bool,
}

fn default_isolated() -> String {
    "isolated".into()
}
fn default_true() -> bool {
    true
}

impl Default for ModeConf {
    fn default() -> Self {
        Self {
            default: default_isolated(),
            system_requires_flag: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub last_fetch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub raw: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub last_ok: bool,
    #[serde(default)]
    pub subscription: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeStore {
    #[serde(default)]
    pub engines: EngineMap,
    #[serde(default)]
    pub mode: ModeConf,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub nodes: Vec<Node>,
    /// Active isolated engine listen addr (socks5).
    #[serde(default)]
    pub active_upstream: Option<String>,
    #[serde(default)]
    pub active_node_id: Option<String>,
    #[serde(default)]
    pub active_engine_pid: Option<u32>,
}

pub fn config_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".config/atur");
    }
    PathBuf::from(".config/atur")
}

pub fn store_path() -> PathBuf {
    config_dir().join("nodes.toml")
}

pub fn state_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".local/share/atur");
    }
    PathBuf::from(".local/share/atur")
}

pub fn engines_dir() -> PathBuf {
    state_dir().join("engines")
}

pub fn load() -> Result<NodeStore, String> {
    let path = store_path();
    if !path.is_file() {
        return Ok(NodeStore::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn save(store: &NodeStore) -> Result<(), String> {
    let path = store_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let raw = toml::to_string_pretty(store).map_err(|e| e.to_string())?;
    fs::write(&path, raw).map_err(|e| e.to_string())
}

pub fn node_id_for(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(raw.as_bytes());
    hex::encode(h.finalize())[..12].to_string()
}

pub fn upsert_node(store: &mut NodeStore, mut node: Node) {
    if let Some(existing) = store.nodes.iter_mut().find(|n| n.id == node.id) {
        node.latency_ms = existing.latency_ms.or(node.latency_ms);
        *existing = node;
    } else {
        store.nodes.push(node);
    }
}

pub fn ensure_dirs() -> Result<(), String> {
    fs::create_dir_all(config_dir()).map_err(|e| e.to_string())?;
    fs::create_dir_all(engines_dir()).map_err(|e| e.to_string())?;
    fs::create_dir_all(state_dir().join("run")).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn run_dir() -> PathBuf {
    state_dir().join("run")
}

pub fn write_runtime_file(name: &str, contents: &str) -> Result<PathBuf, String> {
    ensure_dirs()?;
    let path = run_dir().join(name);
    fs::write(&path, contents).map_err(|e| e.to_string())?;
    Ok(path)
}

pub fn path_display(p: &Path) -> String {
    p.display().to_string()
}
