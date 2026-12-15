//! Persistent state for the managed Tor process.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const DEFAULT_SOCKS_PORT: u16 = 19050;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TorStore {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub socks_addr: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub tor_bin: Option<String>,
    #[serde(default)]
    pub pt_bin: Option<String>,
    #[serde(default)]
    pub torrc_path: Option<String>,
}

pub fn config_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".config/atur");
    }
    PathBuf::from(".config/atur")
}

pub fn store_path() -> PathBuf {
    config_dir().join("tor.toml")
}

pub fn state_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".local/share/atur/tor");
    }
    PathBuf::from(".local/share/atur/tor")
}

pub fn data_dir() -> PathBuf {
    state_dir().join("data")
}

pub fn torrc_path() -> PathBuf {
    state_dir().join("torrc")
}

pub fn tor_log_path() -> PathBuf {
    state_dir().join("tor.log")
}

pub fn load() -> Result<TorStore, String> {
    let path = store_path();
    if !path.is_file() {
        return Ok(TorStore::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
}

pub fn save(store: &TorStore) -> Result<(), String> {
    let path = store_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let raw = toml::to_string_pretty(store).map_err(|e| e.to_string())?;
    fs::write(&path, raw).map_err(|e| e.to_string())
}

pub fn ensure_dirs() -> Result<(), String> {
    fs::create_dir_all(state_dir()).map_err(|e| e.to_string())?;
    fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
    Ok(())
}
