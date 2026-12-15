//! Legacy VPN CLI providers (alongside v2ray nodes).

use std::path::PathBuf;
use std::process::Command;

pub trait VpnProvider {
    fn name(&self) -> &'static str;
    fn detect_installed(&self) -> bool;
    fn login_hint(&self) -> &'static str;
    fn status_text(&self) -> String;
}

pub struct Windscribe;
pub struct Mullvad;
pub struct Wireguard;
pub struct GenericIface;

impl VpnProvider for Windscribe {
    fn name(&self) -> &'static str {
        "windscribe"
    }
    fn detect_installed(&self) -> bool {
        which("windscribe-cli").is_some()
    }
    fn login_hint(&self) -> &'static str {
        "windscribe-cli login · vpn up --provider windscribe --best (system-wide; warns)"
    }
    fn status_text(&self) -> String {
        run_capture("windscribe-cli", &["status"]).unwrap_or_else(|| "not installed".into())
    }
}

impl VpnProvider for Mullvad {
    fn name(&self) -> &'static str {
        "mullvad"
    }
    fn detect_installed(&self) -> bool {
        which("mullvad").is_some()
    }
    fn login_hint(&self) -> &'static str {
        "mullvad account login"
    }
    fn status_text(&self) -> String {
        run_capture("mullvad", &["status"]).unwrap_or_else(|| "not installed".into())
    }
}

impl VpnProvider for Wireguard {
    fn name(&self) -> &'static str {
        "wireguard"
    }
    fn detect_installed(&self) -> bool {
        which("wg").is_some() || which("wg-quick").is_some()
    }
    fn login_hint(&self) -> &'static str {
        "provide a .conf via: atur-proxy vpn up --provider wireguard --conf PATH"
    }
    fn status_text(&self) -> String {
        run_capture("wg", &["show"]).unwrap_or_else(|| "wg not installed".into())
    }
}

impl VpnProvider for GenericIface {
    fn name(&self) -> &'static str {
        "generic-iface"
    }
    fn detect_installed(&self) -> bool {
        true
    }
    fn login_hint(&self) -> &'static str {
        "atur-proxy vpn up --provider generic-iface --iface TUN"
    }
    fn status_text(&self) -> String {
        "pass --iface when bringing up".into()
    }
}

pub fn all_providers() -> Vec<Box<dyn VpnProvider>> {
    vec![
        Box::new(Windscribe),
        Box::new(Mullvad),
        Box::new(Wireguard),
        Box::new(GenericIface),
    ]
}

pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let c = dir.join(name);
        if c.is_file() {
            return Some(c);
        }
    }
    None
}

fn run_capture(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    if s.trim().is_empty() {
        s = String::from_utf8_lossy(&out.stderr).to_string();
    }
    Some(s.trim().to_string())
}

/// Connect via `windscribe-cli`.
///
/// - `None` → last used location (or Windscribe's best if none)
/// - `Some("best")` → Windscribe's latency-ranked **best** location for this network
/// - otherwise → country / city / nickname (case-insensitive)
pub fn windscribe_connect(location: Option<&str>) -> Result<String, String> {
    let mut args = vec!["connect".to_string()];
    if let Some(loc) = location {
        args.push(loc.to_string());
    }
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = Command::new("windscribe-cli")
        .args(&args_ref)
        .output()
        .map_err(|e| format!("windscribe-cli: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Windscribe's own best-location pick (latency for your network).
pub fn windscribe_connect_best() -> Result<String, String> {
    windscribe_connect(Some("best"))
}

pub fn windscribe_disconnect() -> Result<(), String> {
    let out = Command::new("windscribe-cli")
        .arg("disconnect")
        .output()
        .map_err(|e| format!("windscribe-cli: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(())
}

pub fn discover_tunnel_ifaces() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("ifconfig").arg("-l").output() else {
            return Vec::new();
        };
        return String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .filter(|name| {
                let l = name.to_ascii_lowercase();
                l.starts_with("utun") || l.contains("tun") || l.starts_with("wg")
            })
            .map(|s| s.to_string())
            .collect();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let Ok(out) = Command::new("ip").args(["-br", "link"]).output() else {
            return Vec::new();
        };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                let name = line.split_whitespace().next()?;
                let l = name.to_ascii_lowercase();
                if l.contains("tun")
                    || l.contains("wg")
                    || l.contains("wind")
                    || l.contains("utun")
                    || l.contains("singbox")
                    || l.starts_with("utun")
                {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect()
    }
}

pub fn mullvad_connect(location: Option<&str>) -> Result<String, String> {
    if which("mullvad").is_none() {
        return Err("mullvad CLI not found".into());
    }
    if let Some(loc) = location {
        let _ = Command::new("mullvad")
            .args(["relay", "set", "location", loc])
            .output();
    }
    let out = Command::new("mullvad")
        .arg("connect")
        .output()
        .map_err(|e| format!("mullvad: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn mullvad_disconnect() -> Result<(), String> {
    let out = Command::new("mullvad")
        .arg("disconnect")
        .output()
        .map_err(|e| format!("mullvad: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(())
}

pub fn wireguard_up(conf: &std::path::Path) -> Result<(), String> {
    if !conf.is_file() {
        return Err(format!("conf not found: {}", conf.display()));
    }
    let bin = which("wg-quick").ok_or_else(|| "wg-quick not found".to_string())?;
    let out = Command::new(bin)
        .arg("up")
        .arg(conf)
        .output()
        .map_err(|e| format!("wg-quick: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(())
}

pub fn wireguard_down(conf: &std::path::Path) -> Result<(), String> {
    let bin = which("wg-quick").ok_or_else(|| "wg-quick not found".to_string())?;
    let out = Command::new(bin)
        .arg("down")
        .arg(conf)
        .output()
        .map_err(|e| format!("wg-quick: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    Ok(())
}
