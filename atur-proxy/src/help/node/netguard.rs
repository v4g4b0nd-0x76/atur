//! Detect foreign system tunnels that break atur's isolated SOCKS path.

use std::process::Command;

/// TUN/utun-like ifaces that are NOT created by atur isolated mode.
pub fn foreign_tunnel_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = Command::new("ip").args(["-br", "link"]).output() else {
            return out;
        };
        for line in String::from_utf8_lossy(&raw.stdout).lines() {
            let name = line.split_whitespace().next().unwrap_or("");
            let name = name.split('@').next().unwrap_or(name);
            let l = name.to_ascii_lowercase();
            if l == "atur0" || l.starts_with("veth") || l == "lo" || l.starts_with("br-") {
                continue;
            }
            if l.contains("singbox")
                || l.contains("tun")
                || l.starts_with("wg")
                || l.contains("meta")
                || l.contains("mihomo")
                || l.contains("clash")
            {
                // docker0 etc. skipped above; keep real VPN tuns
                if l == "docker0" {
                    continue;
                }
                out.push(name.to_string());
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(raw) = Command::new("ifconfig").arg("-l").output() else {
            return out;
        };
        for name in String::from_utf8_lossy(&raw.stdout).split_whitespace() {
            let l = name.to_ascii_lowercase();
            if l.starts_with("utun") || l.starts_with("ipsec") {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// Default route device from the main table (physical NIC), if any.
pub fn default_route_iface() -> Option<String> {
    let Ok(raw) = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
    else {
        return None;
    };
    let text = String::from_utf8_lossy(&raw.stdout);
    // default via x.x.x.x dev enp4s0 ...
    let mut parts = text.split_whitespace();
    while let Some(p) = parts.next() {
        if p == "dev" {
            return parts.next().map(|s| s.to_string());
        }
    }
    None
}

/// True when policy routing looks like sing-box / clash TUN hijack.
pub fn foreign_policy_routing() -> bool {
    let Ok(raw) = Command::new("ip").args(["rule", "list"]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw.stdout).to_ascii_lowercase();
    text.contains("singbox")
        || text.contains("lookup 2022")
        || text.contains("suppress_prefixlength")
}

/// Pick iface for engine sockopt: explicit config, else physical default when TUN present.
pub fn resolve_egress_iface(configured: &str) -> Option<String> {
    let c = configured.trim();
    if !c.is_empty() {
        return Some(c.to_string());
    }
    let foreign = foreign_tunnel_ifaces();
    if foreign.is_empty() && !foreign_policy_routing() {
        return None;
    }
    default_route_iface().filter(|d| {
        let l = d.to_ascii_lowercase();
        !foreign.iter().any(|f| f == d) && !l.contains("tun") && !l.contains("singbox")
    })
}

pub fn conflict_warnings() -> Vec<String> {
    let mut w = Vec::new();
    let foreign = foreign_tunnel_ifaces();
    if !foreign.is_empty() {
        w.push(format!(
            "foreign TUN up: {} — system VPN (v2rayN/sing-box) is hijacking routes",
            foreign.join(", ")
        ));
        w.push(
            "this makes atur node SOCKS fail (connection reset) and can feel like 'internet cut off'"
                .into(),
        );
        w.push(
            "fix: turn OFF v2rayN System/TUN proxy, or: atur will bind engine egress to your LAN NIC"
                .into(),
        );
    }
    if foreign_policy_routing() {
        w.push(
            "policy routing (table 2022 / suppress_prefixlength) detected — typical sing-box TUN"
                .into(),
        );
    }
    if let Some(dev) = resolve_egress_iface("") {
        w.push(format!(
            "atur will bind Xray/sing-box outbound to `{dev}` to bypass the TUN"
        ));
    }
    w
}
