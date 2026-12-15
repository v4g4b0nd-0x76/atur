//! Linux network namespace + veth helpers for optional system mode.

use std::process::Command;

pub const DEFAULT_NS: &str = "atur-vpn";
pub const HOST_VETH: &str = "atur0";
pub const NS_VETH: &str = "atur0";
pub const HOST_IP: &str = "10.200.0.1/30";
pub const NS_IP: &str = "10.200.0.2/30";

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!("{cmd} {:?} failed: {err}{stdout}", args));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn ns_exists(name: &str) -> bool {
    std::path::Path::new(&format!("/var/run/netns/{name}")).exists()
        || std::path::Path::new(&format!("/run/netns/{name}")).exists()
}

pub fn create_ns(name: &str) -> Result<(), String> {
    if ns_exists(name) {
        return Ok(());
    }
    run("ip", &["netns", "add", name])?;
    Ok(())
}

pub fn delete_ns(name: &str) -> Result<(), String> {
    if !ns_exists(name) {
        let _ = run("ip", &["link", "del", HOST_VETH]);
        return Ok(());
    }
    let _ = run("ip", &["link", "del", HOST_VETH]);
    run("ip", &["netns", "del", name])?;
    Ok(())
}

/// Create veth pair and address host/ns ends.
pub fn setup_veth(ns: &str) -> Result<(), String> {
    create_ns(ns)?;
    // idempotent cleanup of old veth
    let _ = run("ip", &["link", "del", HOST_VETH]);
    run(
        "ip",
        &[
            "link", "add", HOST_VETH, "type", "veth", "peer", "name", NS_VETH, "netns", ns,
        ],
    )?;
    run("ip", &["addr", "add", HOST_IP, "dev", HOST_VETH])?;
    run("ip", &["link", "set", HOST_VETH, "up"])?;
    run("ip", &["-n", ns, "addr", "add", NS_IP, "dev", NS_VETH])?;
    run("ip", &["-n", ns, "link", "set", NS_VETH, "up"])?;
    run("ip", &["-n", ns, "link", "set", "lo", "up"])?;
    Ok(())
}

pub fn exec_in_ns(ns: &str, bin: &str, args: &[&str]) -> Result<String, String> {
    let mut full = vec!["netns", "exec", ns, bin];
    full.extend_from_slice(args);
    run("ip", &full)
}

pub fn require_root() -> Result<(), String> {
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() } != 0 {
            return Err("root required (CAP_NET_ADMIN) for netns/system tunnel".into());
        }
    }
    Ok(())
}
