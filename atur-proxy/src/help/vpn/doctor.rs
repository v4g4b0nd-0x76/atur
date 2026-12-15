//! Diagnose VPN / netns / engine helper failures.

use crate::AturError;
use crate::help::cli::{print_dim, print_header, print_ok, print_warn, println_kv};
use crate::help::node::engines::engines_status;
use crate::help::node::store::load;
use crate::help::vpn::netns::{self, DEFAULT_NS, HOST_VETH};
use crate::help::vpn::providers::{all_providers, discover_tunnel_ifaces, which};

pub fn run_doctor() -> Result<(), AturError> {
    print_header("vpn doctor");

    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        println_kv("euid", euid.to_string());
        if euid != 0 {
            print_dim("system/netns mode needs root; isolated node connect does not");
        }
    }

    #[cfg(target_os = "linux")]
    {
        let ip = which("ip").is_some();
        println_kv("iproute2", if ip { "ok" } else { "missing" });
        if !ip {
            print_warn("`ip` not on PATH — netns helpers will fail");
        }
        println_kv(
            "netns",
            if netns::ns_exists(DEFAULT_NS) {
                format!("present ({DEFAULT_NS})")
            } else {
                "absent".into()
            },
        );
        let veth = std::path::Path::new(&format!("/sys/class/net/{HOST_VETH}")).exists();
        println_kv("host_veth", if veth { HOST_VETH } else { "absent" });
    }

    #[cfg(target_os = "macos")]
    {
        print_dim("macOS: isolated node mode is supported; --system is unsupported / experimental");
        println_kv("system_tunnel", "unsupported (prefer isolated)");
    }

    let store = load().unwrap_or_default();
    print_header("engines");
    for (k, v) in engines_status(&store.engines) {
        println_kv(k, v);
    }
    println_kv("nodes", store.nodes.len().to_string());
    println_kv("subscriptions", store.subscriptions.len().to_string());
    if let Some(up) = &store.active_upstream {
        println_kv("active_upstream", up);
    }

    print_header("providers");
    for p in all_providers() {
        let installed = if p.detect_installed() {
            "installed"
        } else {
            "missing"
        };
        println_kv(p.name(), installed);
        if !p.detect_installed() {
            print_dim(format!("  hint: {}", p.login_hint()));
        }
    }

    let ifaces = discover_tunnel_ifaces();
    if ifaces.is_empty() {
        print_dim("no TUN/utun/wg interfaces detected");
    } else {
        println_kv("tunnel_ifaces", ifaces.join(", "));
    }

    print_header("network conflicts");
    let warns = crate::help::node::netguard::conflict_warnings();
    if warns.is_empty() {
        print_ok("no foreign TUN / policy-routing conflict detected");
    } else {
        for w in &warns {
            print_warn(w);
        }
        print_dim(
            "atur isolated mode does NOT create singbox_tun — that comes from v2rayN/sing-box System proxy",
        );
        print_dim(
            "disable System/TUN in v2rayN, or set [engines] egress_iface = \"enp4s0\" in nodes.toml",
        );
        if let Some(dev) = crate::help::node::netguard::default_route_iface() {
            println_kv("default_route_iface", dev);
        }
    }

    print_ok("doctor complete");
    Ok(())
}
