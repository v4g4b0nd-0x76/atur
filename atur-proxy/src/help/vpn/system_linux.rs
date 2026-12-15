//! Optional Linux system-wide / netns path with explicit consent.

use crate::AturError;
use crate::help::cli::{print_dim, print_ok, println_cmd_example, println_kv};
use crate::help::node::probe::{best_node, rank_nodes};
use crate::help::node::runtime::connect_isolated;
use crate::help::node::store::{load, save};
use crate::help::vpn::netns::{self, DEFAULT_NS};
use crate::help::vpn::providers::{
    discover_tunnel_ifaces, windscribe_connect, windscribe_connect_best,
};
use crate::help::wait_anim::{with_wait, with_wait_async};
use std::time::Duration;

pub async fn up_with_best_node(consented: bool) -> Result<(), AturError> {
    if !consented {
        return Err(AturError::config("missing --i-understand-system-tunnel"));
    }
    netns::require_root().map_err(AturError::config)?;
    print_dim("WARNING: system tunnel may alter routing; isolated mode is safer.");
    // Bring up netns plumbing; run isolated engine on host first (practical),
    // then document binding atur with --outbound-interface to TUN inside ns as next step.
    netns::setup_veth(DEFAULT_NS).map_err(AturError::config)?;
    print_ok(format!(
        "netns `{DEFAULT_NS}` + veth ready (10.200.0.1 ↔ 10.200.0.2)"
    ));

    let mut store = load().map_err(AturError::config)?;
    if store.nodes.is_empty() {
        print_dim("no v2ray nodes — netns is up; add nodes or use --provider windscribe");
        println_kv("host_veth", "10.200.0.1");
        return Ok(());
    }
    with_wait("ranking nodes…", || {
        rank_nodes(&mut store.nodes, Duration::from_secs(3));
        Ok::<(), AturError>(())
    })?;
    save(&store).map_err(AturError::config)?;
    let node = best_node(&store.nodes)
        .cloned()
        .ok_or_else(|| AturError::config("no nodes"))?;
    // Still start isolated SOCKS on host; full move of engine into ns is follow-up hardening.
    let label = format!("connecting {}…", node.name);
    let msg = with_wait_async(&label, || async {
        connect_isolated(&mut store, &node)
            .await
            .map_err(AturError::config)
    })
    .await?;
    print_ok(msg);
    print_dim("system mode currently prepares netns + starts isolated engine on host.");
    print_dim(
        "Point atur at the SOCKS upstream; bind --outbound-interface to VPN TUN when present.",
    );
    println_cmd_example("atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5");
    let ifaces = discover_tunnel_ifaces();
    if !ifaces.is_empty() {
        println_kv("tunnel_ifaces", ifaces.join(", "));
    }
    Ok(())
}

pub fn up_windscribe(
    location: Option<&str>,
    system: bool,
    consented: bool,
) -> Result<(), AturError> {
    if system {
        if !consented {
            return Err(AturError::config_with_hint(
                "system tunnel refused",
                "pass --system --i-understand-system-tunnel (root). Windscribe may take host routes.",
            ));
        }
        netns::require_root().map_err(AturError::config)?;
        netns::setup_veth(DEFAULT_NS).map_err(AturError::config)?;
    }
    let use_best = location.is_some_and(|l| l.eq_ignore_ascii_case("best"));
    let label = if use_best {
        "windscribe connecting (best latency)…".into()
    } else {
        match location {
            Some(l) => format!("windscribe connecting ({l})…"),
            None => "windscribe connecting (last used)…".into(),
        }
    };
    let out = with_wait(&label, || {
        if use_best {
            windscribe_connect_best().map_err(AturError::config)
        } else {
            windscribe_connect(location).map_err(AturError::config)
        }
    })?;
    print_ok(format!("windscribe: {out}"));
    print_dim("windscribe: whole-host tunnel — NOT atur isolated SOCKS");
    print_dim("isolated: atur-proxy vpn down && atur-proxy vpn up --node-best");
    let ifaces = discover_tunnel_ifaces();
    if let Some(iface) = ifaces.first() {
        println_kv("tunnel_iface", iface);
        println_cmd_example(format!(
            "atur-proxy --outbound-interface {iface}   # optional; host already on VPN"
        ));
    } else {
        print_dim("no TUN detected yet — check windscribe-cli status / ip link");
    }
    Ok(())
}

pub fn down_system() -> Result<(), AturError> {
    let _ = crate::help::vpn::providers::windscribe_disconnect();
    let mut store = load().unwrap_or_default();
    let _ = crate::help::node::runtime::disconnect(&mut store);
    #[cfg(target_os = "linux")]
    {
        if netns::require_root().is_ok() {
            let _ = netns::delete_ns(DEFAULT_NS);
        }
    }
    print_ok("vpn/node teardown attempted");
    Ok(())
}

/// Hint for running atur inside the netns with a host-reachable listen IP.
pub fn publish_atur_in_ns_hint() {
    print_dim("spawn atur inside ns (host reaches 10.200.0.2):");
    println_cmd_example(
        "sudo ip netns exec atur-vpn atur-proxy --listen 10.200.0.2:8080 --socks-listen 10.200.0.2:1080",
    );
    println_cmd_example("curl -x http://10.200.0.2:8080 https://ifconfig.me");
}

/// Start atur-proxy inside netns bound to ns veth (requires root + binary on PATH).
pub fn spawn_atur_in_ns(extra_args: &[&str]) -> Result<(), AturError> {
    netns::require_root().map_err(AturError::config)?;
    netns::setup_veth(DEFAULT_NS).map_err(AturError::config)?;
    let bin = crate::help::vpn::providers::which("atur-proxy")
        .ok_or_else(|| AturError::config("atur-proxy not on PATH for netns exec"))?;
    let listen = "10.200.0.2:8080";
    let socks = "10.200.0.2:1080";
    let mut args: Vec<&str> = vec!["--listen", listen, "--socks-listen", socks, "--background"];
    args.extend_from_slice(extra_args);
    let args_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let args_ref: Vec<&str> = args_owned.iter().map(|s| s.as_str()).collect();
    netns::exec_in_ns(DEFAULT_NS, &bin.to_string_lossy(), &args_ref).map_err(AturError::config)?;
    print_ok(format!(
        "atur in ns `{DEFAULT_NS}` listen {listen} / {socks}"
    ));
    println_kv("host_reach", "http://10.200.0.2:8080");
    Ok(())
}
