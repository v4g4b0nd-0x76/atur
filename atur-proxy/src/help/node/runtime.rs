//! Isolated connect: start engine, record upstream in store.

use super::engines::{default_socks_port, start_engine, stop_pid};
use super::store::{Node, NodeStore, load, save};
use reqwest::Client;
use std::time::Duration;

pub async fn fetch_subscription(url: &str) -> Result<String, String> {
    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(url)
        .header(
            "user-agent",
            "atur-proxy/node (v2rayN-compatible subscription client)",
        )
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("subscription HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| e.to_string())
}

pub async fn connect_isolated(store: &mut NodeStore, node: &Node) -> Result<String, String> {
    // stop previous cleanly so :11080 is free
    if let Some(pid) = store.active_engine_pid.take() {
        stop_pid(pid);
    }
    store.active_upstream = None;
    store.active_node_id = None;
    let _ = save(store);

    let warnings = super::netguard::conflict_warnings();
    let egress = super::netguard::resolve_egress_iface(&store.engines.egress_iface);

    let port = default_socks_port();
    let proc = start_engine(node, &store.engines, port)?;
    let pid = proc.child.id();
    // leak child into background — detach by forgetting wait; keep pid
    std::mem::forget(proc.child);
    store.active_upstream = Some(proc.socks_addr.clone());
    store.active_node_id = Some(node.id.clone());
    store.active_engine_pid = Some(pid);
    save(store)?;

    let health = health_check_socks(&proc.socks_addr).await;
    let mut msg = format!(
        "connected node={} engine={} socks={} (point atur with --upstream {})",
        node.name,
        proc.kind.as_str(),
        proc.socks_addr,
        proc.socks_addr
    );
    if let Some(iface) = &egress {
        msg.push_str(&format!("\negress_iface: {iface} (bypass foreign TUN)"));
    }
    for w in warnings {
        msg.push_str(&format!("\nwarn: {w}"));
    }
    match health {
        Ok(ms) => {
            msg.push_str(&format!("\nhealth: OK cloudflare via SOCKS ({ms}ms)"));
        }
        Err(e) => {
            msg.push_str(&format!(
                "\nhealth: FAIL ({e}) — if v2rayN System/TUN is on, turn it OFF; then: node disconnect && node connect --best"
            ));
        }
    }
    Ok(msg)
}

/// Quick GET through the local SOCKS to confirm the outbound works.
async fn health_check_socks(socks_addr: &str) -> Result<u64, String> {
    let proxy_url = format!("socks5h://{socks_addr}");
    let client = Client::builder()
        .timeout(Duration::from_secs(12))
        .connect_timeout(Duration::from_secs(8))
        .proxy(reqwest::Proxy::all(&proxy_url).map_err(|e| e.to_string())?)
        .build()
        .map_err(|e| e.to_string())?;
    let start = std::time::Instant::now();
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    if !body.contains("ip=") && !body.contains("colo=") {
        return Err("unexpected trace body".into());
    }
    Ok(start.elapsed().as_millis() as u64)
}

pub fn disconnect(store: &mut NodeStore) -> Result<(), String> {
    if let Some(pid) = store.active_engine_pid.take() {
        stop_pid(pid);
    }
    store.active_upstream = None;
    store.active_node_id = None;
    save(store)?;
    Ok(())
}

pub fn status_lines() -> Result<Vec<String>, String> {
    let store = load()?;
    let mut lines = vec![
        format!("store: {}", super::store::store_path().display()),
        format!("nodes: {}", store.nodes.len()),
        format!("subscriptions: {}", store.subscriptions.len()),
        format!("mode.default: {}", store.mode.default),
    ];
    if let Some(id) = &store.active_node_id {
        lines.push(format!("active_node: {id}"));
    }
    if let Some(up) = &store.active_upstream {
        lines.push(format!("active_upstream: {up}"));
        let listening = up
            .parse::<std::net::SocketAddr>()
            .ok()
            .and_then(|sa| {
                std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(300)).ok()
            })
            .is_some();
        lines.push(format!(
            "socks_listening: {}",
            if listening {
                "yes"
            } else {
                "no (run node connect)"
            }
        ));
    }
    if let Some(pid) = store.active_engine_pid {
        lines.push(format!("engine_pid: {pid}"));
    }
    Ok(lines)
}
