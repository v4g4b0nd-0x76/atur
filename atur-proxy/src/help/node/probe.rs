//! TCP + optional HTTP-via-SOCKS latency probe for nodes.

use super::engines::{start_engine, stop_pid};
use super::store::{EngineMap, Node};
use std::collections::HashSet;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Default HTTP latency targets (lightweight endpoints).
pub const DEFAULT_LATENCY_URLS: &[&str] = &[
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://www.google.com/generate_204",
];

pub fn default_latency_urls() -> Vec<String> {
    DEFAULT_LATENCY_URLS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn probe_tcp(node: &Node, timeout: Duration) -> (bool, u64) {
    if node.server.is_empty() || node.port == 0 {
        return (false, 0);
    }
    let addr = format!("{}:{}", node.server, node.port);
    let start = Instant::now();
    match addr.to_socket_addrs() {
        Ok(mut iter) => {
            let Some(sa) = iter.next() else {
                return (false, start.elapsed().as_millis() as u64);
            };
            match TcpStream::connect_timeout(&sa, timeout) {
                Ok(_) => (true, start.elapsed().as_millis() as u64),
                Err(_) => (false, start.elapsed().as_millis() as u64),
            }
        }
        Err(_) => {
            if let Ok(sa) = format!("{}:{}", node.server, node.port).parse::<SocketAddr>() {
                match TcpStream::connect_timeout(&sa, timeout) {
                    Ok(_) => (true, start.elapsed().as_millis() as u64),
                    Err(_) => (false, start.elapsed().as_millis() as u64),
                }
            } else {
                (false, start.elapsed().as_millis() as u64)
            }
        }
    }
}

/// Backward-compatible alias.
pub fn probe_node(node: &Node, timeout: Duration) -> (bool, u64) {
    probe_tcp(node, timeout)
}

pub fn rank_nodes(nodes: &mut [Node], timeout: Duration) {
    for n in nodes.iter_mut() {
        let (ok, ms) = probe_tcp(n, timeout);
        n.last_ok = ok;
        n.latency_ms = Some(ms);
    }
    sort_by_latency(nodes, None);
}

fn sort_by_latency(nodes: &mut [Node], http_ok: Option<&HashSet<String>>) {
    nodes.sort_by(|a, b| {
        if let Some(set) = http_ok {
            let ah = set.contains(&a.id);
            let bh = set.contains(&b.id);
            match (ah, bh) {
                (true, false) => return std::cmp::Ordering::Less,
                (false, true) => return std::cmp::Ordering::Greater,
                _ => {}
            }
        }
        match (a.last_ok, b.last_ok) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a
                .latency_ms
                .unwrap_or(u64::MAX)
                .cmp(&b.latency_ms.unwrap_or(u64::MAX)),
        }
    });
}

pub fn best_node(nodes: &[Node]) -> Option<&Node> {
    nodes.iter().find(|n| n.last_ok).or_else(|| nodes.first())
}

pub struct LatencyProbeOpts {
    pub timeout: Duration,
    /// Max nodes to HTTP-probe after TCP (0 = all TCP-ok).
    pub http_limit: usize,
    pub urls: Vec<String>,
    /// Ephemeral SOCKS base port (each probe uses base + i).
    pub socks_base: u16,
}

impl Default for LatencyProbeOpts {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            http_limit: 25,
            urls: default_latency_urls(),
            socks_base: 12100,
        }
    }
}

/// TCP-rank all nodes, then HTTP GET `urls` through a temporary SOCKS for top TCP-ok nodes.
/// Persisted `latency_ms` becomes the best successful HTTP RTT when latency succeeds.
pub async fn rank_nodes_with_latency(
    nodes: &mut [Node],
    engines: &EngineMap,
    tcp_timeout: Duration,
    opts: &LatencyProbeOpts,
) -> Vec<String> {
    let mut notes = Vec::new();
    rank_nodes(nodes, tcp_timeout);

    let urls = if opts.urls.is_empty() {
        default_latency_urls()
    } else {
        opts.urls.clone()
    };
    notes.push(format!("latency targets: {}", urls.join(", ")));

    let tcp_ok: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.last_ok)
        .map(|(i, _)| i)
        .collect();
    let limit = if opts.http_limit == 0 {
        tcp_ok.len()
    } else {
        opts.http_limit.min(tcp_ok.len())
    };
    notes.push(format!(
        "HTTP latency probe: {limit}/{} TCP-ok nodes",
        tcp_ok.len()
    ));

    let mut http_ok_ids = HashSet::new();
    let mut http_ok_count = 0u32;

    for (j, &idx) in tcp_ok.iter().take(limit).enumerate() {
        let port = opts.socks_base.saturating_add(j as u16);
        let node = nodes[idx].clone();
        match http_latency_one(&node, engines, port, &urls, opts.timeout).await {
            Ok(ms) => {
                nodes[idx].last_ok = true;
                nodes[idx].latency_ms = Some(ms);
                http_ok_ids.insert(node.id.clone());
                http_ok_count += 1;
            }
            Err(e) => {
                // Keep TCP last_ok / latency; HTTP failures just don't get priority.
                notes.push(format!("  {} HTTP fail: {e}", node.name));
            }
        }
    }

    notes.push(format!("HTTP latency OK: {http_ok_count}/{limit}"));
    sort_by_latency(nodes, Some(&http_ok_ids));
    notes
}

fn wait_socks_ready(port: u16, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    let addr = format!("127.0.0.1:{port}");
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return true;
        }
        let _ = addr;
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

async fn http_latency_one(
    node: &Node,
    engines: &EngineMap,
    socks_port: u16,
    urls: &[String],
    timeout: Duration,
) -> Result<u64, String> {
    let mut proc = start_engine(node, engines, socks_port)?;
    if !wait_socks_ready(socks_port, Duration::from_secs(3)) {
        let pid = proc.child.id();
        let _ = proc.child.kill();
        let _ = proc.child.wait();
        stop_pid(pid);
        return Err("SOCKS inbound not ready".into());
    }
    // Extra settle for outbound dial
    tokio::time::sleep(Duration::from_millis(400)).await;

    let proxy_url = format!("socks5h://127.0.0.1:{socks_port}");
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .proxy(reqwest::Proxy::all(&proxy_url).map_err(|e| e.to_string())?)
        .redirect(reqwest::redirect::Policy::limited(3))
        .danger_accept_invalid_certs(false)
        .build()
        .map_err(|e| e.to_string())?;

    let mut best: Option<u64> = None;
    let mut errors = Vec::new();
    for url in urls {
        let start = Instant::now();
        match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let _ = resp.bytes().await;
                // generate_204 → 204; cdn-cgi/trace → 200; accept any finished exchange
                if status.is_success() || status.as_u16() == 204 {
                    let ms = start.elapsed().as_millis() as u64;
                    best = Some(best.map_or(ms, |b| b.min(ms)));
                } else {
                    errors.push(format!("{url}: HTTP {status}"));
                }
            }
            Err(e) => {
                errors.push(format!("{url}: {e}"));
            }
        }
    }

    let pid = proc.child.id();
    let _ = proc.child.kill();
    let _ = proc.child.wait();
    stop_pid(pid);

    best.ok_or_else(|| errors.join("; "))
}
