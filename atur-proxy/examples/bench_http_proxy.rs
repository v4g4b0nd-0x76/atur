//! Throughput bench: origin ← atur HTTP proxy ← concurrent keep-alive clients.
//!
//! Usage:
//!   cargo run -p atur-proxy --release --example bench_http_proxy -- 64 8 1
//!     args: [CONCURRENCY] [DURATION_SECS] [WORKERS]
//!
//! Set `ACL=1` to force the host-ACL policy path (deny list present but unused).
//! Default / `ACL=0` uses the no-rules fast path.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use atur_proxy::help::config::AturConf;
use atur_proxy::net::egress::EgressPlan;
use atur_proxy::net::listen::start_http_proxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() {
    let concurrency: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let duration_secs: u64 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let worker_count: usize = std::env::args()
        .nth(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let force_acl = std::env::var("ACL")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let _ = atur_proxy::help::logger::init("error", true);

    let origin = TcpListener::bind("127.0.0.1:0").await.expect("origin bind");
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(origin_server(origin));

    let probe = atur_proxy::net::listen::bind_http_listener("127.0.0.1:0".parse().unwrap())
        .expect("probe");
    let proxy_port = probe.local_addr().unwrap().as_socket().unwrap().port();
    drop(probe);

    let cancel = CancellationToken::new();
    let mut atur = AturConf::default();
    atur.http_proxy.listen = format!("127.0.0.1:{proxy_port}");
    atur.http_proxy.workers = worker_count;
    if force_acl {
        // Non-matching deny entry: enables ACL path without rejecting bench traffic.
        atur.http_proxy.policy.deny_hosts = vec!["__bench_acl_force__".into()];
    }
    let plan = EgressPlan::from_policy(&atur.http_proxy.policy).expect("egress");
    let conf = Arc::new(ArcSwap::from_pointee(atur));
    let egress = Arc::new(ArcSwap::from_pointee(plan));
    let workers =
        start_http_proxy(Arc::clone(&conf), Arc::clone(&egress), cancel.clone()).expect("start proxy");
    tokio::time::sleep(Duration::from_millis(100)).await;

    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();
    let ok = Arc::new(AtomicU64::new(0));
    let err = Arc::new(AtomicU64::new(0));
    let stop = CancellationToken::new();

    let mut tasks = Vec::new();
    for _ in 0..concurrency {
        let ok = Arc::clone(&ok);
        let err = Arc::clone(&err);
        let stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            client_loop(proxy_addr, origin_addr, ok, err, stop).await;
        }));
    }

    let mode = if force_acl { "acl_path" } else { "fast_path" };
    println!(
        "bench: proxy={proxy_addr} origin={origin_addr} concurrency={concurrency} duration={duration_secs}s workers={worker_count} mode={mode} keepalive=1"
    );
    let started = Instant::now();
    tokio::time::sleep(Duration::from_secs(duration_secs)).await;
    stop.cancel();
    for t in tasks {
        let _ = t.await;
    }
    let elapsed = started.elapsed().as_secs_f64().max(0.001);

    cancel.cancel();
    tokio::task::spawn_blocking(move || workers.join())
        .await
        .ok();

    let ok_n = ok.load(Ordering::Relaxed);
    let err_n = err.load(Ordering::Relaxed);
    let rps = ok_n as f64 / elapsed;

    println!("--- results ---");
    println!("mode:           {mode}");
    println!("acl_active:     {}", force_acl);
    println!("ok_requests:    {ok_n}");
    println!("err_requests:   {err_n}");
    println!("elapsed_sec:    {elapsed:.3}");
    println!("requests_per_s: {rps:.0}");
    println!("concurrency:    {concurrency}");
    println!("workers:        {worker_count}");
}

async fn origin_server(listener: TcpListener) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let mut pending = 0usize;
            let body = b"OK";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            loop {
                let header_end = loop {
                    if let Some(end) = find_header_end(&buf[..pending]) {
                        break end;
                    }
                    if pending >= buf.len() {
                        return;
                    }
                    let n = match sock.read(&mut buf[pending..]).await {
                        Ok(0) => return,
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    pending += n;
                };

                if sock.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                if sock.write_all(body).await.is_err() {
                    return;
                }

                if header_end < pending {
                    buf.copy_within(header_end..pending, 0);
                    pending -= header_end;
                } else {
                    pending = 0;
                }
            }
        });
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

async fn client_loop(
    proxy: SocketAddr,
    origin: SocketAddr,
    ok: Arc<AtomicU64>,
    err: Arc<AtomicU64>,
    stop: CancellationToken,
) {
    let host = origin.to_string();
    let req = format!(
        "GET http://{host}/bench HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
    );

    while !stop.is_cancelled() {
        let mut s = match TcpStream::connect(proxy).await {
            Ok(s) => s,
            Err(_) => {
                err.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        let _ = s.set_nodelay(true);

        while !stop.is_cancelled() {
            match one_request_on(&mut s, req.as_bytes()).await {
                Ok(()) => {
                    ok.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    err.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

async fn one_request_on(s: &mut TcpStream, req: &[u8]) -> Result<(), ()> {
    s.write_all(req).await.map_err(|_| ())?;

    let mut buf = [0u8; 1024];
    let mut filled = 0usize;
    let header_end = loop {
        if filled >= buf.len() {
            return Err(());
        }
        let n = s.read(&mut buf[filled..]).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        filled += n;
        if let Some(end) = find_header_end(&buf[..filled]) {
            break end;
        }
    };

    if filled < 12 || !buf.starts_with(b"HTTP/1.1 200") {
        return Err(());
    }

    let cl = content_length(&buf[..header_end]).unwrap_or(0);
    let mut have = (filled - header_end) as u64;
    while have < cl {
        let n = s.read(&mut buf).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        have += n as u64;
    }
    Ok(())
}

fn content_length(head: &[u8]) -> Option<u64> {
    let head = std::str::from_utf8(head).ok()?;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                return value.trim().parse().ok();
            }
        }
    }
    None
}
