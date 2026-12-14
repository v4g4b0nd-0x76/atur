//! Throughput bench: origin ← atur SOCKS5 ← concurrent CONNECT clients.
//!
//! Usage:
//!   cargo run -p atur-proxy --release --example bench_socks_proxy -- 64 8 1
//!     args: [CONCURRENCY] [DURATION_SECS] [WORKERS]
//!
//! Set `ACL=1` to force the host-ACL policy path (deny list present but unused).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use atur_proxy::help::config::AturConf;
use atur_proxy::help::system::EgressPlan;
use atur_proxy::net::listen::{bind_tcp_listener, start_socks_proxy};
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
    tokio::spawn(origin_echo(origin));

    let probe = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), "socks bench")
        .expect("probe");
    let proxy_port = probe.local_addr().unwrap().as_socket().unwrap().port();
    drop(probe);

    let cancel = CancellationToken::new();
    let mut atur = AturConf::default();
    atur.socks_proxy.listen = format!("127.0.0.1:{proxy_port}");
    atur.socks_proxy.workers = worker_count;
    atur.http_proxy.listen.clear(); // HTTP unused in this bench
    if force_acl {
        atur.socks_proxy.policy.deny_hosts = vec!["__bench_acl_force__".into()];
    }
    let plan = EgressPlan::from_policy(&atur.socks_proxy.policy).expect("egress");
    let conf = Arc::new(ArcSwap::from_pointee(atur));
    let egress = Arc::new(ArcSwap::from_pointee(plan));
    let workers = start_socks_proxy(Arc::clone(&conf), Arc::clone(&egress), cancel.clone())
        .expect("start socks");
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
        "bench: socks={proxy_addr} origin={origin_addr} concurrency={concurrency} duration={duration_secs}s workers={worker_count} mode={mode}"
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
    println!("ok_connects:    {ok_n}");
    println!("err_connects:   {err_n}");
    println!("elapsed_sec:    {elapsed:.3}");
    println!("connects_per_s: {rps:.0}");
    println!("concurrency:    {concurrency}");
    println!("workers:        {worker_count}");
}

async fn origin_echo(listener: TcpListener) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(_) => return,
                };
                if sock.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        });
    }
}

async fn client_loop(
    proxy: SocketAddr,
    origin: SocketAddr,
    ok: Arc<AtomicU64>,
    err: Arc<AtomicU64>,
    stop: CancellationToken,
) {
    while !stop.is_cancelled() {
        match one_socks_roundtrip(proxy, origin).await {
            Ok(()) => {
                ok.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                err.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

async fn one_socks_roundtrip(proxy: SocketAddr, dest: SocketAddr) -> Result<(), ()> {
    let mut s = TcpStream::connect(proxy).await.map_err(|_| ())?;
    let _ = s.set_nodelay(true);

    s.write_all(&[0x05, 0x01, 0x00]).await.map_err(|_| ())?;
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.map_err(|_| ())?;
    if m != [0x05, 0x00] {
        return Err(());
    }

    let SocketAddr::V4(v4) = dest else {
        return Err(());
    };
    let mut req = [0u8; 10];
    req[0] = 0x05;
    req[1] = 0x01;
    req[3] = 0x01;
    req[4..8].copy_from_slice(&v4.ip().octets());
    req[8..10].copy_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.map_err(|_| ())?;

    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.map_err(|_| ())?;
    if rep[1] != 0x00 {
        return Err(());
    }

    s.write_all(b"ping").await.map_err(|_| ())?;
    let mut out = [0u8; 4];
    s.read_exact(&mut out).await.map_err(|_| ())?;
    if &out != b"ping" {
        return Err(());
    }
    Ok(())
}
