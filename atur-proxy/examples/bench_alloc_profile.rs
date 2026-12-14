//! Allocation + phase-timing profile of the HTTP proxy hot path.
//!
//! Counts heap allocs via a wrapping global allocator while driving the full
//! listener stack (io_uring accept → parse → connect → rewrite → relay).
//!
//! Usage:
//!   cargo run -p atur-proxy --release --example bench_alloc_profile -- 2000

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use std::sync::Arc;

use arc_swap::ArcSwap;
use atur_proxy::help::config::AturConf;
use atur_proxy::help::system::EgressPlan;
use atur_proxy::net::listen::start_http_proxy;
use atur_proxy::net::proxy::{handle_proxy_stream, try_parse_http_request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

struct CountingAlloc;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static DEALLOCS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_allocs() {
    ALLOCS.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    DEALLOCS.store(0, Ordering::SeqCst);
}

fn snapshot() -> (u64, u64, u64) {
    (
        ALLOCS.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
        DEALLOCS.load(Ordering::SeqCst),
    )
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let iterations: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);

    // Quiet logging for alloc purity.
    let _ = atur_proxy::help::logger::init("error", false);

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(origin_server(origin));

    let probe =
        atur_proxy::net::listen::bind_http_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let proxy_port = probe.local_addr().unwrap().as_socket().unwrap().port();
    drop(probe);

    let cancel = CancellationToken::new();
    let mut atur = AturConf::default();
    atur.http_proxy.listen = format!("127.0.0.1:{proxy_port}");
    atur.http_proxy.workers = 1;
    let conf = Arc::new(ArcSwap::from_pointee(atur));
    let egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));
    let workers = start_http_proxy(Arc::clone(&conf), egress, cancel.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse().unwrap();

    let host = origin_addr.to_string();
    let req = format!(
        "GET http://{host}/bench HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
    );

    // Warmup (exclude from counts).
    for _ in 0..50 {
        let _ = one_request(proxy_addr, req.as_bytes()).await;
    }

    // --- Full-stack allocs/request ---
    reset_allocs();
    let t0 = Instant::now();
    let mut ok = 0u64;
    for _ in 0..iterations {
        if one_request(proxy_addr, req.as_bytes()).await.is_ok() {
            ok += 1;
        }
    }
    let full_elapsed = t0.elapsed();
    let (full_allocs, full_bytes, _) = snapshot();

    // --- Parse-only microbench ---
    let raw = req.as_bytes();
    reset_allocs();
    let t1 = Instant::now();
    for _ in 0..iterations {
        let _ = try_parse_http_request(raw).unwrap().unwrap();
    }
    let parse_elapsed = t1.elapsed();
    let (parse_allocs, parse_bytes, _) = snapshot();

    // --- Direct handler path (bypass io_uring accept): client→handler via TcpListener shim ---
    // Measures parse+connect+rewrite+copy without accept ring.
    let handler_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handler_addr = handler_listener.local_addr().unwrap();
    let hcancel = CancellationToken::new();
    let hcancel2 = hcancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = hcancel2.cancelled() => break,
                accepted = handler_listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        tokio::spawn(async move {
                            let _ = handle_proxy_stream(stream).await;
                        });
                    }
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    reset_allocs();
    let t2 = Instant::now();
    let mut ok_h = 0u64;
    for _ in 0..iterations {
        if one_request(handler_addr, req.as_bytes()).await.is_ok() {
            ok_h += 1;
        }
    }
    let handler_elapsed = t2.elapsed();
    let (handler_allocs, handler_bytes, _) = snapshot();

    cancel.cancel();
    hcancel.cancel();
    tokio::task::spawn_blocking(move || workers.join())
        .await
        .ok();

    let full_rps = ok as f64 / full_elapsed.as_secs_f64().max(1e-9);
    let handler_rps = ok_h as f64 / handler_elapsed.as_secs_f64().max(1e-9);

    println!("=== allocation / phase profile ===");
    println!("iterations:           {iterations}");
    println!("origin:               {origin_addr}");
    println!("proxy:                {proxy_addr}");
    println!();
    println!("--- parse only (try_parse_http_request) ---");
    println!(
        "allocs_total:         {parse_allocs}  ({:.1}/req)",
        parse_allocs as f64 / iterations as f64
    );
    println!(
        "alloc_bytes_total:    {parse_bytes}  ({:.0} B/req)",
        parse_bytes as f64 / iterations as f64
    );
    println!(
        "ns_per_req:           {:.0}",
        parse_elapsed.as_nanos() as f64 / iterations as f64
    );
    println!();
    println!("--- handler path (no io_uring accept) ---");
    println!("ok:                   {ok_h}/{iterations}");
    println!(
        "allocs_total:         {handler_allocs}  ({:.1}/req)",
        handler_allocs as f64 / iterations as f64
    );
    println!(
        "alloc_bytes_total:    {handler_bytes}  ({:.0} B/req)",
        handler_bytes as f64 / iterations as f64
    );
    println!("requests_per_s:       {handler_rps:.0}");
    println!();
    println!("--- full stack (io_uring accept + handler) ---");
    println!("ok:                   {ok}/{iterations}");
    println!(
        "allocs_total:         {full_allocs}  ({:.1}/req)",
        full_allocs as f64 / iterations as f64
    );
    println!(
        "alloc_bytes_total:    {full_bytes}  ({:.0} B/req)",
        full_bytes as f64 / iterations as f64
    );
    println!("requests_per_s:       {full_rps:.0}");
    println!();
    println!("note: alloc counts include client+origin tasks in-process (same process).");
}

async fn origin_server(listener: TcpListener) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK";
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(_) => return,
                };
                if !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    // Incomplete head — rare for this tiny request; bail.
                    return;
                }
                if sock.write_all(resp).await.is_err() {
                    return;
                }
            }
        });
    }
}

async fn one_request(proxy: SocketAddr, req: &[u8]) -> Result<(), ()> {
    let mut s = TcpStream::connect(proxy).await.map_err(|_| ())?;
    let _ = s.set_nodelay(true);
    s.write_all(req).await.map_err(|_| ())?;
    let mut buf = [0u8; 1024];
    let mut filled = 0usize;
    let header_end = loop {
        let n = s.read(&mut buf[filled..]).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        filled += n;
        if let Some(end) = buf[..filled]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
        {
            break end;
        }
        if filled >= buf.len() {
            return Err(());
        }
    };
    if filled < 12 || !buf.starts_with(b"HTTP/1.1 200") {
        return Err(());
    }
    let mut have = (filled - header_end) as u64;
    while have < 2 {
        let n = s.read(&mut buf).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        have += n as u64;
    }
    Ok(())
}
