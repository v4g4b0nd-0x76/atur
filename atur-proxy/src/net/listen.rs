//! HTTP proxy listener: `socket2` bind + `io_uring` accept (completion-driven).
//!
//! Accept waits on the ring's registered eventfd via Tokio [`AsyncFd`] — no busy
//! poll / SQPOLL. Each worker runs on its own pinned `current_thread` runtime.

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;
use std::thread::JoinHandle;

use arc_swap::ArcSwap;
use io_uring::{opcode, types, IoUring};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::help::config::{resolve_worker_count, AturConf};
use crate::net::egress::EgressPlan;
use crate::net::proxy::{handle_proxy_stream_pooled, UpstreamPool};
use crate::net::runtime::{core_for_worker, spawn_pinned_current_thread};
use crate::AturError;

const URING_ENTRIES: u32 = 256;
const USERDATA_ACCEPT: u64 = 1;

/// Owns worker threads for the HTTP proxy dataplane.
pub struct HttpProxyWorkers {
    joins: Vec<JoinHandle<()>>,
}

impl HttpProxyWorkers {
    pub fn join(self) {
        for handle in self.joins {
            let _ = handle.join();
        }
    }
}

/// Bind a TCP listen socket and return the raw `socket2::Socket` (non-blocking,
/// `SO_REUSEADDR` + `SO_REUSEPORT`).
pub fn bind_http_listener(addr: SocketAddr) -> Result<Socket, AturError> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };

    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|e| {
        AturError::io_with_hint(
            format!("failed to create TCP socket for {addr}: {e}"),
            "check that IPv4/IPv6 is available on this host",
        )
    })?;

    socket.set_reuse_address(true).map_err(|e| {
        AturError::io(format!("failed to set SO_REUSEADDR on {addr}: {e}"))
    })?;

    // Linux: allow one listen socket per worker on the same port.
    #[cfg(target_os = "linux")]
    socket.set_reuse_port(true).map_err(|e| {
        AturError::io(format!("failed to set SO_REUSEPORT on {addr}: {e}"))
    })?;

    socket.set_nonblocking(true).map_err(|e| {
        AturError::io(format!("failed to set O_NONBLOCK on {addr}: {e}"))
    })?;

    socket
        .bind(&SockAddr::from(addr))
        .map_err(|e| {
            AturError::io_with_hint(
                format!("failed to bind HTTP proxy on {addr}: {e}"),
                "choose a free port or run with privileges for low ports",
            )
        })?;

    socket.listen(1024).map_err(|e| {
        AturError::io(format!("failed to listen on {addr}: {e}"))
    })?;

    Ok(socket)
}

/// Start pinned workers from a live config handle.
///
/// Listen address and worker count are taken from the current snapshot at start.
/// Per-request policy reads `conf` via [`ArcSwap`]; egress uses the pre-resolved plan.
pub fn start_http_proxy(
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    cancel: CancellationToken,
) -> Result<HttpProxyWorkers, AturError> {
    let snap = conf.load();
    let addr: SocketAddr = snap.http_proxy.listen.parse().map_err(|e| {
        AturError::config_with_hint(
            format!("invalid http_proxy.listen `{}`: {e}", snap.http_proxy.listen),
            "use an address like `0.0.0.0:8080`",
        )
    })?;

    let workers = resolve_worker_count(snap.http_proxy.workers);
    let cores = snap.http_proxy.cores.clone();
    let mut joins = Vec::with_capacity(workers);

    for idx in 0..workers {
        let core_id = core_for_worker(idx, &cores);
        // One cancel token per worker (accept loop only — not passed into connections).
        let cancel = cancel.child_token();
        let conf = Arc::clone(&conf);
        let egress = Arc::clone(&egress);
        let name = format!("http-worker-{idx}");

        let handle = spawn_pinned_current_thread(name, core_id, move || {
            worker_main(idx, core_id, addr, cancel, conf, egress)
        })?;

        joins.push(handle);
    }

    info!(%addr, workers, "HTTP proxy listeners starting");
    Ok(HttpProxyWorkers { joins })
}

async fn worker_main(
    worker_idx: usize,
    core_id: usize,
    addr: SocketAddr,
    cancel: CancellationToken,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) {
    let listener = match bind_http_listener(addr) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, worker = worker_idx, "bind failed");
            return;
        }
    };

    let listen_fd = listener.as_raw_fd();
    info!(
        worker = worker_idx,
        core = core_id,
        %addr,
        fd = listen_fd,
        "HTTP proxy worker listening (io_uring accept)"
    );

    let mut ring = match IoUring::new(URING_ENTRIES) {
        Ok(r) => r,
        Err(e) => {
            error!(error = %e, worker = worker_idx, "io_uring init failed");
            return;
        }
    };

    let eventfd = match create_eventfd() {
        Ok(fd) => fd,
        Err(e) => {
            error!(error = %e, worker = worker_idx, "eventfd create failed");
            return;
        }
    };

    if let Err(e) = ring.submitter().register_eventfd(eventfd.as_raw_fd()) {
        error!(error = %e, worker = worker_idx, "io_uring register_eventfd failed");
        return;
    }

    // SAFETY: `eventfd` is a valid OwnedFd we exclusively own for this worker.
    let async_efd = match unsafe { AsyncFd::register(eventfd) } {
        Ok(a) => a,
        Err(e) => {
            error!(error = %e, worker = worker_idx, "AsyncFd register failed");
            return;
        }
    };

    // Keep the listen socket alive for the loop lifetime.
    let _listener = listener;
    let pool = UpstreamPool::new(64);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                info!(worker = worker_idx, "HTTP proxy worker shutting down");
                break;
            }
            accepted = accept_one(&mut ring, &async_efd, listen_fd) => {
                match accepted {
                    Ok(conn_fd) => {
                        let pool = pool.clone();
                        let conf = Arc::clone(&conf);
                        let egress = Arc::clone(&egress);
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(conn_fd, pool, conf, egress).await {
                                warn!(error = %e, "connection handler error");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, worker = worker_idx, "accept failed");
                    }
                }
            }
        }
    }
}

/// Completion-driven accept: submit `Accept`, await eventfd readability, harvest CQE.
///
/// Important: `AsyncFd` is edge-triggered. If we drain the eventfd and call
/// `clear_ready()` while a CQE is already (or becomes) visible in the CQ without
/// a further eventfd write, the next `readable().await` can hang forever. Always
/// harvest the CQ *before* waiting and again after each wake, and only clear
/// readiness when the CQ is empty.
async fn accept_one(
    ring: &mut IoUring,
    async_efd: &AsyncFd<OwnedFd>,
    listen_fd: RawFd,
) -> Result<RawFd, AturError> {
    let accept = opcode::Accept::new(types::Fd(listen_fd), ptr::null_mut(), ptr::null_mut())
        .build()
        .user_data(USERDATA_ACCEPT);

    // SAFETY: accept SQE pointers are null (kernel ignores peer addr); entry lives until push.
    unsafe {
        ring.submission()
            .push(&accept)
            .map_err(|e| AturError::io(format!("io_uring SQ push failed: {e}")))?;
    }

    ring.submit()
        .map_err(|e| AturError::io(format!("io_uring submit failed: {e}")))?;

    // Fast path: Accept may complete before we sleep (and may not need a wake).
    if let Some(fd) = take_accept_cqe(ring)? {
        return Ok(fd);
    }

    loop {
        let mut guard = async_efd
            .readable()
            .await
            .map_err(|e| AturError::io(format!("eventfd wait failed: {e}")))?;

        clear_eventfd(async_efd.get_ref().as_raw_fd())?;

        // Harvest after the notification *before* clear_ready. A CQE already in
        // the ring will not generate another eventfd edge once drained.
        if let Some(fd) = take_accept_cqe(ring)? {
            guard.clear_ready();
            return Ok(fd);
        }

        // Spurious wake or stale eventfd count: drop readiness and wait for a
        // new edge. A real completion will write eventfd again.
        guard.clear_ready();
    }
}

/// Sync the CQ and take one Accept completion, if present.
fn take_accept_cqe(ring: &mut IoUring) -> Result<Option<RawFd>, AturError> {
    let mut cq = ring.completion();
    cq.sync();
    let Some(cqe) = cq.next() else {
        return Ok(None);
    };
    // We only submit Accept with this userdata on this ring.
    debug_assert_eq!(cqe.user_data(), USERDATA_ACCEPT);
    let result = cqe.result();
    if result < 0 {
        return Err(AturError::io(format!(
            "io_uring Accept failed: {}",
            std::io::Error::from_raw_os_error(-result)
        )));
    }
    Ok(Some(result))
}

async fn handle_connection(
    fd: RawFd,
    pool: UpstreamPool,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    // SAFETY: fd was just accepted from io_uring and is exclusively owned here.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| AturError::io(format!("set_nonblocking on accepted fd failed: {e}")))?;

    let stream = TcpStream::from_std(std_stream)
        .map_err(|e| AturError::io(format!("tokio TcpStream::from_std failed: {e}")))?;
    let _ = stream.set_nodelay(true);

    handle_proxy_stream_pooled(stream, pool, conf, egress).await
}

fn create_eventfd() -> Result<OwnedFd, AturError> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(AturError::io(format!(
            "eventfd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: fd is a valid eventfd we exclusively own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn clear_eventfd(fd: RawFd) -> Result<(), AturError> {
    let mut buf = [0u8; 8];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(());
        }
        return Err(AturError::io(format!("eventfd read failed: {err}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::help::config::AturConf;
    use std::time::Duration;

    fn test_conf(listen: impl Into<String>, workers: usize) -> Arc<ArcSwap<AturConf>> {
        let mut conf = AturConf::default();
        conf.http_proxy.listen = listen.into();
        conf.http_proxy.workers = workers;
        Arc::new(ArcSwap::from_pointee(conf))
    }

    fn empty_egress() -> Arc<ArcSwap<EgressPlan>> {
        Arc::new(ArcSwap::from_pointee(EgressPlan::default()))
    }

    #[test]
    fn bind_http_listener_on_ephemeral_port() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock = bind_http_listener(addr).expect("bind");
        let local = sock.local_addr().expect("local_addr");
        let bound: SocketAddr = local.as_socket().expect("socket addr");
        assert_ne!(bound.port(), 0);
    }

    #[test]
    fn start_http_proxy_rejects_bad_listen() {
        let conf = test_conf("not-an-addr", 1);
        let result = start_http_proxy(conf, empty_egress(), CancellationToken::new());
        let Err(err) = result else {
            panic!("expected invalid listen to fail");
        };
        assert!(matches!(err.kind(), crate::AturErrorKind::Config));
    }

    #[test]
    fn start_http_proxy_spawns_and_shuts_down() {
        let probe = bind_http_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = probe.local_addr().unwrap().as_socket().unwrap().port();
        drop(probe);

        let conf = test_conf(format!("127.0.0.1:{port}"), 1);
        let cancel = CancellationToken::new();
        let workers = start_http_proxy(conf, empty_egress(), cancel.clone()).expect("start");
        std::thread::sleep(Duration::from_millis(80));
        cancel.cancel();
        workers.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn create_and_clear_eventfd() {
        let fd = create_eventfd().expect("eventfd");
        clear_eventfd(fd.as_raw_fd()).expect("clear");
    }
}
