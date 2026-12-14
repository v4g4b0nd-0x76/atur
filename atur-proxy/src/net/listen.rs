//! TCP proxy listeners: `socket2` bind + platform accept backend (HTTP + SOCKS5).
//!
//! - **Linux:** `io_uring` Accept + eventfd (completion-driven, no busy-poll).
//! - **macOS / other Unix:** Tokio `TcpListener` (kqueue under the hood) from the
//!   same `SO_REUSEPORT` listen socket — Darwin has no io_uring.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::thread::JoinHandle;

use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::AturError;
use crate::help::config::{AturConf, resolve_worker_count};
use crate::help::system::egress::EgressPlan;
use crate::help::system::runtime::{core_for_worker, spawn_pinned_current_thread};
use crate::net::proxy::{UpstreamPool, handle_proxy_stream_pooled};
use crate::net::socket_opts;
use crate::net::socks::handle_socks_stream;

#[derive(Clone, Copy, Debug)]
enum Dataplane {
    Http,
    Socks5,
}

impl Dataplane {
    fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Socks5 => "SOCKS5",
        }
    }

    fn worker_prefix(self) -> &'static str {
        match self {
            Self::Http => "http-worker",
            Self::Socks5 => "socks-worker",
        }
    }
}

/// Owns worker threads for a dataplane (HTTP or SOCKS5).
pub struct ProxyWorkers {
    joins: Vec<JoinHandle<()>>,
}

impl ProxyWorkers {
    pub fn join(self) {
        for handle in self.joins {
            let _ = handle.join();
        }
    }

    pub fn join_all(workers: Vec<Self>) {
        for w in workers {
            w.join();
        }
    }
}

/// Back-compat alias.
pub type HttpProxyWorkers = ProxyWorkers;

/// Bind a TCP listen socket (non-blocking, `SO_REUSEADDR` + platform reuse/port tweaks).
pub fn bind_tcp_listener(addr: SocketAddr, what: &str) -> Result<Socket, AturError> {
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

    socket
        .set_reuse_address(true)
        .map_err(|e| AturError::io(format!("failed to set SO_REUSEADDR on {addr}: {e}")))?;

    socket_opts::tune_listen_socket(&socket)?;

    socket
        .set_nonblocking(true)
        .map_err(|e| AturError::io(format!("failed to set O_NONBLOCK on {addr}: {e}")))?;

    socket.bind(&SockAddr::from(addr)).map_err(|e| {
        AturError::io_with_hint(
            format!("failed to bind {what} on {addr}: {e}"),
            "choose a free port or run with privileges for low ports",
        )
    })?;

    // Larger backlog on multi-worker + keep-alive client bursts.
    socket
        .listen(2048)
        .map_err(|e| AturError::io(format!("failed to listen on {addr}: {e}")))?;

    Ok(socket)
}

/// Bind alias used by HTTP benches / tests.
#[inline]
pub fn bind_http_listener(addr: SocketAddr) -> Result<Socket, AturError> {
    bind_tcp_listener(addr, "HTTP proxy")
}

/// Start pinned HTTP workers from a live config handle.
pub fn start_http_proxy(
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    cancel: CancellationToken,
) -> Result<ProxyWorkers, AturError> {
    let snap = conf.load();
    let addr: SocketAddr = snap.http_proxy.listen.parse().map_err(|e| {
        AturError::config_with_hint(
            format!(
                "invalid http_proxy.listen `{}`: {e}",
                snap.http_proxy.listen
            ),
            "use an address like `0.0.0.0:8080`",
        )
    })?;
    start_dataplane(
        Dataplane::Http,
        addr,
        resolve_worker_count(snap.http_proxy.workers),
        snap.http_proxy.cores.clone(),
        conf,
        egress,
        cancel,
    )
}

/// Start pinned SOCKS5 workers from a live config handle.
pub fn start_socks_proxy(
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    cancel: CancellationToken,
) -> Result<ProxyWorkers, AturError> {
    let snap = conf.load();
    let addr: SocketAddr = snap.socks_proxy.listen.parse().map_err(|e| {
        AturError::config_with_hint(
            format!(
                "invalid socks_proxy.listen `{}`: {e}",
                snap.socks_proxy.listen
            ),
            "use an address like `0.0.0.0:1080`",
        )
    })?;
    start_dataplane(
        Dataplane::Socks5,
        addr,
        resolve_worker_count(snap.socks_proxy.workers),
        snap.socks_proxy.cores.clone(),
        conf,
        egress,
        cancel,
    )
}

fn start_dataplane(
    kind: Dataplane,
    addr: SocketAddr,
    workers: usize,
    cores: Vec<usize>,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    cancel: CancellationToken,
) -> Result<ProxyWorkers, AturError> {
    let mut joins = Vec::with_capacity(workers);

    for idx in 0..workers {
        let core_id = core_for_worker(idx, &cores);
        let cancel = cancel.child_token();
        let conf = Arc::clone(&conf);
        let egress = Arc::clone(&egress);
        let name = format!("{}-{idx}", kind.worker_prefix());

        let handle = spawn_pinned_current_thread(name, core_id, move || {
            worker_main(kind, idx, core_id, addr, cancel, conf, egress)
        })?;

        joins.push(handle);
    }

    info!(
        plane = kind.label(),
        %addr,
        workers,
        accept = accept_backend_name(),
        "proxy listeners starting"
    );
    Ok(ProxyWorkers { joins })
}

fn accept_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "io_uring"
    }
    #[cfg(not(target_os = "linux"))]
    {
        "tokio_kqueue"
    }
}

async fn worker_main(
    kind: Dataplane,
    worker_idx: usize,
    core_id: usize,
    addr: SocketAddr,
    cancel: CancellationToken,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) {
    let listener = match bind_tcp_listener(addr, kind.label()) {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, worker = worker_idx, plane = kind.label(), "bind failed");
            return;
        }
    };

    info!(
        plane = kind.label(),
        worker = worker_idx,
        core = core_id,
        %addr,
        fd = listener.as_raw_fd(),
        accept = accept_backend_name(),
        "proxy worker listening"
    );

    let pool = UpstreamPool::new(64);

    #[cfg(target_os = "linux")]
    {
        if let Err(e) =
            linux_accept_loop(kind, worker_idx, listener, cancel, conf, egress, pool).await
        {
            error!(error = %e, worker = worker_idx, "accept loop exited");
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        if let Err(e) =
            kqueue_accept_loop(kind, worker_idx, listener, cancel, conf, egress, pool).await
        {
            error!(error = %e, worker = worker_idx, "accept loop exited");
        }
    }
}

async fn dispatch_stream(
    kind: Dataplane,
    stream: TcpStream,
    pool: UpstreamPool,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    match kind {
        Dataplane::Http => handle_proxy_stream_pooled(stream, pool, conf, egress).await,
        Dataplane::Socks5 => handle_socks_stream(stream, conf, egress).await,
    }
}

#[cfg(not(target_os = "linux"))]
async fn handle_tcp_stream(
    kind: Dataplane,
    stream: TcpStream,
    pool: UpstreamPool,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    let stream = tune_accepted_stream(stream)?;
    dispatch_stream(kind, stream, pool, conf, egress).await
}

#[cfg(not(target_os = "linux"))]
fn tune_accepted_stream(stream: TcpStream) -> Result<TcpStream, AturError> {
    let std_stream = stream
        .into_std()
        .map_err(|e| AturError::io(format!("TcpStream::into_std failed: {e}")))?;
    let sock = Socket::from(std_stream);
    let _ = socket_opts::tune_stream_socket(&sock);
    let std_stream: std::net::TcpStream = sock.into();
    TcpStream::from_std(std_stream)
        .map_err(|e| AturError::io(format!("tokio TcpStream::from_std failed: {e}")))
}

// --- Linux: io_uring Accept -------------------------------------------------

#[cfg(target_os = "linux")]
async fn linux_accept_loop(
    kind: Dataplane,
    worker_idx: usize,
    listener: Socket,
    cancel: CancellationToken,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    pool: UpstreamPool,
) -> Result<(), AturError> {
    use io_uring::IoUring;
    use tokio::io::unix::AsyncFd;

    const URING_ENTRIES: u32 = 256;
    const USERDATA_ACCEPT: u64 = 1;

    let listen_fd = listener.as_raw_fd();
    let mut ring = IoUring::new(URING_ENTRIES)
        .map_err(|e| AturError::io(format!("io_uring init failed: {e}")))?;

    let eventfd = create_eventfd()?;
    ring.submitter()
        .register_eventfd(eventfd.as_raw_fd())
        .map_err(|e| AturError::io(format!("io_uring register_eventfd failed: {e}")))?;

    // SAFETY: eventfd OwnedFd exclusively owned by this worker.
    let async_efd = unsafe { AsyncFd::register(eventfd) }
        .map_err(|e| AturError::io(format!("AsyncFd register failed: {e}")))?;

    let _listener = listener;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                info!(worker = worker_idx, plane = kind.label(), "proxy worker shutting down");
                break;
            }
            accepted = accept_one_uring(&mut ring, &async_efd, listen_fd, USERDATA_ACCEPT) => {
                match accepted {
                    Ok(conn_fd) => {
                        let pool = pool.clone();
                        let conf = Arc::clone(&conf);
                        let egress = Arc::clone(&egress);
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_accepted_fd(kind, conn_fd, pool, conf, egress).await
                            {
                                warn!(error = %e, "connection handler error");
                            }
                        });
                    }
                    Err(e) => warn!(error = %e, worker = worker_idx, "accept failed"),
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn accept_one_uring(
    ring: &mut io_uring::IoUring,
    async_efd: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
    listen_fd: std::os::fd::RawFd,
    userdata: u64,
) -> Result<std::os::fd::RawFd, AturError> {
    use std::ptr;

    use io_uring::{opcode, types};

    let accept = opcode::Accept::new(types::Fd(listen_fd), ptr::null_mut(), ptr::null_mut())
        .build()
        .user_data(userdata);

    unsafe {
        ring.submission()
            .push(&accept)
            .map_err(|e| AturError::io(format!("io_uring SQ push failed: {e}")))?;
    }
    ring.submit()
        .map_err(|e| AturError::io(format!("io_uring submit failed: {e}")))?;

    if let Some(fd) = take_accept_cqe(ring)? {
        return Ok(fd);
    }

    loop {
        let mut guard = async_efd
            .readable()
            .await
            .map_err(|e| AturError::io(format!("eventfd wait failed: {e}")))?;
        clear_eventfd(async_efd.get_ref().as_raw_fd())?;
        if let Some(fd) = take_accept_cqe(ring)? {
            guard.clear_ready();
            return Ok(fd);
        }
        guard.clear_ready();
    }
}

#[cfg(target_os = "linux")]
fn take_accept_cqe(ring: &mut io_uring::IoUring) -> Result<Option<std::os::fd::RawFd>, AturError> {
    let mut cq = ring.completion();
    cq.sync();
    let Some(cqe) = cq.next() else {
        return Ok(None);
    };
    let result = cqe.result();
    if result < 0 {
        return Err(AturError::io(format!(
            "io_uring Accept failed: {}",
            std::io::Error::from_raw_os_error(-result)
        )));
    }
    Ok(Some(result))
}

#[cfg(target_os = "linux")]
async fn handle_accepted_fd(
    kind: Dataplane,
    fd: std::os::fd::RawFd,
    pool: UpstreamPool,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    use std::os::fd::FromRawFd;

    // SAFETY: fd just accepted from io_uring; exclusive ownership.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    std_stream
        .set_nonblocking(true)
        .map_err(|e| AturError::io(format!("set_nonblocking on accepted fd failed: {e}")))?;
    let sock = Socket::from(std_stream);
    let _ = socket_opts::tune_stream_socket(&sock);
    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)
        .map_err(|e| AturError::io(format!("tokio TcpStream::from_std failed: {e}")))?;
    dispatch_stream(kind, stream, pool, conf, egress).await
}

#[cfg(target_os = "linux")]
fn create_eventfd() -> Result<std::os::fd::OwnedFd, AturError> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(AturError::io(format!(
            "eventfd failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn clear_eventfd(fd: std::os::fd::RawFd) -> Result<(), AturError> {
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

// --- macOS / BSD: Tokio TcpListener (kqueue) ---------------------------------

#[cfg(not(target_os = "linux"))]
async fn kqueue_accept_loop(
    kind: Dataplane,
    worker_idx: usize,
    listener: Socket,
    cancel: CancellationToken,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
    pool: UpstreamPool,
) -> Result<(), AturError> {
    // Move socket2 fd into std then Tokio — drives accept via kqueue on Darwin.
    let std_listener: std::net::TcpListener = listener.into();
    std_listener
        .set_nonblocking(true)
        .map_err(|e| AturError::io(format!("set_nonblocking on listener failed: {e}")))?;
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| AturError::io(format!("TcpListener::from_std failed: {e}")))?;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                info!(worker = worker_idx, plane = kind.label(), "proxy worker shutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let pool = pool.clone();
                        let conf = Arc::clone(&conf);
                        let egress = Arc::clone(&egress);
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_tcp_stream(kind, stream, pool, conf, egress).await
                            {
                                warn!(error = %e, "connection handler error");
                            }
                        });
                    }
                    Err(e) => warn!(error = %e, worker = worker_idx, "accept failed"),
                }
            }
        }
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
        use std::os::fd::AsRawFd;
        let fd = create_eventfd().expect("eventfd");
        clear_eventfd(fd.as_raw_fd()).expect("clear");
    }
}
