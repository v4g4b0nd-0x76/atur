//! Outbound egress: optional interface bind (resolved at config load) and optional
//! parent HTTP/SOCKS5 proxy. Connects reuse the pre-resolved plan — no per-request
//! interface lookup.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::fd::AsRawFd;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::info;

use crate::AturError;
use crate::help::config::{ProxyPolicyConf, UpstreamProxyKind};

/// Pre-resolved outbound plan (built when config loads / reloads).
#[derive(Debug, Clone, Default)]
pub struct EgressPlan {
    /// Interface name if configured (Linux `SO_BINDTODEVICE` / macOS `IP_BOUND_IF`).
    pub iface: Option<String>,
    pub bind_v4: Option<Ipv4Addr>,
    pub bind_v6: Option<Ipv6Addr>,
    pub parent: Option<ParentProxy>,
    /// When false, request path skips ACL policy evaluation (no host rules configured).
    pub acl_active: bool,
    /// When true, policy path also runs atur-detector (even if ACL lists are empty).
    pub detector_active: bool,
}

#[derive(Debug, Clone)]
pub struct ParentProxy {
    pub kind: UpstreamProxyKind,
    pub addr: SocketAddr,
}

impl EgressPlan {
    /// Resolve interface addresses and parent proxy endpoint once.
    pub fn from_policy(policy: &ProxyPolicyConf) -> Result<Self, AturError> {
        let mut plan = Self {
            acl_active: policy.has_host_rules(),
            detector_active: false,
            ..Self::default()
        };

        let iface = policy.outbound_interface.trim();
        if !iface.is_empty() {
            let ips = interface_addrs(iface)?;
            plan.iface = Some(iface.to_owned());
            for ip in ips {
                match ip {
                    IpAddr::V4(v4) if plan.bind_v4.is_none() => plan.bind_v4 = Some(v4),
                    IpAddr::V6(v6) if plan.bind_v6.is_none() && !v6.is_unicast_link_local() => {
                        plan.bind_v6 = Some(v6);
                    }
                    _ => {}
                }
            }
            if plan.bind_v4.is_none() && plan.bind_v6.is_none() {
                return Err(AturError::config_with_hint(
                    format!("interface `{iface}` has no usable global unicast address"),
                    "check `ip addr show` / that the interface is up",
                ));
            }
            info!(
                iface,
                bind_v4 = ?plan.bind_v4,
                bind_v6 = ?plan.bind_v6,
                "outbound interface resolved"
            );
        }

        if let Some(up) = &policy.upstream_proxy {
            if up.enabled {
                let addr = resolve_one(&up.addr).map_err(|e| {
                    AturError::config_with_hint(
                        format!("upstream_proxy.addr `{}`: {e}", up.addr),
                        "use host:port like `127.0.0.1:8888`",
                    )
                })?;
                plan.parent = Some(ParentProxy {
                    kind: up.kind,
                    addr,
                });
                info!(%addr, kind = ?up.kind, "upstream parent proxy enabled");
            }
        }

        Ok(plan)
    }

    pub fn is_default(&self) -> bool {
        self.iface.is_none() && self.parent.is_none()
    }
}

fn resolve_one(addr: &str) -> Result<SocketAddr, AturError> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let mut iter = addr
        .to_socket_addrs()
        .map_err(|e| AturError::config(format!("failed to resolve `{addr}`: {e}")))?;
    iter.next()
        .ok_or_else(|| AturError::config(format!("no addresses for `{addr}`")))
}

/// List IPv4/IPv6 addresses assigned to `iface` (Linux getifaddrs).
fn interface_addrs(iface: &str) -> Result<Vec<IpAddr>, AturError> {
    #[cfg(unix)]
    {
        interface_addrs_unix(iface)
    }
    #[cfg(not(unix))]
    {
        let _ = iface;
        Err(AturError::config(
            "outbound_interface is only supported on Unix",
        ))
    }
}

#[cfg(unix)]
fn interface_addrs_unix(iface: &str) -> Result<Vec<IpAddr>, AturError> {
    use std::ptr;

    let mut out = Vec::new();
    let mut ifap: *mut libc::ifaddrs = ptr::null_mut();
    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 {
        return Err(AturError::io(format!(
            "getifaddrs failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut found_iface = false;
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: cur from getifaddrs linked list until freeifaddrs.
        let entry = unsafe { &*cur };
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        if name.to_bytes() == iface.as_bytes() {
            found_iface = true;
            if !entry.ifa_addr.is_null() {
                let sa = unsafe { &*entry.ifa_addr };
                match sa.sa_family as i32 {
                    libc::AF_INET => {
                        let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ip.is_unspecified() {
                            out.push(IpAddr::V4(ip));
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !ip.is_unspecified() {
                            out.push(IpAddr::V6(ip));
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifap) };

    if !found_iface {
        return Err(AturError::config_with_hint(
            format!("network interface `{iface}` not found"),
            "check `ip link` for the correct name",
        ));
    }
    Ok(out)
}

/// TCP connect to `addr`, binding to the matching family address from `plan` when set.
pub async fn connect_with_egress(
    addr: SocketAddr,
    plan: &EgressPlan,
) -> Result<TcpStream, AturError> {
    let bind_ip = match addr.ip() {
        IpAddr::V4(_) => plan.bind_v4.map(IpAddr::V4),
        IpAddr::V6(_) => plan.bind_v6.map(IpAddr::V6),
    };

    if bind_ip.is_none() && plan.iface.is_none() {
        let s = TcpStream::connect(addr)
            .await
            .map_err(|e| AturError::io(format!("connect to {addr} failed: {e}")))?;
        let _ = s.set_nodelay(true);
        return Ok(s);
    }

    // Bind-before-connect on a blocking socket2 fd, then hand to Tokio.
    // Runs in spawn_blocking so we don't stall the current_thread runtime on connect.
    let iface = plan.iface.clone();
    let stream =
        tokio::task::spawn_blocking(move || bind_and_connect(addr, bind_ip, iface.as_deref()))
            .await
            .map_err(|e| AturError::io(format!("connect task join failed: {e}")))??;

    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn bind_and_connect(
    addr: SocketAddr,
    bind_ip: Option<IpAddr>,
    iface: Option<&str>,
) -> Result<TcpStream, AturError> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| AturError::io(format!("socket create failed: {e}")))?;

    let _ = crate::net::socket_opts::tune_stream_socket(&socket);

    if let Some(ip) = bind_ip {
        let local = SocketAddr::new(ip, 0);
        socket.bind(&SockAddr::from(local)).map_err(|e| {
            AturError::io_with_hint(
                format!("bind to {local} (iface outbound) failed: {e}"),
                "ensure the interface address is still assigned",
            )
        })?;
    }

    if let Some(name) = iface {
        // Stronger than IP bind when multiple IPs share a route table.
        if let Err(e) = bind_socket_to_iface(&socket, name, addr.is_ipv4()) {
            if bind_ip.is_none() {
                return Err(e);
            }
        }
    }

    socket
        .set_nonblocking(true)
        .map_err(|e| AturError::io(format!("set_nonblocking failed: {e}")))?;

    match socket.connect(&SockAddr::from(addr)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => {
            return Err(AturError::io(format!("connect to {addr} failed: {e}")));
        }
    }

    let std_stream: std::net::TcpStream = socket.into();
    TcpStream::from_std(std_stream)
        .map_err(|e| AturError::io(format!("tokio from_std failed: {e}")))
}

fn bind_socket_to_iface(socket: &Socket, iface: &str, is_v4: bool) -> Result<(), AturError> {
    #[cfg(target_os = "linux")]
    {
        let _ = is_v4;
        bind_to_device_linux(socket, iface)
    }
    #[cfg(target_os = "macos")]
    {
        bind_to_iface_macos(socket, iface, is_v4)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (socket, iface, is_v4);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn bind_to_device_linux(socket: &Socket, iface: &str) -> Result<(), AturError> {
    use std::os::fd::AsFd;
    let fd = socket.as_fd().as_raw_fd();
    let name = std::ffi::CString::new(iface)
        .map_err(|_| AturError::config(format!("interface name `{iface}` contains NUL")))?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(AturError::io_with_hint(
            format!(
                "SO_BINDTODEVICE `{iface}` failed: {}",
                std::io::Error::last_os_error()
            ),
            "CAP_NET_RAW may be required, or use bind by interface IP only",
        ));
    }
    Ok(())
}

/// Darwin: bind outbound traffic to an interface index (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
#[cfg(target_os = "macos")]
fn bind_to_iface_macos(socket: &Socket, iface: &str, is_v4: bool) -> Result<(), AturError> {
    use std::ffi::CString;
    use std::os::fd::AsFd;

    let cname = CString::new(iface)
        .map_err(|_| AturError::config(format!("interface name `{iface}` contains NUL")))?;
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        return Err(AturError::io_with_hint(
            format!(
                "if_nametoindex `{iface}` failed: {}",
                std::io::Error::last_os_error()
            ),
            "check `ifconfig -l` for the correct interface name (e.g. `en0`, `lo0`)",
        ));
    }

    let fd = socket.as_fd().as_raw_fd();
    let idx = ifindex as libc::c_uint;
    let (level, opt) = if is_v4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of_val(&idx) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(AturError::io_with_hint(
            format!(
                "IP_BOUND_IF `{iface}` (ifindex={ifindex}) failed: {}",
                std::io::Error::last_os_error()
            ),
            "ensure the interface is up, or rely on bind by interface IP only",
        ));
    }
    Ok(())
}

/// Open a byte pipe to `host:port`. Uses the traffic relay when it is installed
/// and this plan has no parent proxy; otherwise a normal TCP dial.
pub async fn open_pipe(
    plan: &EgressPlan,
    host: &str,
    port: u16,
    for_connect_tunnel: bool,
) -> Result<crate::net::pipe::UpstreamConn, AturError> {
    if plan.parent.is_none() {
        if let Some(conn) = crate::help::traffic_relay::try_open(plan, host, port).await? {
            return Ok(conn);
        }
    }
    open_to_destination(plan, host, port, for_connect_tunnel)
        .await
        .map(crate::net::pipe::UpstreamConn::Tcp)
}

/// Open a byte pipe to `host:port` honoring egress (bind + optional parent proxy).
pub async fn open_to_destination(
    plan: &EgressPlan,
    host: &str,
    port: u16,
    for_connect_tunnel: bool,
) -> Result<TcpStream, AturError> {
    match &plan.parent {
        None => {
            let addr = lookup_addr(host, port).await?;
            connect_with_egress(addr, plan).await
        }
        Some(parent) => match parent.kind {
            UpstreamProxyKind::Http => {
                let mut s = connect_with_egress(parent.addr, plan).await?;
                if for_connect_tunnel {
                    http_parent_connect(&mut s, host, port).await?;
                }
                Ok(s)
            }
            UpstreamProxyKind::Socks5 => {
                let mut s = connect_with_egress(parent.addr, plan).await?;
                socks5_connect(&mut s, host, port).await?;
                Ok(s)
            }
        },
    }
}

async fn lookup_addr(host: &str, port: u16) -> Result<SocketAddr, AturError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(res) = crate::help::dns_runtime::try_lookup(host, port).await {
        return res.map_err(|e| {
            AturError::io_with_hint(
                format!("atur-dns failed for `{host}:{port}`: {e}"),
                "check `atur-proxy dns status` / Worker / DoH config",
            )
        });
    }
    (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            AturError::io_with_hint(
                format!("DNS/resolve failed for `{host}:{port}`: {e}"),
                "check the hostname and network DNS settings, or enable `atur-proxy --dns`",
            )
        })?
        .next()
        .ok_or_else(|| AturError::io(format!("no addresses for `{host}:{port}`")))
}

async fn http_parent_connect(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
) -> Result<(), AturError> {
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| AturError::io(format!("parent CONNECT write failed: {e}")))?;

    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    loop {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| AturError::io(format!("parent CONNECT read failed: {e}")))?;
        if n == 0 {
            return Err(AturError::io("parent closed during CONNECT"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = &buf[..end + 4];
            if head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200") {
                return Ok(());
            }
            let preview = String::from_utf8_lossy(head);
            return Err(AturError::io(format!(
                "parent CONNECT rejected: {}",
                preview.lines().next().unwrap_or("?")
            )));
        }
        if buf.len() > 8 * 1024 {
            return Err(AturError::io("parent CONNECT response too large"));
        }
    }
}

async fn socks5_connect(stream: &mut TcpStream, host: &str, port: u16) -> Result<(), AturError> {
    // greeting: ver=5, nmethods=1, method=0 (no auth)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| AturError::io(format!("socks5 greeting write failed: {e}")))?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| AturError::io(format!("socks5 greeting read failed: {e}")))?;
    if resp[0] != 0x05 || resp[1] != 0x00 {
        return Err(AturError::io(format!(
            "socks5 auth rejected (ver={} method={})",
            resp[0], resp[1]
        )));
    }

    let mut req = Vec::with_capacity(4 + host.len() + 2);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // ver, cmd=connect, rsv
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        if host.len() > 255 {
            return Err(AturError::io("socks5 hostname too long"));
        }
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .await
        .map_err(|e| AturError::io(format!("socks5 CONNECT write failed: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| AturError::io(format!("socks5 reply header read failed: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(AturError::io(format!(
            "socks5 CONNECT failed (rep={})",
            hdr[1]
        )));
    }
    // Consume bind address in reply.
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| AturError::io(format!("socks5 reply addr read failed: {e}")))?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| AturError::io(format!("socks5 reply addr read failed: {e}")))?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| AturError::io(format!("socks5 reply addr read failed: {e}")))?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut skip)
                .await
                .map_err(|e| AturError::io(format!("socks5 reply addr read failed: {e}")))?;
        }
        other => {
            return Err(AturError::io(format!("socks5 unexpected atyp={other}")));
        }
    }
    Ok(())
}

/// Pool key for an upstream hop (parent addr or destination).
pub fn pool_key_for(plan: &EgressPlan, host: &str, port: u16) -> String {
    if let Some(p) = &plan.parent {
        if matches!(p.kind, UpstreamProxyKind::Http) {
            // Shared keep-alive pipe to the HTTP parent.
            return format!("parent-http:{}", p.addr);
        }
    }
    format!("{host}:{port}")
}

pub fn via_http_parent(plan: &EgressPlan) -> bool {
    plan.parent
        .as_ref()
        .is_some_and(|p| matches!(p.kind, UpstreamProxyKind::Http))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::help::config::{ProxyPolicyConf, UpstreamProxyConf};

    #[test]
    fn default_plan_is_empty() {
        let plan = EgressPlan::from_policy(&ProxyPolicyConf::default()).unwrap();
        assert!(plan.is_default());
    }

    #[test]
    fn unknown_iface_errors() {
        let mut p = ProxyPolicyConf::default();
        p.outbound_interface = "atur-iface-does-not-exist-xyz".into();
        assert!(EgressPlan::from_policy(&p).is_err());
    }

    #[test]
    fn parent_proxy_resolves_ip() {
        let mut p = ProxyPolicyConf::default();
        p.upstream_proxy = Some(UpstreamProxyConf {
            enabled: true,
            kind: UpstreamProxyKind::Socks5,
            addr: "127.0.0.1:1080".into(),
        });
        let plan = EgressPlan::from_policy(&p).unwrap();
        let parent = plan.parent.unwrap();
        assert_eq!(parent.addr, "127.0.0.1:1080".parse().unwrap());
        assert!(matches!(parent.kind, UpstreamProxyKind::Socks5));
    }

    #[test]
    fn loopback_iface_resolves() {
        let mut p = ProxyPolicyConf::default();
        #[cfg(target_os = "macos")]
        {
            p.outbound_interface = "lo0".into();
        }
        #[cfg(not(target_os = "macos"))]
        {
            p.outbound_interface = "lo".into();
        }
        let plan = EgressPlan::from_policy(&p).unwrap();
        assert!(plan.bind_v4.is_some() || plan.bind_v6.is_some());
    }
}
