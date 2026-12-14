//! Wireshark-style NIC capture → [`TrackEvent`] (Linux AF_PACKET).

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use etherparse::{NetHeaders, PacketHeaders, TransportHeader};
use thiserror::Error;
use tracing::{debug, info, warn};

use crate::color::decorate;
use crate::event::{Source, TrackEvent};
use crate::filter::EventFilter;
use crate::store::SessionStore;

#[derive(Debug, Error)]
pub enum IfaceError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct IfaceInfo {
    pub name: String,
    pub index: u32,
    pub addrs: Vec<IpAddr>,
    pub is_up: bool,
}

/// List network interfaces (name, index, addresses).
pub fn list_interfaces() -> Result<Vec<IfaceInfo>, IfaceError> {
    #[cfg(target_os = "linux")]
    {
        list_interfaces_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(IfaceError::Msg(
            "interface capture listing is currently Linux-only".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn list_interfaces_linux() -> Result<Vec<IfaceInfo>, IfaceError> {
    use std::fs;
    use std::path::PathBuf;

    let mut out = Vec::new();
    let net = PathBuf::from("/sys/class/net");
    if !net.is_dir() {
        return Err(IfaceError::Msg("/sys/class/net missing".into()));
    }
    let mut names: Vec<_> = fs::read_dir(&net)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        let idx_path = net.join(&name).join("ifindex");
        let oper = net.join(&name).join("operstate");
        let index = fs::read_to_string(&idx_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let is_up = fs::read_to_string(&oper)
            .map(|s| {
                let s = s.trim();
                s == "up" || s == "unknown"
            })
            .unwrap_or(false);
        let addrs = iface_addrs(&name);
        out.push(IfaceInfo {
            name,
            index,
            addrs,
            is_up,
        });
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn iface_addrs(name: &str) -> Vec<IpAddr> {
    // Best-effort from `ip -j addr` if present; else empty.
    let Ok(out) = std::process::Command::new("ip")
        .args(["-j", "addr", "show", "dev", name])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    let mut addrs = Vec::new();
    let arr = v.as_array().cloned().unwrap_or_default();
    for obj in arr {
        if let Some(list) = obj.get("addr_info").and_then(|a| a.as_array()) {
            for a in list {
                if let Some(local) = a.get("local").and_then(|x| x.as_str()) {
                    if let Ok(ip) = local.parse::<IpAddr>() {
                        addrs.push(ip);
                    }
                }
            }
        }
    }
    addrs
}

#[derive(Clone)]
pub struct CaptureOpts {
    pub iface: String,
    /// Optional libpcap-style hint (logged only; AF_PACKET path applies simple port filter).
    pub bpf_hint: Option<String>,
    /// If set, only emit TCP/UDP involving these ports (empty = all).
    pub ports: Vec<u16>,
}

/// Start a background capture thread. Requires CAP_NET_RAW / root on Linux.
pub fn start_capture(
    opts: CaptureOpts,
    store: SessionStore,
    filter: EventFilter,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, IfaceError> {
    #[cfg(target_os = "linux")]
    {
        start_capture_linux(opts, store, filter, stop)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (opts, store, filter, stop);
        Err(IfaceError::Msg(
            "interface capture is currently Linux-only (AF_PACKET)".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn start_capture_linux(
    opts: CaptureOpts,
    store: SessionStore,
    filter: EventFilter,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, IfaceError> {
    let ifaces = list_interfaces_linux()?;
    let info = ifaces
        .iter()
        .find(|i| i.name == opts.iface)
        .ok_or_else(|| {
            IfaceError::Msg(format!(
                "interface `{}` not found — try: atur-proxy scan iface list",
                opts.iface
            ))
        })?
        .clone();

    let sock = open_af_packet(info.index).map_err(|e| {
        IfaceError::Msg(format!(
            "AF_PACKET open on {}: {e} (need CAP_NET_RAW / sudo, like Wireshark)",
            opts.iface
        ))
    })?;

    info!(
        iface = %opts.iface,
        index = info.index,
        bpf = opts.bpf_hint.as_deref().unwrap_or("-"),
        "iface capture started"
    );

    let handle = thread::Builder::new()
        .name(format!("scan-iface-{}", opts.iface))
        .spawn(move || {
            let mut dedupe: FlowDedupe = FlowDedupe::new(4096);
            let mut buf = vec![0u8; 65536];
            while !stop.load(Ordering::Relaxed) {
                match recv_packet(&sock, &mut buf) {
                    Ok(0) => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(n) => {
                        if let Some(ev) =
                            parse_frame(&buf[..n], &opts, &store.session_id, &mut dedupe)
                        {
                            let mut ev = ev;
                            if !ev.tags.iter().any(|t| t.starts_with("iface:")) {
                                ev.tags.push(format!("iface:{}", opts.iface));
                            }
                            decorate(&mut ev);
                            if filter.allows(&ev) {
                                let _ = store.append(ev);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        warn!(error = %e, "iface recv error");
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            debug!(iface = %opts.iface, "iface capture stopped");
        })
        .map_err(IfaceError::Io)?;
    Ok(handle)
}

#[cfg(target_os = "linux")]
fn open_af_packet(ifindex: u32) -> io::Result<socket2::Socket> {
    use std::mem;
    use std::os::fd::AsRawFd;

    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    let sock = socket2::Socket::new(
        socket2::Domain::from(libc::AF_PACKET),
        socket2::Type::RAW,
        Some(socket2::Protocol::from(proto)),
    )?;
    sock.set_nonblocking(true)?;

    let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;

    let fd = sock.as_raw_fd();
    let ret = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

#[cfg(target_os = "linux")]
fn recv_packet(sock: &socket2::Socket, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let n = unsafe {
        libc::recv(
            sock.as_raw_fd(),
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            0,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

struct FlowDedupe {
    seen: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl FlowDedupe {
    fn new(cap: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    fn insert(&mut self, key: String) -> bool {
        if self.seen.contains(&key) {
            return false;
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

fn parse_frame(
    frame: &[u8],
    opts: &CaptureOpts,
    session_id: &str,
    dedupe: &mut FlowDedupe,
) -> Option<TrackEvent> {
    let headers = PacketHeaders::from_ethernet_slice(frame).ok()?;
    let (src_ip, dst_ip) = match headers.net.as_ref()? {
        NetHeaders::Ipv4(h, _) => (
            IpAddr::V4(Ipv4Addr::from(h.source)),
            IpAddr::V4(Ipv4Addr::from(h.destination)),
        ),
        NetHeaders::Ipv6(h, _) => (
            IpAddr::V6(Ipv6Addr::from(h.source)),
            IpAddr::V6(Ipv6Addr::from(h.destination)),
        ),
    };

    use etherparse::PayloadSlice;
    let (src_port, dst_port, payload, is_tcp) = match headers.transport.as_ref()? {
        TransportHeader::Tcp(t) => {
            let p = match &headers.payload {
                PayloadSlice::Tcp(p) => *p,
                _ => headers.payload.slice(),
            };
            (t.source_port, t.destination_port, p, true)
        }
        TransportHeader::Udp(u) => {
            let p = match &headers.payload {
                PayloadSlice::Udp(p) => *p,
                _ => headers.payload.slice(),
            };
            (u.source_port, u.destination_port, p, false)
        }
        _ => return None,
    };

    if !opts.ports.is_empty()
        && !opts.ports.contains(&src_port)
        && !opts.ports.contains(&dst_port)
    {
        return None;
    }

    // Cleartext HTTP
    if is_tcp && !payload.is_empty() {
        if let Some(ev) = try_http(session_id, src_ip, dst_ip, dst_port, payload, dedupe) {
            return Some(ev);
        }
        if let Some(ev) = try_tls_sni(session_id, src_ip, dst_ip, dst_port, payload, dedupe) {
            return Some(ev);
        }
    }

    // DNS query (UDP/53)
    if !is_tcp && (dst_port == 53 || src_port == 53) && payload.len() > 12 {
        if let Some(name) = parse_dns_qname(payload) {
            let key = format!("dns:{src_ip}:{name}");
            if dedupe.insert(key) {
                let mut ev = TrackEvent::new(
                    session_id,
                    Source::IfaceCapture,
                    format!("dns://{name}"),
                );
                ev.method = Some("DNS".into());
                ev.host = name;
                ev.peer_ip = Some(if dst_port == 53 { dst_ip } else { src_ip });
                ev.tags.push("dns".into());
                return Some(ev);
            }
        }
    }

    // Skip pure transport noise; only emit when we have application data above.
    let _ = src_port;
    None
}

fn try_http(
    session_id: &str,
    src: IpAddr,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
    dedupe: &mut FlowDedupe,
) -> Option<TrackEvent> {
    let s = std::str::from_utf8(payload).ok()?;
    let line = s.lines().next()?;
    let methods = [
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
    ];
    if !methods.iter().any(|m| line.starts_with(m)) {
        return None;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let host_hdr = s
        .lines()
        .skip(1)
        .find_map(|l| l.split_once(':').and_then(|(k, v)| {
            k.eq_ignore_ascii_case("host").then(|| v.trim().to_string())
        }));
    let host = host_hdr
        .clone()
        .unwrap_or_else(|| dst.to_string());
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        target.clone()
    } else {
        let scheme = if dst_port == 443 { "https" } else { "http" };
        format!("{scheme}://{host}{target}")
    };
    let key = format!("http:{src}->{dst}:{dst_port}:{method}:{target}");
    if !dedupe.insert(key) {
        return None;
    }
    let mut ev = TrackEvent::new(session_id, Source::IfaceCapture, url);
    ev.method = Some(method);
    ev.peer_ip = Some(dst);
    ev.tags.push("cleartext_http".into());
    Some(ev)
}

fn try_tls_sni(
    session_id: &str,
    src: IpAddr,
    dst: IpAddr,
    dst_port: u16,
    payload: &[u8],
    dedupe: &mut FlowDedupe,
) -> Option<TrackEvent> {
    let sni = extract_sni(payload)?;
    let key = format!("sni:{src}->{dst}:{dst_port}:{sni}");
    if !dedupe.insert(key) {
        return None;
    }
    let mut ev = TrackEvent::new(
        session_id,
        Source::IfaceCapture,
        format!("https://{sni}/"),
    );
    ev.method = Some("TLS".into());
    ev.host = sni.to_string();
    ev.peer_ip = Some(dst);
    ev.tags.push("sni".into());
    Some(ev)
}

/// TLS ClientHello SNI (same idea as atur-proxy CONNECT peek).
pub fn extract_sni(buf: &[u8]) -> Option<&str> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + record_len {
        return None;
    }
    let hs = &buf[5..5 + record_len];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let mut i = 4 + 2 + 32;
    if i >= hs.len() {
        return None;
    }
    let sid_len = hs[i] as usize;
    i += 1 + sid_len;
    if i + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2 + cs_len;
    if i >= hs.len() {
        return None;
    }
    let comp_len = hs[i] as usize;
    i += 1 + comp_len;
    if i + 2 > hs.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2;
    let ext_end = i + ext_len;
    if ext_end > hs.len() {
        return None;
    }
    while i + 4 <= ext_end {
        let typ = u16::from_be_bytes([hs[i], hs[i + 1]]);
        let len = u16::from_be_bytes([hs[i + 2], hs[i + 3]]) as usize;
        i += 4;
        if i + len > ext_end {
            break;
        }
        if typ == 0x0000 {
            return parse_server_name_extension(&hs[i..i + len]);
        }
        i += len;
    }
    None
}

fn parse_server_name_extension(ext: &[u8]) -> Option<&str> {
    if ext.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    let mut i = 2;
    let end = 2 + list_len;
    if end > ext.len() {
        return None;
    }
    while i + 3 <= end {
        let name_type = ext[i];
        let name_len = u16::from_be_bytes([ext[i + 1], ext[i + 2]]) as usize;
        i += 3;
        if i + name_len > end {
            break;
        }
        if name_type == 0 {
            return std::str::from_utf8(&ext[i..i + name_len]).ok();
        }
        i += name_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_from_minimal_client_hello_shape() {
        // Not a full valid CH — extract_sni returns None on garbage
        assert!(extract_sni(b"not tls").is_none());
    }

    #[test]
    fn dns_qname_basic() {
        // header 12 bytes + labels example.com + 0
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&[7]);
        p.extend_from_slice(b"example");
        p.extend_from_slice(&[3]);
        p.extend_from_slice(b"com");
        p.push(0);
        assert_eq!(parse_dns_qname(&p).as_deref(), Some("example.com"));
    }
}

fn parse_dns_qname(payload: &[u8]) -> Option<String> {
    // Skip DNS header (12 bytes); parse first QNAME.
    if payload.len() < 13 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    while i < payload.len() {
        let len = payload[i] as usize;
        if len == 0 {
            break;
        }
        if len >= 0xC0 {
            break; // compression — skip for v1
        }
        i += 1;
        if i + len > payload.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&payload[i..i + len]).into_owned());
        i += len;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

/// Format iface list for CLI.
pub fn format_iface_table(ifaces: &[IfaceInfo]) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{:<6} {:<16} {:<6} {}",
        "INDEX", "NAME", "STATE", "ADDRS"
    ));
    for i in ifaces {
        let state = if i.is_up { "up" } else { "down" };
        let addrs = i
            .addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!(
            "{:<6} {:<16} {:<6} {}",
            i.index, i.name, state, addrs
        ));
    }
    lines.join("\n")
}
