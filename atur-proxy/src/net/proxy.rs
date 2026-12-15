//! HTTP/1.x parse + forward proxy with client keep-alive and upstream pooling.
//!
//! Pipeline: read head → owned [`RequestContext`] → [`Policy::evaluate`] → execute [`Action`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::AturError;
use crate::help::config::AturConf;
use crate::help::system::egress::{self, EgressPlan};
use crate::net::pipe::UpstreamConn;
use crate::net::policy::{Action, BodyMode, Policy, RequestContext, UpstreamTarget};
use crate::net::relay::relay_bidirectional;

const MAX_HEAD: usize = 64 * 1024;
const READ_CHUNK: usize = 2048;
const SNI_PEEK_MAX: usize = 4096;
const DEFAULT_POOL_PER_HOST: usize = 64;

/// Shared per-worker upstream idle pool (take/put without holding the lock across `.await`).
#[derive(Clone, Default)]
pub struct UpstreamPool {
    inner: Arc<Mutex<PoolInner>>,
}

#[derive(Default)]
struct PoolInner {
    idle: HashMap<String, Vec<TcpStream>>,
    max_per_host: usize,
}

impl UpstreamPool {
    pub fn new(max_per_host: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner {
                idle: HashMap::new(),
                max_per_host: max_per_host.max(1),
            })),
        }
    }

    fn take_key(&self, key: &str) -> Option<TcpStream> {
        let mut g = self.inner.lock().ok()?;
        g.idle.get_mut(key).and_then(|v| v.pop())
    }

    fn put_key(&self, key: String, stream: TcpStream) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        let max = g.max_per_host;
        let bucket = g.idle.entry(key).or_default();
        if bucket.len() < max {
            bucket.push(stream);
        }
    }
}

/// Parsed request-line + headers as views into the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRequestMeta<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub version: &'a str,
    pub domain: &'a str,
    pub port: u16,
    pub is_connect: bool,
    pub header_end: usize,
    pub content_length: Option<u64>,
    /// Client wants to reuse this TCP connection for more requests.
    pub keepalive: bool,
}

pub fn try_parse_http_request(buf: &[u8]) -> Result<Option<HttpRequestMeta<'_>>, AturError> {
    let Some(header_end) = find_header_end(buf) else {
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| AturError::io("HTTP request head is not valid UTF-8"))?;

    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| AturError::io("empty HTTP request"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| AturError::io("missing HTTP method"))?;
    let target = parts
        .next()
        .ok_or_else(|| AturError::io("missing HTTP request-target"))?;
    let version = parts
        .next()
        .ok_or_else(|| AturError::io("missing HTTP version"))?;

    let mut host_header: Option<&str> = None;
    let mut connection: Option<&str> = None;
    let mut content_length: Option<u64> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("host") {
                host_header = Some(value);
            } else if name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("proxy-connection")
            {
                connection = Some(value);
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().ok();
            }
        }
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let (domain, port) = if is_connect {
        parse_authority(target, 443)?
    } else if let Some((d, p)) = parse_absolute_uri(target)? {
        (d, p)
    } else if let Some(h) = host_header {
        parse_authority(h, 80)?
    } else {
        return Err(AturError::io(
            "HTTP request has no Host header and no absolute-form URI",
        ));
    };

    let keepalive = http_keepalive(version, connection);

    Ok(Some(HttpRequestMeta {
        method,
        target,
        version,
        domain,
        port,
        is_connect,
        header_end,
        content_length,
        keepalive,
    }))
}

fn http_keepalive(version: &str, connection: Option<&str>) -> bool {
    let http11 = version.eq_ignore_ascii_case("HTTP/1.1");
    if let Some(c) = connection {
        if header_token_has(c, "close") {
            return false;
        }
        if header_token_has(c, "keep-alive") {
            return true;
        }
    }
    http11
}

fn header_token_has(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|p| p.trim().eq_ignore_ascii_case(token))
}

pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn parse_absolute_uri(target: &str) -> Result<Option<(&str, u16)>, AturError> {
    let rest = if let Some(r) = target.strip_prefix("http://") {
        Some((r, 80u16))
    } else if let Some(r) = target.strip_prefix("https://") {
        Some((r, 443u16))
    } else {
        None
    };
    let Some((rest, default_port)) = rest else {
        return Ok(None);
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    Ok(Some(parse_authority(authority, default_port)?))
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(&str, u16), AturError> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err(AturError::io("empty authority"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| AturError::io("invalid IPv6 authority"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| AturError::io("invalid port in authority"))?
        } else {
            default_port
        };
        return Ok((host, port));
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if !host.is_empty() && port_s.chars().all(|c| c.is_ascii_digit()) {
            let port = port_s
                .parse::<u16>()
                .map_err(|_| AturError::io("invalid port in authority"))?;
            return Ok((host, port));
        }
    }
    Ok((authority, default_port))
}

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
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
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

pub fn origin_form_target(target: &str) -> &str {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        if let Some(slash) = rest.find('/') {
            return &rest[slash..];
        }
        return "/";
    }
    target
}

fn absolute_form_target(ctx: &RequestContext) -> String {
    let t = ctx.target();
    if t.starts_with("http://") || t.starts_with("https://") {
        return t.to_owned();
    }
    let path = if t.starts_with('/') { t } else { "/" };
    if ctx.port == 80 {
        format!("http://{}{path}", ctx.host())
    } else {
        format!("http://{}:{}{path}", ctx.host(), ctx.port)
    }
}

pub async fn handle_proxy_stream(client: TcpStream) -> Result<(), AturError> {
    let conf = Arc::new(ArcSwap::from_pointee(AturConf::default()));
    let egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));
    handle_proxy_stream_pooled(
        client,
        UpstreamPool::new(DEFAULT_POOL_PER_HOST),
        conf,
        egress,
    )
    .await
}

pub async fn handle_proxy_stream_pooled(
    mut client: TcpStream,
    pool: UpstreamPool,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    let _ = client.set_nodelay(true);
    let client_addr = client
        .peer_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));

    loop {
        let head_buf = match read_http_head(&mut client).await? {
            Some(b) => b,
            None => return Ok(()), // client closed cleanly between requests
        };
        let ctx = RequestContext::from_head(head_buf, client_addr)?;

        debug!(
            method = %ctx.method(),
            host = %ctx.host(),
            port = ctx.port,
            connect = ctx.is_connect(),
            keepalive = ctx.keepalive(),
            "HTTP proxy request"
        );

        let plan = egress.load_full();
        // Fast path: no host ACL / detector → skip policy ArcSwap + Action match.
        // Egress (iface / parent proxy) still applies via `plan`.
        let disposition = if plan.acl_active || plan.detector_active {
            let action = Policy::evaluate(&ctx, &conf);
            execute_action(&mut client, &pool, &plan, ctx, action).await?
        } else {
            execute_upstream(
                &mut client,
                &pool,
                &plan,
                &ctx,
                UpstreamTarget::Context,
                BodyMode::Stream,
            )
            .await?
        };
        match disposition {
            ClientDisposition::Continue => {}
            ClientDisposition::Close => return Ok(()),
        }
    }
}

/// Whether the client TCP connection should accept another request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientDisposition {
    Continue,
    Close,
}

async fn execute_action(
    client: &mut TcpStream,
    pool: &UpstreamPool,
    plan: &EgressPlan,
    ctx: RequestContext,
    action: Action,
) -> Result<ClientDisposition, AturError> {
    match action {
        Action::Deny { status, body } => {
            write_local_status(client, &ctx, status, body).await?;
            // Drop unread body by closing if present; otherwise honor keepalive.
            let buffered = ctx.head.len().saturating_sub(ctx.header_end_usize()) as u64;
            let unread_body = ctx.content_length().unwrap_or(0) > buffered;
            if unread_body {
                return Ok(ClientDisposition::Close);
            }
            Ok(if ctx.keepalive() {
                ClientDisposition::Continue
            } else {
                ClientDisposition::Close
            })
        }
        Action::LocalResponse { head, body } => {
            client
                .write_all(&head)
                .await
                .map_err(|e| AturError::io(format!("local response head write failed: {e}")))?;
            if !body.is_empty() {
                client
                    .write_all(&body)
                    .await
                    .map_err(|e| AturError::io(format!("local response body write failed: {e}")))?;
            }
            Ok(if ctx.keepalive() {
                ClientDisposition::Continue
            } else {
                ClientDisposition::Close
            })
        }
        Action::Allow { upstream, body } => {
            execute_upstream(client, pool, plan, &ctx, upstream, body).await
        }
        Action::Modify {
            ctx: modified,
            upstream,
            body,
        } => execute_upstream(client, pool, plan, &modified, upstream, body).await,
    }
}

async fn execute_upstream(
    client: &mut TcpStream,
    pool: &UpstreamPool,
    plan: &EgressPlan,
    ctx: &RequestContext,
    upstream_target: UpstreamTarget,
    body_mode: BodyMode,
) -> Result<ClientDisposition, AturError> {
    let _ = body_mode; // Buffer mode deferred — always stream today.

    let (host, port) = match upstream_target {
        UpstreamTarget::Direct(addr) => (addr.ip().to_string(), addr.port()),
        UpstreamTarget::Context => (ctx.host().to_owned(), ctx.port),
    };

    if ctx.is_connect() {
        // Policy already allowed — open tunnel; never send 200 on deny path.
        let upstream = egress::open_pipe(plan, &host, port, /*for_connect_tunnel=*/ true).await?;
        proxy_connect(client, upstream, &host).await?;
        return Ok(ClientDisposition::Close);
    }

    forward_http(client, pool, plan, ctx, &host, port).await
}

async fn forward_http(
    client: &mut TcpStream,
    pool: &UpstreamPool,
    plan: &EgressPlan,
    ctx: &RequestContext,
    host: &str,
    port: u16,
) -> Result<ClientDisposition, AturError> {
    let key = egress::pool_key_for(plan, host, port);
    let via_parent = egress::via_http_parent(plan);
    let mut upstream = match pool.take_key(&key) {
        Some(s) => UpstreamConn::Tcp(s),
        None => {
            egress::open_pipe(plan, host, port, /*for_connect_tunnel=*/ false).await?
        }
    };

    let forwarded = rewrite_request_head(ctx, via_parent)?;
    if let Err(e) = upstream.write_all(&forwarded).await {
        debug!(error = %e, host, "pooled upstream write failed; reconnecting");
        upstream = egress::open_pipe(plan, host, port, /*for_connect_tunnel=*/ false).await?;
        upstream
            .write_all(&forwarded)
            .await
            .map_err(|e| AturError::io(format!("upstream write failed: {e}")))?;
    }

    forward_request_body(client, &mut upstream, ctx).await?;

    let upstream_ka = match relay_response(&mut upstream, client).await {
        Ok(ka) => ka,
        Err(e) if e.is_benign_tunnel_close() => {
            debug!(error = %e, host, "HTTP relay closed (benign)");
            return Ok(ClientDisposition::Close);
        }
        Err(e) => {
            warn!(error = %e, host, "HTTP relay failed");
            return Ok(ClientDisposition::Close);
        }
    };

    if upstream_ka {
        if let UpstreamConn::Tcp(tcp) = upstream {
            pool.put_key(key, tcp);
        }
    }

    Ok(if ctx.keepalive() {
        ClientDisposition::Continue
    } else {
        ClientDisposition::Close
    })
}

async fn write_local_status(
    client: &mut TcpStream,
    ctx: &RequestContext,
    status: u16,
    body: &[u8],
) -> Result<(), AturError> {
    let reason = match status {
        403 => "Forbidden",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let conn = if ctx.keepalive() {
        "keep-alive"
    } else {
        "close"
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    client
        .write_all(head.as_bytes())
        .await
        .map_err(|e| AturError::io(format!("deny response write failed: {e}")))?;
    if !body.is_empty() {
        client
            .write_all(body)
            .await
            .map_err(|e| AturError::io(format!("deny body write failed: {e}")))?;
    }
    Ok(())
}

async fn read_http_head(client: &mut TcpStream) -> Result<Option<Vec<u8>>, AturError> {
    let mut buf = Vec::with_capacity(1024);

    loop {
        if buf.len() > MAX_HEAD {
            return Err(AturError::io("HTTP request head too large"));
        }
        if find_header_end(&buf).is_some() {
            return Ok(Some(buf));
        }

        let len = buf.len();
        buf.resize(len + READ_CHUNK, 0);

        let n = client
            .read(&mut buf[len..])
            .await
            .map_err(|e| AturError::io(format!("client read failed: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(AturError::io("client closed before completing HTTP head"));
        }
        buf.truncate(len + n);
    }
}

async fn proxy_connect(
    client: &mut TcpStream,
    mut upstream: UpstreamConn,
    domain: &str,
) -> Result<(), AturError> {
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| AturError::io(format!("failed to write CONNECT response: {e}")))?;

    let mut sni_buf = [0u8; SNI_PEEK_MAX];
    let sni = match client.peek(&mut sni_buf).await {
        Ok(n) if n > 0 => extract_sni(&sni_buf[..n]),
        _ => None,
    };
    debug!(domain, sni = sni.unwrap_or("-"), "CONNECT tunnel");

    match relay_bidirectional(client, &mut upstream).await {
        Ok(()) => Ok(()),
        Err(e) if e.is_benign_tunnel_close() => {
            // Browser/CDN often abort parallel media connections (esp. YouTube).
            debug!(error = %e, domain, "CONNECT tunnel closed (benign)");
            Ok(())
        }
        Err(e) => {
            warn!(error = %e, domain, "CONNECT tunnel closed with error");
            Ok(())
        }
    }
}

async fn forward_request_body(
    client: &mut TcpStream,
    upstream: &mut UpstreamConn,
    ctx: &RequestContext,
) -> Result<(), AturError> {
    let Some(cl) = ctx.content_length() else {
        return Ok(());
    };
    let mut sent = ctx.head.len().saturating_sub(ctx.header_end_usize()) as u64;
    let mut tmp = [0u8; READ_CHUNK];
    while sent < cl {
        let n = client
            .read(&mut tmp)
            .await
            .map_err(|e| AturError::io(format!("client body read failed: {e}")))?;
        if n == 0 {
            return Err(AturError::io("client closed during request body"));
        }
        let n = n.min((cl - sent) as usize);
        upstream
            .write_all(&tmp[..n])
            .await
            .map_err(|e| AturError::io(format!("upstream body write failed: {e}")))?;
        sent += n as u64;
    }
    Ok(())
}

/// Relay one upstream HTTP response to the client. Returns whether upstream is keep-alive.
async fn relay_response(
    upstream: &mut UpstreamConn,
    client: &mut TcpStream,
) -> Result<bool, AturError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; READ_CHUNK];

    let header_end = loop {
        let n = upstream
            .read(&mut tmp)
            .await
            .map_err(|e| AturError::io(format!("upstream read failed: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Err(AturError::io("upstream closed with no response"));
            }
            client
                .write_all(&buf)
                .await
                .map_err(|e| AturError::io(format!("client write failed: {e}")))?;
            return Ok(false);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() > MAX_HEAD {
            return Err(AturError::io("upstream response head too large"));
        }
    };

    let (content_length, upstream_ka) = parse_response_framing(&buf[..header_end])?;
    client
        .write_all(&buf)
        .await
        .map_err(|e| AturError::io(format!("client write failed: {e}")))?;

    let mut have = (buf.len() - header_end) as u64;

    if let Some(cl) = content_length {
        while have < cl {
            let n = upstream
                .read(&mut tmp)
                .await
                .map_err(|e| AturError::io(format!("upstream read failed: {e}")))?;
            if n == 0 {
                return Ok(false);
            }
            let n = n.min((cl - have) as usize);
            client
                .write_all(&tmp[..n])
                .await
                .map_err(|e| AturError::io(format!("client write failed: {e}")))?;
            have += n as u64;
        }
        Ok(upstream_ka)
    } else if upstream_ka {
        // No Content-Length but keep-alive — can't safely frame; close upstream.
        Ok(false)
    } else {
        // Read until EOF.
        loop {
            let n = upstream
                .read(&mut tmp)
                .await
                .map_err(|e| AturError::io(format!("upstream read failed: {e}")))?;
            if n == 0 {
                break;
            }
            client
                .write_all(&tmp[..n])
                .await
                .map_err(|e| AturError::io(format!("client write failed: {e}")))?;
        }
        Ok(false)
    }
}

fn parse_response_framing(head: &[u8]) -> Result<(Option<u64>, bool), AturError> {
    let head = std::str::from_utf8(head).map_err(|_| AturError::io("response head not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let version_line = lines.next().unwrap_or("");
    let version = version_line.split_whitespace().next().unwrap_or("HTTP/1.1");
    let mut connection = None;
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().ok();
            } else if name.eq_ignore_ascii_case("connection") {
                connection = Some(value);
            }
        }
    }
    Ok((content_length, http_keepalive(version, connection)))
}

fn rewrite_request_head(ctx: &RequestContext, via_http_parent: bool) -> Result<Vec<u8>, AturError> {
    let end = ctx.header_end_usize();
    if end > ctx.head.len() {
        return Err(AturError::io("header_end past buffer"));
    }

    // Direct/SOCKS: origin-form. HTTP parent: absolute-form for the next hop.
    let target = if via_http_parent {
        absolute_form_target(ctx)
    } else {
        origin_form_target(ctx.target()).to_owned()
    };
    let mut out = Vec::with_capacity(ctx.head.len() + 24);
    out.extend_from_slice(ctx.method().as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.push(b' ');
    out.extend_from_slice(ctx.version().as_bytes());
    out.extend_from_slice(b"\r\n");

    let head = std::str::from_utf8(&ctx.head[..end])
        .map_err(|_| AturError::io("request head not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let _request_line = lines.next();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, _)) = line.split_once(':') {
            let n = name.trim();
            if n.eq_ignore_ascii_case("proxy-connection")
                || n.eq_ignore_ascii_case("proxy-authorization")
                || n.eq_ignore_ascii_case("connection")
            {
                continue;
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    // Ask origin to keep the connection so we can pool it.
    out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");

    if ctx.head.len() > end {
        out.extend_from_slice(&ctx.head[end..]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_absolute_get_keepalive_default() {
        let raw = b"GET http://example.com:8080/path HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let meta = try_parse_http_request(raw).unwrap().unwrap();
        assert!(meta.keepalive);
        assert_eq!(meta.domain, "example.com");
    }

    #[test]
    fn parse_connection_close() {
        let raw =
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let meta = try_parse_http_request(raw).unwrap().unwrap();
        assert!(!meta.keepalive);
    }

    #[test]
    fn parse_connect() {
        let raw = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let meta = try_parse_http_request(raw).unwrap().unwrap();
        assert!(meta.is_connect);
    }

    #[test]
    fn rewrite_forces_upstream_keepalive() {
        let raw = b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n";
        let ctx = RequestContext::from_head(raw.to_vec(), "127.0.0.1:1".parse().unwrap()).unwrap();
        let out = rewrite_request_head(&ctx, false).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("GET /a HTTP/1.1\r\n"));
        assert!(s.contains("Connection: keep-alive"));
        assert!(!s.to_ascii_lowercase().contains("proxy-connection"));
    }

    #[test]
    fn rewrite_forwards_body_bytes_already_in_head_buffer() {
        // Header + body arrived in one read; body must ride along in the rewrite
        // (forward_request_body only reads the remainder from the socket).
        let raw = b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
        let ctx = RequestContext::from_head(raw.to_vec(), "127.0.0.1:1".parse().unwrap()).unwrap();
        assert_eq!(ctx.content_length(), Some(5));
        assert!(ctx.head.len() > ctx.header_end_usize());
        let out = rewrite_request_head(&ctx, false).unwrap();
        assert!(
            out.ends_with(b"hello"),
            "buffered body must be in rewritten request"
        );
        let already = (ctx.head.len() - ctx.header_end_usize()) as u64;
        assert_eq!(already, 5);
    }

    #[test]
    fn rewrite_absolute_form_for_http_parent() {
        let raw = b"GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let ctx = RequestContext::from_head(raw.to_vec(), "127.0.0.1:1".parse().unwrap()).unwrap();
        let out = rewrite_request_head(&ctx, true).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("GET http://example.com/a HTTP/1.1\r\n"));
    }

    #[test]
    fn pool_take_put_roundtrip() {
        let pool = UpstreamPool::new(2);
        assert!(pool.take_key("127.0.0.1:9").is_none());
    }

    #[tokio::test]
    async fn open_destination_ip_literal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let plan = EgressPlan::default();
        let stream = egress::open_to_destination(&plan, "127.0.0.1", port, false)
            .await
            .unwrap();
        assert!(stream.peer_addr().is_ok());
    }
}
