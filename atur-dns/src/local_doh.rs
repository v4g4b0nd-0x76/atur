//! Loopback DoH server (RFC 8484) — not port 53.

use crate::error::DnsError;
use crate::resolver::Resolver;
use crate::wire::{craft_a_response, parse_addresses, parse_qname, txid};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Advertise URL for VPN clients (HTTP loopback by default).
pub fn advertise_url(bind: &str, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{bind}/dns-query")
}

pub fn hosts_line(hostname: &str, bind: &str) -> String {
    let ip = bind.split(':').next().unwrap_or("127.0.0.1");
    format!("{ip} {hostname}")
}

/// Run DoH over plain HTTP on `bind` (e.g. 127.0.0.1:8453). TLS is optional later.
pub async fn serve_http(bind: &str, resolver: Arc<Resolver>) -> Result<(), DnsError> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| DnsError::config(format!("bad local_doh.bind `{bind}`: {e}")))?;
    if addr.port() == 53 {
        return Err(DnsError::config("local_doh must not use port 53"));
    }
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "atur-dns local DoH listening");
    loop {
        let (stream, _) = listener.accept().await?;
        let resolver = resolver.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, resolver).await {
                tracing::debug!("local doh conn: {e}");
            }
        });
    }
}

async fn handle_conn(mut stream: TcpStream, resolver: Arc<Resolver>) -> Result<(), DnsError> {
    let mut buf = vec![0u8; 65536];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let (method, path) = {
        let mut lines = req.lines();
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        (
            parts.next().unwrap_or("").to_string(),
            parts.next().unwrap_or("").to_string(),
        )
    };
    if !path.starts_with("/dns-query") {
        write_http(&mut stream, 404, "text/plain", b"not found").await?;
        return Ok(());
    }

    let dns_query = if method == "POST" {
        if let Some(idx) = find_body_start(&buf[..n]) {
            buf[idx..n].to_vec()
        } else {
            write_http(&mut stream, 400, "text/plain", b"bad request").await?;
            return Ok(());
        }
    } else if method == "GET" {
        // ?dns=base64url
        if let Some(q) = path.split('?').nth(1) {
            let mut dns_b64 = None;
            for pair in q.split('&') {
                if let Some(v) = pair.strip_prefix("dns=") {
                    dns_b64 = Some(v);
                }
            }
            match dns_b64 {
                Some(v) => decode_base64url(v)?,
                None => {
                    write_http(&mut stream, 400, "text/plain", b"missing dns=").await?;
                    return Ok(());
                }
            }
        } else {
            write_http(&mut stream, 400, "text/plain", b"missing dns=").await?;
            return Ok(());
        }
    } else {
        write_http(&mut stream, 405, "text/plain", b"method not allowed").await?;
        return Ok(());
    };

    if dns_query.len() < 12 {
        write_http(&mut stream, 400, "text/plain", b"short query").await?;
        return Ok(());
    }

    let host = parse_qname(&dns_query).unwrap_or_default();
    let answer = match resolver.lookup_host(&host).await {
        Ok(a) => a,
        Err(_) => {
            // SERVFAIL-ish empty — return empty DNS with QR
            let mut fail = dns_query.clone();
            if fail.len() >= 4 {
                fail[2] = 0x81;
                fail[3] = 0x82; // SERVFAIL
            }
            write_http(&mut stream, 200, "application/dns-message", &fail).await?;
            return Ok(());
        }
    };

    let v4: Vec<Ipv4Addr> = answer
        .ips
        .iter()
        .filter_map(|ip| match ip {
            std::net::IpAddr::V4(v) => Some(*v),
            _ => None,
        })
        .collect();
    let body = if !v4.is_empty() {
        craft_a_response(&dns_query, &v4, 30).unwrap_or_else(|_| {
            // fallback: if we somehow can't craft, still try raw empty
            let mut p = dns_query.clone();
            if p.len() >= 4 {
                p[2] = 0x81;
                p[3] = 0x80;
            }
            p
        })
    } else {
        // No A — try to still return something useful via empty NOERROR
        let mut p = dns_query.clone();
        if p.len() >= 4 {
            p[2] = 0x81;
            p[3] = 0x80;
        }
        let _ = parse_addresses(&p);
        let _ = txid(&p);
        p
    };
    write_http(&mut stream, 200, "application/dns-message", &body).await?;
    Ok(())
}

fn find_body_start(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn decode_base64url(s: &str) -> Result<Vec<u8>, DnsError> {
    use base64::Engine;
    let s = s.replace('-', "+").replace('_', "/");
    let pad = match s.len() % 4 {
        2 => "==",
        3 => "=",
        _ => "",
    };
    base64::engine::general_purpose::STANDARD
        .decode(format!("{s}{pad}"))
        .map_err(|e| DnsError::Wire(format!("b64url: {e}")))
}

async fn write_http(
    stream: &mut TcpStream,
    status: u16,
    ctype: &str,
    body: &[u8],
) -> Result<(), DnsError> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\naccess-control-allow-origin: *\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}
