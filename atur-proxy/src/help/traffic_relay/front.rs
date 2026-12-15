//! Dial the Apps Script hop with SNI `front_sni` and TCP to `front_ip`.
//! The HTTP Host is the script host, so the ISP sees a Google TLS handshake.

use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::Engine;
use crate::AturError;

pub async fn post_json(
    engine: &Engine,
    script_url: &str,
    body: &[u8],
) -> Result<Vec<u8>, AturError> {
    match post_fronted(engine, script_url, body).await {
        Ok(bytes) => Ok(bytes),
        Err(front_err) => {
            tracing::debug!(error = %front_err, "script front failed; posting directly");
            post_direct(engine, script_url, body).await
        }
    }
}

async fn post_direct(engine: &Engine, script_url: &str, body: &[u8]) -> Result<Vec<u8>, AturError> {
    let resp = engine
        .http
        .post(script_url)
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| AturError::io(format!("apps script post: {e}")))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AturError::io(format!("apps script body: {e}")))?;
    if status.as_u16() == 429 {
        return Err(AturError::io("apps script quota 429"));
    }
    if !status.is_success() {
        return Err(AturError::io(format!(
            "apps script http {}",
            status.as_u16()
        )));
    }
    Ok(bytes.to_vec())
}

async fn post_fronted(
    engine: &Engine,
    script_url: &str,
    body: &[u8],
) -> Result<Vec<u8>, AturError> {
    let (host, path) = split_url(script_url)?;
    let (status, headers, resp) = tls_post(engine, &host, &path, body).await?;
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = header_value(&headers, "location") {
            let (h2, p2) = split_url(loc.trim())?;
            if h2 == "script.google.com" || h2.ends_with(".google.com") {
                let (status, _, resp) = tls_post(engine, &h2, &p2, body).await?;
                return status_ok(status, resp);
            }
        }
    }
    status_ok(status, resp)
}

fn status_ok(status: u16, body: Vec<u8>) -> Result<Vec<u8>, AturError> {
    if status == 429 {
        return Err(AturError::io("apps script quota 429"));
    }
    if !(200..300).contains(&status) {
        return Err(AturError::io(format!("apps script http {status}")));
    }
    Ok(body)
}

async fn tls_post(
    engine: &Engine,
    host: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, String, Vec<u8>), AturError> {
    let sni = engine.cfg.front_sni.trim();
    let sni = if sni.is_empty() {
        "www.google.com"
    } else {
        sni
    };
    let name = ServerName::try_from(sni.to_owned())
        .map_err(|_| AturError::config(format!("bad relay front sni `{sni}`")))?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(8),
        TcpStream::connect((engine.front_ip, 443)),
    )
    .await
    .map_err(|_| AturError::io("relay front connect timeout"))?
    .map_err(|e| AturError::io(format!("relay front connect: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let mut tls = connector()
        .connect(name, tcp)
        .await
        .map_err(|e| AturError::io(format!("relay front tls: {e}")))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| AturError::io(format!("relay front write: {e}")))?;
    tls.write_all(body)
        .await
        .map_err(|e| AturError::io(format!("relay front write: {e}")))?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw)
        .await
        .map_err(|e| AturError::io(format!("relay front read: {e}")))?;
    split_http(&raw)
}

fn connector() -> TlsConnector {
    static CELL: std::sync::OnceLock<TlsConnector> = std::sync::OnceLock::new();
    CELL.get_or_init(|| build_connector()).clone()
}

fn build_connector() -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .expect("ring tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn split_url(url: &str) -> Result<(String, String), AturError> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .ok_or_else(|| AturError::config(format!("script url needs https:// : {url}")))?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = hostport
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(AturError::config(format!("script url has no host: {url}")));
    }
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        format!("/{path}")
    };
    Ok((host, path))
}

fn split_http(raw: &[u8]) -> Result<(u16, String, Vec<u8>), AturError> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AturError::io("relay front response has no header"))?;
    let head = std::str::from_utf8(&raw[..end])
        .map_err(|_| AturError::io("relay front response not utf-8"))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((status, head.to_owned(), raw[end + 4..].to_vec()))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    for line in head.lines().skip(1) {
        let (n, v) = line.split_once(':')?;
        if n.eq_ignore_ascii_case(name) {
            return Some(v.trim());
        }
    }
    None
}
