//! CONNECT MITM session: terminate client TLS, parse HTTP/1.1, re-encrypt to origin.

use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use crate::color::decorate;
use crate::enrich::apply_enrichment;
use crate::event::{Source, TrackEvent};
use crate::fingerprint::IdentityProfile;
use crate::mitm::{
    parse_http11_headers, parse_http11_request_line, parse_status_line, rewrite_request_headers,
    server_config_for_host,
};
use crate::store::SessionStore;

#[derive(Clone)]
pub struct MitmSessionCtx {
    pub store: SessionStore,
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub identity: Option<IdentityProfile>,
    pub host_allow: Option<regex::Regex>,
}

impl MitmSessionCtx {
    pub fn host_allowed(&self, host: &str) -> bool {
        match &self.host_allow {
            None => true,
            Some(re) => re.is_match(host),
        }
    }
}

/// After CONNECT `200` has been written to `client`.
///
/// Fail-open semantics: allowlist miss → opaque TCP relay; TLS accept/pin failure
/// → record `mitm_skipped=…` and close (handshake already consumed client bytes).
pub async fn handle_connect_after_200(
    mut client: TcpStream,
    mut upstream: TcpStream,
    host: &str,
    port: u16,
    ctx: &MitmSessionCtx,
) {
    if !ctx.host_allowed(host) {
        let _ = relay_opaque(&mut client, &mut upstream).await;
        return;
    }

    if let Err(e) = try_mitm(client, upstream, host, port, ctx).await {
        let mut ev = TrackEvent::new(
            &ctx.store.session_id,
            Source::MitmConnect,
            format!("https://{host}:{port}/"),
        );
        ev.note = Some(format!("mitm_skipped={e}"));
        let _ = ctx.store.append(ev);
    }
}

async fn try_mitm(
    client: TcpStream,
    upstream: TcpStream,
    host: &str,
    port: u16,
    ctx: &MitmSessionCtx,
) -> Result<(), String> {
    let _ = port;
    let server_cfg = server_config_for_host(&ctx.ca_cert_pem, &ctx.ca_key_pem, host)
        .map_err(|e| e.to_string())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

    let mut client_tls = acceptor
        .accept(client)
        .await
        .map_err(|e| format!("pinned_or_handshake:{e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() > 64 * 1024 {
            return Err("request_head_too_large".into());
        }
        let n = client_tls
            .read(&mut tmp)
            .await
            .map_err(|e| format!("client_read:{e}"))?;
        if n == 0 {
            return Err("client_closed".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some((_, _, end)) = parse_http11_request_line(&buf) {
            if buf.len() >= end {
                break end;
            }
        }
    };

    let (method, path, _) =
        parse_http11_request_line(&buf[..header_end]).ok_or("bad_request_line")?;
    let mut req_headers = parse_http11_headers(&buf[..header_end]);

    let mut head = buf[..header_end].to_vec();
    if let Some(id) = &ctx.identity {
        if let Some(rewritten) = rewrite_request_headers(&head, id) {
            head = rewritten;
            req_headers = parse_http11_headers(&head);
        }
    }

    let url = if path.starts_with("http://") || path.starts_with("https://") {
        path.clone()
    } else {
        let p = if path.starts_with('/') {
            path.clone()
        } else {
            format!("/{path}")
        };
        format!("https://{host}{p}")
    };

    let started = Instant::now();

    let connector = origin_connector();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("sni:{e}"))?;
    let mut origin_tls = connector
        .connect(server_name, upstream)
        .await
        .map_err(|e| format!("origin_tls:{e}"))?;

    origin_tls
        .write_all(&head)
        .await
        .map_err(|e| format!("origin_write_head:{e}"))?;
    if buf.len() > header_end {
        origin_tls
            .write_all(&buf[header_end..])
            .await
            .map_err(|e| format!("origin_write_body:{e}"))?;
    }

    let mut rbuf = Vec::with_capacity(4096);
    let resp_end = loop {
        if rbuf.len() > 64 * 1024 {
            break rbuf.len();
        }
        let n = origin_tls
            .read(&mut tmp)
            .await
            .map_err(|e| format!("origin_read:{e}"))?;
        if n == 0 {
            break rbuf.len();
        }
        rbuf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&rbuf) {
            break end;
        }
    };

    let status = parse_status_line(&rbuf);
    let resp_headers = parse_http11_headers(&rbuf[..resp_end.min(rbuf.len())]);

    client_tls
        .write_all(&rbuf)
        .await
        .map_err(|e| format!("client_write_resp:{e}"))?;

    let mut ev = TrackEvent::new(&ctx.store.session_id, Source::MitmHttp, url);
    ev.method = Some(method);
    ev.path = Some(if path.starts_with('/') {
        path.clone()
    } else {
        path_from_abs(&path).unwrap_or(path)
    });
    ev.status = status;
    ev.duration_ms = Some(started.elapsed().as_millis() as u64);
    ev.req_headers = req_headers;
    ev.resp_headers = resp_headers;
    if let Some(loc) = ev.resp_headers.get("location") {
        ev.redirects.push(loc.to_string());
    }
    apply_enrichment(&mut ev);
    decorate(&mut ev);
    let _ = ctx.store.append(ev);

    let (mut cr, mut cw) = tokio::io::split(client_tls);
    let (mut or_, mut ow) = tokio::io::split(origin_tls);
    let c2o = async {
        let mut t = [0u8; 16 * 1024];
        loop {
            let n = cr.read(&mut t).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            ow.write_all(&t[..n]).await.map_err(|e| e.to_string())?;
        }
        Ok::<(), String>(())
    };
    let o2c = async {
        let mut t = [0u8; 16 * 1024];
        loop {
            let n = or_.read(&mut t).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            cw.write_all(&t[..n]).await.map_err(|e| e.to_string())?;
        }
        Ok::<(), String>(())
    };
    tokio::select! {
        r = c2o => { let _ = r; }
        r = o2c => { let _ = r; }
    }
    debug!(host, "MITM session done");
    Ok(())
}

fn path_from_abs(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let idx = rest.find('/')?;
    Some(rest[idx..].split('?').next().unwrap_or("/").to_string())
}

async fn relay_opaque(client: &mut TcpStream, upstream: &mut TcpStream) -> Result<(), String> {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let c2u = async {
        tokio::io::copy(&mut cr, &mut uw)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    let u2c = async {
        tokio::io::copy(&mut ur, &mut cw)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    tokio::select! {
        r = c2u => { let _ = r; }
        r = u2c => { let _ = r; }
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn origin_connector() -> tokio_rustls::TlsConnector {
    let mut root = rustls::RootCertStore::empty();
    root.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("rustls versions")
    .with_root_certificates(root)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}
