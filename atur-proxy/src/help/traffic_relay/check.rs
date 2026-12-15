//! Live checks for a deployed traffic Worker: health, auth, TCP tunnel, fetch.

use std::time::{Duration, Instant};

use base64::Engine as _;
use tokio_tungstenite::connect_async;

use super::ws;

pub struct CheckRow {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

pub async fn run(worker_url: &str, key: &str, scripts: &[String]) -> Vec<CheckRow> {
    super::install_crypto();
    let mut rows = Vec::new();
    let url = worker_url.trim().trim_end_matches('/');
    if url.is_empty() || key.trim().is_empty() {
        rows.push(row(
            "config",
            false,
            "worker_url and key are required (relay setup worker --deploy)",
        ));
        return rows;
    }
    if is_placeholder(url) {
        rows.push(row(
            "config",
            false,
            "relay.example.com is a sample, not a deployed Worker",
        ));
        return rows;
    }

    let http = match reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            rows.push(row("client", false, e.to_string()));
            return rows;
        }
    };

    rows.push(check_health(&http, url).await);
    rows.push(check_ws_rejects(url).await);
    rows.push(check_tunnel(url, key).await);
    rows.push(check_fetch(&http, url, key).await);
    match scripts.first() {
        None => rows.push(row("script", true, "not configured")),
        Some(script) => rows.push(check_script(&http, script, key).await),
    }
    rows
}

pub fn is_placeholder(url: &str) -> bool {
    let host = url
        .trim()
        .trim_end_matches('/')
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    host == "relay.example.com" || host == "example.com" || host.ends_with(".example")
}

async fn check_health(http: &reqwest::Client, url: &str) -> CheckRow {
    let started = Instant::now();
    match http.get(format!("{url}/health")).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let ms = started.elapsed().as_millis();
            if status == 200 && body.contains("atur-relay-1") {
                row("health", true, format!("{status} atur-relay-1 ({ms}ms)"))
            } else {
                row("health", false, format!("{status} {body} ({ms}ms)"))
            }
        }
        Err(e) => row("health", false, e.to_string()),
    }
}

async fn check_ws_rejects(url: &str) -> CheckRow {
    let ws = ws::ws_url(url);
    match tokio::time::timeout(Duration::from_secs(30), connect_async(&ws)).await {
        Ok(Err(e)) => {
            let msg = e.to_string();
            if msg.contains("401") || msg.to_ascii_lowercase().contains("unauthorized") {
                row("ws auth", true, "rejected without key")
            } else {
                row("ws auth", false, msg)
            }
        }
        Ok(Ok(_)) => row("ws auth", false, "WebSocket accepted without x-relay-key"),
        Err(_) => row("ws auth", false, format!("timeout {ws}")),
    }
}

async fn check_tunnel(url: &str, key: &str) -> CheckRow {
    let started = Instant::now();
    let session = match ws::Session::connect(url, key).await {
        Ok(s) => s,
        Err(e) => return row("ws tunnel", false, e.to_string()),
    };
    match ws::open_stream(session, "1.1.1.1", 443).await {
        Ok(pipe) => {
            drop(pipe);
            row(
                "ws tunnel",
                true,
                format!("1.1.1.1:443 ready ({}ms)", started.elapsed().as_millis()),
            )
        }
        Err(e) => row("ws tunnel", false, e.to_string()),
    }
}

async fn check_fetch(http: &reqwest::Client, url: &str, key: &str) -> CheckRow {
    let started = Instant::now();
    let key = match atur_dns::load_relay_key(key) {
        Ok(k) => k,
        Err(e) => return row("fetch", false, format!("key: {e}")),
    };
    let plain = fetch_get("https://example.com/");
    let sealed = atur_dns::backend::worker::encode_for_relay(&key, &plain);
    let resp = match http
        .post(format!("{url}/fetch"))
        .header("content-type", "application/octet-stream")
        .body(sealed)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return row("fetch", false, e.to_string()),
    };
    let status = resp.status().as_u16();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return row("fetch", false, e.to_string()),
    };
    if status != 200 {
        return row("fetch", false, format!("worker http {status}"));
    }
    let Some(dec) = atur_dns::backend::worker::decode_from_relay(&key, &bytes) else {
        return row("fetch", false, "decrypt failed");
    };
    match fetch_status(&dec) {
        Some(code) if (200..400).contains(&code) => row(
            "fetch",
            true,
            format!("example.com {code} ({}ms)", started.elapsed().as_millis()),
        ),
        Some(code) => row("fetch", false, format!("example.com status {code}")),
        None => row("fetch", false, "bad fetch frame"),
    }
}

async fn check_script(http: &reqwest::Client, script: &str, key: &str) -> CheckRow {
    let started = Instant::now();
    let key = match atur_dns::load_relay_key(key) {
        Ok(k) => k,
        Err(e) => return row("script", false, format!("key: {e}")),
    };
    let sealed =
        atur_dns::backend::worker::encode_for_relay(&key, &fetch_get("https://example.com/"));
    let body = serde_json::json!({
        "d": base64::engine::general_purpose::STANDARD.encode(&sealed)
    })
    .to_string();
    let resp = match http
        .post(script)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return row("script", false, e.to_string()),
    };
    let status = resp.status().as_u16();
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return row("script", false, e.to_string()),
    };
    if status == 429 {
        return row("script", false, "quota 429");
    }
    if status != 200 {
        return row("script", false, format!("http {status}"));
    }
    let v: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return row("script", false, format!("json: {e}")),
    };
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        return row("script", false, err.to_string());
    }
    let Some(d) = v.get("d").and_then(|x| x.as_str()) else {
        return row("script", false, "response missing d");
    };
    let raw = match base64::engine::general_purpose::STANDARD.decode(d) {
        Ok(b) => b,
        Err(e) => return row("script", false, format!("b64: {e}")),
    };
    let Some(dec) = atur_dns::backend::worker::decode_from_relay(&key, &raw) else {
        return row("script", false, "decrypt failed");
    };
    match fetch_status(&dec) {
        Some(code) if (200..400).contains(&code) => row(
            "script",
            true,
            format!("example.com {code} ({}ms)", started.elapsed().as_millis()),
        ),
        Some(code) => row("script", false, format!("example.com status {code}")),
        None => row("script", false, "bad fetch frame"),
    }
}

fn fetch_get(url: &str) -> Vec<u8> {
    let method = b"GET";
    let url = url.as_bytes();
    let mut out = Vec::with_capacity(1 + 1 + method.len() + 2 + url.len() + 2);
    out.push(1);
    out.push(method.len() as u8);
    out.extend_from_slice(method);
    out.extend_from_slice(&(url.len() as u16).to_be_bytes());
    out.extend_from_slice(url);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn fetch_status(plain: &[u8]) -> Option<u16> {
    if plain.len() < 5 || plain[0] != 1 {
        return None;
    }
    Some(u16::from_be_bytes([plain[1], plain[2]]))
}

fn row(name: &'static str, ok: bool, detail: impl Into<String>) -> CheckRow {
    CheckRow {
        name,
        ok,
        detail: detail.into(),
    }
}

pub fn failed(rows: &[CheckRow]) -> bool {
    rows.iter().any(|r| !r.ok)
}

impl std::fmt::Display for CheckRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mark = if self.ok { "ok" } else { "fail" };
        write!(f, "{mark:<4} {:<12} {}", self.name, self.detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_host_is_not_a_worker() {
        assert!(is_placeholder("https://relay.example.com"));
        assert!(is_placeholder("https://relay.example.com/"));
        assert!(!is_placeholder("https://relay.example.org"));
        assert!(!is_placeholder("https://atur-relay-proxy.workers.dev"));
    }

    #[test]
    fn fetch_status_reads_encoded_result() {
        let mut plain = vec![1, 0, 200, 0, 0];
        assert_eq!(fetch_status(&plain), Some(200));
        plain[0] = 0;
        assert_eq!(fetch_status(&plain), None);
        assert_eq!(fetch_get("https://example.com/")[0], 1);
    }
}
