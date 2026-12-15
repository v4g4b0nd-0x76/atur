//! Apps Script hop. Each call is one encrypted POST; the Worker keeps the TCP
//! session in the isolate that handled the previous frame.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Engine, front};
use crate::AturError;

const COOLDOWN: Duration = Duration::from_secs(10 * 60);

pub async fn open(
    engine: Arc<Engine>,
    host: &str,
    port: u16,
) -> Result<tokio::io::DuplexStream, AturError> {
    let id = engine.next_pipe.fetch_add(1, Ordering::Relaxed);
    let opened = exchange(&engine, &open_body(id, host, port)).await?;
    if frame_code(&opened) != Some(0) {
        return Err(AturError::io(format!(
            "apps script could not open {host}:{port}"
        )));
    }
    let (local, mut remote) = tokio::io::duplex(64 * 1024);
    if let Some(extra) = frame_payload(&opened) {
        if !extra.is_empty() {
            remote
                .write_all(extra)
                .await
                .map_err(|e| AturError::io(format!("relay pipe write: {e}")))?;
        }
    }
    let host_owned = host.to_owned();
    let bridge_engine = Arc::clone(&engine);
    tokio::spawn(async move {
        if let Err(e) = bridge(&bridge_engine, id, &mut remote).await {
            tracing::debug!(error = %e, host = %host_owned, "apps script pipe ended");
        }
        let _ = exchange(&bridge_engine, &close_body(id)).await;
    });
    Ok(local)
}

async fn bridge(
    engine: &Engine,
    id: u32,
    remote: &mut tokio::io::DuplexStream,
) -> Result<(), AturError> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut idle = Duration::from_millis(250);
    loop {
        tokio::select! {
            biased;
            n = remote.read(&mut buf) => {
                let n = n.map_err(|e| AturError::io(format!("relay pipe read: {e}")))?;
                if n == 0 {
                    return Ok(());
                }
                let resp = exchange(engine, &data_body(id, &buf[..n])).await?;
                if write_down(remote, &resp).await? {
                    return Ok(());
                }
                idle = Duration::from_millis(250);
            }
            _ = tokio::time::sleep(idle) => {
                let resp = exchange(engine, &poll_body(id)).await?;
                let closed = write_down(remote, &resp).await?;
                let got = frame_payload(&resp).is_some_and(|p| !p.is_empty());
                if closed {
                    return Ok(());
                }
                idle = if got {
                    Duration::from_millis(250)
                } else {
                    (idle * 2).min(Duration::from_secs(5))
                };
            }
        }
    }
}

async fn write_down(remote: &mut tokio::io::DuplexStream, frame: &[u8]) -> Result<bool, AturError> {
    if frame.first().copied() == Some(4) && frame_code(frame) != Some(0) {
        return Err(AturError::io("apps script pipe rejected"));
    }
    if let Some(bytes) = frame_payload(frame) {
        if !bytes.is_empty() {
            remote
                .write_all(bytes)
                .await
                .map_err(|e| AturError::io(format!("relay pipe write: {e}")))?;
        }
    }
    Ok(frame.first().copied() == Some(3))
}

async fn exchange(engine: &Engine, body: &[u8]) -> Result<Vec<u8>, AturError> {
    let mut plain = Vec::with_capacity(1 + body.len());
    plain.push(0xA7);
    plain.extend_from_slice(body);
    let sealed = atur_dns::backend::worker::encode_for_relay(&engine.key, &plain);
    let json = serde_json::json!({
        "d": base64::engine::general_purpose::STANDARD.encode(&sealed)
    })
    .to_string();
    let (idx, url) = pick_script(engine).await?;
    let resp = front::post_json(engine, &url, json.as_bytes()).await;
    if let Err(ref e) = resp {
        if is_quota(e) {
            mark_down(engine, idx).await;
        }
    }
    let resp = resp?;
    let v: serde_json::Value = serde_json::from_slice(&resp)
        .map_err(|e| AturError::io(format!("apps script json: {e}")))?;
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        if is_quota_text(err) {
            mark_down(engine, idx).await;
        }
        return Err(AturError::io(format!("apps script: {err}")));
    }
    let d = v
        .get("d")
        .and_then(|x| x.as_str())
        .ok_or_else(|| AturError::io("apps script response missing d"))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(d)
        .map_err(|e| AturError::io(format!("apps script b64: {e}")))?;
    atur_dns::backend::worker::decode_from_relay(&engine.key, &raw)
        .ok_or_else(|| AturError::io("apps script decrypt failed"))
}

async fn pick_script(engine: &Engine) -> Result<(usize, String), AturError> {
    let n = engine.cfg.script_urls.len();
    if n == 0 {
        return Err(AturError::config("relay chain has no script url"));
    }
    let down = engine.script_down_until.lock().await;
    let start = engine.script_cursor.fetch_add(1, Ordering::Relaxed) % n;
    let now = Instant::now();
    for step in 0..n {
        let i = (start + step) % n;
        if down
            .get(i)
            .and_then(|t| *t)
            .is_some_and(|until| now < until)
        {
            continue;
        }
        return Ok((i, engine.cfg.script_urls[i].clone()));
    }
    Err(AturError::io(
        "apps script quota 429 (all scripts cooling down)",
    ))
}

async fn mark_down(engine: &Engine, idx: usize) {
    let mut down = engine.script_down_until.lock().await;
    if idx < down.len() {
        down[idx] = Some(Instant::now() + COOLDOWN);
    }
}

fn is_quota(err: &AturError) -> bool {
    is_quota_text(&err.to_string())
}

fn is_quota_text(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("429") || l.contains("quota") || l.contains("too many")
}

fn open_body(id: u32, host: &str, port: u16) -> Vec<u8> {
    let host = host.as_bytes();
    let mut out = Vec::with_capacity(7 + host.len());
    out.push(1);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn data_body(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(2);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn close_body(id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(3);
    out.extend_from_slice(&id.to_be_bytes());
    out
}

fn poll_body(id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(5);
    out.extend_from_slice(&id.to_be_bytes());
    out
}

fn frame_code(frame: &[u8]) -> Option<u16> {
    if frame.first().copied() != Some(4) || frame.len() < 7 {
        return None;
    }
    Some(u16::from_be_bytes([frame[5], frame[6]]))
}

fn frame_payload(frame: &[u8]) -> Option<&[u8]> {
    match frame.first().copied() {
        Some(4) if frame.len() >= 7 => Some(&frame[7..]),
        Some(2 | 3) if frame.len() >= 5 => Some(&frame[5..]),
        _ => None,
    }
}
