//! One WebSocket to the Worker, many TCP streams.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::AturError;

struct Pending {
    ready: Option<oneshot::Sender<Result<(), String>>>,
    data: mpsc::Sender<Vec<u8>>,
}

pub struct Session {
    alive: AtomicBool,
    next_id: AtomicU32,
    write: Mutex<
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
    >,
    streams: Mutex<std::collections::HashMap<u32, Pending>>,
}

impl Session {
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub async fn connect(worker_url: &str, key: &str) -> Result<Arc<Self>, AturError> {
        super::install_crypto();
        let url = ws_url(worker_url);
        let mut req = url
            .clone()
            .into_client_request()
            .map_err(|e| AturError::io(format!("relay ws url: {e}")))?;
        let header = key
            .parse()
            .map_err(|_| AturError::config("relay key is not a valid header value"))?;
        req.headers_mut().insert("x-relay-key", header);
        // workers.dev handshakes are often several seconds; 8s was failing just past health RTT.
        let started = Instant::now();
        let (stream, _resp) = tokio::time::timeout(Duration::from_secs(30), connect_async(req))
            .await
            .map_err(|_| {
                AturError::io(format!(
                    "relay ws timeout {url} after {}ms",
                    started.elapsed().as_millis()
                ))
            })?
            .map_err(|e| AturError::io(format!("relay ws connect {url}: {e}")))?;
        let (write, mut read) = stream.split();
        let session = Arc::new(Self {
            alive: AtomicBool::new(true),
            next_id: AtomicU32::new(1),
            write: Mutex::new(write),
            streams: Mutex::new(std::collections::HashMap::new()),
        });
        let reader = Arc::clone(&session);
        tokio::spawn(async move {
            while let Some(msg) = read.next().await {
                match msg {
                    Ok(Message::Binary(bytes)) => reader.on_frame(&bytes).await,
                    Ok(Message::Ping(payload)) => {
                        let mut w = reader.write.lock().await;
                        let _ = w.send(Message::Pong(payload)).await;
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
            reader.alive.store(false, Ordering::Relaxed);
            reader.fail_all().await;
        });
        Ok(session)
    }

    async fn on_frame(&self, bytes: &[u8]) {
        if bytes.len() < 5 {
            return;
        }
        let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        match bytes[0] {
            2 => {
                let payload = bytes[5..].to_vec();
                let tx = self.streams.lock().await.get(&id).map(|p| p.data.clone());
                if let Some(tx) = tx {
                    let _ = tx.send(payload).await;
                }
            }
            3 => {
                self.streams.lock().await.remove(&id);
            }
            4 => {
                let code = if bytes.len() >= 7 {
                    u16::from_be_bytes([bytes[5], bytes[6]])
                } else {
                    1
                };
                if let Some(p) = self.streams.lock().await.get_mut(&id) {
                    if let Some(tx) = p.ready.take() {
                        let _ = tx.send(if code == 0 {
                            Ok(())
                        } else {
                            Err(format!("worker rejected stream {id}"))
                        });
                    }
                }
            }
            _ => {}
        }
    }

    async fn fail_all(&self) {
        let mut guard = self.streams.lock().await;
        for (_, mut p) in guard.drain() {
            if let Some(tx) = p.ready.take() {
                let _ = tx.send(Err("relay websocket closed".into()));
            }
        }
    }
}

pub async fn open_stream(
    session: Arc<Session>,
    host: &str,
    port: u16,
) -> Result<tokio::io::DuplexStream, AturError> {
    let id = session.next_id.fetch_add(1, Ordering::Relaxed);
    let (ready_tx, ready_rx) = oneshot::channel();
    let (data_tx, mut data_rx) = mpsc::channel(32);
    session.streams.lock().await.insert(
        id,
        Pending {
            ready: Some(ready_tx),
            data: data_tx,
        },
    );
    if let Err(e) = session.send(open_frame(id, host, port)).await {
        session.streams.lock().await.remove(&id);
        return Err(AturError::io(e));
    }
    let ready = tokio::time::timeout(Duration::from_secs(20), ready_rx).await;
    let ready = match ready {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err("relay websocket closed during open".into()),
        Err(_) => Err(format!("relay open timeout {host}:{port}")),
    };
    if let Err(e) = ready {
        session.streams.lock().await.remove(&id);
        return Err(AturError::io(e));
    }

    let (local, mut remote) = tokio::io::duplex(64 * 1024);
    let writer = Arc::clone(&session);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                n = remote.read(&mut buf) => {
                    match n {
                        Ok(0) | Err(_) => {
                            let _ = writer.send(close_frame(id)).await;
                            writer.streams.lock().await.remove(&id);
                            break;
                        }
                        Ok(n) => {
                            if writer.send(data_frame(id, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                chunk = data_rx.recv() => {
                    match chunk {
                        Some(bytes) => {
                            if remote.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });
    Ok(local)
}

impl Session {
    async fn send(&self, frame: Vec<u8>) -> Result<(), String> {
        if !self.alive() {
            return Err("relay websocket closed".into());
        }
        let mut w = self.write.lock().await;
        w.send(Message::Binary(frame.into()))
            .await
            .map_err(|e| e.to_string())
    }
}

fn open_frame(id: u32, host: &str, port: u16) -> Vec<u8> {
    let host = host.as_bytes();
    let mut out = Vec::with_capacity(7 + host.len() + 2);
    out.push(1);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(host.len() as u16).to_be_bytes());
    out.extend_from_slice(host);
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn data_frame(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(2);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn close_frame(id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(3);
    out.extend_from_slice(&id.to_be_bytes());
    out
}

pub(crate) fn ws_url(worker_url: &str) -> String {
    let base = worker_url.trim().trim_end_matches('/');
    if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}/ws")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}/ws")
    } else {
        format!("wss://{base}/ws")
    }
}
