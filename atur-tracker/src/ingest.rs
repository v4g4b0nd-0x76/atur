//! Local HTTP ingest for browser companion events.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use tiny_http::{Header, Method, Response, Server, StatusCode};

use crate::color::decorate;
use crate::enrich::apply_enrichment;
use crate::event::{Source, TrackEvent};
use crate::filter::EventFilter;
use crate::store::SessionStore;

#[derive(Clone)]
pub struct IngestHandle {
    pub addr: SocketAddr,
    inner: Arc<Mutex<Option<JoinHandle<()>>>>,
    stop: Arc<Mutex<bool>>,
}

pub fn start_ingest(
    bind: SocketAddr,
    store: SessionStore,
    filter: EventFilter,
) -> Result<IngestHandle, crate::store::StoreError> {
    let server = Server::http(bind)
        .map_err(|e| crate::store::StoreError::Msg(format!("ingest bind {bind}: {e}")))?;
    let addr = server.server_addr().to_ip().unwrap_or(bind);
    let stop = Arc::new(Mutex::new(false));
    let stop2 = Arc::clone(&stop);
    let store = Arc::new(store);
    let filter = Arc::new(filter);

    let handle = thread::spawn(move || {
        for mut req in server.incoming_requests() {
            if *stop2.lock().unwrap() {
                break;
            }
            let method = req.method().clone();
            let url = req.url().to_string();
            if method == Method::Get && (url == "/" || url.starts_with("/health")) {
                let _ = req.respond(Response::from_string("ok\n"));
                continue;
            }
            if method == Method::Get && url.starts_with("/events") {
                match store.read_filtered(&filter) {
                    Ok(evs) => {
                        let body = serde_json::to_string(&evs).unwrap_or_else(|_| "[]".into());
                        let mut resp = Response::from_string(body);
                        if let Ok(h) = Header::from_bytes("Content-Type", "application/json") {
                            resp.add_header(h);
                        }
                        let _ = req.respond(resp);
                    }
                    Err(e) => {
                        let _ = req.respond(
                            Response::from_string(format!("{e}\n"))
                                .with_status_code(StatusCode(500)),
                        );
                    }
                }
                continue;
            }
            if method == Method::Post && url.starts_with("/ingest") {
                let mut body = String::new();
                let _ = std::io::Read::read_to_string(&mut req.as_reader(), &mut body);
                match handle_ingest_body(&store, &filter, &body) {
                    Ok(n) => {
                        let _ = req.respond(Response::from_string(format!(
                            "{{\"ok\":true,\"n\":{n}}}\n"
                        )));
                    }
                    Err(e) => {
                        let _ = req.respond(
                            Response::from_string(format!(
                                "{{\"ok\":false,\"error\":{}}}\n",
                                serde_json::to_string(&e.to_string()).unwrap()
                            ))
                            .with_status_code(StatusCode(400)),
                        );
                    }
                }
                continue;
            }
            let _ =
                req.respond(Response::from_string("not found\n").with_status_code(StatusCode(404)));
        }
    });

    Ok(IngestHandle {
        addr,
        inner: Arc::new(Mutex::new(Some(handle))),
        stop,
    })
}

fn handle_ingest_body(
    store: &SessionStore,
    filter: &EventFilter,
    body: &str,
) -> Result<usize, crate::store::StoreError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    // Accept one event object or an array.
    let mut n = 0;
    if trimmed.starts_with('[') {
        let events: Vec<serde_json::Value> = serde_json::from_str(trimmed)?;
        for v in events {
            n += ingest_one(store, filter, v)?;
        }
    } else {
        let v: serde_json::Value = serde_json::from_str(trimmed)?;
        n += ingest_one(store, filter, v)?;
    }
    Ok(n)
}

fn ingest_one(
    store: &SessionStore,
    filter: &EventFilter,
    v: serde_json::Value,
) -> Result<usize, crate::store::StoreError> {
    // Full TrackEvent has id+session_id; companion shorthand only has url.
    let mut ev: TrackEvent = if v.get("id").is_some() && v.get("session_id").is_some() {
        serde_json::from_value(v)?
    } else {
        // Companion shorthand: {url, method, status, duration_ms, tabOrigin, tabId}
        let url = v
            .get("url")
            .and_then(|x| x.as_str())
            .ok_or_else(|| crate::store::StoreError::Msg("missing url".into()))?
            .to_string();
        let mut ev = TrackEvent::new(&store.session_id, Source::BrowserCompanion, url);
        if let Some(m) = v.get("method").and_then(|x| x.as_str()) {
            ev.method = Some(m.into());
        }
        if let Some(s) = v.get("status").and_then(|x| x.as_u64()) {
            ev.status = Some(s as u16);
        }
        if let Some(d) = v.get("duration_ms").and_then(|x| x.as_u64()) {
            ev.duration_ms = Some(d);
        }
        if let Some(o) = v
            .get("tabOrigin")
            .or_else(|| v.get("tab_origin"))
            .and_then(|x| x.as_str())
        {
            ev.tab_origin = Some(o.into());
        }
        if let Some(id) = v
            .get("tabId")
            .or_else(|| v.get("tab_id"))
            .and_then(|x| x.as_i64())
        {
            ev.tab_id = Some(id);
        }
        ev
    };
    ev.session_id = store.session_id.clone();
    if ev.source != Source::BrowserCompanion
        && matches!(
            ev.source,
            Source::MitmHttp
                | Source::MitmConnect
                | Source::Socks
                | Source::ClearHttp
                | Source::IfaceCapture
        )
    {
        // keep
    } else {
        ev.source = Source::BrowserCompanion;
    }
    apply_enrichment(&mut ev);
    decorate(&mut ev);
    if !filter.allows(&ev) {
        return Ok(0);
    }
    store.append(ev)?;
    Ok(1)
}

impl IngestHandle {
    pub fn stop(self) {
        *self.stop.lock().unwrap() = true;
        // Wake server by connecting once
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(h) = self.inner.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}
