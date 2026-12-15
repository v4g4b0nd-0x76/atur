//! Traffic relay: WebSocket TCP tunnel to the Cloudflare Worker, Apps Script hop
//! when that hostname is blocked, and a direct dial to a Google frontend for
//! Google/YouTube so those bytes never enter the relay.

mod chain;
mod check;
mod front;
mod ws;

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use tokio::sync::Mutex;
use tracing::info;

use crate::AturError;
use crate::help::config::RelayConf;
use crate::help::system::egress::{self, EgressPlan};
use crate::net::pipe::UpstreamConn;

pub use check::{CheckRow, failed as qc_failed, is_placeholder, run as qc};

const SNI_SUFFIXES: &[&str] = &[
    "google.com",
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "gstatic.com",
    "googleapis.com",
    "ggpht.com",
    "gvt1.com",
    "googleusercontent.com",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Normal dial (clearnet or parent proxy).
    Direct,
    /// TCP to the Google frontend IP; the client TLS ClientHello is unchanged.
    SniFront,
    /// Worker WebSocket, or the Apps Script pipe if the Worker is down.
    Relay,
}

struct Engine {
    cfg: RelayConf,
    worker_host: String,
    front_ip: IpAddr,
    key: atur_dns::backend::worker::RelayKey,
    ws: Mutex<Option<Arc<ws::Session>>>,
    prefer_chain_until: Mutex<Option<Instant>>,
    script_cursor: std::sync::atomic::AtomicUsize,
    script_down_until: Mutex<Vec<Option<Instant>>>,
    next_pipe: std::sync::atomic::AtomicU32,
    http: reqwest::Client,
}

static ENGINE: OnceLock<Arc<ArcSwap<Option<Arc<Engine>>>>> = OnceLock::new();

fn slot() -> Arc<ArcSwap<Option<Arc<Engine>>>> {
    ENGINE
        .get_or_init(|| Arc::new(ArcSwap::from_pointee(None)))
        .clone()
}

/// Ring is linked, and so is aws-lc via other crates. Rustls will not pick one
/// on its own, and WebSocket connects panic until a provider is installed.
pub fn install_crypto() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Install or clear the relay from the current config. Safe to call on reload.
pub fn install(cfg: &RelayConf) {
    if !cfg.enabled {
        if cfg.has_credentials() {
            info!("traffic relay credentials are saved; pass --relay auto|cf|chain to use them");
        }
        slot().store(Arc::new(None));
        return;
    }
    let engine = Engine::build(cfg).ok().map(Arc::new);
    if engine.is_some() {
        info!(
            mode = %cfg.mode,
            worker = %cfg.worker_url,
            scripts = cfg.script_urls.len(),
            front = %cfg.front_ip,
            "traffic relay enabled"
        );
    }
    slot().store(Arc::new(engine));
}

fn current() -> Option<Arc<Engine>> {
    slot().load_full().as_ref().clone()
}

/// `Ok(None)` means the caller should dial normally.
pub async fn try_open(
    plan: &EgressPlan,
    host: &str,
    port: u16,
) -> Result<Option<UpstreamConn>, AturError> {
    if plan.parent.is_some() {
        return Ok(None);
    }
    let Some(engine) = current() else {
        return Ok(None);
    };
    match engine.route(host, port) {
        Route::Direct => Ok(None),
        Route::SniFront => {
            let addr = std::net::SocketAddr::new(engine.front_ip, port);
            let tcp = egress::connect_with_egress(addr, plan).await?;
            info!(host, port, front = %engine.front_ip, "sni front");
            Ok(Some(UpstreamConn::Tcp(tcp)))
        }
        Route::Relay => {
            let pipe = Arc::clone(&engine).open_relay(host, port).await?;
            Ok(Some(UpstreamConn::Tun(pipe)))
        }
    }
}

impl Engine {
    fn build(cfg: &RelayConf) -> Result<Self, AturError> {
        if !cfg.active() {
            return Err(AturError::config("relay inactive"));
        }
        let key = atur_dns::load_relay_key(&cfg.key)
            .map_err(|e| AturError::config(format!("relay key: {e}")))?;
        let worker_host = worker_host(&cfg.worker_url).unwrap_or_default();
        let front_ip = cfg
            .front_ip
            .parse()
            .unwrap_or(IpAddr::from([216, 239, 38, 120]));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(25))
            .pool_max_idle_per_host(4)
            .build()
            .map_err(|e| AturError::io(format!("relay http client: {e}")))?;
        Ok(Self {
            cfg: cfg.clone(),
            worker_host,
            front_ip,
            key,
            ws: Mutex::new(None),
            prefer_chain_until: Mutex::new(None),
            script_cursor: std::sync::atomic::AtomicUsize::new(0),
            script_down_until: Mutex::new(vec![None; cfg.script_urls.len()]),
            next_pipe: std::sync::atomic::AtomicU32::new(1),
            http,
        })
    }

    fn route(&self, host: &str, port: u16) -> Route {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Route::Direct;
        }
        if host == self.worker_host {
            return Route::Direct;
        }
        if self.cfg.script_urls.iter().any(|u| url_host(u) == host) {
            return Route::Direct;
        }
        if self.cfg.direct.iter().any(|d| host_match(&host, d)) {
            return Route::Direct;
        }
        if self.cfg.sni_front && port == 443 && SNI_SUFFIXES.iter().any(|s| host_match(&host, s)) {
            return Route::SniFront;
        }
        Route::Relay
    }

    async fn open_relay(
        self: Arc<Self>,
        host: &str,
        port: u16,
    ) -> Result<tokio::io::DuplexStream, AturError> {
        let chain_only = self.cfg.mode.eq_ignore_ascii_case("chain");
        let cached_chain = self
            .prefer_chain_until
            .lock()
            .await
            .is_some_and(|until| Instant::now() < until);
        if chain_only || (cached_chain && !self.cfg.script_urls.is_empty()) {
            return chain::open(self, host, port).await;
        }
        match self.ws_session().await {
            Ok(session) => ws::open_stream(session, host, port).await,
            Err(e)
                if !self.cfg.script_urls.is_empty()
                    && !self.cfg.mode.eq_ignore_ascii_case("cf") =>
            {
                info!(error = %e, "worker tunnel failed; using apps script hop");
                *self.prefer_chain_until.lock().await =
                    Some(Instant::now() + Duration::from_secs(30));
                chain::open(self, host, port).await
            }
            Err(e) => Err(e),
        }
    }

    async fn ws_session(&self) -> Result<Arc<ws::Session>, AturError> {
        let mut guard = self.ws.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.alive() {
                return Ok(Arc::clone(existing));
            }
        }
        let session = ws::Session::connect(&self.cfg.worker_url, &self.cfg.key).await?;
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }
}

fn worker_host(url: &str) -> Option<String> {
    let rest = url
        .trim()
        .trim_end_matches('/')
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))?;
    let host = rest.split('/').next()?.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn url_host(url: &str) -> String {
    worker_host(url).unwrap_or_default()
}

fn host_match(host: &str, rule: &str) -> bool {
    let rule = rule.trim().trim_start_matches('.').to_ascii_lowercase();
    if rule.is_empty() {
        return false;
    }
    host == rule || host.ends_with(&format!(".{rule}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: &str) -> Engine {
        Engine::build(&RelayConf {
            mode: mode.into(),
            enabled: true,
            worker_url: "https://relay.example.com".into(),
            key: atur_dns::generate_relay_key(),
            script_urls: vec!["https://script.google.com/macros/s/abc/exec".into()],
            front_ip: "216.239.38.120".into(),
            direct: vec![".example.org".into()],
            sni_front: true,
            front_sni: "www.google.com".into(),
        })
        .unwrap()
    }

    #[test]
    fn routes_google_to_front_and_other_to_relay() {
        let e = cfg("auto");
        assert_eq!(e.route("www.youtube.com", 443), Route::SniFront);
        assert_eq!(e.route("rr1.googlevideo.com", 443), Route::SniFront);
        assert_eq!(e.route("example.com", 443), Route::Relay);
        assert_eq!(e.route("relay.example.com", 443), Route::Direct);
        assert_eq!(e.route("script.google.com", 443), Route::Direct);
        assert_eq!(e.route("a.example.org", 443), Route::Direct);
        assert_eq!(e.route("www.youtube.com", 80), Route::Relay);
    }

    #[test]
    fn pipe_frame_survives_relay_crypto() {
        let key = atur_dns::load_relay_key(&atur_dns::generate_relay_key()).unwrap();
        let mut plain = vec![0xA7, 1];
        plain.extend_from_slice(&7u32.to_be_bytes());
        let enc = atur_dns::backend::worker::encode_for_relay(&key, &plain);
        let dec = atur_dns::backend::worker::decode_from_relay(&key, &enc).unwrap();
        assert_eq!(dec, plain);
    }
}
