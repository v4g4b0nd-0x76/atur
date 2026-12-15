//! Secure DNS for atur: DoH, Cloudflare Worker relay, discovery, local DoH.

pub mod autotune;
pub mod backend;
pub mod bind_device;
pub mod bootstrap;
pub mod cache;
pub mod conf;
pub mod discovery;
pub mod error;
pub mod geo;
pub mod local_doh;
pub mod override_map;
pub mod picker;
pub mod poison;
pub mod resolver;
pub mod wire;

pub use backend::{generate_relay_key, load_relay_key};
pub use conf::{DEFAULT_FEED_URL, DnsConfig, LocalDohConfig, RelayConfig};
pub use error::DnsError;
pub use resolver::Resolver;

/// Embedded Worker script for `dns setup worker`.
pub const RELAY_WORKER_JS: &str = include_str!("../assets/relay_worker.js");
/// Embedded Google Apps Script hop.
pub const RELAY_GOOGLE_SCRIPT_JS: &str = include_str!("../assets/relay_google_script.js");
/// Embedded traffic-relay Worker (WebSocket TCP + encrypted fetch). Not the DNS worker.
pub const RELAY_PROXY_WORKER_JS: &str = include_str!("../assets/relay_proxy_worker.js");
/// Embedded Apps Script that only forwards opaque blobs to the proxy Worker.
pub const RELAY_PROXY_GOOGLE_SCRIPT_JS: &str =
    include_str!("../assets/relay_proxy_google_script.js");
/// Embedded discovery sources.
pub const SOURCES_TOML: &str = include_str!("../assets/sources.toml");
