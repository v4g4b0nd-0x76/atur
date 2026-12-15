pub mod apps_script;
pub mod doh;
pub mod worker;

use crate::error::DnsError;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

/// Resolution answer with provenance.
#[derive(Debug, Clone)]
pub struct Answer {
    pub ips: Vec<IpAddr>,
    pub backend: String,
    pub rtt_ms: u64,
}

pub trait DnsBackend: Send + Sync {
    fn name(&self) -> &str;
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, DnsError>> + Send + 'a>>;
}

pub use apps_script::AppsScriptBackend;
pub use doh::DohBackend;
pub use worker::{RelayKey, WorkerBackend, generate_relay_key, load_relay_key};
