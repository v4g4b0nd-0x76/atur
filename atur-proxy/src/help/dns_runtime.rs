//! Shared atur-dns Resolver for dataplane + CLI.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use atur_dns::{DnsConfig, Resolver};
use tracing::{info, warn};

pub type SharedResolver = Arc<ArcSwap<Option<Arc<Resolver>>>>;

static GLOBAL: OnceLock<SharedResolver> = OnceLock::new();

pub fn empty() -> SharedResolver {
    Arc::new(ArcSwap::from_pointee(None))
}

pub fn global() -> SharedResolver {
    GLOBAL.get_or_init(empty).clone()
}

pub fn install_global(slot: SharedResolver) {
    let g = GLOBAL.get_or_init(empty);
    g.store(slot.load_full());
}

pub async fn init_resolver(config: &DnsConfig) -> SharedResolver {
    if !config.enabled {
        return empty();
    }
    match Resolver::from_config(config.clone()).await {
        Ok(res) => {
            info!(profile = %config.profile, "atur-dns enabled");
            Arc::new(ArcSwap::from_pointee(Some(Arc::new(res))))
        }
        Err(e) => {
            warn!(error = %e, "atur-dns init failed");
            empty()
        }
    }
}

pub async fn reload_from_config(config: &DnsConfig) {
    if !config.enabled {
        global().store(Arc::new(None));
        return;
    }
    match Resolver::from_config(config.clone()).await {
        Ok(res) => global().store(Arc::new(Some(Arc::new(res)))),
        Err(e) => warn!(error = %e, "atur-dns reload failed"),
    }
}

/// Lookup via global resolver if enabled; `None` means caller should use system DNS.
pub async fn try_lookup(host: &str, port: u16) -> Option<Result<SocketAddr, String>> {
    let slot = global().load_full();
    let Some(res) = slot.as_ref() else {
        return None;
    };
    if !res.conf.enabled {
        return None;
    }
    Some(
        res.lookup_socket(host, port)
            .await
            .map_err(|e| e.to_string()),
    )
}

pub fn current() -> Option<Arc<Resolver>> {
    (*global().load_full()).clone()
}
