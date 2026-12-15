//! Public Resolver used by atur-proxy egress and local DoH.

use crate::backend::apps_script::AppsScriptBackend;
use crate::backend::doh::DohBackend;
use crate::backend::worker::{WorkerBackend, load_relay_key};
use crate::backend::{Answer, DnsBackend};
use crate::bootstrap::{
    build_http_client_bound, client_with_manual_resolve_bound, hostname_from_url,
};
use crate::cache::DnsCache;
use crate::conf::DnsConfig;
use crate::discovery::{load_pack, pack_path};
use crate::error::DnsError;
use crate::override_map::{OverrideAction, OverrideMap};
use crate::picker::{Picker, Profile, order_doh_urls};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

pub struct Resolver {
    pub conf: DnsConfig,
    pub overrides: OverrideMap,
    cache: DnsCache,
    picker: Picker,
    pub last_backend: std::sync::Mutex<Option<String>>,
}

impl Resolver {
    pub async fn from_config(conf: DnsConfig) -> Result<Self, DnsError> {
        conf.validate().map_err(DnsError::config)?;
        let overrides = OverrideMap::from_entries(&conf.overrides)?;
        // Always force local DoH hostname → loopback
        if !conf.local_doh.hostname.is_empty() {
            overrides.insert(
                &conf.local_doh.hostname,
                OverrideAction::Redirect(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]),
            );
        }
        let cache = DnsCache::new(512, Duration::from_secs(60));
        let backends = build_backends(&conf).await?;
        let picker = Picker::new(backends);
        Ok(Self {
            conf,
            overrides,
            cache,
            picker,
            last_backend: std::sync::Mutex::new(None),
        })
    }

    pub fn disabled() -> Self {
        Self {
            conf: DnsConfig::default(),
            overrides: OverrideMap::new(),
            cache: DnsCache::new(8, Duration::from_secs(1)),
            picker: Picker::new(vec![]),
            last_backend: std::sync::Mutex::new(None),
        }
    }

    pub async fn lookup_host(&self, host: &str) -> Result<Answer, DnsError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Answer {
                ips: vec![ip],
                backend: "literal".into(),
                rtt_ms: 0,
            });
        }
        if let Some(action) = self.overrides.lookup(host) {
            match action {
                OverrideAction::Drop => {
                    return Err(DnsError::resolve(format!("override drop for `{host}`")));
                }
                OverrideAction::Redirect(ips) => {
                    return Ok(Answer {
                        ips,
                        backend: "override".into(),
                        rtt_ms: 0,
                    });
                }
            }
        }
        if let Some((ips, backend)) = self.cache.get(host) {
            return Ok(Answer {
                ips,
                backend: format!("cache:{backend}"),
                rtt_ms: 0,
            });
        }
        if !self.conf.enabled {
            return system_lookup(host);
        }
        let ans = self.picker.resolve(host).await?;
        self.cache.put(host, ans.ips.clone(), ans.backend.clone());
        if let Ok(mut g) = self.last_backend.lock() {
            *g = Some(ans.backend.clone());
        }
        Ok(ans)
    }

    pub async fn lookup_socket(&self, host: &str, port: u16) -> Result<SocketAddr, DnsError> {
        let ans = self.lookup_host(host).await?;
        let ip = ans
            .ips
            .into_iter()
            .next()
            .ok_or_else(|| DnsError::resolve(format!("no ips for `{host}`")))?;
        Ok(SocketAddr::new(ip, port))
    }

    pub fn status_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("enabled: {}", self.conf.enabled),
            format!("profile: {}", self.conf.profile),
            format!("secure_only: {}", self.conf.secure_only),
            format!("doh_count: {}", self.conf.doh.len()),
            format!("relays: {}", self.conf.relays.len()),
            format!("cache_entries: {}", self.cache.len()),
            format!(
                "local_doh: {} ({})",
                self.conf.local_doh.enabled, self.conf.local_doh.bind
            ),
        ];
        if !self.conf.bind_iface.trim().is_empty() {
            lines.push(format!("bind_iface: {}", self.conf.bind_iface.trim()));
        }
        if let Some(cc) = &self.conf.detected_country {
            lines.push(format!("detected_country: {cc}"));
        }
        if let Some(t) = &self.conf.tuned_at {
            lines.push(format!("tuned_at: {t}"));
        }
        if let Ok(g) = self.last_backend.lock() {
            if let Some(b) = g.as_ref() {
                lines.push(format!("last_backend: {b}"));
            }
        }
        lines
    }
}

fn system_lookup(host: &str) -> Result<Answer, DnsError> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| DnsError::resolve(e.to_string()))?
        .map(|s| s.ip())
        .collect();
    if addrs.is_empty() {
        return Err(DnsError::resolve(format!("no addresses for `{host}`")));
    }
    Ok(Answer {
        ips: addrs,
        backend: "system".into(),
        rtt_ms: 0,
    })
}

async fn build_backends(conf: &DnsConfig) -> Result<Vec<Arc<dyn DnsBackend>>, DnsError> {
    let profile = Profile::parse(&conf.profile);
    let timeout = Duration::from_secs(10);
    let bind = conf.bind_iface.trim();
    let bind_opt = if bind.is_empty() { None } else { Some(bind) };
    let mut backends: Vec<Arc<dyn DnsBackend>> = Vec::new();

    // Relays first for iran/china/secure
    for (i, relay) in conf.relays.iter().enumerate() {
        let key = load_relay_key(&relay.key)?;
        let transport = relay.transport.to_ascii_lowercase();
        let client = if relay.resolve_manual {
            let host = hostname_from_url(&relay.url)?;
            client_with_manual_resolve_bound(&host, timeout, bind_opt)
                .await
                .map(|(c, _)| c)
                .unwrap_or_else(|_| {
                    build_http_client_bound(timeout, bind_opt).expect("http client")
                })
        } else {
            build_http_client_bound(timeout, bind_opt)?
        };
        if transport == "apps_script" || transport == "google_chained" {
            backends.push(Arc::new(AppsScriptBackend::new(
                format!("relay{i}"),
                relay.url.clone(),
                key,
                client,
            )));
        } else {
            backends.push(Arc::new(WorkerBackend::new(
                format!("relay{i}"),
                relay.url.clone(),
                key,
                client,
            )));
        }
    }

    let mut doh_urls = order_doh_urls(profile, &conf.doh);
    // Merge discovered pack URLs
    let pack_file = pack_path(conf.assets_dir.as_deref());
    if let Ok(pack) = load_pack(&pack_file) {
        for r in pack.resolvers.iter().take(16) {
            if !doh_urls.contains(&r.url) {
                doh_urls.push(r.url.clone());
            }
        }
        doh_urls = order_doh_urls(profile, &doh_urls);
    }

    let base_client = build_http_client_bound(timeout, bind_opt)?;
    for (i, url) in doh_urls.iter().enumerate().take(12) {
        let client = if url.contains("://") && !crate::bootstrap::url_is_ip_literal(url) {
            if let Ok(host) = hostname_from_url(url) {
                client_with_manual_resolve_bound(&host, timeout, bind_opt)
                    .await
                    .map(|(c, _)| c)
                    .unwrap_or_else(|_| base_client.clone())
            } else {
                base_client.clone()
            }
        } else {
            base_client.clone()
        };
        backends.push(Arc::new(DohBackend::new(
            format!("doh{i}"),
            url.clone(),
            client,
        )));
    }

    // Profile-specific reorder: china prefers apps_script before direct worker already inserted in conf order
    if backends.is_empty() && !conf.secure_only {
        // leave empty → system fallback in lookup
    } else if backends.is_empty() {
        return Err(DnsError::NoBackends);
    }

    Ok(backends)
}
