//! Backend ordering + hedge for profiles iran / china / secure.

use crate::backend::{Answer, DnsBackend};
use crate::error::DnsError;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

/// Famous DoH hostnames that are often SNI-blocked in censored networks.
pub const FAMOUS_DOH_HOSTS: &[&str] = &[
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.google",
    "dns.google.com",
    "firefox.dns.nextdns.io",
];

pub fn is_famous_doh_url(url: &str) -> bool {
    FAMOUS_DOH_HOSTS.iter().any(|h| url.contains(h))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Iran,
    China,
    Secure,
    Auto,
}

impl Profile {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "iran" | "ir" => Self::Iran,
            "china" | "cn" => Self::China,
            "auto" => Self::Auto,
            _ => Self::Secure,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Iran => "iran",
            Self::China => "china",
            Self::Secure => "secure",
            Self::Auto => "auto",
        }
    }

    pub fn from_country(iso: &str) -> Self {
        match iso.trim().to_ascii_uppercase().as_str() {
            "IR" => Self::Iran,
            "CN" => Self::China,
            "RU" => Self::Iran, // worker-first similar posture
            _ => Self::Secure,
        }
    }
}

pub struct Picker {
    pub backends: Vec<Arc<dyn DnsBackend>>,
    pub hedge_ms: u64,
}

impl Picker {
    pub fn new(backends: Vec<Arc<dyn DnsBackend>>) -> Self {
        Self {
            backends,
            hedge_ms: 40,
        }
    }

    pub async fn resolve(&self, host: &str) -> Result<Answer, DnsError> {
        if self.backends.is_empty() {
            return Err(DnsError::NoBackends);
        }
        if self.backends.len() == 1 {
            return self.backends[0].resolve(host).await;
        }

        let first = self.backends[0].clone();
        let second = self.backends[1].clone();
        let hedge = self.hedge_ms;
        let host_owned = host.to_string();

        let primary = tokio::spawn({
            let h = host_owned.clone();
            async move { first.resolve(&h).await }
        });

        sleep(Duration::from_millis(hedge)).await;

        let secondary = tokio::spawn({
            let h = host_owned.clone();
            async move { second.resolve(&h).await }
        });

        // Prefer first success from primary, else secondary, else remaining.
        let err1 = match primary.await {
            Ok(Ok(ans)) => {
                secondary.abort();
                return Ok(ans);
            }
            Ok(Err(e)) => e,
            Err(e) => DnsError::resolve(e.to_string()),
        };
        let err2 = match secondary.await {
            Ok(Ok(ans)) => return Ok(ans),
            Ok(Err(e)) => e,
            Err(e) => DnsError::resolve(e.to_string()),
        };

        let mut last_err = err2;
        let _ = err1;
        for b in self.backends.iter().skip(2) {
            match b.resolve(host).await {
                Ok(ans) => return Ok(ans),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

/// Sort DoH URLs for a profile: obscure / IP-literal first for iran/china.
pub fn order_doh_urls(profile: Profile, urls: &[String]) -> Vec<String> {
    let mut scored: Vec<(i32, String)> = urls
        .iter()
        .cloned()
        .map(|u| {
            let mut score = 0i32;
            if u.contains("://1.") || u.contains("://8.") || u.contains("://9.") {
                score += 10; // IP literal
            }
            if is_famous_doh_url(&u) {
                score -= match profile {
                    Profile::Iran | Profile::China => 50,
                    _ => 0,
                };
            }
            (score, u)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, u)| u).collect()
}
