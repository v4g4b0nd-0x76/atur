//! Simple LRU response cache for resolved IP lists.

use lru::LruCache;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
struct Entry {
    ips: Vec<IpAddr>,
    backend: String,
    expires: Instant,
}

pub struct DnsCache {
    inner: Mutex<LruCache<String, Entry>>,
    ttl: Duration,
}

impl DnsCache {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap();
        Self {
            inner: Mutex::new(LruCache::new(cap)),
            ttl,
        }
    }

    pub fn get(&self, host: &str) -> Option<(Vec<IpAddr>, String)> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let mut g = self.inner.lock().ok()?;
        let e = g.get(&key)?;
        if Instant::now() >= e.expires {
            g.pop(&key);
            return None;
        }
        Some((e.ips.clone(), e.backend.clone()))
    }

    pub fn put(&self, host: &str, ips: Vec<IpAddr>, backend: impl Into<String>) {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(mut g) = self.inner.lock() {
            g.put(
                key,
                Entry {
                    ips,
                    backend: backend.into(),
                    expires: Instant::now() + self.ttl,
                },
            );
        }
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }
}
