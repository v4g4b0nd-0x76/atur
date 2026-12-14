//! Tracked request/response events.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    BrowserCompanion,
    MitmHttp,
    MitmConnect,
    Socks,
    ClearHttp,
    /// Wireshark-style NIC sniff (`scan start --interface …`).
    IfaceCapture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColorHint {
    Green,
    Cyan,
    Amber,
    Red,
    Magenta,
    Blue,
    Gray,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CdnGuess {
    Cloudflare,
    Fastly,
    Akamai,
    CloudFront,
    Google,
    Azure,
    Bunny,
    Unknown,
}

impl CdnGuess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Fastly => "fastly",
            Self::Akamai => "akamai",
            Self::CloudFront => "cloudfront",
            Self::Google => "google",
            Self::Azure => "azure",
            Self::Bunny => "bunny",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HeaderMapLite {
    #[serde(default)]
    pub pairs: BTreeMap<String, String>,
}

impl HeaderMapLite {
    pub fn get(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }

    pub fn insert(&mut self, k: impl Into<String>, v: impl Into<String>) {
        self.pairs.insert(k.into(), v.into());
    }

    pub fn from_iter_str<'a, I>(iter: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut m = Self::default();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Enrichment {
    pub server: Option<String>,
    pub powered_by: Option<String>,
    pub cdn: Option<CdnGuess>,
    #[serde(default)]
    pub tech: Vec<String>,
    pub tls_alpn: Option<String>,
    pub ptr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackEvent {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub session_id: String,
    pub source: Source,
    pub method: Option<String>,
    pub url: String,
    pub host: String,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub req_headers: HeaderMapLite,
    #[serde(default)]
    pub resp_headers: HeaderMapLite,
    #[serde(default)]
    pub redirects: Vec<String>,
    pub peer_ip: Option<IpAddr>,
    pub enrich: Option<Enrichment>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub color: ColorHint,
    /// Browser tab origin when known (e.g. https://example.com).
    pub tab_origin: Option<String>,
    pub tab_id: Option<i64>,
    /// e.g. mitm_skipped=pinned
    pub note: Option<String>,
}

impl TrackEvent {
    pub fn new(session_id: impl Into<String>, source: Source, url: impl Into<String>) -> Self {
        let url = url.into();
        let host = host_from_url(&url).unwrap_or_else(|| url.clone());
        let path = path_from_url(&url);
        Self {
            id: Uuid::new_v4(),
            ts: Utc::now(),
            session_id: session_id.into(),
            source,
            method: None,
            url,
            host,
            path,
            status: None,
            duration_ms: None,
            req_headers: HeaderMapLite::default(),
            resp_headers: HeaderMapLite::default(),
            redirects: Vec::new(),
            peer_ip: None,
            enrich: None,
            tags: Vec::new(),
            color: ColorHint::Gray,
            tab_origin: None,
            tab_id: None,
            note: None,
        }
    }
}

pub fn host_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let hostport = rest.split('/').next()?;
    let host = hostport.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

pub fn path_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let idx = rest.find('/')?;
    let path = &rest[idx..];
    let path = path.split('?').next().unwrap_or(path);
    Some(path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_path() {
        assert_eq!(
            host_from_url("https://API.Example.com:443/v1/x?q=1").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            path_from_url("https://api.example.com/v1/x?q=1").as_deref(),
            Some("/v1/x")
        );
    }
}
