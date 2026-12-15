//! GitHub-fed DoH resolver discovery (detector-style pack).

use crate::bootstrap::{build_http_client, doh_exchange};
use crate::error::DnsError;
use crate::poison::usable_ips;
use crate::wire::{QTYPE_A, build_query};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const EMBEDDED_SOURCES: &str = include_str!("../assets/sources.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFile {
    #[serde(default)]
    pub source: Vec<SourceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceEntry {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub prefer_nofilter: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolverEntry {
    pub url: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub nofilter: bool,
    #[serde(default)]
    pub bootstrap_ips: Vec<String>,
    #[serde(default)]
    pub score: u32,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolverPack {
    pub generated_at: String,
    pub resolvers: Vec<ResolverEntry>,
}

impl Default for ResolverPack {
    fn default() -> Self {
        Self {
            generated_at: chrono::Utc::now().to_rfc3339(),
            resolvers: Vec::new(),
        }
    }
}

pub fn cache_dir() -> PathBuf {
    dirs_fallback().join("dns")
}

fn dirs_fallback() -> PathBuf {
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".cache/atur");
    }
    PathBuf::from(".cache/atur")
}

pub fn pack_path(assets: Option<&Path>) -> PathBuf {
    assets
        .map(|p| p.join("resolvers.json"))
        .unwrap_or_else(|| cache_dir().join("resolvers.json"))
}

pub fn load_pack(path: &Path) -> Result<ResolverPack, DnsError> {
    let raw = std::fs::read_to_string(path).map_err(|e| DnsError::Discovery(e.to_string()))?;
    serde_json::from_str(&raw).map_err(|e| DnsError::Discovery(e.to_string()))
}

pub fn save_pack(path: &Path, pack: &ResolverPack) -> Result<(), DnsError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let raw = serde_json::to_string_pretty(pack).map_err(|e| DnsError::Discovery(e.to_string()))?;
    std::fs::write(path, raw)?;
    Ok(())
}

pub fn parse_sources(toml_src: &str) -> Result<SourceFile, DnsError> {
    toml::from_str(toml_src).map_err(|e| DnsError::Discovery(e.to_string()))
}

/// Fetch feed `manifest` + `resolvers.json` from `feed_base`.
pub async fn update_from_feed(feed_base: &str, dest: &Path) -> Result<ResolverPack, DnsError> {
    let base = feed_base.trim_end_matches('/');
    let client = build_http_client(Duration::from_secs(30))?;
    let url = format!("{base}/resolvers.json");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| DnsError::Discovery(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(DnsError::Discovery(format!(
            "feed {url} → {}",
            resp.status()
        )));
    }
    let pack: ResolverPack = resp
        .json()
        .await
        .map_err(|e| DnsError::Discovery(e.to_string()))?;
    save_pack(dest, &pack)?;
    Ok(pack)
}

/// Refresh from embedded/local sources.toml (best-effort parse of JSON/txt lists).
pub async fn update_from_sources(
    sources: &SourceFile,
    dest: &Path,
) -> Result<ResolverPack, DnsError> {
    let client = build_http_client(Duration::from_secs(45))?;
    let mut entries = Vec::new();
    for src in &sources.source {
        match client.get(&src.url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(text) = resp.text().await {
                    entries.extend(parse_resolver_blob(&text, &src.format, src.prefer_nofilter));
                }
            }
            _ => continue,
        }
    }
    // Dedup by URL
    entries.sort_by(|a, b| a.url.cmp(&b.url));
    entries.dedup_by(|a, b| a.url == b.url);

    // Probe a capped subset
    let mut probed = Vec::new();
    for (i, mut e) in entries.into_iter().enumerate() {
        if i >= 64 {
            break;
        }
        if let Ok((ok, rtt)) = probe_doh(&client, &e.url).await {
            if ok {
                e.rtt_ms = Some(rtt);
                e.score = 100u32.saturating_sub((rtt / 10) as u32);
                probed.push(e);
            }
        }
    }
    probed.sort_by(|a, b| b.score.cmp(&a.score));
    let pack = ResolverPack {
        generated_at: chrono::Utc::now().to_rfc3339(),
        resolvers: probed,
    };
    save_pack(dest, &pack)?;
    Ok(pack)
}

fn parse_resolver_blob(text: &str, format: &str, prefer_nofilter: bool) -> Vec<ResolverEntry> {
    let mut out = Vec::new();
    let fmt = format.to_ascii_lowercase();
    if fmt.contains("json")
        || text.trim_start().starts_with('{')
        || text.trim_start().starts_with('[')
    {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            collect_json(&v, prefer_nofilter, &mut out);
        }
        return out;
    }
    // line-oriented DoH URLs
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("https://") && line.contains("dns") {
            out.push(ResolverEntry {
                url: line.split_whitespace().next().unwrap_or(line).to_string(),
                name: String::new(),
                country: None,
                nofilter: prefer_nofilter,
                bootstrap_ips: Vec::new(),
                score: 50,
                rtt_ms: None,
            });
        }
    }
    out
}

fn collect_json(v: &serde_json::Value, prefer_nofilter: bool, out: &mut Vec<ResolverEntry>) {
    match v {
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json(item, prefer_nofilter, out);
            }
        }
        serde_json::Value::Object(map) => {
            let nofilter = map
                .get("flag_nofilter")
                .and_then(|x| x.as_bool())
                .or_else(|| map.get("nofilter").and_then(|x| x.as_bool()))
                .unwrap_or(false);
            if prefer_nofilter && !nofilter {
                // still accept if URL looks uncensored
            }
            let url = map
                .get("base_url")
                .or_else(|| map.get("uri"))
                .or_else(|| map.get("url"))
                .or_else(|| map.get("dohUrl"))
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            if let Some(url) = url {
                if url.starts_with("https://") {
                    let country = map
                        .get("country")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string());
                    let name = map
                        .get("name")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let mut bootstrap_ips = Vec::new();
                    for k in ["bootstrap_1", "bootstrap_2", "bootstrap"] {
                        if let Some(ip) = map.get(k).and_then(|x| x.as_str()) {
                            bootstrap_ips.push(ip.to_string());
                        }
                    }
                    out.push(ResolverEntry {
                        url,
                        name,
                        country,
                        nofilter: nofilter || prefer_nofilter,
                        bootstrap_ips,
                        score: if nofilter { 70 } else { 40 },
                        rtt_ms: None,
                    });
                }
            }
            // nested providers
            if let Some(providers) = map.get("providers") {
                collect_json(providers, prefer_nofilter, out);
            }
            if let Some(data) = map.get("data") {
                collect_json(data, prefer_nofilter, out);
            }
            if let Some(resolvers) = map.get("resolvers") {
                collect_json(resolvers, prefer_nofilter, out);
            }
        }
        _ => {}
    }
}

async fn probe_doh(client: &reqwest::Client, url: &str) -> Result<(bool, u64), DnsError> {
    let start = Instant::now();
    let q = build_query("example.com", QTYPE_A, 0xB0B0)?;
    match doh_exchange(client, url, &q).await {
        Ok(ips) => {
            let ok = usable_ips(&ips).is_some();
            Ok((ok, start.elapsed().as_millis() as u64))
        }
        Err(_) => Ok((false, start.elapsed().as_millis() as u64)),
    }
}

/// Filter pack by country ISO (case-insensitive); always keep global/nofilter entries.
pub fn filter_by_country(pack: &ResolverPack, country: &str) -> Vec<ResolverEntry> {
    let cc = country.trim().to_ascii_uppercase();
    let mut out: Vec<_> = pack
        .resolvers
        .iter()
        .filter(|r| {
            r.nofilter
                || r.country
                    .as_ref()
                    .map(|c| c.eq_ignore_ascii_case(&cc) || c.eq_ignore_ascii_case("GLOBAL"))
                    .unwrap_or(true)
        })
        .cloned()
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score));
    out
}
