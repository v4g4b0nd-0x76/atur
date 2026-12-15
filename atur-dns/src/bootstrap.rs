//! Bootstrap Worker / DoH hostnames without trusting ISP DNS.

use crate::error::DnsError;
use crate::wire::{QTYPE_A, build_query, parse_addresses};
use reqwest::Client;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use url::Url;

/// Well-known DoH endpoints that use IP literals (no hostname resolve).
pub const PINNED_DOH: &[&str] = &[
    "https://1.1.1.1/dns-query",
    "https://1.0.0.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://8.8.4.4/dns-query",
    "https://9.9.9.9/dns-query",
];

pub fn build_http_client(timeout: Duration) -> Result<Client, DnsError> {
    Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| DnsError::http(e.to_string()))
}

/// Resolve `host` via IP-literal DoH and return addresses.
pub async fn resolve_via_pinned_doh(host: &str) -> Result<Vec<IpAddr>, DnsError> {
    let client = build_http_client(Duration::from_secs(8))?;
    let query = build_query(host, QTYPE_A, 0xA7A7)?;
    let mut last = DnsError::resolve("all pinned DoH failed");
    for url in PINNED_DOH {
        match doh_exchange(&client, url, &query).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => last = DnsError::resolve(format!("{url}: empty")),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub async fn doh_exchange(
    client: &Client,
    url: &str,
    query: &[u8],
) -> Result<Vec<IpAddr>, DnsError> {
    let resp = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|e| DnsError::http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(DnsError::http(format!("DoH {url} → {}", resp.status())));
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| DnsError::http(e.to_string()))?;
    parse_addresses(&body)
}

/// Build a reqwest client that pins `hostname` → first resolved IP (SNI still uses hostname).
pub async fn client_with_manual_resolve(
    hostname: &str,
    timeout: Duration,
) -> Result<(Client, Vec<IpAddr>), DnsError> {
    let ips = resolve_via_pinned_doh(hostname).await?;
    let mut builder = Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none());
    for ip in &ips {
        builder = builder.resolve(hostname, SocketAddr::new(*ip, 443));
    }
    let client = builder.build().map_err(|e| DnsError::http(e.to_string()))?;
    Ok((client, ips))
}

pub fn hostname_from_url(url: &str) -> Result<String, DnsError> {
    let u = Url::parse(url).map_err(|e| DnsError::config(format!("bad url `{url}`: {e}")))?;
    u.host_str()
        .map(|h| h.to_string())
        .ok_or_else(|| DnsError::config(format!("url has no host: {url}")))
}

pub fn url_is_ip_literal(url: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host()
                .map(|h| matches!(h, url::Host::Ipv4(_) | url::Host::Ipv6(_)))
        })
        .unwrap_or(false)
}
