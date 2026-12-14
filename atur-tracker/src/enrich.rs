//! CDN / server / tech heuristics from response headers + DNS.

use std::net::ToSocketAddrs;

use crate::event::{CdnGuess, Enrichment, HeaderMapLite, TrackEvent};

pub fn enrich_from_headers(resp: &HeaderMapLite) -> Enrichment {
    let mut e = Enrichment::default();
    e.server = resp.get("server").map(str::to_string);
    e.powered_by = resp
        .get("x-powered-by")
        .or_else(|| resp.get("x-aspnet-version"))
        .map(str::to_string);

    e.cdn = guess_cdn(resp);
    if let Some(ct) = resp.get("content-type") {
        e.tech.extend(tech_from_content_type(ct));
    }
    if resp.get("x-nextjs-cache").is_some() || resp.get("x-vercel-id").is_some() {
        e.tech.push("nextjs/vercel".into());
    }
    if resp.get("x-shopify-stage").is_some() {
        e.tech.push("shopify".into());
    }
    e
}

pub fn guess_cdn(resp: &HeaderMapLite) -> Option<CdnGuess> {
    if resp.get("cf-ray").is_some() || resp.get("cf-cache-status").is_some() {
        return Some(CdnGuess::Cloudflare);
    }
    let server = resp.get("server").unwrap_or("").to_ascii_lowercase();
    if server.contains("cloudflare") {
        return Some(CdnGuess::Cloudflare);
    }
    if resp.get("x-served-by").is_some_and(|v| v.contains("cache"))
        || server.contains("fastly")
        || resp.get("x-fastly-request-id").is_some()
    {
        return Some(CdnGuess::Fastly);
    }
    if resp.get("x-akamai-request-id").is_some() || server.contains("akamai") {
        return Some(CdnGuess::Akamai);
    }
    if resp.get("x-amz-cf-id").is_some() || resp.get("x-amz-cf-pop").is_some() {
        return Some(CdnGuess::CloudFront);
    }
    if resp.get("x-google-cache").is_some() || server.contains("gws") {
        return Some(CdnGuess::Google);
    }
    if resp.get("x-azure-ref").is_some() {
        return Some(CdnGuess::Azure);
    }
    if resp.get("cdn-pullzone").is_some() {
        return Some(CdnGuess::Bunny);
    }
    None
}

fn tech_from_content_type(ct: &str) -> Vec<String> {
    let ct = ct.to_ascii_lowercase();
    let mut t = Vec::new();
    if ct.contains("javascript") {
        t.push("javascript".into());
    }
    if ct.contains("json") {
        t.push("json".into());
    }
    if ct.contains("html") {
        t.push("html".into());
    }
    if ct.contains("wasm") {
        t.push("wasm".into());
    }
    t
}

pub fn resolve_peer_ip(host: &str, port: u16) -> Option<std::net::IpAddr> {
    let addr = format!("{host}:{port}");
    addr.to_socket_addrs()
        .ok()?
        .next()
        .map(|s| s.ip())
}

/// Apply enrichment onto an event (mutates).
pub fn apply_enrichment(ev: &mut TrackEvent) {
    let mut en = enrich_from_headers(&ev.resp_headers);
    if ev.peer_ip.is_none() {
        ev.peer_ip = resolve_peer_ip(&ev.host, 443);
    }
    if ev.enrich.is_none() {
        ev.enrich = Some(en);
    } else if let Some(existing) = ev.enrich.as_mut() {
        if existing.server.is_none() {
            existing.server = en.server.take();
        }
        if existing.cdn.is_none() {
            existing.cdn = en.cdn.take();
        }
        existing.tech.append(&mut en.tech);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cloudflare() {
        let mut h = HeaderMapLite::default();
        h.insert("cf-ray", "abc-DFW");
        h.insert("server", "cloudflare");
        assert_eq!(guess_cdn(&h), Some(CdnGuess::Cloudflare));
    }
}
