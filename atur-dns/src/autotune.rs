//! Country-aware probe race and conf patch.

use crate::bootstrap::{PINNED_DOH, build_http_client, doh_exchange};
use crate::conf::DnsConfig;
use crate::discovery::{ResolverEntry, ResolverPack, filter_by_country};
use crate::error::DnsError;
use crate::geo::{detect_country, profile_for_country};
use crate::picker::Profile;
use crate::poison::usable_ips;
use crate::wire::{QTYPE_A, build_query};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedResolver {
    pub url: String,
    pub name: String,
    pub rtt_ms: u64,
    pub ok: bool,
    pub nofilter: bool,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutotuneReport {
    pub country: String,
    pub suggested_profile: String,
    pub ranked: Vec<RankedResolver>,
    pub recommended_doh: Vec<String>,
}

pub async fn run_autotune(
    country_override: Option<&str>,
    pack: Option<&ResolverPack>,
    seed_doh: &[String],
) -> Result<AutotuneReport, DnsError> {
    let country = match country_override {
        Some(c) => c.trim().to_ascii_uppercase(),
        None => detect_country().await.unwrap_or_else(|_| "XX".into()),
    };
    let profile = profile_for_country(&country);

    let mut candidates: Vec<ResolverEntry> = Vec::new();
    for u in seed_doh {
        candidates.push(ResolverEntry {
            url: u.clone(),
            name: "seed".into(),
            country: None,
            nofilter: true,
            bootstrap_ips: Vec::new(),
            score: 80,
            rtt_ms: None,
        });
    }
    for u in PINNED_DOH {
        candidates.push(ResolverEntry {
            url: (*u).to_string(),
            name: "pinned".into(),
            country: None,
            nofilter: true,
            bootstrap_ips: Vec::new(),
            score: 90,
            rtt_ms: None,
        });
    }
    if let Some(pack) = pack {
        candidates.extend(filter_by_country(pack, &country));
    }

    // Dedup
    candidates.sort_by(|a, b| a.url.cmp(&b.url));
    candidates.dedup_by(|a, b| a.url == b.url);

    let client = build_http_client(Duration::from_secs(6))?;
    let mut ranked = Vec::new();
    for c in candidates.into_iter().take(24) {
        let start = Instant::now();
        let q = build_query("example.com", QTYPE_A, 0xA001)?;
        let (ok, rtt) = match doh_exchange(&client, &c.url, &q).await {
            Ok(ips) => (
                usable_ips(&ips).is_some(),
                start.elapsed().as_millis() as u64,
            ),
            Err(_) => (false, start.elapsed().as_millis() as u64),
        };
        ranked.push(RankedResolver {
            url: c.url,
            name: c.name,
            rtt_ms: rtt,
            ok,
            nofilter: c.nofilter,
            kind: "doh".into(),
        });
    }
    ranked.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a
            .rtt_ms
            .cmp(&b.rtt_ms)
            .then_with(|| b.nofilter.cmp(&a.nofilter)),
    });

    let recommended_doh: Vec<String> = ranked
        .iter()
        .filter(|r| r.ok)
        .take(5)
        .map(|r| r.url.clone())
        .collect();

    Ok(AutotuneReport {
        country,
        suggested_profile: profile.as_str().to_string(),
        ranked,
        recommended_doh,
    })
}

/// Apply report into a DnsConfig (keeps relays).
pub fn apply_to_config(conf: &mut DnsConfig, report: &AutotuneReport) {
    conf.profile = report.suggested_profile.clone();
    if !report.recommended_doh.is_empty() {
        conf.doh = report.recommended_doh.clone();
    }
    conf.detected_country = Some(report.country.clone());
    conf.tuned_at = Some(chrono::Utc::now().to_rfc3339());
    let _ = Profile::parse(&conf.profile);
}
