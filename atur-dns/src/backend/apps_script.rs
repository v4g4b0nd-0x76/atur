use super::worker::{RelayKey, decode_from_relay, encode_for_relay};
use super::{Answer, DnsBackend};
use crate::error::DnsError;
use crate::poison::usable_ips;
use crate::wire::{QTYPE_A, build_query, parse_addresses};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

type HmacSha256 = Hmac<Sha256>;

fn cache_key_for_domain(key: &RelayKey, domain: &str) -> String {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(key.as_slice()).expect("HMAC accepts any key length");
    mac.update(domain.to_ascii_lowercase().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Serialize)]
struct AppsScriptRequest<'a> {
    data: String,
    k: &'a str,
}

#[derive(Deserialize)]
struct AppsScriptResponse {
    data: Option<String>,
    error: Option<String>,
}

pub struct AppsScriptBackend {
    pub label: String,
    pub url: String,
    pub key: RelayKey,
    pub client: Client,
}

impl AppsScriptBackend {
    pub fn new(
        label: impl Into<String>,
        url: impl Into<String>,
        key: RelayKey,
        client: Client,
    ) -> Self {
        Self {
            label: label.into(),
            url: url.into(),
            key,
            client,
        }
    }

    pub async fn exchange(&self, domain: &str, dns_query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let encrypted = encode_for_relay(&self.key, dns_query);
        let body = AppsScriptRequest {
            data: STANDARD.encode(&encrypted),
            k: &cache_key_for_domain(&self.key, domain),
        };
        let response = self
            .client
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| DnsError::http(e.to_string()))?;
        let parsed: AppsScriptResponse = response
            .json()
            .await
            .map_err(|e| DnsError::http(format!("apps script json: {e}")))?;
        if let Some(err) = parsed.error {
            return Err(DnsError::http(format!("apps script: {err}")));
        }
        let data = parsed
            .data
            .ok_or_else(|| DnsError::http("apps script missing data"))?;
        let raw = STANDARD
            .decode(data)
            .map_err(|e| DnsError::Crypto(format!("apps script b64: {e}")))?;
        decode_from_relay(&self.key, &raw)
            .ok_or_else(|| DnsError::Crypto("apps script decrypt failed".into()))
    }
}

impl DnsBackend for AppsScriptBackend {
    fn name(&self) -> &str {
        &self.label
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, DnsError>> + Send + 'a>> {
        Box::pin(async move {
            let start = Instant::now();
            let q = build_query(host, QTYPE_A, 0x6A01)?;
            let reply = self.exchange(host, &q).await?;
            let ips = parse_addresses(&reply)?;
            let ips = usable_ips(&ips).ok_or(DnsError::Poisoned)?;
            Ok(Answer {
                ips,
                backend: format!("apps_script:{}", self.label),
                rtt_ms: start.elapsed().as_millis() as u64,
            })
        })
    }
}
