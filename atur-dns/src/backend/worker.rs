use super::{Answer, DnsBackend};
use crate::error::DnsError;
use crate::poison::usable_ips;
use crate::wire::{QTYPE_A, build_query, parse_addresses};
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::Client;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

pub type RelayKey = Key<Aes256Gcm>;

pub fn generate_relay_key() -> String {
    STANDARD.encode(Aes256Gcm::generate_key(OsRng))
}

pub fn load_relay_key(key_b64: &str) -> Result<RelayKey, DnsError> {
    let bytes = STANDARD
        .decode(key_b64.trim())
        .map_err(|e| DnsError::Crypto(format!("invalid RELAY_KEY base64: {e}")))?;
    if bytes.len() != 32 {
        return Err(DnsError::Crypto(format!(
            "RELAY_KEY must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(*Key::<Aes256Gcm>::from_slice(&bytes))
}

pub fn encode_for_relay(key: &RelayKey, dns_message: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, dns_message)
        .expect("aes-gcm encrypt");
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

pub fn decode_from_relay(key: &RelayKey, packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let (nonce_bytes, ciphertext) = packet.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    Aes256Gcm::new(key).decrypt(nonce, ciphertext).ok()
}

pub struct WorkerBackend {
    pub label: String,
    pub url: String,
    pub key: RelayKey,
    pub client: Client,
}

impl WorkerBackend {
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

    pub async fn exchange(&self, dns_query: &[u8]) -> Result<Vec<u8>, DnsError> {
        let encrypted = encode_for_relay(&self.key, dns_query);
        let response = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::ACCEPT, "application/octet-stream")
            .body(encrypted)
            .send()
            .await
            .map_err(|e| DnsError::http(e.to_string()))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|e| DnsError::http(e.to_string()))?;
        if !status.is_success() {
            return Err(DnsError::http(format!(
                "worker {}: {} {}",
                self.label,
                status,
                String::from_utf8_lossy(&body)
            )));
        }
        decode_from_relay(&self.key, &body)
            .ok_or_else(|| DnsError::Crypto("worker decrypt failed".into()))
    }
}

impl DnsBackend for WorkerBackend {
    fn name(&self) -> &str {
        &self.label
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, DnsError>> + Send + 'a>> {
        Box::pin(async move {
            let start = Instant::now();
            let q = build_query(host, QTYPE_A, 0xCF01)?;
            let reply = self.exchange(&q).await?;
            let ips = parse_addresses(&reply)?;
            let ips = usable_ips(&ips).ok_or(DnsError::Poisoned)?;
            Ok(Answer {
                ips,
                backend: format!("worker:{}", self.label),
                rtt_ms: start.elapsed().as_millis() as u64,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_roundtrip() {
        let key = load_relay_key(&generate_relay_key()).unwrap();
        let msg = b"hello-dns-packet-xx";
        let enc = encode_for_relay(&key, msg);
        let dec = decode_from_relay(&key, &enc).unwrap();
        assert_eq!(dec, msg);
    }
}
