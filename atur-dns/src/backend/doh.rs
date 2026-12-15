use super::{Answer, DnsBackend};
use crate::bootstrap::{doh_exchange, url_is_ip_literal};
use crate::error::DnsError;
use crate::poison::usable_ips;
use crate::wire::{QTYPE_A, QTYPE_AAAA, build_query};
use reqwest::Client;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

pub struct DohBackend {
    pub label: String,
    pub url: String,
    pub client: Client,
    pub prefer_ipv4: bool,
}

impl DohBackend {
    pub fn new(label: impl Into<String>, url: impl Into<String>, client: Client) -> Self {
        Self {
            label: label.into(),
            url: url.into(),
            client,
            prefer_ipv4: true,
        }
    }

    pub fn is_ip_literal(&self) -> bool {
        url_is_ip_literal(&self.url)
    }
}

impl DnsBackend for DohBackend {
    fn name(&self) -> &str {
        &self.label
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Answer, DnsError>> + Send + 'a>> {
        Box::pin(async move {
            let start = Instant::now();
            let q_a = build_query(host, QTYPE_A, 0xD0A1)?;
            let mut ips = doh_exchange(&self.client, &self.url, &q_a).await?;
            if !self.prefer_ipv4 || ips.is_empty() {
                let q_aaaa = build_query(host, QTYPE_AAAA, 0xD0A2)?;
                if let Ok(more) = doh_exchange(&self.client, &self.url, &q_aaaa).await {
                    ips.extend(more);
                }
            }
            let ips = usable_ips(&ips).ok_or(DnsError::Poisoned)?;
            Ok(Answer {
                ips,
                backend: format!("doh:{}", self.label),
                rtt_ms: start.elapsed().as_millis() as u64,
            })
        })
    }
}
