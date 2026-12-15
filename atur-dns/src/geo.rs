//! Client country detection for autotune.

use crate::bootstrap::build_http_client;
use crate::error::DnsError;
use crate::picker::Profile;
use std::time::Duration;

/// Detect ISO country code via Cloudflare trace (fail soft).
pub async fn detect_country() -> Result<String, DnsError> {
    let client = build_http_client(Duration::from_secs(8))?;
    let resp = client
        .get("https://cloudflare.com/cdn-cgi/trace")
        .send()
        .await
        .map_err(|e| DnsError::http(e.to_string()))?;
    let text = resp
        .text()
        .await
        .map_err(|e| DnsError::http(e.to_string()))?;
    for line in text.lines() {
        if let Some(loc) = line.strip_prefix("loc=") {
            let cc = loc.trim().to_ascii_uppercase();
            if cc.len() == 2 {
                return Ok(cc);
            }
        }
    }
    Err(DnsError::resolve("country not found in cf trace"))
}

pub fn profile_for_country(iso: &str) -> Profile {
    Profile::from_country(iso)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_iran_china() {
        assert_eq!(profile_for_country("IR"), Profile::Iran);
        assert_eq!(profile_for_country("cn"), Profile::China);
        assert_eq!(profile_for_country("US"), Profile::Secure);
    }
}
