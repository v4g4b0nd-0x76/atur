//! Anti-fingerprint identity profiles + suggestions.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityProfile {
    pub name: String,
    pub rationale: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

impl IdentityProfile {
    pub fn apply_to(&self, headers: &mut BTreeMap<String, String>) {
        for (k, v) in &self.headers {
            headers.insert(k.clone(), v.clone());
        }
    }
}

pub fn load_profiles_dir(dir: &Path) -> Result<Vec<IdentityProfile>, IdentityError> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(builtin_profiles());
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("toml") {
            continue;
        }
        let raw = std::fs::read_to_string(&p)?;
        out.push(toml::from_str(&raw)?);
    }
    if out.is_empty() {
        out = builtin_profiles();
    }
    Ok(out)
}

pub fn builtin_profiles() -> Vec<IdentityProfile> {
    vec![
        IdentityProfile {
            name: "eu_desktop_firefox".into(),
            rationale: "EU desktop Firefox — common Accept-Language, no Chrome client hints"
                .into(),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0".into()),
                ("Accept-Language".into(), "en-GB,en;q=0.9,de;q=0.8,fr;q=0.7".into()),
                ("Accept".into(), "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into()),
            ]),
        },
        IdentityProfile {
            name: "us_mobile_safari".into(),
            rationale: "US mobile Safari — soft mobile guest footprint".into(),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1".into()),
                ("Accept-Language".into(), "en-US,en;q=0.9".into()),
                ("Accept".into(), "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into()),
            ]),
        },
        IdentityProfile {
            name: "guest_chrome_win".into(),
            rationale: "Generic Windows Chrome guest — bland Sec-CH-UA pack".into(),
            headers: BTreeMap::from([
                ("User-Agent".into(), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36".into()),
                ("Accept-Language".into(), "en-US,en;q=0.9".into()),
                ("sec-ch-ua".into(), "\"Chromium\";v=\"126\", \"Not.A/Brand\";v=\"24\", \"Google Chrome\";v=\"126\"".into()),
                ("sec-ch-ua-mobile".into(), "?0".into()),
                ("sec-ch-ua-platform".into(), "\"Windows\"".into()),
            ]),
        },
    ]
}

pub fn suggest(n: usize) -> Vec<IdentityProfile> {
    let mut all = builtin_profiles();
    all.truncate(n.max(1));
    all
}

pub fn pick(name: &str, profiles: &[IdentityProfile]) -> Result<IdentityProfile, IdentityError> {
    if name.eq_ignore_ascii_case("random") {
        let i = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as usize)
            % profiles.len().max(1);
        return profiles
            .get(i)
            .cloned()
            .ok_or_else(|| IdentityError::Msg("no profiles".into()));
    }
    profiles
        .iter()
        .find(|p| p.name == name)
        .cloned()
        .ok_or_else(|| IdentityError::Msg(format!("unknown identity: {name}")))
}

pub fn profiles_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles")
}
