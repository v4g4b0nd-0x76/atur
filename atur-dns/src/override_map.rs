//! Host / suffix → IP overrides and drops.

use crate::error::DnsError;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

#[derive(Debug, Clone)]
pub enum OverrideAction {
    /// Return these IPs (synthetic answer).
    Redirect(Vec<IpAddr>),
    /// Treat as NXDOMAIN / resolve failure for proxy.
    Drop,
}

#[derive(Debug, Default)]
pub struct OverrideMap {
    exact: RwLock<HashMap<String, OverrideAction>>,
    /// Longest-suffix first; stored as reversed labels joined for prefix match... we just linear scan.
    suffixes: RwLock<Vec<(String, OverrideAction)>>,
}

impl OverrideMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: &[String]) -> Result<Self, DnsError> {
        let m = Self::new();
        for e in entries {
            m.parse_and_insert(e)?;
        }
        Ok(m)
    }

    /// Formats: `host=1.2.3.4[,5.6.7.8]` or `host=drop` or `*.suffix=ip`
    pub fn parse_and_insert(&self, entry: &str) -> Result<(), DnsError> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Ok(());
        }
        let (host, rhs) = entry
            .split_once('=')
            .or_else(|| entry.split_once(':'))
            .ok_or_else(|| DnsError::config(format!("override needs host=ip: `{entry}`")))?;
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let rhs = rhs.trim();
        let action = if rhs.eq_ignore_ascii_case("drop") {
            OverrideAction::Drop
        } else {
            parse_ips(rhs)?
        };
        self.insert(&host, action);
        Ok(())
    }

    pub fn insert(&self, host: &str, action: OverrideAction) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suf) = host.strip_prefix("*.") {
            self.suffixes
                .write()
                .expect("override lock")
                .push((suf.to_string(), action));
        } else {
            self.exact
                .write()
                .expect("override lock")
                .insert(host, action);
        }
    }

    pub fn remove(&self, host: &str) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.exact.write().expect("override lock").remove(&host);
        self.suffixes
            .write()
            .expect("override lock")
            .retain(|(s, _)| s != &host && &format!("*.{s}") != &host);
    }

    pub fn lookup(&self, host: &str) -> Option<OverrideAction> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(a) = self.exact.read().expect("override lock").get(&host) {
            return Some(a.clone());
        }
        let suffixes = self.suffixes.read().expect("override lock");
        let mut best: Option<(usize, OverrideAction)> = None;
        for (suf, action) in suffixes.iter() {
            if host == *suf || host.ends_with(&format!(".{suf}")) {
                let score = suf.len();
                if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                    best = Some((score, action.clone()));
                }
            }
        }
        best.map(|(_, a)| a)
    }

    pub fn list(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (h, a) in self.exact.read().expect("lock").iter() {
            out.push((h.clone(), format_action(a)));
        }
        for (s, a) in self.suffixes.read().expect("lock").iter() {
            out.push((format!("*.{s}"), format_action(a)));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

fn parse_ips(rhs: &str) -> Result<OverrideAction, DnsError> {
    let mut ips = Vec::new();
    for part in rhs.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let ip: IpAddr = part
            .parse()
            .map_err(|e| DnsError::config(format!("bad override ip `{part}`: {e}")))?;
        ips.push(ip);
    }
    if ips.is_empty() {
        return Err(DnsError::config("override needs at least one IP"));
    }
    Ok(OverrideAction::Redirect(ips))
}

fn format_action(a: &OverrideAction) -> String {
    match a {
        OverrideAction::Drop => "drop".into(),
        OverrideAction::Redirect(ips) => ips
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(","),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_suffix() {
        let m = OverrideMap::new();
        m.parse_and_insert("dev.local=127.0.0.1").unwrap();
        m.parse_and_insert("*.blocked.test=drop").unwrap();
        match m.lookup("dev.local").unwrap() {
            OverrideAction::Redirect(ips) => assert_eq!(ips[0].to_string(), "127.0.0.1"),
            _ => panic!(),
        }
        assert!(matches!(
            m.lookup("ads.blocked.test"),
            Some(OverrideAction::Drop)
        ));
    }
}
