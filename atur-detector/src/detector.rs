//! Detector: ArcSwap-backed evaluator.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use tracing::{debug, warn};

use crate::category::{Category, CategorySet};
use crate::homograph::{check_homograph, is_mixed_script, scripts_in};
use crate::normalize::normalize_host;
use crate::pack::{
    AssetPack, CustomRules, DEFAULT_FEED_URL, PackError, default_cache_dir, default_custom_dir,
};
use crate::typosquat::check_typosquat;
use crate::verdict::{Action, DetectorConfig, EvaluateInput, Reason, Verdict};

/// Live detector: config + hot-swappable asset pack.
pub struct Detector {
    pub config: DetectorConfig,
    pack: ArcSwap<AssetPack>,
}

impl Detector {
    pub fn new(config: DetectorConfig, pack: AssetPack) -> Self {
        Self {
            config,
            pack: ArcSwap::from_pointee(pack),
        }
    }

    /// Build from config: load asset_dir / cache / embedded stub, then merge custom.
    pub fn from_config(config: DetectorConfig) -> Result<Self, PackError> {
        let mut pack = load_base_pack(&config)?;
        let custom = resolve_custom_dir(&config);
        if let Some(dir) = custom {
            pack.merge_custom_dir(&dir)?;
        }
        Ok(Self::new(config, pack))
    }

    pub fn pack(&self) -> arc_swap::Guard<Arc<AssetPack>> {
        self.pack.load()
    }

    pub fn store_pack(&self, pack: AssetPack) {
        self.pack.store(Arc::new(pack));
    }

    pub fn reload_custom(&self) -> Result<(), PackError> {
        let mut base = (**self.pack.load()).clone();
        base.custom = CustomRules::default();
        if let Some(dir) = resolve_custom_dir(&self.config) {
            base.merge_custom_dir(&dir)?;
        }
        self.store_pack(base);
        Ok(())
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// Evaluate a host (and optional path/url). Sync, allocation-light on allow.
    pub fn evaluate(&self, input: EvaluateInput<'_>) -> Verdict {
        if !self.config.enabled {
            return Verdict::allow();
        }

        let host = normalize_host(input.host);
        if host.is_empty() {
            return Verdict::allow();
        }

        let pack = self.pack.load();

        // 1. Custom allow wins.
        if pack.custom.allow.contains(&host)
            || crate::normalize::host_suffixes(&host)
                .iter()
                .any(|s| pack.custom.allow.contains(s))
        {
            return Verdict {
                action: Action::Allow,
                reasons: vec![Reason::CustomRule { id: "allow".into() }],
                matched_brand: None,
                categories: CategorySet::empty(),
            };
        }

        // 2. Custom block / spoof.
        if pack.custom.block.contains(&host)
            || crate::normalize::host_suffixes(&host)
                .iter()
                .any(|s| pack.custom.block.contains(s))
        {
            return Verdict {
                action: Action::Deny,
                reasons: vec![Reason::CustomRule { id: "block".into() }],
                matched_brand: None,
                categories: CategorySet::empty(),
            };
        }
        if let Some(to) = pack.custom.spoof.get(&host) {
            return Verdict {
                action: Action::Spoof { to: to.clone() },
                reasons: vec![Reason::CustomRule { id: "spoof".into() }],
                matched_brand: None,
                categories: CategorySet::empty(),
            };
        }

        let mut reasons = Vec::new();
        let mut categories = CategorySet::empty();
        let mut matched_brand = None;
        let mut deny = false;

        // 3. Category membership.
        let enabled = self.config.enabled_categories();
        let cat_hits = pack.match_categories(&host, enabled);
        if !cat_hits.is_empty() {
            for c in cat_hits.iter_categories() {
                reasons.push(Reason::Category(c));
                if c == Category::Malware {
                    reasons.push(Reason::MalwareFeed);
                }
            }
            categories = cat_hits;
            deny = true;
        }

        // 4. Homograph / mixed-script.
        if self.config.homograph {
            if let Some((brand, skel, scripts)) = check_homograph(&host, &pack.brands) {
                matched_brand = Some(brand.clone());
                reasons.push(Reason::Homograph {
                    brand,
                    skeleton: skel,
                    scripts,
                });
                categories.insert_category(Category::Phishing);
                deny = true;
            } else if is_mixed_script(&host) {
                // Soft signal: mixed script without brand match — still deny when phishing enabled.
                if enabled.contains_category(Category::Phishing) {
                    let scripts = scripts_in(&host).into_iter().collect::<Vec<_>>().join("+");
                    reasons.push(Reason::MixedScript { scripts });
                    categories.insert_category(Category::Phishing);
                    deny = true;
                }
            }
        }

        // 5. Typosquat.
        if self.config.typosquat {
            if let Some((brand, distance)) = check_typosquat(&host, &pack.brands, 2) {
                matched_brand = matched_brand.or(Some(brand.clone()));
                reasons.push(Reason::Typosquat { brand, distance });
                categories.insert_category(Category::ScamCommerce);
                deny = true;
            }
        }

        // Suspicious brand.tld.evil pattern (amazon.com.evil.tk).
        if let Some((brand, _)) = brand_in_subdomain(&host, &pack.brands) {
            matched_brand = matched_brand.or(Some(brand.clone()));
            reasons.push(Reason::Typosquat { brand, distance: 0 });
            categories.insert_category(Category::Phishing);
            deny = true;
        }

        let action = if deny { Action::Deny } else { Action::Allow };

        if deny {
            debug!(host = %host, explain = %reasons.iter().map(|r| r.to_string()).collect::<Vec<_>>().join("; "), "detector deny");
        }

        Verdict {
            action,
            reasons,
            matched_brand,
            categories,
        }
    }

    /// Human-readable explain for CLI.
    pub fn explain(&self, host: &str) -> String {
        let norm = normalize_host(host);
        let v = self.evaluate(EvaluateInput {
            host: &norm,
            path: None,
            url: None,
        });
        let pack = self.pack.load();
        let mut lines = Vec::new();
        lines.push(format!("host: {host}"));
        lines.push(format!("normalized: {norm}"));
        lines.push(format!("skeleton: {}", crate::homograph::skeleton(&norm)));
        lines.push(format!(
            "scripts: {}",
            scripts_in(&norm).into_iter().collect::<Vec<_>>().join("+")
        ));
        lines.push(format!("pack: {}", pack.manifest.pack_version));
        lines.push(format!("action: {:?}", v.action));
        lines.push(format!("explain: {}", v.explain()));
        if let Some(b) = &v.matched_brand {
            lines.push(format!("matched_brand: {b}"));
        }
        let cats: Vec<_> = v.categories.iter_categories().map(|c| c.as_str()).collect();
        if !cats.is_empty() {
            lines.push(format!("categories: {}", cats.join(",")));
        }
        lines.join("\n")
    }

    pub fn status_lines(&self) -> Vec<String> {
        let pack = self.pack.load();
        let mut lines = vec![
            format!("enabled: {}", self.config.enabled),
            format!("pack_version: {}", pack.manifest.pack_version),
            format!("generated_at: {}", pack.manifest.generated_at),
            format!("sha256: {}", pack.manifest.sha256),
            format!(
                "categories_enabled: {}",
                self.config
                    .enabled_categories()
                    .iter_categories()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            format!("homograph: {}", self.config.homograph),
            format!("typosquat: {}", self.config.typosquat),
            format!("brands: {}", pack.brands.len()),
        ];
        if let Some(root) = &pack.root {
            lines.push(format!("root: {}", root.display()));
        } else {
            lines.push("root: embedded-stub".into());
        }
        let feed = self.config.feed_url.as_deref().unwrap_or(DEFAULT_FEED_URL);
        lines.push(format!("feed_url: {feed}"));
        lines
    }
}

fn brand_in_subdomain(host: &str, brands: &[crate::homograph::Brand]) -> Option<(String, String)> {
    // e.g. login.amazon.com.evil.tk — brand domain appears as a proper suffix of labels
    // but host is not an exact brand domain.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 {
        return None;
    }
    for brand in brands {
        for d in &brand.domains {
            let d_labels: Vec<&str> = d.split('.').collect();
            if d_labels.len() < 2 {
                continue;
            }
            // Search for brand domain as contiguous labels not at the end only?
            // Pattern: … brand-label brand-tld evil …
            if labels.len() <= d_labels.len() {
                continue;
            }
            for i in 0..=labels.len().saturating_sub(d_labels.len()) {
                if labels[i..i + d_labels.len()]
                    .iter()
                    .zip(d_labels.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                {
                    // Matched brand domain as infix; if not exact host == brand domain → suspicious
                    if !host.eq_ignore_ascii_case(d) && !host.ends_with(&format!(".{d}")) {
                        // ends_with .amazon.com would be legit subdomain; infix like amazon.com.evil is bad
                        let end = i + d_labels.len();
                        if end < labels.len() {
                            return Some((brand.name.clone(), d.clone()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn load_base_pack(config: &DetectorConfig) -> Result<AssetPack, PackError> {
    if let Some(dir) = config.asset_dir.as_ref() {
        let path = expand_tilde(dir);
        if path.is_dir() {
            return AssetPack::load_dir(&path);
        }
        warn!(path = %path.display(), "detector.asset_dir missing; using stub");
    }
    if let Ok(env) = std::env::var("ATUR_DETECTOR_ASSETS") {
        let path = PathBuf::from(env);
        if path.is_dir() {
            return AssetPack::load_dir(&path);
        }
    }
    let cache = default_cache_dir();
    if cache.join("manifest.json").is_file() || cache.join("categories").is_dir() {
        match AssetPack::load_dir(&cache) {
            Ok(p) => return Ok(p),
            Err(e) => warn!(error = %e, "failed to load detector cache; using stub"),
        }
    }
    Ok(AssetPack::empty_stub())
}

fn resolve_custom_dir(config: &DetectorConfig) -> Option<PathBuf> {
    if let Some(d) = &config.custom_dir {
        let p = expand_tilde(d);
        if p.is_dir() {
            return Some(p);
        }
    }
    let def = default_custom_dir();
    def.is_dir().then_some(def)
}

pub fn expand_tilde(s: &str) -> PathBuf {
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_det() -> Detector {
        let cfg = DetectorConfig {
            enabled: true,
            categories: vec!["malware".into(), "ads_trackers".into(), "phishing".into()],
            ..DetectorConfig::default()
        };
        Detector::new(cfg, AssetPack::empty_stub())
    }

    #[test]
    fn allows_clean_host() {
        let d = enabled_det();
        let v = d.evaluate(EvaluateInput {
            host: "example.com",
            path: None,
            url: None,
        });
        assert!(!v.is_deny());
    }

    #[test]
    fn denies_homograph_amazon() {
        let d = enabled_det();
        let v = d.evaluate(EvaluateInput {
            host: "аmazon.com", // cyrillic a
            path: None,
            url: None,
        });
        assert!(v.is_deny());
        assert!(v.matched_brand.as_deref() == Some("amazon"));
    }
}
