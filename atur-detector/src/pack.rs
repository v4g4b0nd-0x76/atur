//! Asset pack loader: categories, brands, custom overlays, embedded stub.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::category::{Category, CategorySet};
use crate::homograph::Brand;
use crate::normalize::normalize_host;

pub const DEFAULT_FEED_URL: &str =
    "https://github.com/v4g4b0nd-0x76/atur/releases/download/detector-latest";

#[derive(Debug, Error)]
pub enum PackError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid pack: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub pack_version: String,
    pub generated_at: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub sources: Vec<ManifestSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestSource {
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CustomRules {
    pub allow: HashSet<String>,
    pub block: HashSet<String>,
    /// host → spoof target
    pub spoof: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct AssetPack {
    pub manifest: Manifest,
    /// category → set of normalized domains (and suffixes)
    pub categories: HashMap<Category, HashSet<String>>,
    pub brands: Vec<Brand>,
    pub custom: CustomRules,
    pub root: Option<PathBuf>,
}

impl AssetPack {
    pub fn empty_stub() -> Self {
        let mut categories: HashMap<Category, HashSet<String>> = HashMap::new();
        // Minimal embedded malware / ads seeds so first boot works offline.
        categories.insert(
            Category::Malware,
            stub_lines(include_str!("../assets/stub/malware.txt")),
        );
        categories.insert(
            Category::AdsTrackers,
            stub_lines(include_str!("../assets/stub/ads_trackers.txt")),
        );
        categories.insert(
            Category::Phishing,
            stub_lines(include_str!("../assets/stub/phishing.txt")),
        );
        categories.insert(
            Category::Social,
            stub_lines(include_str!("../assets/stub/social.txt")),
        );
        categories.insert(
            Category::Porn,
            stub_lines(include_str!("../assets/stub/porn.txt")),
        );
        categories.insert(
            Category::Gambling,
            stub_lines(include_str!("../assets/stub/gambling.txt")),
        );
        categories.insert(
            Category::FakeNews,
            stub_lines(include_str!("../assets/stub/fakenews.txt")),
        );
        categories.insert(
            Category::Crypto,
            stub_lines(include_str!("../assets/stub/crypto.txt")),
        );
        categories.insert(
            Category::StreamingAdsCdn,
            stub_lines(include_str!("../assets/stub/streaming_ads_cdn.txt")),
        );

        let brands = parse_brands_toml(include_str!("../assets/brands/brands.toml"));

        Self {
            manifest: Manifest {
                schema: 1,
                pack_version: "embedded-stub".into(),
                generated_at: "1970-01-01T00:00:00Z".into(),
                sha256: String::new(),
                size: 0,
                url: String::new(),
                categories: Category::all().iter().map(|c| c.as_str().into()).collect(),
                sources: vec![ManifestSource {
                    name: "embedded".into(),
                    url: String::new(),
                    license: "MIT".into(),
                    stale: false,
                }],
            },
            categories,
            brands,
            custom: CustomRules::default(),
            root: None,
        }
    }

    /// Load a pack directory (`manifest.json` + `categories/*.txt` + `brands/`).
    pub fn load_dir(dir: &Path) -> Result<Self, PackError> {
        let manifest_path = dir.join("manifest.json");
        let manifest: Manifest = if manifest_path.is_file() {
            serde_json::from_str(&fs::read_to_string(&manifest_path)?)?
        } else {
            Manifest {
                schema: 1,
                pack_version: "local".into(),
                generated_at: String::new(),
                sha256: String::new(),
                size: 0,
                url: String::new(),
                categories: Vec::new(),
                sources: Vec::new(),
            }
        };

        let mut categories = HashMap::new();
        let cat_dir = dir.join("categories");
        if cat_dir.is_dir() {
            for cat in Category::all() {
                let path = cat_dir.join(format!("{}.txt", cat.file_stem()));
                if path.is_file() {
                    let set = load_domain_file(&path)?;
                    categories.insert(*cat, set);
                }
            }
        }

        let brands_path = dir.join("brands").join("brands.toml");
        let brands = if brands_path.is_file() {
            parse_brands_toml(&fs::read_to_string(&brands_path)?)
        } else {
            parse_brands_toml(include_str!("../assets/brands/brands.toml"))
        };

        Ok(Self {
            manifest,
            categories,
            brands,
            custom: CustomRules::default(),
            root: Some(dir.to_path_buf()),
        })
    }

    /// Merge user overlays (`allow.txt`, `block.txt`, `spoof.tsv`, optional category drops).
    pub fn merge_custom_dir(&mut self, dir: &Path) -> Result<(), PackError> {
        if !dir.is_dir() {
            return Ok(());
        }
        let allow = dir.join("allow.txt");
        if allow.is_file() {
            self.custom.allow.extend(load_domain_file(&allow)?);
        }
        let block = dir.join("block.txt");
        if block.is_file() {
            self.custom.block.extend(load_domain_file(&block)?);
        }
        let spoof = dir.join("spoof.tsv");
        if spoof.is_file() {
            for line in fs::read_to_string(&spoof)?.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut parts = line.splitn(2, '\t');
                if let (Some(from), Some(to)) = (parts.next(), parts.next()) {
                    self.custom
                        .spoof
                        .insert(normalize_host(from), to.trim().to_string());
                }
            }
        }
        // Optional per-category extra domains under custom/categories/
        let cat_dir = dir.join("categories");
        if cat_dir.is_dir() {
            for cat in Category::all() {
                let path = cat_dir.join(format!("{}.txt", cat.file_stem()));
                if path.is_file() {
                    let extra = load_domain_file(&path)?;
                    self.categories.entry(*cat).or_default().extend(extra);
                }
            }
        }
        Ok(())
    }

    /// Look up host (and suffixes) in enabled categories; return matched set.
    pub fn match_categories(&self, host: &str, enabled: CategorySet) -> CategorySet {
        let mut hit = CategorySet::empty();
        let suffixes = crate::normalize::host_suffixes(host);
        for cat in Category::all() {
            if !enabled.contains_category(*cat) {
                continue;
            }
            if let Some(set) = self.categories.get(cat) {
                if suffixes.iter().any(|s| set.contains(s)) {
                    hit.insert_category(*cat);
                }
            }
        }
        hit
    }
}

fn stub_lines(raw: &str) -> HashSet<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(normalize_host)
        .filter(|h| !h.is_empty())
        .collect()
}

pub fn load_domain_file(path: &Path) -> Result<HashSet<String>, PackError> {
    Ok(stub_lines(&fs::read_to_string(path)?))
}

pub fn parse_brands_toml(raw: &str) -> Vec<Brand> {
    // Minimal TOML parse without requiring the `toml` feature for runtime:
    // [[brand]] name = "…" domains = ["…"]
    // Prefer serde via toml when feature enabled; else hand-roll.
    #[cfg(feature = "pack")]
    {
        #[derive(Deserialize)]
        struct File {
            #[serde(default)]
            brand: Vec<BrandEntry>,
        }
        #[derive(Deserialize)]
        struct BrandEntry {
            name: String,
            #[serde(default)]
            domains: Vec<String>,
        }
        if let Ok(f) = toml::from_str::<File>(raw) {
            return f
                .brand
                .into_iter()
                .map(|b| Brand::from_domains(b.name, b.domains))
                .collect();
        }
    }
    parse_brands_handrolled(raw)
}

fn parse_brands_handrolled(raw: &str) -> Vec<Brand> {
    let mut brands = Vec::new();
    let mut name: Option<String> = None;
    let mut domains: Vec<String> = Vec::new();

    let flush = |name: &mut Option<String>, domains: &mut Vec<String>, out: &mut Vec<Brand>| {
        if let Some(n) = name.take() {
            out.push(Brand::from_domains(n, std::mem::take(domains)));
        } else {
            domains.clear();
        }
    };

    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") {
            flush(&mut name, &mut domains, &mut brands);
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            let rest = rest.trim().trim_start_matches('=').trim();
            name = Some(unquote(rest));
        } else if let Some(rest) = line.strip_prefix("domains") {
            let rest = rest.trim().trim_start_matches('=').trim();
            domains = parse_string_array(rest);
        }
    }
    flush(&mut name, &mut domains, &mut brands);
    brands
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_string_array(s: &str) -> Vec<String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    s.split(',')
        .map(|p| unquote(p.trim()))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Default cache directory: `$XDG_CACHE_HOME/atur/detector` or `~/.cache/atur/detector`.
pub fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("atur").join("detector");
        }
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cache")
        .join("atur")
        .join("detector")
}

pub fn default_custom_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg)
                .join("atur")
                .join("detector")
                .join("custom");
        }
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("atur")
        .join("detector")
        .join("custom")
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_has_brands_and_malware() {
        let pack = AssetPack::empty_stub();
        assert!(!pack.brands.is_empty());
        assert!(pack.categories.contains_key(&Category::Malware));
    }

    #[test]
    fn parses_brands_toml() {
        let brands = parse_brands_toml(
            r#"
[[brand]]
name = "amazon"
domains = ["amazon.com", "amazon.co.uk"]
"#,
        );
        assert_eq!(brands.len(), 1);
        assert_eq!(brands[0].name, "amazon");
        assert_eq!(brands[0].domains.len(), 2);
    }
}
