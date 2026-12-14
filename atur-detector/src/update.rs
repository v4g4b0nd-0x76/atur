//! Fetch / verify / cache asset packs from the detector-latest feed.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::pack::{
    AssetPack, DEFAULT_FEED_URL, Manifest, PackError, default_cache_dir, default_custom_dir,
};
use crate::verdict::DetectorConfig;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error(transparent)]
    Pack(#[from] PackError),
    #[error("http: {0}")]
    Http(String),
    #[error("checksum mismatch: expected {expected}, got {got}")]
    Checksum { expected: String, got: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone)]
pub struct UpdateResult {
    pub pack_version: String,
    pub sha256: String,
    pub cache_dir: PathBuf,
    pub changed: bool,
}

/// Resolve feed base URL (no trailing slash).
pub fn feed_base(config: &DetectorConfig) -> String {
    config
        .feed_url
        .as_deref()
        .unwrap_or(DEFAULT_FEED_URL)
        .trim_end_matches('/')
        .to_string()
}

/// Fetch manifest.json, download pack if version/sha changed, extract into cache.
pub fn update_from_feed(config: &DetectorConfig) -> Result<UpdateResult, UpdateError> {
    let base = feed_base(config);
    let cache = if let Some(dir) = &config.asset_dir {
        crate::detector::expand_tilde(dir)
    } else {
        default_cache_dir()
    };
    fs::create_dir_all(&cache)?;

    let manifest_url = format!("{base}/manifest.json");
    let body = http_get(&manifest_url)?;
    let remote: Manifest = serde_json::from_slice(&body)
        .map_err(|e| UpdateError::Other(format!("manifest parse: {e}")))?;

    let local_manifest = cache.join("manifest.json");
    let mut changed = true;
    if local_manifest.is_file() {
        if let Ok(local) = serde_json::from_str::<Manifest>(&fs::read_to_string(&local_manifest)?) {
            if local.pack_version == remote.pack_version
                && !remote.sha256.is_empty()
                && local.sha256 == remote.sha256
            {
                changed = false;
            }
        }
    }

    if !changed {
        return Ok(UpdateResult {
            pack_version: remote.pack_version,
            sha256: remote.sha256,
            cache_dir: cache,
            changed: false,
        });
    }

    let pack_url = if remote.url.is_empty() {
        format!("{base}/atur-detector-pack.tar.gz")
    } else {
        remote.url.clone()
    };
    let tarball = http_get(&pack_url)?;
    let got = hex::encode(Sha256::digest(&tarball));
    if !remote.sha256.is_empty() && !remote.sha256.eq_ignore_ascii_case(&got) {
        return Err(UpdateError::Checksum {
            expected: remote.sha256,
            got,
        });
    }

    let staging = cache.join(".staging");
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    fs::create_dir_all(&staging)?;
    extract_tar_gz(&tarball, &staging)?;

    // Atomic-ish swap: move staging contents into cache.
    swap_dir_contents(&staging, &cache)?;
    let _ = fs::remove_dir_all(&staging);

    // Ensure manifest reflects remote (in case tarball lacked one).
    let mut final_manifest = remote.clone();
    final_manifest.sha256 = got.clone();
    fs::write(
        cache.join("manifest.json"),
        serde_json::to_string_pretty(&final_manifest)?,
    )?;

    // Also write sha256 sidecar.
    fs::write(
        cache.join("atur-detector-pack.tar.gz.sha256"),
        format!("{got}  atur-detector-pack.tar.gz\n"),
    )?;

    Ok(UpdateResult {
        pack_version: final_manifest.pack_version,
        sha256: got,
        cache_dir: cache,
        changed: true,
    })
}

/// Load pack after update (merge custom overlays).
pub fn load_updated_pack(config: &DetectorConfig) -> Result<AssetPack, PackError> {
    let cache = if let Some(dir) = &config.asset_dir {
        crate::detector::expand_tilde(dir)
    } else {
        default_cache_dir()
    };
    let mut pack = if cache.is_dir() {
        AssetPack::load_dir(&cache)?
    } else {
        AssetPack::empty_stub()
    };
    let custom = config
        .custom_dir
        .as_ref()
        .map(|d| crate::detector::expand_tilde(d))
        .unwrap_or_else(default_custom_dir);
    if custom.is_dir() {
        pack.merge_custom_dir(&custom)?;
    }
    Ok(pack)
}

fn http_get(url: &str) -> Result<Vec<u8>, UpdateError> {
    let resp = ureq::get(url)
        .set("User-Agent", "atur-detector/0.0.2")
        .call()
        .map_err(|e| UpdateError::Http(e.to_string()))?;
    if !(200..300).contains(&resp.status()) {
        return Err(UpdateError::Http(format!(
            "GET {url} → HTTP {}",
            resp.status()
        )));
    }
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(|e| UpdateError::Http(e.to_string()))?;
    Ok(buf)
}

fn extract_tar_gz(bytes: &[u8], dest: &Path) -> Result<(), UpdateError> {
    let dec = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(dec);
    archive.unpack(dest)?;
    // If tarball contained a single top-level dir, flatten it.
    flatten_single_child(dest)?;
    Ok(())
}

fn flatten_single_child(dest: &Path) -> Result<(), UpdateError> {
    let entries: Vec<_> = fs::read_dir(dest)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    if entries.len() == 1 && entries[0].is_dir() {
        let inner = &entries[0];
        // Look for manifest/categories inside
        let has_pack = inner.join("manifest.json").is_file()
            || inner.join("categories").is_dir()
            || inner.join("brands").is_dir();
        if has_pack {
            for e in fs::read_dir(inner)? {
                let e = e?;
                let to = dest.join(e.file_name());
                let _ = fs::remove_dir_all(&to);
                let _ = fs::remove_file(&to);
                fs::rename(e.path(), &to)?;
            }
            let _ = fs::remove_dir_all(inner);
        }
    }
    Ok(())
}

fn swap_dir_contents(from: &Path, to: &Path) -> Result<(), UpdateError> {
    fs::create_dir_all(to)?;
    for e in fs::read_dir(from)? {
        let e = e?;
        let name = e.file_name();
        if name == *".staging" {
            continue;
        }
        let dest = to.join(&name);
        if dest.exists() {
            if dest.is_dir() {
                fs::remove_dir_all(&dest)?;
            } else {
                fs::remove_file(&dest)?;
            }
        }
        fs::rename(e.path(), &dest)?;
    }
    Ok(())
}

/// Build a pack tarball from in-repo `assets/` + fetched category files (used by pack-assets bin).
#[cfg(feature = "pack")]
pub mod pack_builder {
    use super::*;
    use crate::category::Category;
    use std::collections::BTreeMap;

    #[derive(Debug, serde::Deserialize)]
    pub struct SourcesFile {
        #[serde(default)]
        pub source: Vec<SourceEntry>,
    }

    #[derive(Debug, serde::Deserialize)]
    pub struct SourceEntry {
        pub name: String,
        pub url: String,
        #[serde(default)]
        pub license: String,
        pub category: String,
        #[serde(default)]
        pub format: String,
    }

    pub struct PackBuildResult {
        pub out_dir: PathBuf,
        pub tarball: PathBuf,
        pub sha256: String,
        pub manifest: Manifest,
        pub counts: BTreeMap<String, usize>,
    }

    pub fn build_pack(
        assets_root: &Path,
        out_dir: &Path,
        pack_version: &str,
    ) -> Result<PackBuildResult, UpdateError> {
        fs::create_dir_all(out_dir)?;
        let cat_out = out_dir.join("categories");
        fs::create_dir_all(&cat_out)?;
        let brands_out = out_dir.join("brands");
        fs::create_dir_all(&brands_out)?;
        let browser_out = out_dir.join("browser");
        fs::create_dir_all(&browser_out)?;

        // Copy brands
        let brands_src = assets_root.join("brands").join("brands.toml");
        if brands_src.is_file() {
            fs::copy(&brands_src, brands_out.join("brands.toml"))?;
        }

        // Copy browser companion assets
        let browser_src = assets_root.join("browser");
        if browser_src.is_dir() {
            copy_dir_recursive(&browser_src, &browser_out)?;
        }

        // Seed from stub
        let stub = assets_root.join("stub");
        let mut domain_sets: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
        for cat in Category::all() {
            domain_sets.insert(cat.as_str().into(), Default::default());
            let stub_file = stub.join(format!("{}.txt", cat.file_stem()));
            if stub_file.is_file() {
                for line in fs::read_to_string(&stub_file)?.lines() {
                    let h = normalize_line(line);
                    if !h.is_empty() {
                        domain_sets.get_mut(cat.as_str()).unwrap().insert(h);
                    }
                }
            }
        }

        // Fetch upstreams
        let sources_path = assets_root.join("sources.toml");
        let mut sources_meta = Vec::new();
        if sources_path.is_file() {
            let sources: SourcesFile = toml::from_str(&fs::read_to_string(&sources_path)?)
                .map_err(|e| UpdateError::Other(e.to_string()))?;
            for src in sources.source {
                let body = match http_get(&src.url) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(source = %src.name, error = %e, "upstream fetch failed; keeping stub");
                        sources_meta.push(crate::pack::ManifestSource {
                            name: src.name,
                            url: src.url,
                            license: src.license,
                            stale: true,
                        });
                        continue;
                    }
                };
                let text = String::from_utf8_lossy(&body);
                let cat_key = Category::parse(&src.category)
                    .map(|c| c.as_str().to_string())
                    .unwrap_or_else(|| src.category.clone());
                let set = domain_sets.entry(cat_key).or_default();
                for line in text.lines() {
                    let h = normalize_line(line);
                    if !h.is_empty() {
                        set.insert(h);
                    }
                }
                sources_meta.push(crate::pack::ManifestSource {
                    name: src.name,
                    url: src.url,
                    license: src.license,
                    stale: false,
                });
            }
        }

        // Overlays
        let overlays = assets_root.join("overlays");
        if overlays.is_dir() {
            for cat in Category::all() {
                let path = overlays.join(format!("{}.txt", cat.file_stem()));
                if path.is_file() {
                    let set = domain_sets.entry(cat.as_str().into()).or_default();
                    for line in fs::read_to_string(&path)?.lines() {
                        let line = line.trim();
                        if let Some(rest) = line.strip_prefix('!') {
                            set.remove(&normalize_line(rest));
                        } else {
                            let h = normalize_line(line);
                            if !h.is_empty() {
                                set.insert(h);
                            }
                        }
                    }
                }
            }
        }

        let mut counts = BTreeMap::new();
        let mut cat_names = Vec::new();
        for (name, set) in &domain_sets {
            counts.insert(name.clone(), set.len());
            if !set.is_empty() {
                cat_names.push(name.clone());
            }
            let mut lines: Vec<_> = set.iter().cloned().collect();
            lines.sort();
            let mut out = String::new();
            for l in lines {
                out.push_str(&l);
                out.push('\n');
            }
            fs::write(cat_out.join(format!("{name}.txt")), out)?;
        }

        let generated_at = chrono_like_now();
        let mut manifest = Manifest {
            schema: 1,
            pack_version: pack_version.into(),
            generated_at: generated_at.clone(),
            sha256: String::new(),
            size: 0,
            url: String::new(),
            categories: cat_names,
            sources: sources_meta,
        };
        fs::write(
            out_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;

        // Tar.gz
        let tarball = out_dir
            .parent()
            .unwrap_or(out_dir)
            .join("atur-detector-pack.tar.gz");
        write_tar_gz(out_dir, &tarball)?;
        let bytes = fs::read(&tarball)?;
        let sha = hex::encode(Sha256::digest(&bytes));
        manifest.sha256 = sha.clone();
        manifest.size = bytes.len() as u64;
        fs::write(
            out_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;
        // Re-pack so tarball includes final manifest sha
        write_tar_gz(out_dir, &tarball)?;
        let bytes = fs::read(&tarball)?;
        let sha = hex::encode(Sha256::digest(&bytes));
        manifest.sha256 = sha.clone();
        manifest.size = bytes.len() as u64;
        fs::write(
            out_dir.join("manifest.json"),
            serde_json::to_string_pretty(&manifest)?,
        )?;
        fs::write(
            tarball.with_extension("gz.sha256"),
            format!("{sha}  atur-detector-pack.tar.gz\n"),
        )?;
        // Also next to tarball as .tar.gz.sha256
        fs::write(
            PathBuf::from(format!("{}.sha256", tarball.display())),
            format!("{sha}  atur-detector-pack.tar.gz\n"),
        )?;

        Ok(PackBuildResult {
            out_dir: out_dir.to_path_buf(),
            tarball,
            sha256: sha,
            manifest,
            counts,
        })
    }

    fn normalize_line(line: &str) -> String {
        let mut line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            return String::new();
        }
        // hosts file: 0.0.0.0 domain
        if let Some(rest) = line.strip_prefix("0.0.0.0") {
            line = rest.trim();
        } else if let Some(rest) = line.strip_prefix("127.0.0.1") {
            line = rest.trim();
        }
        // ABP ||domain^
        if let Some(rest) = line.strip_prefix("||") {
            line = rest.split('^').next().unwrap_or(rest);
            line = line.split('$').next().unwrap_or(line);
        }
        // strip scheme
        if let Some(rest) = line.strip_prefix("http://") {
            line = rest.split('/').next().unwrap_or(rest);
        } else if let Some(rest) = line.strip_prefix("https://") {
            line = rest.split('/').next().unwrap_or(rest);
        }
        let host = line.split('/').next().unwrap_or(line);
        let host = host.split(':').next().unwrap_or(host);
        crate::normalize::normalize_host(host)
    }

    fn write_tar_gz(dir: &Path, out: &Path) -> Result<(), UpdateError> {
        let f = fs::File::create(out)?;
        let enc = flate2::write::GzEncoder::new(f, flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        builder.append_dir_all(".", dir)?;
        let enc = builder.into_inner()?;
        enc.finish()?;
        Ok(())
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), UpdateError> {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            let ty = e.file_type()?;
            let to = dst.join(e.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&e.path(), &to)?;
            } else {
                fs::copy(e.path(), to)?;
            }
        }
        Ok(())
    }

    fn chrono_like_now() -> String {
        // Avoid chrono dep: use system time UTC via ISO-ish format from unix.
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Rough UTC date from days since epoch
        let days = secs / 86400;
        let (y, m, d) = civil_from_days(days as i64);
        let tod = secs % 86400;
        let hh = tod / 3600;
        let mm = (tod % 3600) / 60;
        let ss = tod % 60;
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }

    // Howard Hinnant civil_from_days
    fn civil_from_days(z: i64) -> (i32, u32, u32) {
        let z = z + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = (z - era * 146097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        (y as i32, m as u32, d as u32)
    }
}
