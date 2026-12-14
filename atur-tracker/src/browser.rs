//! Browser companion install + clean-profile launch.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

const MARK_BEGIN: &str = "// >>> atur-tracker";
const MARK_END: &str = "// <<< atur-tracker";

pub fn assets_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets")
}

pub fn share_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("atur").join("tracker");
        }
    }
    home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("atur")
        .join("tracker")
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

#[derive(Debug, Clone, Copy)]
pub enum BrowserKind {
    Firefox,
    Chrome,
}

pub struct InstallReport {
    pub notes: Vec<String>,
    pub extension_dir: PathBuf,
    pub userscripts: Vec<PathBuf>,
}

pub fn install_companion(ingest_url: &str) -> Result<InstallReport, BrowserError> {
    let mut notes = Vec::new();
    let ext_src = assets_root().join("extension");
    let dest = share_dir().join("extension");
    copy_dir(&ext_src, &dest)?;
    // Default installed manifest is Chrome MV3 (service_worker).
    let chrome_manifest = ext_src.join("manifest.json");
    if chrome_manifest.is_file() {
        fs::copy(&chrome_manifest, dest.join("manifest.json"))?;
    }
    // Patch ingest endpoint into background config
    let cfg = dest.join("ingest.json");
    fs::write(
        &cfg,
        serde_json::json!({ "ingestUrl": ingest_url }).to_string(),
    )?;
    notes.push(format!("extension unpacked → {}", dest.display()));
    notes.push("`scan with chrome` loads this automatically in a dedicated Chrome profile".into());
    notes.push(format!(
        "manual Chrome: chrome://extensions → Load unpacked → {}",
        dest.display()
    ));
    notes.push(
        "Firefox: about:debugging → Load Temporary Add-on → use manifest.firefox.json (or copy over manifest.json)"
            .into(),
    );

    let mut userscripts = Vec::new();
    let us_src = assets_root().join("userscripts");
    let us_dest = share_dir().join("userscripts");
    fs::create_dir_all(&us_dest)?;
    if us_src.is_dir() {
        for e in fs::read_dir(&us_src)? {
            let e = e?;
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("js") {
                continue;
            }
            let mut body = fs::read_to_string(&p)?;
            body = body.replace("{{INGEST_URL}}", ingest_url);
            if !body.contains(MARK_BEGIN) {
                body = format!("{MARK_BEGIN}\n{body}\n{MARK_END}\n");
            }
            let out = us_dest.join(e.file_name());
            fs::write(&out, body)?;
            userscripts.push(out.clone());
            notes.push(format!("userscript → {}", out.display()));
        }
    }
    Ok(InstallReport {
        notes,
        extension_dir: dest,
        userscripts,
    })
}

pub fn uninstall_companion() -> Result<Vec<String>, BrowserError> {
    let mut done = Vec::new();
    let dest = share_dir().join("extension");
    if dest.is_dir() {
        fs::remove_dir_all(&dest)?;
        done.push(format!("removed {}", dest.display()));
    }
    let us = share_dir().join("userscripts");
    if us.is_dir() {
        for e in fs::read_dir(&us)? {
            let e = e?;
            let p = e.path();
            if let Ok(c) = fs::read_to_string(&p) {
                if c.contains(MARK_BEGIN) {
                    fs::remove_file(&p)?;
                    done.push(format!("removed {}", p.display()));
                }
            }
        }
    }
    Ok(done)
}

pub struct LaunchOpts {
    pub kind: BrowserKind,
    pub clean: bool,
    pub proxy: Option<String>,
    pub url: Option<String>,
}

/// Persistent scan browser profile (NOT your daily Chrome/Firefox).
/// Required so launch flags (proxy / extension) are not ignored by an
/// already-running browser ("Opening in existing browser session").
pub fn scan_profile_dir(kind: BrowserKind) -> PathBuf {
    match kind {
        BrowserKind::Chrome => share_dir().join("chrome-profile"),
        BrowserKind::Firefox => share_dir().join("firefox-profile"),
    }
}

pub fn launch(opts: &LaunchOpts) -> Result<String, BrowserError> {
    // Always use a dedicated profile dir. Attaching to a running Chrome/Firefox
    // drops --proxy-server / --load-extension and yields zero scan events.
    let profile = if opts.clean {
        let dir = std::env::temp_dir().join(format!(
            "atur-scan-profile-{}-{}",
            match opts.kind {
                BrowserKind::Chrome => "chrome",
                BrowserKind::Firefox => "firefox",
            },
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        dir
    } else {
        let dir = scan_profile_dir(opts.kind);
        fs::create_dir_all(&dir)?;
        dir
    };

    match opts.kind {
        BrowserKind::Firefox => {
            let bin = which(&["firefox", "firefox-bin"])
                .ok_or_else(|| BrowserError::Msg("firefox not found".into()))?;
            // Prefer Firefox-specific manifest if present next to chrome one.
            let ext = share_dir().join("extension");
            let ff_manifest = ext.join("manifest.firefox.json");
            if ff_manifest.is_file() {
                let _ = fs::copy(&ff_manifest, ext.join("manifest.json"));
            }
            if let Some(proxy) = &opts.proxy {
                let user_js = format!(
                    "user_pref(\"network.proxy.type\", 1);\n\
                     user_pref(\"network.proxy.http\", \"127.0.0.1\");\n\
                     user_pref(\"network.proxy.http_port\", {port});\n\
                     user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\n\
                     user_pref(\"network.proxy.ssl_port\", {port});\n\
                     user_pref(\"network.proxy.share_proxy_settings\", true);\n\
                     user_pref(\"network.proxy.allow_hijacking_localhost\", true);\n",
                    port = proxy_port(proxy).unwrap_or(18080)
                );
                fs::write(profile.join("user.js"), user_js)?;
            }
            let mut cmd = Command::new(&bin);
            cmd.arg("-no-remote").arg("-profile").arg(&profile);
            if let Some(u) = &opts.url {
                cmd.arg(u);
            }
            cmd.spawn()?;
            Ok(format!(
                "launched firefox ({}) profile={}",
                bin.display(),
                profile.display()
            ))
        }
        BrowserKind::Chrome => {
            let bin = which(&[
                "google-chrome",
                "google-chrome-stable",
                "chromium",
                "chromium-browser",
            ])
            .ok_or_else(|| BrowserError::Msg("chrome/chromium not found".into()))?;
            // Ensure Chrome MV3 manifest (service_worker), not Firefox scripts form.
            let ext = share_dir().join("extension");
            let chrome_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("assets")
                .join("extension")
                .join("manifest.json");
            if chrome_src.is_file() && ext.is_dir() {
                let _ = fs::copy(&chrome_src, ext.join("manifest.json"));
            }
            let mut cmd = Command::new(&bin);
            cmd.arg(format!("--user-data-dir={}", profile.display()));
            cmd.arg("--no-first-run");
            cmd.arg("--no-default-browser-check");
            if let Some(proxy) = &opts.proxy {
                cmd.arg(format!("--proxy-server={proxy}"));
            }
            if ext.is_dir() {
                cmd.arg(format!("--load-extension={}", ext.display()));
                cmd.arg(format!("--disable-extensions-except={}", ext.display()));
            }
            if let Some(u) = &opts.url {
                cmd.arg(u);
            } else {
                cmd.arg("https://example.com");
            }
            // Keep GPU/VAAPI noise out of the scan TTY.
            let log = share_dir().join("chrome-scan.log");
            let _ = fs::create_dir_all(share_dir());
            if let Ok(f) = fs::File::create(&log) {
                cmd.stdout(std::process::Stdio::from(
                    f.try_clone()
                        .unwrap_or_else(|_| fs::File::create(&log).unwrap()),
                ));
                cmd.stderr(std::process::Stdio::from(f));
            } else {
                cmd.stdout(std::process::Stdio::null());
                cmd.stderr(std::process::Stdio::null());
            }
            cmd.spawn()?;
            Ok(format!(
                "launched chrome ({}) profile={} (dedicated scan window — not your daily Chrome)",
                bin.display(),
                profile.display()
            ))
        }
    }
}

fn proxy_port(proxy: &str) -> Option<u16> {
    let s = proxy
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    s.rsplit(':').next()?.parse().ok()
}

fn which(bins: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for bin in bins {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(bin);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), BrowserError> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else {
            fs::copy(e.path(), to)?;
        }
    }
    Ok(())
}
