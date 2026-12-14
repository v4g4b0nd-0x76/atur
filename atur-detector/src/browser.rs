//! Browser companion install: filters, userscripts, managed-policy hooks.

use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::pack::default_cache_dir;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

const MARK_BEGIN: &str = "// >>> atur-detector";
const MARK_END: &str = "// <<< atur-detector";

#[derive(Debug, Clone)]
pub struct BrowserStatus {
    pub filter_path: Option<PathBuf>,
    pub subscribe_url: String,
    pub userscripts_installed: Vec<PathBuf>,
    pub managed_policy_paths: Vec<PathBuf>,
    pub notes: Vec<String>,
}

/// Prefer pack under cache; fall back to in-crate assets path if provided.
pub fn browser_assets_root(pack_root: Option<&Path>) -> PathBuf {
    if let Some(root) = pack_root {
        let b = root.join("browser");
        if b.is_dir() {
            return b;
        }
    }
    let cache = default_cache_dir().join("browser");
    if cache.is_dir() {
        return cache;
    }
    // Dev/repo path relative to CARGO_MANIFEST_DIR when building tests.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("browser")
}

pub fn default_subscribe_url(feed_base: &str) -> String {
    let base = feed_base.trim_end_matches('/');
    // GitHub Releases flatten asset paths — CI uploads as `atur-ads.txt` at tag root.
    format!("{base}/atur-ads.txt")
}

pub fn abp_subscribe_link(list_url: &str) -> String {
    format!(
        "https://subscribe.adblockplus.org/?location={}&title=atur-ads",
        urlencoding_lite(list_url)
    )
}

fn urlencoding_lite(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserApp {
    Firefox,
    Chrome,
    All,
}

impl BrowserApp {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "firefox" | "ff" => Some(Self::Firefox),
            "chrome" | "chromium" | "brave" | "edge" => Some(Self::Chrome),
            "all" | "*" => Some(Self::All),
            _ => None,
        }
    }
}

pub struct InstallOpts {
    pub app: BrowserApp,
    pub dry_run: bool,
    pub open_subscribe: bool,
    pub userscripts: bool,
    pub managed_policy: bool,
    pub feed_base: String,
    pub pack_root: Option<PathBuf>,
}

impl Default for InstallOpts {
    fn default() -> Self {
        Self {
            app: BrowserApp::All,
            dry_run: false,
            open_subscribe: true,
            userscripts: true,
            managed_policy: true,
            feed_base: crate::pack::DEFAULT_FEED_URL.into(),
            pack_root: None,
        }
    }
}

pub fn status(opts: &InstallOpts) -> BrowserStatus {
    let assets = browser_assets_root(opts.pack_root.as_deref());
    let filter = assets.join("filters").join("atur-ads.txt");
    let subscribe_url = default_subscribe_url(&opts.feed_base);
    let mut notes = Vec::new();
    notes.push(format!(
        "uBO subscribe link: {}",
        abp_subscribe_link(&subscribe_url)
    ));
    if filter.is_file() {
        notes.push(format!("local filter: {}", filter.display()));
    } else {
        notes.push("local filter not in cache — run `detector update` or use subscribe URL".into());
    }

    let mut userscripts_installed = Vec::new();
    for dir in userscript_dirs() {
        if !dir.is_dir() {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) == Some("js") {
                    if let Ok(content) = fs::read_to_string(&p) {
                        if content.contains(MARK_BEGIN) {
                            userscripts_installed.push(p);
                        }
                    }
                }
            }
        }
    }

    let mut managed_policy_paths = Vec::new();
    for dir in chromium_policy_dirs() {
        let p = dir.join("atur-adblock.json");
        if p.is_file() {
            managed_policy_paths.push(p);
        }
    }

    BrowserStatus {
        filter_path: filter.is_file().then_some(filter),
        subscribe_url,
        userscripts_installed,
        managed_policy_paths,
        notes,
    }
}

pub fn install(opts: &InstallOpts) -> Result<BrowserStatus, BrowserError> {
    let assets = browser_assets_root(opts.pack_root.as_deref());
    let mut notes = Vec::new();
    let subscribe_url = default_subscribe_url(&opts.feed_base);
    let abp = abp_subscribe_link(&subscribe_url);
    notes.push(format!("subscribe URL: {subscribe_url}"));
    notes.push(format!("ABP one-click: {abp}"));

    // Drop a local copy under ~/.local/share/atur/filters for offline subscribe.
    let share = share_dir().join("filters");
    let local_filter = share.join("atur-ads.txt");
    let src_filter = assets.join("filters").join("atur-ads.txt");
    if src_filter.is_file() {
        if opts.dry_run {
            notes.push(format!(
                "dry-run: copy {} → {}",
                src_filter.display(),
                local_filter.display()
            ));
        } else {
            fs::create_dir_all(&share)?;
            fs::copy(&src_filter, &local_filter)?;
            notes.push(format!("installed filter → {}", local_filter.display()));
        }
    }

    if opts.userscripts
        && matches!(
            opts.app,
            BrowserApp::All | BrowserApp::Firefox | BrowserApp::Chrome
        )
    {
        let scripts_src = assets.join("userscripts");
        if scripts_src.is_dir() {
            for dir in userscript_dirs() {
                if opts.app == BrowserApp::Firefox && !dir_looks_firefox(&dir) {
                    // still install into all managers when All
                }
                if opts.dry_run {
                    notes.push(format!("dry-run: userscripts → {}", dir.display()));
                    continue;
                }
                fs::create_dir_all(&dir)?;
                for e in fs::read_dir(&scripts_src)?.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|x| x.to_str()) != Some("js") {
                        continue;
                    }
                    let mut body = fs::read_to_string(&p)?;
                    if !body.contains(MARK_BEGIN) {
                        body = format!("{MARK_BEGIN}\n{body}\n{MARK_END}\n");
                    }
                    let dest = dir.join(e.file_name());
                    fs::write(&dest, body)?;
                    notes.push(format!("userscript → {}", dest.display()));
                }
            }
        }
    }

    if opts.managed_policy && matches!(opts.app, BrowserApp::All | BrowserApp::Chrome) {
        let template = assets
            .join("install")
            .join("chromium-managed-atur-adblock.json.template");
        let json = if template.is_file() {
            fs::read_to_string(&template)?
                .replace("{{SUBSCRIBE_URL}}", &subscribe_url)
                .replace("{{FILTER_PATH}}", &local_filter.display().to_string())
        } else {
            format!(
                "{{\n  \"ExtensionSettings\": {{}},\n  \"_atur\": {{\n    \"filterSubscribe\": \"{subscribe_url}\",\n    \"note\": \"Enable uBlock Origin and subscribe to atur-ads\"\n  }}\n}}\n"
            )
        };
        for dir in chromium_policy_dirs() {
            let dest = dir.join("atur-adblock.json");
            if opts.dry_run {
                notes.push(format!("dry-run: policy → {}", dest.display()));
                continue;
            }
            fs::create_dir_all(&dir)?;
            fs::write(&dest, &json)?;
            notes.push(format!("managed policy → {}", dest.display()));
        }
    }

    // Firefox: drop a short note into profile if we can find one (non-destructive).
    if matches!(opts.app, BrowserApp::All | BrowserApp::Firefox) {
        let note_dir = share_dir().join("browser");
        let note = note_dir.join("FIREFOX-SUBSCRIBE.txt");
        let content = format!(
            "atur-detector browser companion\n\n1. Install uBlock Origin\n2. Open: {abp}\n   or Dashboard → Filter lists → Import → {subscribe_url}\n"
        );
        if opts.dry_run {
            notes.push(format!("dry-run: write {}", note.display()));
        } else {
            fs::create_dir_all(&note_dir)?;
            fs::write(&note, content)?;
            notes.push(format!("firefox hint → {}", note.display()));
        }
    }

    if opts.open_subscribe && !opts.dry_run {
        let _ = open_url(&abp);
        notes.push("attempted to open ABP subscribe link".into());
    }

    let mut st = status(opts);
    st.notes = notes;
    Ok(st)
}

pub fn uninstall(opts: &InstallOpts) -> Result<Vec<String>, BrowserError> {
    let mut done = Vec::new();
    for dir in userscript_dirs() {
        if !dir.is_dir() {
            continue;
        }
        for e in fs::read_dir(&dir)?.flatten() {
            let p = e.path();
            if let Ok(content) = fs::read_to_string(&p) {
                if content.contains(MARK_BEGIN) {
                    if opts.dry_run {
                        done.push(format!("dry-run: remove {}", p.display()));
                    } else {
                        fs::remove_file(&p)?;
                        done.push(format!("removed {}", p.display()));
                    }
                }
            }
        }
    }
    for dir in chromium_policy_dirs() {
        let p = dir.join("atur-adblock.json");
        if p.is_file() {
            if opts.dry_run {
                done.push(format!("dry-run: remove {}", p.display()));
            } else {
                fs::remove_file(&p)?;
                done.push(format!("removed {}", p.display()));
            }
        }
    }
    let local_filter = share_dir().join("filters").join("atur-ads.txt");
    if local_filter.is_file() {
        if opts.dry_run {
            done.push(format!("dry-run: remove {}", local_filter.display()));
        } else {
            fs::remove_file(&local_filter)?;
            done.push(format!("removed {}", local_filter.display()));
        }
    }
    Ok(done)
}

fn share_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("atur");
        }
    }
    home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("atur")
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn userscript_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Some(home) = home() else {
        return out;
    };
    // Violentmonkey / Tampermonkey common Linux paths (best-effort).
    let candidates = [
        home.join(".config/violentmonkey/scripts"),
        home.join(".local/share/violentmonkey/scripts"),
        home.join(".config/tampermonkey/scripts"),
        share_dir().join("userscripts"),
    ];
    for c in candidates {
        out.push(c);
    }
    out
}

fn dir_looks_firefox(p: &Path) -> bool {
    p.to_string_lossy().contains("firefox")
}

fn chromium_policy_dirs() -> Vec<PathBuf> {
    let Some(home) = home() else {
        return Vec::new();
    };
    [
        "google-chrome",
        "chromium",
        "brave-browser",
        "microsoft-edge",
        "google-chrome-beta",
        "chromium-browser",
    ]
    .into_iter()
    .map(|name| {
        home.join(".config")
            .join(name)
            .join("policies")
            .join("managed")
    })
    .collect()
}

fn open_url(url: &str) -> Result<(), BrowserError> {
    let status = std::process::Command::new("xdg-open").arg(url).status();
    match status {
        Ok(s) if s.success() => Ok(()),
        _ => {
            // macOS
            let _ = std::process::Command::new("open").arg(url).status();
            Ok(())
        }
    }
}
