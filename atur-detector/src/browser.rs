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

/// Extension protocol handler (no DNS). Works with uBlock Origin / AdGuard / ABP
/// when the extension has registered the `abp:` scheme.
pub fn abp_subscribe_link(list_url: &str) -> String {
    format!(
        "abp:subscribe?location={}&title=atur-ads",
        urlencoding_lite(list_url)
    )
}

/// Deprecated HTTP bounce host — often NXDOMAIN; kept only for docs/migration notes.
#[deprecated(note = "use abp_subscribe_link; subscribe.adblockplus.org is unreliable")]
pub fn abp_subscribe_http_link(list_url: &str) -> String {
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
            // Default off: the old subscribe.adblockplus.org bounce is often NXDOMAIN.
            // Use --open to try the local abp: helper page.
            open_subscribe: false,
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
    notes.push(format!("filter list URL: {subscribe_url}"));
    notes.push(format!(
        "one-click (abp: protocol): {}",
        abp_subscribe_link(&subscribe_url)
    ));
    notes.push(
        "uBO manual: Dashboard → Filter lists → Import → paste the filter list URL above".into(),
    );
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
    notes.push(format!("filter list URL: {subscribe_url}"));
    notes.push(format!("one-click (abp:): {abp}"));
    notes.push(
        "uBO: open Dashboard → Filter lists → Import / “Import from URL” → paste filter list URL"
            .into(),
    );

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
        // Prefer google-chrome when --app chrome; otherwise all Chromium-family dirs.
        let dirs = if opts.app == BrowserApp::Chrome {
            chromium_policy_dirs()
                .into_iter()
                .filter(|d| {
                    let s = d.to_string_lossy();
                    s.contains("google-chrome") && !s.contains("beta")
                })
                .collect::<Vec<_>>()
        } else {
            chromium_policy_dirs()
        };
        let dirs = if dirs.is_empty() {
            chromium_policy_dirs()
        } else {
            dirs
        };
        for dir in dirs {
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
            "atur-detector browser companion\n\n\
             1. Install uBlock Origin (or AdGuard)\n\
             2. Dashboard → Filter lists → Import from URL:\n   {subscribe_url}\n\
             3. Or open the local helper page and click Subscribe:\n   (see subscribe.html under share/atur/browser/)\n\
             4. Protocol link (if your browser handles abp:):\n   {abp}\n"
        );
        if opts.dry_run {
            notes.push(format!("dry-run: write {}", note.display()));
        } else {
            fs::create_dir_all(&note_dir)?;
            fs::write(&note, content)?;
            notes.push(format!("firefox hint → {}", note.display()));
        }
    }

    // Local HTML uses abp: (extension handler) — avoids dead subscribe.adblockplus.org DNS.
    let helper = share_dir().join("browser").join("subscribe.html");
    if !opts.dry_run {
        fs::create_dir_all(helper.parent().unwrap())?;
        fs::write(&helper, subscribe_helper_html(&subscribe_url, &abp))?;
        notes.push(format!("subscribe helper → {}", helper.display()));
    }

    // Best-effort: copy filter URL to clipboard for one-paste into uBO Import.
    if !opts.dry_run {
        match copy_to_clipboard(&subscribe_url) {
            Ok(tool) => notes.push(format!(
                "copied filter URL to clipboard via {tool} — paste into uBO Import"
            )),
            Err(_) => notes.push("clipboard copy skipped (install wl-copy or xclip for one-paste)".into()),
        }
    }

    if matches!(opts.app, BrowserApp::Chrome | BrowserApp::All) {
        match detect_chrome_ubo() {
            Some(ext) => notes.push(format!(
                "detected {ext} in Chrome — toolbar icon → Dashboard/Options → Import filter URL"
            )),
            None => {
                notes.push(
                    "no uBO/uBOL in Chrome profile (classic Web Store listing is gone /error)"
                        .into(),
                );
                notes.push(format!("Chrome option: uBlock Origin Lite → {UBO_CHROME_LITE_STORE}"));
                notes.push(format!(
                    "best for YT scriptlets: Firefox + full uBO → {UBO_FIREFOX_AMO}"
                ));
                notes.push(format!("other installs: {UBO_GITHUB_INSTALL}"));
            }
        }
    }

    if opts.open_subscribe && !opts.dry_run {
        let file_url = format!("file://{}", helper.display());
        match open_in_app(opts.app, &file_url) {
            Ok(bin) => notes.push(format!("opened subscribe helper in {bin}")),
            Err(e) => {
                notes.push(format!(
                    "open failed ({e}); open manually: {}",
                    helper.display()
                ));
            }
        }
        // Never open chrome-extension:// or the dead classic store ID (/error).
        if matches!(opts.app, BrowserApp::Chrome | BrowserApp::All)
            && detect_chrome_ubo().is_none()
        {
            if let Ok(bin) = open_in_app(BrowserApp::Chrome, UBO_CHROME_LITE_STORE) {
                notes.push(format!(
                    "opened uBlock Origin Lite store in {bin} — Add to Chrome, then Import the filter URL"
                ));
            }
        }
        if matches!(opts.app, BrowserApp::Firefox) {
            if let Ok(bin) = open_in_app(BrowserApp::Firefox, UBO_FIREFOX_AMO) {
                notes.push(format!("opened Firefox uBO AMO in {bin}"));
            }
        }
        notes.push(ubo_manual_steps(&subscribe_url));
    } else {
        notes.push(ubo_manual_steps(&subscribe_url));
        notes.push("tip: atur-proxy detector browser install --app chrome --open".into());
        notes.push("tip: for full uBO scriptlets prefer --app firefox --open".into());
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

/// Classic uBlock Origin (MV2) — removed from Chrome Web Store in most regions.
const UBO_CLASSIC_ID: &str = "cjpalhdlnbpafiamejdnhcphjbkeiagm";
/// uBlock Origin Lite (MV3) — what Chrome Web Store still ships.
const UBO_LITE_ID: &str = "ddkjiahejlhfcafjdjgjlokkedgbaioe";
/// Chrome: classic ID now 404s/`/error` — use Lite (or Firefox for full uBO).
const UBO_CHROME_LITE_STORE: &str =
    "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafjdjgjlokkedgbaioe";
const UBO_FIREFOX_AMO: &str = "https://addons.mozilla.org/firefox/addon/ublock-origin/";
const UBO_GITHUB_INSTALL: &str = "https://github.com/gorhill/uBlock#installation";

fn detect_chrome_ubo() -> Option<&'static str> {
    let home = home()?;
    let roots = [
        home.join(".config/google-chrome/Default/Extensions"),
        home.join(".config/google-chrome/Profile 1/Extensions"),
        home.join(".config/chromium/Default/Extensions"),
        home.join(".config/BraveSoftware/Brave-Browser/Default/Extensions"),
    ];
    for root in roots {
        if root.join(UBO_CLASSIC_ID).is_dir() {
            return Some("uBlock Origin (classic)");
        }
        if root.join(UBO_LITE_ID).is_dir() {
            return Some("uBlock Origin Lite");
        }
    }
    None
}

fn ubo_manual_steps(list_url: &str) -> String {
    format!(
        "after install: toolbar icon → Dashboard/Options → Filter lists → Import → paste {list_url} → Apply. \
         Classic Chrome uBO store ID is dead (/error); use Lite on Chrome or full uBO on Firefox."
    )
}

fn subscribe_helper_html(list_url: &str, abp_link: &str) -> String {
    let list_esc = html_escape(list_url);
    let abp_esc = html_escape(abp_link);
    let lite_esc = html_escape(UBO_CHROME_LITE_STORE);
    let amo_esc = html_escape(UBO_FIREFOX_AMO);
    let gh_esc = html_escape(UBO_GITHUB_INSTALL);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>atur-ads — subscribe</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 42rem; margin: 3rem auto; padding: 0 1rem; line-height: 1.5; }}
  a.btn {{ display: inline-block; margin: 0.5rem 0.5rem 0.5rem 0; padding: 0.75rem 1.25rem; background: #1a1a1a; color: #fff; text-decoration: none; border-radius: 6px; }}
  a.btn.secondary {{ background: #444; }}
  code, textarea {{ word-break: break-all; font-size: 0.9rem; }}
  textarea {{ width: 100%; min-height: 3.5rem; }}
  .muted {{ color: #555; font-size: 0.95rem; }}
  .warn {{ background: #fff3cd; padding: 0.75rem 1rem; border-radius: 6px; }}
  ol {{ padding-left: 1.25rem; }}
</style>
</head>
<body>
  <h1>atur-ads → install an ad blocker</h1>
  <p class="warn">The classic Chrome Web Store listing
  (<code>cjpalhdlnbpafiamejdnhcphjbkeiagm</code>) now redirects to
  <strong>/error</strong> — Google removed MV2 uBlock Origin. Use Lite on Chrome,
  or <strong>Firefox + full uBO</strong> for best YouTube scriptlet support.</p>
  <ol>
    <li>Install one of the options below.</li>
    <li>Open the extension’s <strong>Dashboard / Options</strong> from the toolbar icon (not a <code>chrome-extension://</code> link from this page).</li>
    <li><strong>Filter lists</strong> → <strong>Import</strong> → paste the URL → Apply.</li>
  </ol>
  <p>
    <a class="btn" href="{lite_esc}">Chrome: uBlock Origin Lite</a>
    <a class="btn" href="{amo_esc}">Firefox: uBlock Origin (full)</a>
    <a class="btn secondary" href="{gh_esc}">GitHub install notes</a>
    <a class="btn secondary" href="{abp_esc}">abp: one-click</a>
  </p>
  <p class="muted">Filter list URL:</p>
  <textarea readonly onclick="this.select()">{list_esc}</textarea>
</body>
</html>
"#
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Open `url` in a browser matching `--app` (not the desktop default via xdg-open).
fn open_in_app(app: BrowserApp, url: &str) -> Result<&'static str, BrowserError> {
    let candidates: &[&str] = match app {
        BrowserApp::Chrome => &[
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "brave-browser",
            "microsoft-edge",
        ],
        BrowserApp::Firefox => &["firefox", "firefox-bin"],
        BrowserApp::All => &[
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "firefox",
            "brave-browser",
        ],
    };

    for bin in candidates {
        if which(bin).is_none() {
            continue;
        }
        let status = std::process::Command::new(bin).arg(url).status();
        match status {
            Ok(s) if s.success() => return Ok(*bin),
            // Some browsers return non-zero when handing off to an existing process.
            Ok(_) => return Ok(*bin),
            Err(_) => continue,
        }
    }

    // Last resort: desktop default (may be the "wrong" browser).
    let status = std::process::Command::new("xdg-open").arg(url).status();
    match status {
        Ok(s) if s.success() => Ok("xdg-open"),
        _ => {
            let status = std::process::Command::new("open").arg(url).status();
            match status {
                Ok(s) if s.success() => Ok("open"),
                _ => Err(BrowserError::Msg(format!(
                    "no suitable browser for {app:?}; open manually: {url}"
                ))),
            }
        }
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(bin);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    })
}

fn copy_to_clipboard(text: &str) -> Result<&'static str, BrowserError> {
    for (bin, args) in [
        ("wl-copy", vec![] as Vec<&str>),
        ("xclip", vec!["-selection", "clipboard"]),
        ("xsel", vec!["--clipboard", "--input"]),
    ] {
        if which(bin).is_none() {
            continue;
        }
        let mut child = std::process::Command::new(bin)
            .args(&args)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| BrowserError::Msg(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| BrowserError::Msg(e.to_string()))?;
        }
        let status = child
            .wait()
            .map_err(|e| BrowserError::Msg(e.to_string()))?;
        if status.success() {
            return Ok(bin);
        }
    }
    Err(BrowserError::Msg("no clipboard tool".into()))
}
