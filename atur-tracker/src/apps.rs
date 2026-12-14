//! Discover installed desktop apps / resolve launch commands for `scan with`.

use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppsError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct DesktopApp {
    pub id: String,
    pub name: String,
    pub exec: String,
    /// First token of Exec= suitable as argv0 when possible.
    pub command: Option<String>,
    pub desktop_file: PathBuf,
}

/// Search PATH for an executable name.
pub fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Well-known aliases → candidate binaries (first found wins).
pub fn resolve_alias(name: &str) -> Option<PathBuf> {
    let key = name.to_ascii_lowercase();
    let candidates: &[&str] = match key.as_str() {
        "vscode" | "code" | "vs-code" => &["code", "code-insiders", "codium", "vscodium"],
        "cursor" => &["cursor", "cursor-agent"],
        "chrome" | "google-chrome" => &[
            "google-chrome-stable",
            "google-chrome",
            "chromium",
            "chromium-browser",
        ],
        "firefox" => &["firefox", "firefox-bin"],
        "slack" => &["slack"],
        "discord" => &["discord", "Discord"],
        "spotify" => &["spotify"],
        "telegram" | "telegram-desktop" => &["telegram-desktop", "Telegram"],
        "obsidian" => &["obsidian"],
        "zoom" | "zoom-client" => &["zoom"],
        "brave" | "brave-browser" => &["brave-browser", "brave"],
        "edge" | "microsoft-edge" => &["microsoft-edge", "microsoft-edge-stable"],
        _ => &[name],
    };
    for c in candidates {
        if let Some(p) = which(c) {
            return Some(p);
        }
    }
    None
}

/// List installed GUI apps from XDG application dirs (`.desktop` files).
pub fn list_desktop_apps() -> Result<Vec<DesktopApp>, AppsError> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/applications"));
    }
    dirs.push(PathBuf::from("/usr/share/applications"));
    dirs.push(PathBuf::from("/usr/local/share/applications"));
    if let Ok(xdg) = std::env::var("XDG_DATA_DIRS") {
        for part in xdg.split(':') {
            if !part.is_empty() {
                dirs.push(PathBuf::from(part).join("applications"));
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.extension().and_then(|x| x.to_str()) != Some("desktop") {
                continue;
            }
            if let Some(app) = parse_desktop(&path) {
                let key = app.id.to_ascii_lowercase();
                if seen.insert(key) {
                    out.push(app);
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    Ok(out)
}

fn parse_desktop(path: &Path) -> Option<DesktopApp> {
    let raw = fs::read_to_string(path).ok()?;
    let mut in_desktop = false;
    let mut name = None;
    let mut exec = None;
    let mut no_display = false;
    let mut hidden = false;
    let mut typ = None;
    for line in raw.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_desktop = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "Name" if name.is_none() => name = Some(v.to_string()),
                "Name[en]" | "Name[en_US]" => name = Some(v.to_string()),
                "Exec" if exec.is_none() => exec = Some(v.to_string()),
                "NoDisplay" => no_display = v.eq_ignore_ascii_case("true"),
                "Hidden" => hidden = v.eq_ignore_ascii_case("true"),
                "Type" => typ = Some(v.to_string()),
                _ => {}
            }
        }
    }
    if no_display || hidden {
        return None;
    }
    if typ.as_deref().is_some_and(|t| t != "Application") {
        return None;
    }
    let exec = exec?;
    let name = name.unwrap_or_else(|| {
        path.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "app".into())
    });
    let id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());
    let command = exec_first_token(&exec);
    Some(DesktopApp {
        id,
        name,
        exec,
        command,
        desktop_file: path.to_path_buf(),
    })
}

fn exec_first_token(exec: &str) -> Option<String> {
    // Strip field codes %u %f etc and split.
    let cleaned = exec
        .replace("%u", "")
        .replace("%U", "")
        .replace("%f", "")
        .replace("%F", "")
        .replace("%i", "")
        .replace("%c", "")
        .replace("%k", "");
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in cleaned.chars() {
        match ch {
            '"' => in_quote = !in_quote,
            ' ' if !in_quote => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens.into_iter().next().filter(|t| !t.is_empty())
}

/// Resolve user input to an executable + default args.
pub fn resolve_launch(query: &str) -> Result<(PathBuf, Vec<String>), AppsError> {
    let q = query.trim();
    if q.is_empty() {
        return Err(AppsError::Msg("empty app name".into()));
    }

    // Absolute / relative path
    let as_path = PathBuf::from(q);
    if as_path.is_file() {
        return Ok((as_path, Vec::new()));
    }

    if let Some(p) = resolve_alias(q) {
        return Ok((p, Vec::new()));
    }

    // Match desktop app by id or name (substring, case-insensitive)
    let apps = list_desktop_apps().unwrap_or_default();
    let ql = q.to_ascii_lowercase();
    let hit = apps
        .iter()
        .find(|a| a.id.eq_ignore_ascii_case(q))
        .or_else(|| apps.iter().find(|a| a.name.eq_ignore_ascii_case(q)))
        .or_else(|| {
            apps.iter().find(|a| {
                a.id.to_ascii_lowercase().contains(&ql) || a.name.to_ascii_lowercase().contains(&ql)
            })
        });

    if let Some(app) = hit {
        if let Some(cmd) = &app.command {
            let bin = if cmd.starts_with('/') {
                PathBuf::from(cmd)
            } else {
                which(cmd).unwrap_or_else(|| PathBuf::from(cmd))
            };
            if bin.is_file() || which(cmd).is_some() {
                let bin = which(cmd).unwrap_or(bin);
                return Ok((bin, Vec::new()));
            }
        }
        // Fallback: gtk-launch / dex via desktop id
        if let Some(gtk) = which("gtk-launch") {
            return Ok((gtk, vec![app.id.clone()]));
        }
    }

    Err(AppsError::Msg(format!(
        "app `{q}` not found — try: atur-proxy scan with list | grep -i {q}"
    )))
}

pub fn format_app_table(apps: &[DesktopApp], limit: Option<usize>) -> String {
    let mut lines = vec![format!("{:<28} {:<32} {}", "ID", "NAME", "COMMAND")];
    let iter: Box<dyn Iterator<Item = &DesktopApp>> = match limit {
        Some(n) => Box::new(apps.iter().take(n)),
        None => Box::new(apps.iter()),
    };
    for a in iter {
        let cmd = a.command.as_deref().unwrap_or("-");
        lines.push(format!(
            "{:<28} {:<32} {}",
            truncate(&a.id, 28),
            truncate(&a.name, 32),
            cmd
        ));
    }
    if let Some(n) = limit {
        if apps.len() > n {
            lines.push(format!("… {} more (drop --limit)", apps.len() - n));
        }
    }
    lines.join("\n")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}
