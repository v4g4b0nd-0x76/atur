//! Install / remove the scan MITM CA into OS and browser trust stores.
//!
//! User NSS (Chrome) needs no root. System CA store prompts for sudo when needed.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

use crate::mitm::{CaPaths, MitmError};

pub const CA_NICKNAME: &str = "atur-scan-mitm";
const DEBIAN_CRT_NAME: &str = "atur-scan-mitm.crt";
const RHEL_CRT_NAME: &str = "atur-scan-mitm.crt";

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Msg(String),
    #[error("mitm: {0}")]
    Mitm(#[from] MitmError),
}

#[derive(Debug, Clone, Default)]
pub struct InstallReport {
    pub steps: Vec<String>,
    pub ok: Vec<String>,
    pub warn: Vec<String>,
    pub need_sudo_hint: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct InstallOpts {
    /// Install into ~/.pki/nssdb (Chrome/Chromium/Electron often).
    pub nss_user: bool,
    /// Install into Firefox profiles under ~/.mozilla/firefox.
    pub firefox: bool,
    /// Install into system CA bundle (/usr/... + update-ca-certificates).
    pub system: bool,
    /// If system install needs root and we are not root, prompt and re-run via sudo.
    pub ask_sudo: bool,
    /// Non-interactive: assume yes for sudo prompt.
    pub yes: bool,
}

impl Default for InstallOpts {
    fn default() -> Self {
        Self {
            nss_user: true,
            firefox: true,
            system: true,
            ask_sudo: true,
            yes: false,
        }
    }
}

/// Ensure CA files exist; generate if missing.
pub fn ensure_ca(paths: &CaPaths) -> Result<(), TrustError> {
    if paths.cert.is_file() && paths.key.is_file() {
        return Ok(());
    }
    crate::mitm::ca_init(paths)?;
    Ok(())
}

pub fn install(paths: &CaPaths, opts: InstallOpts) -> Result<InstallReport, TrustError> {
    ensure_ca(paths)?;
    if !paths.cert.is_file() {
        return Err(TrustError::Msg(format!(
            "CA cert missing at {}",
            paths.cert.display()
        )));
    }

    let mut report = InstallReport::default();
    report
        .steps
        .push(format!("using CA {}", paths.cert.display()));

    if opts.nss_user {
        match install_nss_db(&user_nss_db(), paths, CA_NICKNAME) {
            Ok(msg) => report.ok.push(msg),
            Err(e) => report.warn.push(format!("user NSS: {e}")),
        }
    }

    if opts.firefox {
        let profiles = firefox_profile_dirs();
        if profiles.is_empty() {
            report
                .warn
                .push("no Firefox profiles found under ~/.mozilla/firefox".into());
        }
        for dir in profiles {
            match install_nss_db(&dir, paths, CA_NICKNAME) {
                Ok(msg) => report.ok.push(msg),
                Err(e) => report
                    .warn
                    .push(format!("Firefox {}: {e}", dir.display())),
            }
        }
    }

    if opts.system {
        if is_root() {
            match install_system_ca(paths) {
                Ok(msgs) => report.ok.extend(msgs),
                Err(e) => report.warn.push(format!("system CA: {e}")),
            }
        } else if opts.ask_sudo {
            let proceed = if opts.yes {
                true
            } else {
                prompt_yes_no(
                    "Install CA into the system trust store? This needs root (sudo).",
                    true,
                )?
            };
            if proceed {
                match reexec_system_install_via_sudo(paths) {
                    Ok(msgs) => report.ok.extend(msgs),
                    Err(e) => {
                        report.warn.push(format!("system CA (sudo): {e}"));
                        report.need_sudo_hint = Some(format!(
                            "sudo atur-proxy scan ca install --system-only --ca-dir {}",
                            paths.dir.display()
                        ));
                    }
                }
            } else {
                report.steps.push("skipped system trust store".into());
                report.need_sudo_hint = Some(format!(
                    "later: sudo atur-proxy scan ca install --system-only --ca-dir {}",
                    paths.dir.display()
                ));
            }
        } else {
            report.need_sudo_hint = Some(
                "system install skipped (not root; pass --ask-sudo or run with sudo)".into(),
            );
        }
    }

    Ok(report)
}

pub fn uninstall(paths: &CaPaths, opts: InstallOpts) -> Result<InstallReport, TrustError> {
    let mut report = InstallReport::default();

    if opts.nss_user {
        match uninstall_nss_db(&user_nss_db(), CA_NICKNAME) {
            Ok(msg) => report.ok.push(msg),
            Err(e) => report.warn.push(format!("user NSS: {e}")),
        }
    }

    if opts.firefox {
        for dir in firefox_profile_dirs() {
            match uninstall_nss_db(&dir, CA_NICKNAME) {
                Ok(msg) => report.ok.push(msg),
                Err(e) => report
                    .warn
                    .push(format!("Firefox {}: {e}", dir.display())),
            }
        }
    }

    if opts.system {
        if is_root() {
            match uninstall_system_ca() {
                Ok(msgs) => report.ok.extend(msgs),
                Err(e) => report.warn.push(format!("system CA: {e}")),
            }
        } else if opts.ask_sudo {
            let proceed = if opts.yes {
                true
            } else {
                prompt_yes_no(
                    "Remove CA from the system trust store? This needs root (sudo).",
                    true,
                )?
            };
            if proceed {
                match reexec_system_uninstall_via_sudo(paths) {
                    Ok(msgs) => report.ok.extend(msgs),
                    Err(e) => report.warn.push(format!("system CA (sudo): {e}")),
                }
            }
        }
    }

    // Optional: leave files; caller may delete dir.
    let _ = paths;
    Ok(report)
}

/// Privileged path used when re-exec'd under sudo (`--system-only`).
pub fn install_system_only(paths: &CaPaths) -> Result<Vec<String>, TrustError> {
    if !is_root() {
        return Err(TrustError::Msg(
            "system-only install must run as root (sudo)".into(),
        ));
    }
    ensure_ca(paths)?;
    install_system_ca(paths)
}

pub fn uninstall_system_only() -> Result<Vec<String>, TrustError> {
    if !is_root() {
        return Err(TrustError::Msg(
            "system-only uninstall must run as root (sudo)".into(),
        ));
    }
    uninstall_system_ca()
}

fn user_nss_db() -> PathBuf {
    home()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".pki")
        .join("nssdb")
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn ensure_nssdb(dir: &Path) -> Result<(), TrustError> {
    fs::create_dir_all(dir)?;
    // certutil -N --empty-password if no db yet
    let cert9 = dir.join("cert9.db");
    let cert8 = dir.join("cert8.db");
    if cert9.is_file() || cert8.is_file() {
        return Ok(());
    }
    let certutil = which("certutil").ok_or_else(|| {
        TrustError::Msg(
            "certutil not found (install libnss3-tools / nss-tools) for Chrome/Firefox trust"
                .into(),
        )
    })?;
    let status = Command::new(&certutil)
        .args(["-N", "-d", &format!("sql:{}", dir.display()), "--empty-password"])
        .status()?;
    if !status.success() {
        // older certutil: -f empty file
        let empty = dir.join(".atur-empty-pw");
        fs::write(&empty, b"")?;
        let status2 = Command::new(&certutil)
            .args([
                "-N",
                "-d",
                &format!("sql:{}", dir.display()),
                "-f",
                &empty.display().to_string(),
            ])
            .status()?;
        let _ = fs::remove_file(empty);
        if !status2.success() {
            return Err(TrustError::Msg(format!(
                "certutil -N failed for {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn install_nss_db(dir: &Path, paths: &CaPaths, nick: &str) -> Result<String, TrustError> {
    let certutil = which("certutil").ok_or_else(|| {
        TrustError::Msg("certutil not found (apt: libnss3-tools / dnf: nss-tools)".into())
    })?;
    ensure_nssdb(dir)?;
    let db = format!("sql:{}", dir.display());
    // Remove previous nickname if present (ignore errors).
    let _ = Command::new(&certutil)
        .args(["-D", "-d", &db, "-n", nick])
        .status();
    let status = Command::new(&certutil)
        .args([
            "-A",
            "-d",
            &db,
            "-t",
            "C,,",
            "-n",
            nick,
            "-i",
            &paths.cert.display().to_string(),
        ])
        .status()?;
    if !status.success() {
        return Err(TrustError::Msg(format!(
            "certutil -A failed for {}",
            dir.display()
        )));
    }
    Ok(format!("NSS trust OK → {db} ({nick})"))
}

fn uninstall_nss_db(dir: &Path, nick: &str) -> Result<String, TrustError> {
    let certutil = which("certutil").ok_or_else(|| TrustError::Msg("certutil not found".into()))?;
    if !dir.join("cert9.db").is_file() && !dir.join("cert8.db").is_file() {
        return Ok(format!("no NSS db at {} — skip", dir.display()));
    }
    let db = format!("sql:{}", dir.display());
    let status = Command::new(certutil)
        .args(["-D", "-d", &db, "-n", nick])
        .status()?;
    if status.success() {
        Ok(format!("removed {nick} from {db}"))
    } else {
        Ok(format!("{nick} not in {db} (ok)"))
    }
}

fn firefox_profile_dirs() -> Vec<PathBuf> {
    let Some(home) = home() else {
        return Vec::new();
    };
    let root = home.join(".mozilla").join("firefox");
    let Ok(rd) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".default")
            || name.ends_with(".default-release")
            || name.contains(".default")
        {
            out.push(p);
        }
    }
    out
}

fn install_system_ca(paths: &CaPaths) -> Result<Vec<String>, TrustError> {
    let mut out = Vec::new();
    let pem = fs::read_to_string(&paths.cert)?;

    // Debian/Ubuntu
    let debian_dir = Path::new("/usr/local/share/ca-certificates");
    if debian_dir.is_dir() || which("update-ca-certificates").is_some() {
        fs::create_dir_all(debian_dir)?;
        let dest = debian_dir.join(DEBIAN_CRT_NAME);
        // update-ca-certificates expects .crt PEM
        fs::write(&dest, &pem)?;
        out.push(format!("wrote {}", dest.display()));
        if let Some(bin) = which("update-ca-certificates") {
            let status = Command::new(bin).status()?;
            if status.success() {
                out.push("update-ca-certificates OK".into());
            } else {
                return Err(TrustError::Msg("update-ca-certificates failed".into()));
            }
        }
        return Ok(out);
    }

    // RHEL/Fedora
    let rhel_dir = Path::new("/etc/pki/ca-trust/source/anchors");
    if rhel_dir.is_dir() || which("update-ca-trust").is_some() {
        fs::create_dir_all(rhel_dir)?;
        let dest = rhel_dir.join(RHEL_CRT_NAME);
        fs::write(&dest, &pem)?;
        out.push(format!("wrote {}", dest.display()));
        if let Some(bin) = which("update-ca-trust") {
            let status = Command::new(bin).arg("extract").status()?;
            if status.success() {
                out.push("update-ca-trust extract OK".into());
            } else {
                return Err(TrustError::Msg("update-ca-trust failed".into()));
            }
        }
        return Ok(out);
    }

    // Arch / generic: trust (p11-kit)
    if let Some(trust) = which("trust") {
        let status = Command::new(&trust)
            .args([
                "anchor",
                "--store",
                &paths.cert.display().to_string(),
            ])
            .status()?;
        if status.success() {
            out.push("p11-kit trust anchor --store OK".into());
            return Ok(out);
        }
    }

    Err(TrustError::Msg(
        "no known system CA installer (update-ca-certificates / update-ca-trust / trust)".into(),
    ))
}

fn uninstall_system_ca() -> Result<Vec<String>, TrustError> {
    let mut out = Vec::new();
    let debian = Path::new("/usr/local/share/ca-certificates").join(DEBIAN_CRT_NAME);
    if debian.is_file() {
        fs::remove_file(&debian)?;
        out.push(format!("removed {}", debian.display()));
        if let Some(bin) = which("update-ca-certificates") {
            let _ = Command::new(bin).status();
            out.push("update-ca-certificates refreshed".into());
        }
    }
    let rhel = Path::new("/etc/pki/ca-trust/source/anchors").join(RHEL_CRT_NAME);
    if rhel.is_file() {
        fs::remove_file(&rhel)?;
        out.push(format!("removed {}", rhel.display()));
        if let Some(bin) = which("update-ca-trust") {
            let _ = Command::new(bin).arg("extract").status();
            out.push("update-ca-trust refreshed".into());
        }
    }
    if out.is_empty() {
        out.push("no system CA file found to remove".into());
    }
    Ok(out)
}

fn prompt_yes_no(question: &str, default_yes: bool) -> Result<bool, TrustError> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    eprint!("{question} {hint} ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let t = line.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Ok(default_yes);
    }
    Ok(t == "y" || t == "yes")
}

fn reexec_system_install_via_sudo(paths: &CaPaths) -> Result<Vec<String>, TrustError> {
    let exe = std::env::current_exe().map_err(|e| TrustError::Msg(e.to_string()))?;
    let status = Command::new("sudo")
        .arg("-p")
        .arg("[sudo] password for atur-proxy scan ca install: ")
        .arg(&exe)
        .args([
            "scan",
            "ca",
            "install",
            "--system-only",
            "--ca-dir",
            &paths.dir.display().to_string(),
        ])
        .status()
        .map_err(|e| TrustError::Msg(format!("sudo failed to start: {e}")))?;
    if status.success() {
        Ok(vec![
            "system trust store updated via sudo".into(),
            format!("CA dir {}", paths.dir.display()),
        ])
    } else {
        Err(TrustError::Msg(format!("sudo install exited {status}")))
    }
}

fn reexec_system_uninstall_via_sudo(paths: &CaPaths) -> Result<Vec<String>, TrustError> {
    let exe = std::env::current_exe().map_err(|e| TrustError::Msg(e.to_string()))?;
    let status = Command::new("sudo")
        .arg("-p")
        .arg("[sudo] password for atur-proxy scan ca uninstall: ")
        .arg(&exe)
        .args([
            "scan",
            "ca",
            "uninstall",
            "--system-only",
            "--ca-dir",
            &paths.dir.display().to_string(),
        ])
        .status()
        .map_err(|e| TrustError::Msg(format!("sudo failed to start: {e}")))?;
    if status.success() {
        Ok(vec!["system trust store cleaned via sudo".into()])
    } else {
        Err(TrustError::Msg(format!("sudo uninstall exited {status}")))
    }
}
