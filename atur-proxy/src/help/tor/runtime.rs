//! Spawn / stop managed Tor and write torrc for vanilla / snowflake / obfs4 / webtunnel.

use super::bridges::{bridges_for_mode, normalize_bridge_line};
use super::store::{self, TorStore, data_dir, ensure_dirs, tor_log_path, torrc_path};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorMode {
    Vanilla,
    Snowflake,
    Obfs4,
    WebTunnel,
}

impl TorMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vanilla => "vanilla",
            Self::Snowflake => "snowflake",
            Self::Obfs4 => "obfs4",
            Self::WebTunnel => "webtunnel",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "vanilla" | "direct" | "none" => Ok(Self::Vanilla),
            "snowflake" | "sf" => Ok(Self::Snowflake),
            "obfs4" => Ok(Self::Obfs4),
            "webtunnel" | "web-tunnel" | "wt" => Ok(Self::WebTunnel),
            other => Err(format!(
                "unknown transport `{other}` (vanilla|snowflake|obfs4|webtunnel)"
            )),
        }
    }

    pub fn needs_pt(self) -> bool {
        !matches!(self, Self::Vanilla)
    }

    /// ClientTransportPlugin protocol token(s) for this mode.
    pub fn pt_protocols(self) -> &'static str {
        match self {
            Self::Vanilla => "",
            Self::Snowflake => "snowflake",
            Self::Obfs4 => "obfs4",
            Self::WebTunnel => "webtunnel",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TorStartOpts {
    pub mode: Option<TorMode>,
    pub socks_port: u16,
    pub bridges: Vec<String>,
    pub tor_bin: Option<PathBuf>,
    pub pt_bin: Option<PathBuf>,
}

impl TorStartOpts {
    pub fn mode_or_default(&self) -> TorMode {
        self.mode.unwrap_or(TorMode::Snowflake)
    }
}

pub fn which_bin(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn share_bin(name: &str) -> PathBuf {
    store::state_dir().join("bin").join(name)
}

pub fn resolve_tor_bin(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("tor binary not found: {}", p.display()));
    }
    for cand in [
        which_bin("tor"),
        Some(PathBuf::from("/usr/bin/tor")),
        Some(PathBuf::from("/usr/sbin/tor")),
        Some(PathBuf::from("/usr/local/bin/tor")),
    ]
    .into_iter()
    .flatten()
    {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(
        "tor not found — install: sudo apt install tor  (or brew install tor / choco install tor)"
            .into(),
    )
}

/// Prefer lyrebird (obfs4+snowflake+webtunnel) then dedicated snowflake clients.
pub fn resolve_pt_bin(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("pluggable-transport binary not found: {}", p.display()));
    }
    let names = [
        "lyrebird",
        "snowflake-client",
        "snowflake-pt-client",
        "obfs4proxy",
    ];
    for name in names {
        let local = share_bin(name);
        if local.is_file() {
            return Ok(local);
        }
        if let Some(p) = which_bin(name) {
            return Ok(p);
        }
    }
    Err(
        "pluggable transport missing — install lyrebird (covers snowflake+obfs4+webtunnel):\n  \
         atur-proxy tor install-pt\n  \
         or: go install gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/cmd/lyrebird@latest\n  \
         and ensure ~/.local/share/atur/tor/bin or GOPATH/bin is on PATH"
            .into(),
    )
}

/// PT binary that can run the given mode (obfs4proxy cannot do snowflake/webtunnel).
pub fn resolve_pt_for_mode(mode: TorMode, explicit: Option<&Path>) -> Result<PathBuf, String> {
    if !mode.needs_pt() {
        return Err("vanilla mode does not use a pluggable transport".into());
    }
    let pt = resolve_pt_bin(explicit)?;
    let name = pt
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match mode {
        TorMode::Snowflake => {
            if name.contains("obfs4proxy") && !name.contains("lyrebird") {
                return Err(
                    "obfs4proxy cannot run Snowflake — install lyrebird or snowflake-client"
                        .into(),
                );
            }
        }
        TorMode::Obfs4 => {
            if name.contains("snowflake") && !name.contains("lyrebird") {
                return Err(
                    "snowflake-client cannot run obfs4 — install lyrebird or obfs4proxy".into(),
                );
            }
        }
        TorMode::WebTunnel => {
            if !name.contains("lyrebird") && !name.contains("webtunnel") {
                return Err(
                    "webtunnel needs lyrebird (or a dedicated webtunnel client) — run: atur-proxy tor install-pt"
                        .into(),
                );
            }
        }
        TorMode::Vanilla => {}
    }
    Ok(pt)
}

fn quote_torrc_path(p: &Path) -> String {
    let s = p.display().to_string();
    if s.chars().any(|c| c.is_whitespace()) {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        s
    }
}

fn stop_pid(pid: u32) {
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        for _ in 0..50 {
            if !pid_alive(pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// Build torrc for the selected mode.
pub fn generate_torrc(
    mode: TorMode,
    socks_port: u16,
    data_dir: &Path,
    log_path: &Path,
    pt_bin: Option<&Path>,
    bridges: &[String],
) -> String {
    let mut out = String::new();
    out.push_str("# Generated by atur-proxy tor — do not edit while managed.\n");
    out.push_str(&format!("# mode={}\n", mode.as_str()));
    out.push_str(&format!("DataDirectory {}\n", quote_torrc_path(data_dir)));
    out.push_str(&format!("Log notice file {}\n", quote_torrc_path(log_path)));
    out.push_str(&format!("SocksPort 127.0.0.1:{socks_port}\n"));
    out.push_str("SocksPolicy accept 127.0.0.1\n");
    out.push_str("SocksPolicy reject *\n");
    out.push_str("ClientOnly 1\n");
    out.push_str("AvoidDiskWrites 1\n");
    out.push_str("SafeLogging 1\n");
    out.push_str("CookieAuthentication 0\n");
    out.push_str("ControlPort 0\n");

    match mode {
        TorMode::Vanilla => {
            out.push_str("UseBridges 0\n");
        }
        _ => {
            let pt = pt_bin.expect("pt required for bridge modes");
            let proto = mode.pt_protocols();
            // lyrebird can advertise multiple PTs; keep the line mode-scoped for clarity.
            let protocols = if pt
                .file_name()
                .and_then(|s| s.to_str())
                .map(|n| n.contains("lyrebird"))
                .unwrap_or(false)
            {
                // Register only what this run needs (Tor validates Bridge vs CTP).
                proto.to_string()
            } else {
                proto.to_string()
            };
            out.push_str(&format!(
                "ClientTransportPlugin {} exec {}\n",
                protocols,
                quote_torrc_path(pt)
            ));
            out.push_str("UseBridges 1\n");
            for b in bridges {
                let n = normalize_bridge_line(b);
                if n.is_empty() {
                    continue;
                }
                out.push_str("Bridge ");
                out.push_str(&n);
                out.push('\n');
            }
        }
    }
    out
}

pub fn start(opts: &TorStartOpts) -> Result<TorStore, String> {
    let mode = opts.mode_or_default();
    let mut store = load_or_default();
    if let Some(pid) = store.pid.take() {
        stop_pid(pid);
        let _ = store::save(&store);
    }

    ensure_dirs()?;
    let tor_bin = resolve_tor_bin(opts.tor_bin.as_deref())?;
    let bridges = bridges_for_mode(mode.as_str(), &opts.bridges)?;
    let pt_bin = if mode.needs_pt() {
        Some(resolve_pt_for_mode(mode, opts.pt_bin.as_deref())?)
    } else {
        None
    };

    if mode.needs_pt() && bridges.is_empty() {
        return Err(format!("{} needs at least one Bridge line", mode.as_str()));
    }

    ensure_port_free(opts.socks_port)?;

    let data = data_dir();
    let log = tor_log_path();
    let torrc = torrc_path();
    let body = generate_torrc(
        mode,
        opts.socks_port,
        &data,
        &log,
        pt_bin.as_deref(),
        &bridges,
    );
    std::fs::write(&torrc, &body).map_err(|e| format!("write {}: {e}", torrc.display()))?;
    let _ = std::fs::write(&log, "");

    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(|e| format!("open {}: {e}", log.display()))?;
    let mut cmd = Command::new(&tor_bin);
    cmd.arg("-f")
        .arg(&torrc)
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            log_file
                .try_clone()
                .map_err(|e| format!("clone log: {e}"))?,
        ))
        .stderr(Stdio::from(log_file));
    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", tor_bin.display()))?;
    let pid = child.id();

    let wait = match mode {
        TorMode::Snowflake => Duration::from_secs(120),
        TorMode::WebTunnel => Duration::from_secs(90),
        _ => Duration::from_secs(60),
    };
    if !wait_local_port(opts.socks_port, wait) {
        stop_pid(pid);
        let hint = std::fs::read_to_string(&log).unwrap_or_default();
        let tail = hint
            .lines()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "tor did not bind 127.0.0.1:{} within {}s\nlog: {}\n{tail}",
            opts.socks_port,
            wait.as_secs(),
            log.display()
        ));
    }

    forget_child(child);

    store.mode = mode.as_str().into();
    store.socks_addr = Some(format!("127.0.0.1:{}", opts.socks_port));
    store.pid = Some(pid);
    store.tor_bin = Some(tor_bin.display().to_string());
    store.pt_bin = pt_bin.map(|p| p.display().to_string());
    store.torrc_path = Some(torrc.display().to_string());
    store::save(&store)?;
    Ok(store)
}

/// Back-compat alias used by older call sites / tests.
pub fn start_snowflake(opts: &TorStartOpts) -> Result<TorStore, String> {
    let mut o = opts.clone();
    o.mode = Some(TorMode::Snowflake);
    start(&o)
}

fn load_or_default() -> TorStore {
    store::load().unwrap_or_default()
}

fn forget_child(child: Child) {
    std::mem::forget(child);
}

pub fn down() -> Result<(), String> {
    let mut store = store::load()?;
    if let Some(pid) = store.pid.take() {
        stop_pid(pid);
    }
    store.socks_addr = None;
    store.mode.clear();
    store.pt_bin = None;
    store::save(&store)?;
    Ok(())
}

pub fn status_lines() -> Result<Vec<String>, String> {
    let store = store::load()?;
    let mut lines = vec![
        format!("store: {}", store::store_path().display()),
        format!(
            "mode: {}",
            if store.mode.is_empty() {
                "-"
            } else {
                &store.mode
            }
        ),
    ];
    if let Some(pid) = store.pid {
        let alive = pid_alive(pid);
        lines.push(format!(
            "pid: {pid} ({})",
            if alive { "alive" } else { "dead" }
        ));
    } else {
        lines.push("pid: -".into());
    }
    if let Some(up) = &store.socks_addr {
        lines.push(format!("socks: {up}"));
        let listening = up
            .parse::<std::net::SocketAddr>()
            .ok()
            .and_then(|sa| {
                std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(300)).ok()
            })
            .is_some();
        lines.push(format!(
            "socks_listening: {}",
            if listening { "yes" } else { "no" }
        ));
    }
    if let Some(p) = &store.tor_bin {
        lines.push(format!("tor_bin: {p}"));
    }
    if let Some(p) = &store.pt_bin {
        lines.push(format!("pt_bin: {p}"));
    }
    let log = tor_log_path();
    if log.is_file() {
        let hint = std::fs::read_to_string(&log).unwrap_or_default();
        let tail: Vec<&str> = hint.lines().rev().take(6).collect();
        if !tail.is_empty() {
            lines.push("log_tail:".into());
            for line in tail.into_iter().rev() {
                lines.push(format!("  {line}"));
            }
        }
    }
    Ok(lines)
}

pub fn doctor_rows() -> Vec<(String, String)> {
    let mut rows = Vec::new();
    match resolve_tor_bin(None) {
        Ok(p) => rows.push(("tor".into(), format!("ok {}", p.display()))),
        Err(e) => rows.push(("tor".into(), format!("missing ({e})"))),
    }
    match resolve_pt_bin(None) {
        Ok(p) => {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("?")
                .to_string();
            rows.push(("pt".into(), format!("ok {name} {}", p.display())));
            let lower = name.to_ascii_lowercase();
            if lower.contains("lyrebird") {
                rows.push(("snowflake".into(), "ok (via lyrebird)".into()));
                rows.push(("obfs4".into(), "ok (via lyrebird)".into()));
                rows.push(("webtunnel".into(), "ok (via lyrebird)".into()));
            } else if lower.contains("snowflake") {
                rows.push(("snowflake".into(), format!("ok ({name})")));
                rows.push(("obfs4".into(), "need lyrebird or obfs4proxy".into()));
                rows.push(("webtunnel".into(), "need lyrebird".into()));
            } else if lower.contains("obfs4") {
                rows.push(("snowflake".into(), "need lyrebird or snowflake-client".into()));
                rows.push(("obfs4".into(), format!("ok ({name})")));
                rows.push(("webtunnel".into(), "need lyrebird".into()));
            }
        }
        Err(e) => {
            rows.push(("pt".into(), format!("missing ({e})")));
            rows.push(("snowflake".into(), "missing".into()));
            rows.push(("obfs4".into(), "missing".into()));
            rows.push(("webtunnel".into(), "missing".into()));
        }
    }
    rows.push(("vanilla".into(), "ok (no PT)".into()));
    rows
}

/// Install lyrebird into `~/.local/share/atur/tor/bin` (clone + `go build`).
///
/// Plain `go install …@tag` fails because lyrebird's go.mod uses `replace`
/// directives; building from a checkout is the supported path.
pub fn install_pt() -> Result<PathBuf, String> {
    let dest_dir = store::state_dir().join("bin");
    std::fs::create_dir_all(&dest_dir)
        .map_err(|e| format!("mkdir {}: {e}", dest_dir.display()))?;

    let go = which_bin("go").ok_or_else(|| {
        "go not found — install Go 1.22+ then re-run: atur-proxy tor install-pt".to_string()
    })?;
    let git = which_bin("git").ok_or_else(|| "git not found — needed to clone lyrebird".to_string())?;

    let src = store::state_dir().join("src").join("lyrebird");
    if src.is_dir() {
        let _ = std::fs::remove_dir_all(&src);
    }
    if let Some(parent) = src.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }

    // Tag that builds on Go 1.22; newer tags may require Go 1.26+.
    const TAG: &str = "lyrebird-0.6.1";
    const REPO: &str =
        "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird.git";

    let status = Command::new(&git)
        .args([
            "clone",
            "--depth",
            "1",
            "--branch",
            TAG,
            REPO,
            src.to_str().ok_or("src path")?,
        ])
        .status()
        .map_err(|e| format!("git clone: {e}"))?;
    if !status.success() {
        return Err(format!(
            "git clone lyrebird@{TAG} failed (exit {:?})",
            status.code()
        ));
    }

    // lyrebird go.mod may `replace` utls with a gitlab.torproject.org fork that
    // is unreachable from some networks; strip that line so proxy.golang.org works.
    let gomod = src.join("go.mod");
    if let Ok(raw) = std::fs::read_to_string(&gomod) {
        let cleaned: String = raw
            .lines()
            .filter(|l| !l.starts_with("replace github.com/refraction-networking/utls"))
            .collect::<Vec<_>>()
            .join("\n");
        if cleaned != raw {
            let _ = std::fs::write(&gomod, cleaned + "\n");
        }
    }

    let bin = dest_dir.join("lyrebird");
    let status = Command::new(&go)
        .current_dir(&src)
        .env("GOPROXY", "https://proxy.golang.org,direct")
        .args(["build", "-o", bin.to_str().ok_or("bin path")?, "./cmd/lyrebird"])
        .status()
        .map_err(|e| format!("go build lyrebird: {e}"))?;
    if !status.success() {
        return Err(format!(
            "go build lyrebird failed (exit {:?}). Need Go ≥ 1.22.",
            status.code()
        ));
    }
    if !bin.is_file() {
        return Err(format!("build succeeded but {} missing", bin.display()));
    }
    Ok(bin)
}

pub async fn check_socks_health(socks_addr: &str) -> Result<(u64, String), String> {
    let url = format!("socks5h://{socks_addr}");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&url).map_err(|e| e.to_string())?)
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|e| e.to_string())?;
    let start = std::time::Instant::now();
    let body = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
        .map_err(|e| format!("socks fetch: {e}"))?
        .text()
        .await
        .map_err(|e| format!("socks body: {e}"))?;
    let ms = start.elapsed().as_millis() as u64;
    let ip = body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .unwrap_or("-")
        .to_string();
    Ok((ms, ip))
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn ensure_port_free(port: u16) -> Result<(), String> {
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => {
            drop(l);
            Ok(())
        }
        Err(_) => {
            if wait_port_closed(port, Duration::from_secs(3)) {
                Ok(())
            } else {
                Err(format!(
                    "127.0.0.1:{port} still in use — run: atur-proxy tor down"
                ))
            }
        }
    }
}

fn wait_local_port(port: u16, max_wait: Duration) -> bool {
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(200),
        )
        .is_ok()
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

fn wait_port_closed(port: u16, max_wait: Duration) -> bool {
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn torrc_snowflake() {
        let text = generate_torrc(
            TorMode::Snowflake,
            19050,
            Path::new("/tmp/atur-tor-data"),
            Path::new("/tmp/atur-tor.log"),
            Some(Path::new("/usr/bin/lyrebird")),
            &["Bridge snowflake 192.0.2.3:80 deadbeef fingerprint=deadbeef".into()],
        );
        assert!(text.contains("SocksPort 127.0.0.1:19050"));
        assert!(text.contains("UseBridges 1"));
        assert!(text.contains("ClientTransportPlugin snowflake exec /usr/bin/lyrebird"));
        assert!(text.contains("Bridge snowflake 192.0.2.3:80 deadbeef"));
        assert!(text.contains("# mode=snowflake"));
    }

    #[test]
    fn torrc_vanilla_no_pt() {
        let text = generate_torrc(
            TorMode::Vanilla,
            19050,
            Path::new("/tmp/atur-tor-data"),
            Path::new("/tmp/atur-tor.log"),
            None,
            &[],
        );
        assert!(text.contains("UseBridges 0"));
        assert!(!text.contains("ClientTransportPlugin"));
        assert!(!text.contains("Bridge "));
        assert!(text.contains("# mode=vanilla"));
    }

    #[test]
    fn torrc_obfs4() {
        let text = generate_torrc(
            TorMode::Obfs4,
            19050,
            Path::new("/tmp/d"),
            Path::new("/tmp/l"),
            Some(Path::new("/opt/lyrebird")),
            &["obfs4 1.2.3.4:443 aabb cert=ZZ iat-mode=0".into()],
        );
        assert!(text.contains("ClientTransportPlugin obfs4 exec /opt/lyrebird"));
        assert!(text.contains("Bridge obfs4 1.2.3.4:443 aabb"));
    }

    #[test]
    fn torrc_webtunnel() {
        let text = generate_torrc(
            TorMode::WebTunnel,
            19050,
            Path::new("/tmp/d"),
            Path::new("/tmp/l"),
            Some(Path::new("/opt/lyrebird")),
            &["webtunnel 192.0.2.5:443 dead url=https://example.com/path".into()],
        );
        assert!(text.contains("ClientTransportPlugin webtunnel exec /opt/lyrebird"));
        assert!(text.contains("Bridge webtunnel "));
    }

    #[test]
    fn quote_path_with_spaces() {
        let q = quote_torrc_path(Path::new("/opt/Tor Bundle/lyrebird"));
        assert!(q.starts_with('"') && q.ends_with('"'));
        assert!(q.contains("Tor Bundle"));
    }

    #[test]
    fn mode_parse() {
        assert_eq!(TorMode::parse("vanilla").unwrap(), TorMode::Vanilla);
        assert_eq!(TorMode::parse("sf").unwrap(), TorMode::Snowflake);
        assert_eq!(TorMode::parse("obfs4").unwrap(), TorMode::Obfs4);
        assert_eq!(TorMode::parse("wt").unwrap(), TorMode::WebTunnel);
        assert!(TorMode::parse("meek").is_err());
    }

    #[test]
    fn doctor_has_modes() {
        let rows = doctor_rows();
        assert!(rows.iter().any(|(k, _)| k == "tor"));
        assert!(rows.iter().any(|(k, _)| k == "vanilla"));
        assert!(rows.iter().any(|(k, _)| k == "snowflake"));
        assert!(rows.iter().any(|(k, _)| k == "obfs4"));
        assert!(rows.iter().any(|(k, _)| k == "webtunnel"));
    }
}

/// Live probe when Tor + PT are installed. Opt-in: `ATUR_TOR_TEST=1 cargo test -p atur-proxy -- --ignored`.
#[cfg(test)]
mod live_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires tor; set ATUR_TOR_TEST=1"]
    async fn vanilla_socks_health_when_binaries_present() {
        if std::env::var_os("ATUR_TOR_TEST").is_none() {
            return;
        }
        let _ = resolve_tor_bin(None).expect("tor");
        let store = start(&TorStartOpts {
            mode: Some(TorMode::Vanilla),
            socks_port: 19052,
            ..TorStartOpts::default()
        })
        .expect("start vanilla");
        let socks = store.socks_addr.expect("socks");
        let result = check_socks_health(&socks).await;
        let _ = down();
        result.expect("health");
    }

    #[tokio::test]
    #[ignore = "requires tor + snowflake PT; set ATUR_TOR_TEST=1"]
    async fn snowflake_socks_health_when_binaries_present() {
        if std::env::var_os("ATUR_TOR_TEST").is_none() {
            return;
        }
        let _ = resolve_tor_bin(None).expect("tor");
        let _ = resolve_pt_bin(None).expect("pt");
        let store = start_snowflake(&TorStartOpts {
            socks_port: 19051,
            ..TorStartOpts::default()
        })
        .expect("start");
        let socks = store.socks_addr.expect("socks");
        let result = check_socks_health(&socks).await;
        let _ = down();
        result.expect("health");
    }
}
