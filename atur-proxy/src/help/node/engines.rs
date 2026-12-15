//! Xray / sing-box detection, config generation, process lifecycle.

use super::store::{EngineKind, EngineMap, Node, Protocol, engines_dir, write_runtime_file};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub fn resolve_bin(kind: EngineKind, map: &EngineMap) -> Result<PathBuf, String> {
    let configured = match kind {
        EngineKind::Xray => map.xray_bin.trim(),
        EngineKind::SingBox => map.singbox_bin.trim(),
    };
    if !configured.is_empty() {
        let p = PathBuf::from(configured);
        if p.is_file() {
            return Ok(p);
        }
    }
    let names: &[&str] = match kind {
        EngineKind::Xray => &["xray", "xray-core"],
        EngineKind::SingBox => &["sing-box", "singbox"],
    };
    for n in names {
        if let Ok(p) = which(n) {
            return Ok(p);
        }
    }
    // managed install location
    let managed = engines_dir().join(kind.as_str()).join(names[0]);
    if managed.is_file() {
        return Ok(managed);
    }
    Err(format!(
        "{} binary not found (PATH or {}). Hint: atur-proxy node engines status",
        kind.as_str(),
        engines_dir().display()
    ))
}

fn which(name: &str) -> Result<PathBuf, ()> {
    let path = std::env::var_os("PATH").ok_or(())?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(())
}

pub fn engine_for_node(node: &Node, map: &EngineMap) -> Result<EngineKind, String> {
    if let Some(e) = &node.engine {
        return EngineKind::parse(e).ok_or_else(|| format!("bad engine `{e}`"));
    }
    let kind = map.for_protocol(&node.protocol);
    // Compatibility: Hysteria2 on xray is weak — force sing-box unless overridden
    if node.protocol == Protocol::Hysteria2 && kind == EngineKind::Xray {
        return Ok(EngineKind::SingBox);
    }
    Ok(kind)
}

/// Build engine config JSON for isolated SOCKS inbound on `socks_port`.
pub fn generate_config(
    node: &Node,
    kind: EngineKind,
    socks_port: u16,
    egress_iface: Option<&str>,
) -> Result<String, String> {
    match kind {
        EngineKind::Xray => generate_xray(node, socks_port, egress_iface),
        EngineKind::SingBox => generate_singbox(node, socks_port, egress_iface),
    }
}

fn apply_xray_sockopt(outbound: &mut Value, iface: Option<&str>) {
    let Some(iface) = iface.filter(|s| !s.is_empty()) else {
        return;
    };
    if let Some(obj) = outbound.as_object_mut() {
        let stream = obj.entry("streamSettings").or_insert_with(|| json!({}));
        if let Some(stream_obj) = stream.as_object_mut() {
            stream_obj.insert(
                "sockopt".into(),
                json!({ "interface": iface, "tcpKeepAliveInterval": 30 }),
            );
        }
    }
}

fn generate_xray(
    node: &Node,
    socks_port: u16,
    egress_iface: Option<&str>,
) -> Result<String, String> {
    let mut outbound = xray_outbound(node)?;
    apply_xray_sockopt(&mut outbound, egress_iface);
    let mut cfg = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "udp": true, "auth": "noauth" }
        }],
        "outbounds": [outbound, { "protocol": "freedom", "tag": "direct" }],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": []
        }
    });
    strip_nulls(&mut cfg);
    Ok(serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?)
}

/// Xray rejects `null` keys in streamSettings — drop them recursively.
fn strip_nulls(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.retain(|_, val| !val.is_null());
            for val in map.values_mut() {
                strip_nulls(val);
            }
        }
        Value::Array(arr) => {
            for val in arr {
                strip_nulls(val);
            }
        }
        _ => {}
    }
}

fn xray_outbound(node: &Node) -> Result<Value, String> {
    match node.protocol {
        Protocol::Vmess => xray_vmess(node),
        Protocol::Vless => xray_vless(node),
        Protocol::Trojan => xray_trojan(node),
        Protocol::Shadowsocks => xray_ss(node),
        Protocol::Socks => Ok(json!({
            "protocol": "socks",
            "tag": "proxy",
            "settings": {
                "servers": [{ "address": node.server, "port": node.port }]
            }
        })),
        Protocol::Hysteria2 | Protocol::Wireguard => Err(format!(
            "{} is not supported by Xray in atur — use sing-box (engines.hysteria2/wireguard)",
            node.protocol.as_str()
        )),
        Protocol::Custom => Err("custom nodes need engine-specific JSON (not yet)".into()),
    }
}

fn xray_vmess(node: &Node) -> Result<Value, String> {
    let rest = node.raw.strip_prefix("vmess://").ok_or("not vmess")?;
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pad(rest))
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
    let aid = v
        .get("aid")
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0);
    let net = v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp");
    let tls = v.get("tls").and_then(|x| x.as_str()).unwrap_or("");
    let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
    let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("");
    let sni = v.get("sni").and_then(|x| x.as_str()).unwrap_or(host);

    let mut stream = serde_json::Map::new();
    stream.insert("network".into(), json!(net));
    if tls.is_empty() {
        stream.insert("security".into(), json!("none"));
    } else {
        stream.insert("security".into(), json!(tls));
        stream.insert(
            "tlsSettings".into(),
            json!({ "serverName": sni, "allowInsecure": false }),
        );
    }
    if net == "ws" {
        stream.insert(
            "wsSettings".into(),
            json!({ "path": path, "headers": { "Host": host } }),
        );
    }

    Ok(json!({
        "protocol": "vmess",
        "tag": "proxy",
        "settings": {
            "vnext": [{
                "address": node.server,
                "port": node.port,
                "users": [{ "id": id, "alterId": aid, "security": "auto" }]
            }]
        },
        "streamSettings": Value::Object(stream)
    }))
}

fn xray_vless(node: &Node) -> Result<Value, String> {
    let url = url::Url::parse(&node.raw).map_err(|e| e.to_string())?;
    let uuid = url.username();
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let security = query
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".into())
        .to_ascii_lowercase();
    let net = query
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let sni = query
        .get("sni")
        .cloned()
        .or_else(|| query.get("host").cloned())
        .unwrap_or_else(|| node.server.clone());
    let path = query.get("path").cloned().unwrap_or_default();
    let host = query.get("host").cloned().unwrap_or_else(|| sni.clone());
    let flow = query.get("flow").cloned().unwrap_or_default();
    let fp = query.get("fp").cloned().unwrap_or_else(|| "chrome".into());

    let mut user = json!({
        "id": uuid,
        "encryption": "none",
    });
    if !flow.is_empty() {
        user["flow"] = json!(flow);
    }

    let mut stream = serde_json::Map::new();
    stream.insert("network".into(), json!(net));

    match security.as_str() {
        "reality" => {
            // Reality must NOT include tlsSettings — that breaks Vision/REALITY handshakes.
            let spx = query
                .get("spx")
                .map(|s| {
                    urlencoding::decode(s)
                        .unwrap_or(std::borrow::Cow::Borrowed(s.as_str()))
                        .into_owned()
                })
                .unwrap_or_else(|| "/".into());
            stream.insert("security".into(), json!("reality"));
            stream.insert(
                "realitySettings".into(),
                json!({
                    "show": false,
                    "fingerprint": fp,
                    "serverName": sni,
                    "publicKey": query.get("pbk").cloned().unwrap_or_default(),
                    "shortId": query.get("sid").cloned().unwrap_or_default(),
                    "spiderX": spx,
                }),
            );
        }
        "tls" => {
            stream.insert("security".into(), json!("tls"));
            let mut tls = json!({
                "serverName": sni,
                "allowInsecure": false,
            });
            if !fp.is_empty() {
                tls["fingerprint"] = json!(fp);
            }
            if let Some(alpn) = query.get("alpn") {
                tls["alpn"] = json!(alpn.split(',').map(|s| s.trim()).collect::<Vec<_>>());
            }
            stream.insert("tlsSettings".into(), tls);
        }
        _ => {
            stream.insert("security".into(), json!("none"));
        }
    }

    match net.as_str() {
        "ws" => {
            stream.insert(
                "wsSettings".into(),
                json!({ "path": path, "headers": { "Host": host } }),
            );
        }
        "grpc" => {
            let service = query
                .get("serviceName")
                .cloned()
                .or_else(|| query.get("servicename").cloned())
                .unwrap_or_default();
            stream.insert("grpcSettings".into(), json!({ "serviceName": service }));
        }
        "httpupgrade" => {
            stream.insert(
                "httpupgradeSettings".into(),
                json!({ "path": path, "host": host }),
            );
        }
        "splithttp" | "xhttp" => {
            stream.insert(
                "splithttpSettings".into(),
                json!({ "path": path, "host": host }),
            );
        }
        "h2" | "http" => {
            stream.insert(
                "httpSettings".into(),
                json!({ "path": path, "host": [host] }),
            );
        }
        "tcp" => {
            let header_type = query.get("headerType").cloned().unwrap_or_default();
            if header_type == "http" {
                stream.insert(
                    "tcpSettings".into(),
                    json!({
                        "header": {
                            "type": "http",
                            "request": {
                                "path": [if path.is_empty() { "/".into() } else { path }],
                                "headers": { "Host": [host] }
                            }
                        }
                    }),
                );
            }
        }
        _ => {}
    }

    Ok(json!({
        "protocol": "vless",
        "tag": "proxy",
        "settings": {
            "vnext": [{
                "address": node.server,
                "port": node.port,
                "users": [user]
            }]
        },
        "streamSettings": Value::Object(stream)
    }))
}

fn xray_trojan(node: &Node) -> Result<Value, String> {
    let url = url::Url::parse(&node.raw).map_err(|e| e.to_string())?;
    let password = urlencoding::decode(url.username())
        .unwrap_or_default()
        .into_owned();
    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let sni = query
        .get("sni")
        .cloned()
        .unwrap_or_else(|| node.server.clone());
    Ok(json!({
        "protocol": "trojan",
        "tag": "proxy",
        "settings": {
            "servers": [{ "address": node.server, "port": node.port, "password": password }]
        },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": { "serverName": sni, "allowInsecure": false }
        }
    }))
}

fn xray_ss(node: &Node) -> Result<Value, String> {
    // Prefer decoding from raw
    let rest = node.raw.strip_prefix("ss://").unwrap_or(&node.raw);
    let (main, _) = rest.split_once('#').unwrap_or((rest, ""));
    let decoded = if let Some((userinfo, hostport)) = main.split_once('@') {
        let user = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            String::from_utf8_lossy(
                &base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pad(userinfo))
                    .map_err(|e| e.to_string())?,
            )
            .to_string()
        };
        format!("{user}@{hostport}")
    } else {
        String::from_utf8_lossy(
            &base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pad(main))
                .map_err(|e| e.to_string())?,
        )
        .to_string()
    };
    let (method_pass, _) = decoded.rsplit_once('@').ok_or("ss missing @")?;
    let (method, password) = method_pass.split_once(':').ok_or("ss method:password")?;
    Ok(json!({
        "protocol": "shadowsocks",
        "tag": "proxy",
        "settings": {
            "servers": [{
                "address": node.server,
                "port": node.port,
                "method": method,
                "password": password
            }]
        }
    }))
}

fn generate_singbox(
    node: &Node,
    socks_port: u16,
    egress_iface: Option<&str>,
) -> Result<String, String> {
    let mut outbound = singbox_outbound(node)?;
    if let Some(iface) = egress_iface.filter(|s| !s.is_empty()) {
        if let Some(obj) = outbound.as_object_mut() {
            obj.insert("bind_interface".into(), json!(iface));
        }
    }
    let mut cfg = json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks_port
        }],
        "outbounds": [outbound, { "type": "direct", "tag": "direct" }],
        "route": { "final": "proxy" }
    });
    strip_nulls(&mut cfg);
    Ok(serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?)
}

fn singbox_outbound(node: &Node) -> Result<Value, String> {
    match node.protocol {
        Protocol::Vless => {
            let url = url::Url::parse(&node.raw).map_err(|e| e.to_string())?;
            let uuid = url.username();
            let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            let security = query
                .get("security")
                .cloned()
                .unwrap_or_else(|| "none".into())
                .to_ascii_lowercase();
            let sni = query
                .get("sni")
                .cloned()
                .unwrap_or_else(|| node.server.clone());
            let flow = query.get("flow").cloned().unwrap_or_default();
            let mut out = json!({
                "type": "vless",
                "tag": "proxy",
                "server": node.server,
                "server_port": node.port,
                "uuid": uuid,
            });
            if !flow.is_empty() {
                out["flow"] = json!(flow);
            }
            if security == "reality" {
                out["tls"] = json!({
                    "enabled": true,
                    "server_name": sni,
                    "utls": {
                        "enabled": true,
                        "fingerprint": query.get("fp").cloned().unwrap_or_else(|| "chrome".into())
                    },
                    "reality": {
                        "enabled": true,
                        "public_key": query.get("pbk").cloned().unwrap_or_default(),
                        "short_id": query.get("sid").cloned().unwrap_or_default()
                    }
                });
            } else if security == "tls" {
                out["tls"] = json!({
                    "enabled": true,
                    "server_name": sni
                });
            }
            if query.get("type").map(|s| s.as_str()) == Some("ws") {
                out["transport"] = json!({
                    "type": "ws",
                    "path": query.get("path").cloned().unwrap_or_default(),
                    "headers": { "Host": query.get("host").cloned().unwrap_or_default() }
                });
            }
            Ok(out)
        }
        Protocol::Trojan => {
            let url = url::Url::parse(&node.raw).map_err(|e| e.to_string())?;
            let password = urlencoding::decode(url.username())
                .unwrap_or_default()
                .into_owned();
            Ok(json!({
                "type": "trojan",
                "tag": "proxy",
                "server": node.server,
                "server_port": node.port,
                "password": password,
                "tls": { "enabled": true, "server_name": node.server }
            }))
        }
        Protocol::Shadowsocks => {
            // reuse xray decode helpers via raw
            let v = xray_ss(node)?;
            let srv = &v["settings"]["servers"][0];
            Ok(json!({
                "type": "shadowsocks",
                "tag": "proxy",
                "server": node.server,
                "server_port": node.port,
                "method": srv["method"],
                "password": srv["password"]
            }))
        }
        Protocol::Hysteria2 => {
            let url = url::Url::parse(&node.raw.replace("hy2://", "hysteria2://"))
                .map_err(|e| e.to_string())?;
            let password = urlencoding::decode(url.username())
                .unwrap_or_default()
                .into_owned();
            Ok(json!({
                "type": "hysteria2",
                "tag": "proxy",
                "server": node.server,
                "server_port": node.port,
                "password": password,
                "tls": { "enabled": true, "server_name": node.server }
            }))
        }
        Protocol::Socks => Ok(json!({
            "type": "socks",
            "tag": "proxy",
            "server": node.server,
            "server_port": node.port
        })),
        Protocol::Vmess => {
            // Minimal: prefer xray for vmess; still attempt via sing-box
            Err("vmess: prefer engines.vmess = \"xray\"".into())
        }
        Protocol::Wireguard => Err(
            "wireguard share-link import is limited; use vpn provider wireguard with a conf file"
                .into(),
        ),
        Protocol::Custom => Err("custom not supported for sing-box auto-gen".into()),
    }
}

fn pad(s: &str) -> String {
    let mut t = s.replace('-', "+").replace('_', "/");
    while t.len() % 4 != 0 {
        t.push('=');
    }
    t
}

pub struct EngineProcess {
    pub child: Child,
    pub socks_addr: String,
    pub config_path: PathBuf,
    pub kind: EngineKind,
}

pub fn start_engine(
    node: &Node,
    map: &EngineMap,
    socks_port: u16,
) -> Result<EngineProcess, String> {
    ensure_port_free(socks_port)?;
    let kind = engine_for_node(node, map)?;
    let bin = resolve_bin(kind, map)?;
    let egress = super::netguard::resolve_egress_iface(&map.egress_iface);
    let cfg = generate_config(node, kind, socks_port, egress.as_deref())?;
    let cfg_path = write_runtime_file(
        &format!("engine-{}-{}.json", kind.as_str().replace('-', ""), node.id),
        &cfg,
    )?;
    let log_path = super::store::run_dir().join(format!(
        "engine-{}-{}.log",
        kind.as_str().replace('-', ""),
        node.id
    ));
    let log_file = std::fs::File::create(&log_path)
        .map_err(|e| format!("engine log {}: {e}", log_path.display()))?;
    let mut cmd = Command::new(&bin);
    match kind {
        EngineKind::Xray => {
            cmd.arg("run").arg("-c").arg(&cfg_path);
        }
        EngineKind::SingBox => {
            cmd.arg("run").arg("-c").arg(&cfg_path);
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(
            log_file.try_clone().map_err(|e| e.to_string())?,
        ))
        .stderr(Stdio::from(log_file));
    let child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    if !wait_local_port(socks_port, Duration::from_secs(4)) {
        let pid = child.id();
        stop_pid(pid);
        let hint = std::fs::read_to_string(&log_path).unwrap_or_default();
        let tail = hint
            .lines()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "engine did not bind 127.0.0.1:{socks_port}\nlog: {}\n{tail}",
            log_path.display()
        ));
    }
    Ok(EngineProcess {
        child,
        socks_addr: format!("127.0.0.1:{socks_port}"),
        config_path: cfg_path,
        kind,
    })
}

fn ensure_port_free(port: u16) -> Result<(), String> {
    use std::net::TcpListener;
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => {
            drop(l);
            Ok(())
        }
        Err(_) => {
            // someone still holds it — wait briefly
            if wait_port_closed(port, Duration::from_secs(3)) {
                Ok(())
            } else {
                Err(format!(
                    "127.0.0.1:{port} still in use — run: atur-proxy node disconnect"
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
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn wait_port_closed(port: u16, max_wait: Duration) -> bool {
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

pub fn stop_pid(pid: u32) {
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
        std::thread::sleep(Duration::from_millis(200));
        unsafe {
            // reap / force if still alive
            let alive = libc::kill(pid as i32, 0) == 0;
            if alive {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let _ = pid;
}

pub fn engines_status(map: &EngineMap) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for kind in [EngineKind::Xray, EngineKind::SingBox] {
        let status = match resolve_bin(kind, map) {
            Ok(p) => format!("ok {}", p.display()),
            Err(e) => format!("missing ({e})"),
        };
        rows.push((kind.as_str().into(), status));
    }
    rows
}

pub fn default_socks_port() -> u16 {
    11080
}

pub fn config_path_hint(p: &Path) -> String {
    p.display().to_string()
}

fn host_triple() -> Result<(&'static str, &'static str), String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let os = match os {
        "linux" => "linux",
        "macos" => "darwin",
        other => return Err(format!("unsupported OS for engine install: {other}")),
    };
    let arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(format!("unsupported arch for engine install: {other}")),
    };
    Ok((os, arch))
}

/// Best-effort download of release binaries into `engines_dir()`.
pub async fn install_engines(which: &str) -> Result<(), String> {
    use super::store::ensure_dirs;
    use crate::help::cli::{print_dim, print_ok, println_kv};

    ensure_dirs()?;
    let (os, arch) = host_triple()?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;

    let want_xray = which == "xray" || which == "both";
    let want_sb = which == "sing-box" || which == "both";

    if want_xray {
        // Xray-core zip naming: Xray-linux-64.zip / Xray-macos-arm64-v8a.zip etc.
        let asset = match (os, arch) {
            ("linux", "amd64") => "Xray-linux-64.zip",
            ("linux", "arm64") => "Xray-linux-arm64-v8a.zip",
            ("darwin", "amd64") => "Xray-macos-64.zip",
            ("darwin", "arm64") => "Xray-macos-arm64-v8a.zip",
            _ => return Err("no xray asset mapping".into()),
        };
        let url = format!("https://github.com/XTLS/Xray-core/releases/latest/download/{asset}");
        println_kv("xray", &url);
        let dest_dir = engines_dir().join("xray");
        std::fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        let zip_path = dest_dir.join(asset);
        download_file(&client, &url, &zip_path).await?;
        unzip_extract_bin(&zip_path, &dest_dir, "xray")?;
        print_ok(format!("xray → {}", dest_dir.join("xray").display()));
    }

    if want_sb {
        // sing-box: sing-box-<ver>-linux-amd64.tar.gz — use latest redirect via API is heavy;
        // print hint + try common pattern via GitHub latest API.
        print_dim("fetching sing-box latest release asset…");
        let api = "https://api.github.com/repos/SagerNet/sing-box/releases/latest";
        let resp = client
            .get(api)
            .header("user-agent", "atur-proxy")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let body: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let tag = body
            .get("tag_name")
            .and_then(|t| t.as_str())
            .unwrap_or("v1.10.0");
        let ver = tag.trim_start_matches('v');
        let asset = format!("sing-box-{ver}-{os}-{arch}.tar.gz");
        let url = format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset}");
        println_kv("sing-box", &url);
        let dest_dir = engines_dir().join("sing-box");
        std::fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        let tar_path = dest_dir.join(&asset);
        download_file(&client, &url, &tar_path).await?;
        untar_extract_bin(&tar_path, &dest_dir, "sing-box")?;
        print_ok(format!(
            "sing-box → {}",
            dest_dir.join("sing-box").display()
        ));
    }

    Ok(())
}

async fn download_file(client: &reqwest::Client, url: &str, dest: &Path) -> Result<(), String> {
    let bytes = client
        .get(url)
        .header("user-agent", "atur-proxy")
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;
    std::fs::write(dest, &bytes).map_err(|e| e.to_string())
}

fn unzip_extract_bin(zip_path: &Path, dest_dir: &Path, bin_name: &str) -> Result<(), String> {
    // Prefer system `unzip` to avoid extra crate deps.
    let status = Command::new("unzip")
        .arg("-o")
        .arg(zip_path)
        .arg(bin_name)
        .current_dir(dest_dir)
        .status()
        .map_err(|e| format!("unzip: {e}"))?;
    if !status.success() {
        // try extracting all
        let status = Command::new("unzip")
            .arg("-o")
            .arg(zip_path)
            .current_dir(dest_dir)
            .status()
            .map_err(|e| format!("unzip: {e}"))?;
        if !status.success() {
            return Err("unzip failed — install unzip or place binary manually".into());
        }
    }
    chmod_x(&dest_dir.join(bin_name))?;
    Ok(())
}

fn untar_extract_bin(tar_path: &Path, dest_dir: &Path, bin_name: &str) -> Result<(), String> {
    let status = Command::new("tar")
        .args(["-xzf"])
        .arg(tar_path)
        .arg("-C")
        .arg(dest_dir)
        .arg("--strip-components=1")
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !status.success() {
        return Err("tar extract failed".into());
    }
    // binary may be nested; search
    let candidate = dest_dir.join(bin_name);
    if !candidate.is_file() {
        if let Ok(entries) = std::fs::read_dir(dest_dir) {
            for e in entries.flatten() {
                let p = e.path().join(bin_name);
                if p.is_file() {
                    let _ = std::fs::copy(&p, &candidate);
                    break;
                }
            }
        }
    }
    chmod_x(&candidate)?;
    Ok(())
}

fn chmod_x(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.is_file() {
            let mut perms = std::fs::metadata(path)
                .map_err(|e| e.to_string())?
                .permissions();
            perms.set_mode(perms.mode() | 0o755);
            std::fs::set_permissions(path, perms).map_err(|e| e.to_string())?;
        }
    }
    let _ = path;
    Ok(())
}
