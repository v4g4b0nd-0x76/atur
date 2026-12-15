//! Parse v2rayN-style share links and subscription bodies.

use super::store::{Node, Protocol, node_id_for};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::Value;

pub fn parse_share_line(line: &str) -> Option<Node> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if let Some(rest) = line.strip_prefix("vmess://") {
        return parse_vmess(rest);
    }
    if let Some(rest) = line.strip_prefix("vless://") {
        return parse_uri_style(rest, Protocol::Vless, line);
    }
    if let Some(rest) = line.strip_prefix("trojan://") {
        return parse_uri_style(rest, Protocol::Trojan, line);
    }
    if let Some(rest) = line.strip_prefix("ss://") {
        return parse_ss(rest, line);
    }
    if let Some(rest) = line
        .strip_prefix("hysteria2://")
        .or_else(|| line.strip_prefix("hy2://"))
    {
        return parse_uri_style(rest, Protocol::Hysteria2, line);
    }
    if line.starts_with("socks://") || line.starts_with("socks5://") {
        let rest = line
            .strip_prefix("socks5://")
            .or_else(|| line.strip_prefix("socks://"))?;
        return parse_uri_style(rest, Protocol::Socks, line);
    }
    None
}

fn parse_vmess(b64: &str) -> Option<Node> {
    let bytes = decode_flexible(b64)?;
    let text = String::from_utf8_lossy(&bytes);
    let v: Value = serde_json::from_str(&text).ok()?;
    let add = v.get("add")?.as_str()?.to_string();
    let port = v.get("port").and_then(|p| {
        p.as_u64()
            .or_else(|| p.as_str().and_then(|s| s.parse().ok()))
    })? as u16;
    let name = v
        .get("ps")
        .and_then(|x| x.as_str())
        .unwrap_or("vmess")
        .to_string();
    let raw = format!("vmess://{b64}");
    Some(Node {
        id: node_id_for(&raw),
        name,
        protocol: Protocol::Vmess,
        raw,
        server: add,
        port,
        engine: None,
        latency_ms: None,
        last_ok: false,
        subscription: None,
    })
}

fn parse_ss(rest: &str, raw_full: &str) -> Option<Node> {
    // ss://base64@host:port#name  OR ss://method:pass@host:port
    let (main, name) = split_fragment(rest);
    let decoded = if let Some((userinfo, hostport)) = main.split_once('@') {
        let user = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            String::from_utf8_lossy(&decode_flexible(userinfo)?).to_string()
        };
        format!("{user}@{hostport}")
    } else {
        String::from_utf8_lossy(&decode_flexible(main)?).to_string()
    };
    let (_method_pass, hostport) = decoded.rsplit_once('@')?;
    let (host, port) = split_host_port(hostport)?;
    Some(Node {
        id: node_id_for(raw_full),
        name: name.unwrap_or_else(|| format!("ss-{host}")),
        protocol: Protocol::Shadowsocks,
        raw: raw_full.to_string(),
        server: host,
        port,
        engine: None,
        latency_ms: None,
        last_ok: false,
        subscription: None,
    })
}

fn parse_uri_style(rest: &str, protocol: Protocol, raw_full: &str) -> Option<Node> {
    let (main, name) = split_fragment(rest);
    // uuid@host:port?params
    let after_at = main.split_once('@').map(|(_, h)| h).unwrap_or(main);
    let hostport = after_at.split('?').next().unwrap_or(after_at);
    let (host, port) = split_host_port(hostport)?;
    let name = name
        .map(|s| {
            urlencoding::decode(&s)
                .unwrap_or(std::borrow::Cow::Borrowed(s.as_str()))
                .into_owned()
        })
        .unwrap_or_else(|| format!("{}-{host}", protocol.as_str()));
    Some(Node {
        id: node_id_for(raw_full),
        name,
        protocol,
        raw: raw_full.to_string(),
        server: host,
        port,
        engine: None,
        latency_ms: None,
        last_ok: false,
        subscription: None,
    })
}

fn split_fragment(s: &str) -> (&str, Option<String>) {
    if let Some((a, b)) = s.split_once('#') {
        (a, Some(b.to_string()))
    } else {
        (s, None)
    }
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port: u16 = rest.trim_start_matches(':').parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = s.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

fn decode_flexible(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    STANDARD
        .decode(s)
        .or_else(|_| STANDARD.decode(pad_b64(s)))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')))
        .ok()
}

fn pad_b64(s: &str) -> String {
    let mut t = s.replace('-', "+").replace('_', "/");
    while t.len() % 4 != 0 {
        t.push('=');
    }
    t
}

/// Parse subscription body (base64 blob or newline-separated links).
pub fn parse_subscription_body(body: &str, sub_name: &str) -> Vec<Node> {
    let trimmed = body.trim();
    let text = if let Some(bytes) = decode_flexible(trimmed) {
        String::from_utf8_lossy(&bytes).to_string()
    } else {
        trimmed.to_string()
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(mut n) = parse_share_line(line) {
            n.subscription = Some(sub_name.to_string());
            out.push(n);
        }
    }
    // also try whole-line if single link
    if out.is_empty() {
        if let Some(mut n) = parse_share_line(trimmed) {
            n.subscription = Some(sub_name.to_string());
            out.push(n);
        }
    }
    out
}

pub fn parse_file_contents(text: &str) -> Vec<Node> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(n) = parse_share_line(line) {
            out.push(n);
        }
    }
    if out.is_empty() {
        // try as subscription body
        out = parse_subscription_body(text, "import");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless() {
        let n = parse_share_line(
            "vless://uuid-here@1.2.3.4:443?encryption=none&security=tls&type=ws#My%20Node",
        )
        .unwrap();
        assert_eq!(n.server, "1.2.3.4");
        assert_eq!(n.port, 443);
        assert_eq!(n.protocol, Protocol::Vless);
        assert!(n.name.contains("My"));
    }

    #[test]
    fn parses_vmess_json() {
        let json = r#"{"v":"2","ps":"test","add":"8.8.8.8","port":"443","id":"x","aid":"0","net":"tcp","type":"none","host":"","path":"","tls":""}"#;
        let b64 = STANDARD.encode(json);
        let n = parse_share_line(&format!("vmess://{b64}")).unwrap();
        assert_eq!(n.server, "8.8.8.8");
        assert_eq!(n.port, 443);
    }
}
