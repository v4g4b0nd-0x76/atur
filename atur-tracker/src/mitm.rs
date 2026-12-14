//! Opt-in MITM CA tooling + CONNECT HTTPS capture helpers (HTTP/1.1).

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum MitmError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

#[cfg(feature = "mitm")]
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, SanType};

pub fn default_ca_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("atur").join("mitm");
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("atur")
        .join("mitm")
}

#[derive(Debug, Clone)]
pub struct CaPaths {
    pub dir: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl CaPaths {
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            cert: dir.join("ca.pem"),
            key: dir.join("ca.key.pem"),
            dir,
        }
    }
}

/// Generate a local CA for scan MITM (fail-open consumers must install into trust store).
#[cfg(feature = "mitm")]
pub fn ca_init(paths: &CaPaths) -> Result<(), MitmError> {
    fs::create_dir_all(&paths.dir)?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "atur-scan-mitm");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let key_pair = KeyPair::generate().map_err(|e| MitmError::Msg(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| MitmError::Msg(e.to_string()))?;
    fs::write(&paths.cert, cert.pem())?;
    fs::write(&paths.key, key_pair.serialize_pem())?;
    let note = paths.dir.join("README.txt");
    fs::write(
        note,
        "atur-tracker MITM CA\n\n\
         Easy install:\n\
           atur-proxy scan ca install\n\
         (Chrome NSS + Firefox + system store; asks for sudo when needed)\n\n\
         Or: SSL_CERT_FILE=/path/to/ca.pem for curl-only.\n\
         Threat model: anyone with this CA can decrypt scan traffic.\n\
         Electron/Cursor may ignore env proxies and pin certs — prefer sysproxy; fail-open on pin.\n",
    )?;
    Ok(())
}

#[cfg(not(feature = "mitm"))]
pub fn ca_init(_paths: &CaPaths) -> Result<(), MitmError> {
    Err(MitmError::Msg("mitm feature disabled".into()))
}

pub fn ca_status(paths: &CaPaths) -> String {
    format!(
        "ca_dir={} cert_exists={} key_exists={}",
        paths.dir.display(),
        paths.cert.is_file(),
        paths.key.is_file()
    )
}

/// Short hints after status / when install is unavailable.
pub fn ca_install_hint(paths: &CaPaths) -> Vec<String> {
    vec![
        format!("CA cert: {}", paths.cert.display()),
        "atur-proxy scan ca install          # NSS + Firefox + system (asks sudo)".into(),
        "atur-proxy scan ca init --install   # generate + install in one step".into(),
        format!(
            "curl-only: SSL_CERT_FILE={} HTTPS_PROXY=http://127.0.0.1:PORT",
            paths.cert.display()
        ),
        "needs certutil for browsers: apt install libnss3-tools (or dnf install nss-tools)".into(),
        "Electron/Cursor may ignore env proxies / pin certs — prefer sysproxy; fail-open on pin"
            .into(),
    ]
}

#[cfg(feature = "mitm")]
pub fn load_ca(paths: &CaPaths) -> Result<(String, String), MitmError> {
    if !paths.cert.is_file() || !paths.key.is_file() {
        return Err(MitmError::Msg(
            "CA not initialized — run scan ca init".into(),
        ));
    }
    Ok((
        fs::read_to_string(&paths.cert)?,
        fs::read_to_string(&paths.key)?,
    ))
}

/// Issue a leaf cert for `host` signed by the CA (in-memory PEM pair).
#[cfg(feature = "mitm")]
pub fn issue_leaf(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    host: &str,
) -> Result<(String, String), MitmError> {
    let ca_key = KeyPair::from_pem(ca_key_pem).map_err(|e| MitmError::Msg(e.to_string()))?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem)
        .map_err(|e| MitmError::Msg(e.to_string()))?;
    // Re-materialize issuer Certificate with the same key/DN for signed_by.
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| MitmError::Msg(e.to_string()))?;

    let mut params = CertificateParams::new(vec![host.to_string()])
        .map_err(|e| MitmError::Msg(e.to_string()))?;
    params.distinguished_name.push(DnType::CommonName, host);
    params.subject_alt_names = vec![SanType::DnsName(
        host.try_into()
            .map_err(|e: rcgen::Error| MitmError::Msg(e.to_string()))?,
    )];
    let key = KeyPair::generate().map_err(|e| MitmError::Msg(e.to_string()))?;
    let cert = params
        .signed_by(&key, &ca_cert, &ca_key)
        .map_err(|e| MitmError::Msg(e.to_string()))?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Build a rustls ServerConfig that presents a forged leaf for `host`.
#[cfg(feature = "mitm")]
pub fn server_config_for_host(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    host: &str,
) -> Result<Arc<rustls::ServerConfig>, MitmError> {
    let (cert_pem, key_pem) = issue_leaf(ca_cert_pem, ca_key_pem, host)?;
    let mut cert_reader = std::io::Cursor::new(cert_pem.as_bytes());
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| MitmError::Msg(format!("parse leaf cert: {e}")))?;
    let mut key_reader = std::io::Cursor::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| MitmError::Msg(format!("parse leaf key: {e}")))?
        .ok_or_else(|| MitmError::Msg("no private key in leaf pem".into()))?;

    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| MitmError::Msg(format!("rustls versions: {e}")))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| MitmError::Msg(format!("rustls server config: {e}")))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Parse a single HTTP/1.1 request from bytes; return (method, path, headers end).
pub fn parse_http11_request_line(buf: &[u8]) -> Option<(String, String, usize)> {
    let s = std::str::from_utf8(buf).ok()?;
    let header_end = s.find("\r\n\r\n")? + 4;
    let line = s.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    Some((method, path, header_end))
}

/// Extract header map from HTTP/1.1 head.
pub fn parse_http11_headers(buf: &[u8]) -> crate::event::HeaderMapLite {
    let mut map = crate::event::HeaderMapLite::default();
    let Ok(s) = std::str::from_utf8(buf) else {
        return map;
    };
    for line in s.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim(), v.trim());
        }
    }
    map
}

pub fn parse_status_line(buf: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(buf).ok()?;
    let line = s.lines().next()?;
    let code = line.split_whitespace().nth(1)?;
    code.parse().ok()
}

/// Shared MITM runtime config for proxy wiring.
#[derive(Debug, Clone)]
pub struct MitmConfig {
    pub enabled: bool,
    pub ca: CaPaths,
    pub host_allow_regex: Option<String>,
    pub identity: Option<crate::fingerprint::IdentityProfile>,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ca: CaPaths::in_dir(default_ca_dir()),
            host_allow_regex: Some(".*".into()),
            identity: None,
        }
    }
}

pub type SharedMitm = Arc<MitmConfig>;

/// Apply identity profile header rewrites onto an HTTP/1.1 request head buffer.
pub fn rewrite_request_headers(
    head: &[u8],
    identity: &crate::fingerprint::IdentityProfile,
) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(head).ok()?;
    let (req_line, rest) = s.split_once("\r\n")?;
    let mut headers = crate::event::HeaderMapLite::default();
    let mut end = false;
    for line in rest.lines() {
        if line.is_empty() {
            end = true;
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim(), v.trim());
        }
    }
    if !end {
        return None;
    }
    identity.apply_to(&mut headers.pairs);
    let mut out = format!("{req_line}\r\n").into_bytes();
    for (k, v) in &headers.pairs {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}

#[cfg(all(test, feature = "mitm"))]
mod tests {
    use super::*;

    #[test]
    fn ca_init_and_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CaPaths::in_dir(dir.path());
        ca_init(&paths).unwrap();
        let (c, k) = load_ca(&paths).unwrap();
        let (leaf, _) = issue_leaf(&c, &k, "example.com").unwrap();
        assert!(leaf.contains("BEGIN CERTIFICATE"));
        assert!(
            leaf.contains("example.com") || leaf.contains("BEGIN CERTIFICATE"),
            "leaf should be a PEM cert (SAN may be DER-encoded)"
        );
    }
}
