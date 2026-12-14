//! Per-request decide stage: head buffer + packed spans → [`Action`] → executor.
//!
//! `RequestContext` owns **one** heap buffer (`head`). Method/target/version/host are
//! numeric spans into that buffer — no per-field `String` clones.

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use atur_detector::{Action as DetAction, Detector, EvaluateInput};
use tracing::debug;

use crate::AturError;
use crate::help::config::{AturConf, ProxyPolicyConf};
use crate::help::detector_runtime;
use crate::net::proxy::try_parse_http_request;

/// Packed `[offset:u32][len:u32]` into `RequestContext::head`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span(u64);

impl Span {
    #[inline]
    pub const fn new(offset: u32, len: u32) -> Self {
        Self(((offset as u64) << 32) | (len as u64))
    }

    #[inline]
    pub const fn offset(self) -> u32 {
        (self.0 >> 32) as u32
    }

    #[inline]
    pub const fn len(self) -> u32 {
        self.0 as u32
    }

    #[inline]
    pub fn slice(self, buf: &[u8]) -> &[u8] {
        let start = self.offset() as usize;
        let end = start + self.len() as usize;
        &buf[start..end]
    }

    #[inline]
    pub fn str<'a>(self, buf: &'a [u8]) -> Result<&'a str, AturError> {
        std::str::from_utf8(self.slice(buf))
            .map_err(|_| AturError::io("request span is not valid UTF-8"))
    }

    /// Build a span for `piece` when it is a subslice of `haystack`.
    #[inline]
    fn of_subslice(haystack: &[u8], piece: &str) -> Result<Self, AturError> {
        let h = haystack.as_ptr() as usize;
        let p = piece.as_ptr() as usize;
        if p < h || p + piece.len() > h + haystack.len() {
            return Err(AturError::io("parsed field is not inside request head"));
        }
        let offset = (p - h) as u32;
        let len = piece.len() as u32;
        Ok(Self::new(offset, len))
    }
}

const FLAG_CONNECT: u8 = 1 << 0;
const FLAG_KEEPALIVE: u8 = 1 << 1;
/// `content_length` sentinel: no Content-Length header.
const CL_NONE: u64 = u64::MAX;

/// Owned request snapshot: one `Vec` + numeric spans/flags (safe across `.await`).
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub head: Vec<u8>,
    method: Span,
    target: Span,
    version: Span,
    host: Span,
    pub port: u16,
    /// End of header block (index after `\r\n\r\n`).
    pub header_end: u32,
    /// `CL_NONE` if absent.
    content_length: u64,
    flags: u8,
    pub client_addr: SocketAddr,
}

impl RequestContext {
    pub fn from_head(head: Vec<u8>, client_addr: SocketAddr) -> Result<Self, AturError> {
        let meta = try_parse_http_request(&head)?
            .ok_or_else(|| AturError::io("incomplete HTTP request head"))?;

        let method = Span::of_subslice(&head, meta.method)?;
        let target = Span::of_subslice(&head, meta.target)?;
        let version = Span::of_subslice(&head, meta.version)?;
        let host = Span::of_subslice(&head, meta.domain)?;

        let mut flags = 0u8;
        if meta.is_connect {
            flags |= FLAG_CONNECT;
        }
        if meta.keepalive {
            flags |= FLAG_KEEPALIVE;
        }

        Ok(Self {
            method,
            target,
            version,
            host,
            port: meta.port,
            header_end: meta.header_end as u32,
            content_length: meta.content_length.unwrap_or(CL_NONE),
            flags,
            client_addr,
            head,
        })
    }

    #[inline]
    pub fn method(&self) -> &str {
        // Spans were validated as UTF-8 substrings at parse time.
        unsafe { std::str::from_utf8_unchecked(self.method.slice(&self.head)) }
    }

    #[inline]
    pub fn target(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(self.target.slice(&self.head)) }
    }

    #[inline]
    pub fn version(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(self.version.slice(&self.head)) }
    }

    #[inline]
    pub fn host(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(self.host.slice(&self.head)) }
    }

    #[inline]
    pub fn host_span(&self) -> Span {
        self.host
    }

    #[inline]
    pub fn is_connect(&self) -> bool {
        self.flags & FLAG_CONNECT != 0
    }

    #[inline]
    pub fn keepalive(&self) -> bool {
        self.flags & FLAG_KEEPALIVE != 0
    }

    #[inline]
    pub fn content_length(&self) -> Option<u64> {
        if self.content_length == CL_NONE {
            None
        } else {
            Some(self.content_length)
        }
    }

    #[inline]
    pub fn header_end_usize(&self) -> usize {
        self.header_end as usize
    }
}

/// How the executor should treat the request body after a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMode {
    /// Stream body bytes to upstream without buffering (default).
    Stream,
    /// Reserved for later inspection pipelines (executor currently streams).
    Buffer { max: usize },
}

/// Upstream destination — prefer [`UpstreamTarget::Context`] to avoid host copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Use `RequestContext` host + port (zero extra allocation).
    Context,
    Direct(SocketAddr),
}

/// Decision value — every request must produce one before any upstream I/O.
#[derive(Debug, Clone)]
pub enum Action {
    Allow {
        upstream: UpstreamTarget,
        body: BodyMode,
    },
    Modify {
        ctx: RequestContext,
        upstream: UpstreamTarget,
        body: BodyMode,
    },
    Deny {
        status: u16,
        body: &'static [u8],
    },
    LocalResponse {
        head: Vec<u8>,
        body: Vec<u8>,
    },
}

/// Sync policy evaluator (async hooks deferred).
pub struct Policy;

impl Policy {
    pub fn evaluate(ctx: &RequestContext, conf: &Arc<ArcSwap<AturConf>>) -> Action {
        let snap = conf.load();
        let det = detector_runtime::global();
        let guard = det.load();
        Self::evaluate_with_policy_and_detector(
            ctx,
            &snap.http_proxy.policy,
            guard.as_ref().as_ref().map(|d| d.as_ref()),
        )
    }

    pub fn evaluate_with_policy(ctx: &RequestContext, policy: &ProxyPolicyConf) -> Action {
        Self::evaluate_with_policy_and_detector(ctx, policy, None)
    }

    pub fn evaluate_with_policy_and_detector(
        ctx: &RequestContext,
        policy: &ProxyPolicyConf,
        detector: Option<&Detector>,
    ) -> Action {
        if !Self::host_permitted(ctx.host(), policy) {
            return Action::Deny {
                status: 403,
                body: b"Forbidden\n",
            };
        }

        if let Some(det) = detector {
            if det.enabled() {
                let verdict = det.evaluate(EvaluateInput {
                    host: ctx.host(),
                    path: None,
                    url: None,
                });
                match verdict.action {
                    DetAction::Deny => {
                        debug!(
                            host = %ctx.host(),
                            explain = %verdict.explain(),
                            "detector deny"
                        );
                        return Action::Deny {
                            status: 403,
                            body: b"Forbidden by detector\n",
                        };
                    }
                    DetAction::Spoof { to } => {
                        debug!(host = %ctx.host(), %to, "detector spoof");
                        // HTTP: emit a simple redirect page; SOCKS maps via host_verdict.
                        let body = format!("Blocked / spoofed to {to}\n").into_bytes();
                        let head = format!(
                            "HTTP/1.1 302 Found\r\nLocation: https://{to}/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        return Action::LocalResponse { head, body };
                    }
                    DetAction::Allow => {}
                }
            }
        }

        Action::Allow {
            upstream: UpstreamTarget::Context,
            body: BodyMode::Stream,
        }
    }

    /// Host ACL used by HTTP and SOCKS5 (deny wins; non-empty allow is allow-list).
    #[inline]
    pub fn host_permitted(host: &str, policy: &ProxyPolicyConf) -> bool {
        !host_denied(host, policy) && host_allowed(host, policy)
    }

    /// Combined ACL + detector check for SOCKS (and callers without RequestContext).
    pub fn host_allowed_by_detector(
        host: &str,
        policy: &ProxyPolicyConf,
        detector: Option<&Detector>,
    ) -> bool {
        if !Self::host_permitted(host, policy) {
            return false;
        }
        let Some(det) = detector else {
            return true;
        };
        if !det.enabled() {
            return true;
        }
        let v = det.evaluate(EvaluateInput {
            host,
            path: None,
            url: None,
        });
        !matches!(v.action, DetAction::Deny)
    }
}

fn host_denied(host: &str, policy: &ProxyPolicyConf) -> bool {
    policy
        .deny_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
}

fn host_allowed(host: &str, policy: &ProxyPolicyConf) -> bool {
    if policy.allow_hosts.is_empty() {
        return true;
    }
    policy
        .allow_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::help::config::ProxyPolicyConf;

    fn ctx_for(host: &str) -> RequestContext {
        let raw = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        RequestContext::from_head(raw.into_bytes(), "127.0.0.1:1".parse().unwrap()).unwrap()
    }

    #[test]
    fn spans_view_without_string_fields() {
        let ctx = ctx_for("example.com");
        assert_eq!(ctx.method(), "GET");
        assert_eq!(ctx.host(), "example.com");
        assert_eq!(ctx.port, 80);
        assert!(!ctx.is_connect());
        assert!(ctx.keepalive());
        // Packed span round-trip.
        assert_eq!(ctx.host_span().str(&ctx.head).unwrap(), "example.com");
    }

    #[test]
    fn span_pack_unpack() {
        let s = Span::new(0x11, 0x22);
        assert_eq!(s.offset(), 0x11);
        assert_eq!(s.len(), 0x22);
        assert_eq!(s.0, (0x11u64 << 32) | 0x22);
    }

    #[test]
    fn default_policy_allows_context_target() {
        let ctx = ctx_for("example.com");
        let action = Policy::evaluate_with_policy(&ctx, &ProxyPolicyConf::default());
        match action {
            Action::Allow { upstream, body } => {
                assert_eq!(upstream, UpstreamTarget::Context);
                assert_eq!(body, BodyMode::Stream);
            }
            other => panic!("expected Allow, got {other:?}"),
        }
    }

    #[test]
    fn empty_policy_has_no_host_rules() {
        assert!(!ProxyPolicyConf::default().has_host_rules());
        let with_deny = ProxyPolicyConf {
            deny_hosts: vec!["x".into()],
            ..Default::default()
        };
        assert!(with_deny.has_host_rules());
    }

    #[test]
    fn deny_hosts_blocks() {
        let ctx = ctx_for("evil.test");
        let policy = ProxyPolicyConf {
            allow_hosts: vec![],
            deny_hosts: vec!["evil.test".into()],
            ..Default::default()
        };
        assert!(matches!(
            Policy::evaluate_with_policy(&ctx, &policy),
            Action::Deny { status: 403, .. }
        ));
    }

    #[test]
    fn allow_list_restricts() {
        let ctx = ctx_for("other.test");
        let policy = ProxyPolicyConf {
            allow_hosts: vec!["ok.test".into()],
            deny_hosts: vec![],
            ..Default::default()
        };
        assert!(matches!(
            Policy::evaluate_with_policy(&ctx, &policy),
            Action::Deny { .. }
        ));

        let ctx_ok = ctx_for("ok.test");
        assert!(matches!(
            Policy::evaluate_with_policy(&ctx_ok, &policy),
            Action::Allow { .. }
        ));
    }

    #[test]
    fn deny_wins_over_allow() {
        let ctx = ctx_for("both.test");
        let policy = ProxyPolicyConf {
            allow_hosts: vec!["both.test".into()],
            deny_hosts: vec!["both.test".into()],
            ..Default::default()
        };
        assert!(matches!(
            Policy::evaluate_with_policy(&ctx, &policy),
            Action::Deny { .. }
        ));
    }

    #[test]
    fn detector_denies_homograph() {
        use atur_detector::{AssetPack, Detector, DetectorConfig};
        let cfg = DetectorConfig {
            enabled: true,
            categories: vec!["phishing".into()],
            ..DetectorConfig::default()
        };
        let det = Detector::new(cfg, AssetPack::empty_stub());
        let ctx = ctx_for("аmazon.com");
        let action = Policy::evaluate_with_policy_and_detector(
            &ctx,
            &ProxyPolicyConf::default(),
            Some(&det),
        );
        assert!(matches!(action, Action::Deny { .. }));
    }
}
