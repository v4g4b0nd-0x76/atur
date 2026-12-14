//! Stable host colors + tag palette.

use crate::event::{ColorHint, TrackEvent};
use sha2::{Digest, Sha256};

pub fn color_for_host(host: &str) -> ColorHint {
    let dig = Sha256::digest(host.as_bytes());
    match dig[0] % 6 {
        0 => ColorHint::Green,
        1 => ColorHint::Cyan,
        2 => ColorHint::Blue,
        3 => ColorHint::Magenta,
        4 => ColorHint::Amber,
        _ => ColorHint::Red,
    }
}

pub fn ansi_for(c: ColorHint) -> &'static str {
    match c {
        ColorHint::Green => "\x1b[32m",
        ColorHint::Cyan => "\x1b[36m",
        ColorHint::Amber => "\x1b[33m",
        ColorHint::Red => "\x1b[31m",
        ColorHint::Magenta => "\x1b[35m",
        ColorHint::Blue => "\x1b[34m",
        ColorHint::Gray => "\x1b[90m",
    }
}

pub const ANSI_RESET: &str = "\x1b[0m";

pub fn html_for(c: ColorHint) -> &'static str {
    match c {
        ColorHint::Green => "#2e7d32",
        ColorHint::Cyan => "#00838f",
        ColorHint::Amber => "#f9a825",
        ColorHint::Red => "#c62828",
        ColorHint::Magenta => "#ad1457",
        ColorHint::Blue => "#1565c0",
        ColorHint::Gray => "#757575",
    }
}

/// Assign color + coarse tags from host/path/headers.
pub fn decorate(ev: &mut TrackEvent) {
    ev.color = color_for_host(&ev.host);
    auto_tags(ev);
    // Prefer tag-driven color overrides
    if ev.tags.iter().any(|t| t == "ads" || t == "tracker") {
        ev.color = ColorHint::Amber;
    } else if ev.tags.iter().any(|t| t == "api") {
        ev.color = ColorHint::Cyan;
    } else if ev.tags.iter().any(|t| t == "first_party") {
        ev.color = ColorHint::Green;
    }
}

fn auto_tags(ev: &mut TrackEvent) {
    let h = ev.host.to_ascii_lowercase();
    let path = ev.path.clone().unwrap_or_default().to_ascii_lowercase();
    let blob = format!("{h}{path}");

    let ads = [
        "doubleclick",
        "googlesyndication",
        "googleadservices",
        "adservice",
        "pagead",
        "adsystem",
        "adnxs",
        "ads.",
        "/ads/",
        "scorecardresearch",
    ];
    if ads.iter().any(|n| blob.contains(n)) {
        push_tag(ev, "ads");
        push_tag(ev, "tracker");
    }
    if path.contains("/api/") || path.starts_with("/v1/") || path.starts_with("/v2/") {
        push_tag(ev, "api");
    }
    if let Some(origin) = &ev.tab_origin {
        if let Some(oh) = crate::event::host_from_url(origin) {
            if h == oh || h.ends_with(&format!(".{oh}")) {
                push_tag(ev, "first_party");
            } else {
                push_tag(ev, "third_party");
            }
        }
    }
    if ev.enrich.as_ref().and_then(|e| e.cdn).is_some() {
        push_tag(ev, "cdn");
    }
}

fn push_tag(ev: &mut TrackEvent, tag: &str) {
    if !ev.tags.iter().any(|t| t == tag) {
        ev.tags.push(tag.into());
    }
}
