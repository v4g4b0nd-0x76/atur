//! Simple ANSI / HTML rendering of track events.

use crate::color::{ANSI_RESET, ansi_for, html_for};
use crate::event::TrackEvent;

pub fn format_event_line(ev: &TrackEvent) -> String {
    let status = ev
        .status
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    let dur = ev
        .duration_ms
        .map(|d| format!("{d}ms"))
        .unwrap_or_else(|| "-".into());
    let tags = if ev.tags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", ev.tags.join(","))
    };
    let method = ev.method.as_deref().unwrap_or("-");
    format!(
        "{}{method:<6} {status:>3} {dur:>7} {}{}{}",
        ansi_for(ev.color),
        truncate(&ev.url, 90),
        tags,
        ANSI_RESET
    )
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{t}…")
    }
}

pub fn format_detail(ev: &TrackEvent) -> String {
    let mut out = String::new();
    out.push_str(&format!("id:         {}\n", ev.id));
    out.push_str(&format!("ts:         {}\n", ev.ts.to_rfc3339()));
    out.push_str(&format!("session:    {}\n", ev.session_id));
    out.push_str(&format!("source:     {:?}\n", ev.source));
    out.push_str(&format!("method:     {:?}\n", ev.method));
    out.push_str(&format!("url:        {}\n", ev.url));
    out.push_str(&format!("host:       {}\n", ev.host));
    out.push_str(&format!("path:       {:?}\n", ev.path));
    out.push_str(&format!("status:     {:?}\n", ev.status));
    out.push_str(&format!("duration:   {:?}ms\n", ev.duration_ms));
    out.push_str(&format!("peer_ip:    {:?}\n", ev.peer_ip));
    out.push_str(&format!("tab_origin: {:?}\n", ev.tab_origin));
    out.push_str(&format!("tags:       {:?}\n", ev.tags));
    out.push_str(&format!(
        "color:      {} ({})\n",
        html_for(ev.color),
        ansi_for(ev.color)
    ));
    if !ev.redirects.is_empty() {
        out.push_str(&format!("redirects:  {:?}\n", ev.redirects));
    }
    if let Some(en) = &ev.enrich {
        out.push_str(&format!("server:     {:?}\n", en.server));
        out.push_str(&format!("powered_by: {:?}\n", en.powered_by));
        out.push_str(&format!("cdn:        {:?}\n", en.cdn));
        out.push_str(&format!("tech:       {:?}\n", en.tech));
    }
    if !ev.req_headers.pairs.is_empty() {
        out.push_str("req_headers:\n");
        for (k, v) in &ev.req_headers.pairs {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    if !ev.resp_headers.pairs.is_empty() {
        out.push_str("resp_headers:\n");
        for (k, v) in &ev.resp_headers.pairs {
            out.push_str(&format!("  {k}: {v}\n"));
        }
    }
    out
}

pub fn render_html(events: &[TrackEvent], title: &str) -> String {
    let mut rows = String::new();
    for ev in events {
        let color = html_for(ev.color);
        let status = ev
            .status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into());
        let dur = ev
            .duration_ms
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".into());
        let method = ev.method.as_deref().unwrap_or("-");
        let tags = ev.tags.join(", ");
        rows.push_str(&format!(
            "<tr style=\"color:{color}\"><td>{method}</td><td>{status}</td><td>{dur}</td>\
             <td>{}</td><td>{}</td><td>{tags}</td></tr>\n",
            html_escape(&ev.host),
            html_escape(&ev.url),
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:ui-monospace,Menlo,Consolas,monospace;background:#111;color:#ddd;margin:1.5rem}}
table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #333;vertical-align:top}}
th{{color:#888;font-weight:600}}
a{{color:#8cf}}
</style></head><body>
<h1>{title}</h1>
<p>{count} events</p>
<table>
<thead><tr><th>method</th><th>status</th><th>ms</th><th>host</th><th>url</th><th>tags</th></tr></thead>
<tbody>
{rows}
</tbody></table>
</body></html>"#,
        title = html_escape(title),
        count = events.len(),
        rows = rows,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
