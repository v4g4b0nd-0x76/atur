//! Export helpers for scan sessions.

use std::fs;
use std::io::Write;
use std::path::Path;

use thiserror::Error;

use crate::event::TrackEvent;
use crate::store::SessionStore;
use crate::view::render_html;

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("store: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone, Copy)]
pub enum ExportFormat {
    Jsonl,
    Html,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Result<Self, ExportError> {
        match s.to_ascii_lowercase().as_str() {
            "jsonl" | "json" => Ok(Self::Jsonl),
            "html" => Ok(Self::Html),
            other => Err(ExportError::Msg(format!("unknown format: {other}"))),
        }
    }
}

pub fn export_session(
    store: &SessionStore,
    format: ExportFormat,
    out: &Path,
) -> Result<usize, ExportError> {
    let events = store.read_all()?;
    match format {
        ExportFormat::Jsonl => {
            let mut f = fs::File::create(out)?;
            for ev in &events {
                writeln!(
                    f,
                    "{}",
                    serde_json::to_string(ev).map_err(|e| ExportError::Msg(e.to_string()))?
                )?;
            }
        }
        ExportFormat::Html => {
            let html = render_html(&events, &format!("atur scan {}", store.session_id));
            fs::write(out, html)?;
        }
    }
    Ok(events.len())
}

pub fn events_to_jsonl(events: &[TrackEvent]) -> Result<String, ExportError> {
    let mut out = String::new();
    for ev in events {
        out.push_str(&serde_json::to_string(ev).map_err(|e| ExportError::Msg(e.to_string()))?);
        out.push('\n');
    }
    Ok(out)
}
