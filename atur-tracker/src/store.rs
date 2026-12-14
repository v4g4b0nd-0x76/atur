//! Append-only JSONL session store.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use thiserror::Error;

use crate::color::decorate;
use crate::event::TrackEvent;
use crate::filter::EventFilter;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    pub root: PathBuf,
    pub session_id: String,
}

impl SessionStore {
    pub fn create(base: impl AsRef<Path>, session_id: Option<String>) -> Result<Self, StoreError> {
        let session_id = session_id.unwrap_or_else(|| {
            format!("scan-{}", Utc::now().format("%Y%m%dT%H%M%SZ"))
        });
        let root = base.as_ref().join(&session_id);
        fs::create_dir_all(&root)?;
        let meta = serde_json::json!({
            "session_id": session_id,
            "created_at": Utc::now().to_rfc3339(),
        });
        fs::write(root.join("meta.json"), serde_json::to_string_pretty(&meta)?)?;
        File::create(root.join("events.jsonl"))?;
        Ok(Self { root, session_id })
    }

    pub fn open(base: impl AsRef<Path>, session_id: &str) -> Result<Self, StoreError> {
        let root = base.as_ref().join(session_id);
        if !root.join("events.jsonl").is_file() {
            return Err(StoreError::Msg(format!(
                "session not found: {}",
                root.display()
            )));
        }
        Ok(Self {
            root,
            session_id: session_id.to_string(),
        })
    }

    pub fn latest(base: impl AsRef<Path>) -> Result<Self, StoreError> {
        let base = base.as_ref();
        let mut dirs: Vec<_> = fs::read_dir(base)
            .map_err(|e| StoreError::Msg(format!("no sessions under {}: {e}", base.display())))?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().join("events.jsonl").is_file())
            .collect();
        dirs.sort_by_key(|e| e.file_name());
        let last = dirs
            .pop()
            .ok_or_else(|| StoreError::Msg("no tracker sessions yet".into()))?;
        Self::open(base, &last.file_name().to_string_lossy())
    }

    pub fn events_path(&self) -> PathBuf {
        self.root.join("events.jsonl")
    }

    pub fn append(&self, mut ev: TrackEvent) -> Result<(), StoreError> {
        decorate(&mut ev);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.events_path())?;
        serde_json::to_writer(&mut f, &ev)?;
        f.write_all(b"\n")?;
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<TrackEvent>, StoreError> {
        let f = File::open(self.events_path())?;
        let mut out = Vec::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&line)?);
        }
        Ok(out)
    }

    pub fn read_filtered(&self, filter: &EventFilter) -> Result<Vec<TrackEvent>, StoreError> {
        Ok(self
            .read_all()?
            .into_iter()
            .filter(|e| filter.allows(e))
            .collect())
    }
}

pub fn default_base_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("atur").join("tracker");
        }
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local")
        .join("share")
        .join("atur")
        .join("tracker")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Source;

    #[test]
    fn append_and_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = SessionStore::create(dir.path(), Some("t1".into())).unwrap();
        let ev = TrackEvent::new("t1", Source::ClearHttp, "https://example.com/a");
        store.append(ev).unwrap();
        let all = store.read_all().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].host, "example.com");
    }
}
