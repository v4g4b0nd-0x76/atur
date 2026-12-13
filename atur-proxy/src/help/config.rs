use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use serde::Deserialize;
use tracing::{info, warn};

use crate::AturError;

const DEFAULT_CONFIG_PATH: &str = "atur.toml";
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AturConf {}

impl AturConf {
    pub async fn load() -> Result<Self, AturError> {
        Self::load_from_path(&default_config_path()).await
    }

    pub async fn load_from_path(path: impl AsRef<Path>) -> Result<Self, AturError> {
        let path = path.as_ref();
        let content = tokio::fs::read_to_string(path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AturError::config_with_hint(
                    format!("config file not found: `{}`", path.display()),
                    format!(
                        "create one (see `conf.sample.toml`) or pass `--config <path>`\n           example: atur-proxy --config {}",
                        path.display()
                    ),
                )
            } else {
                AturError::config_with_hint(
                    format!("could not read config `{}`: {e}", path.display()),
                    "check file permissions and that the path points to a regular file",
                )
            }
        })?;

        toml::from_str(&content).map_err(|e| {
            AturError::config_with_hint(
                format!("invalid TOML in `{}`: {e}", path.display()),
                "fix the syntax, or compare against `conf.sample.toml`",
            )
        })
    }

    /// Load config into an [`ArcSwap`] and spawn a background task that reloads
    /// when the file's mtime changes.
    pub async fn load_hot_reload(path: impl AsRef<Path>) -> Result<Arc<ArcSwap<Self>>, AturError> {
        let path = path.as_ref().to_path_buf();
        let conf = Self::load_from_path(&path).await?;
        let swap = Arc::new(ArcSwap::from_pointee(conf));

        let swap_bg = Arc::clone(&swap);
        tokio::spawn(async move {
            let mut last_mtime = file_mtime(&path).await;
            let mut interval = tokio::time::interval(RELOAD_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                interval.tick().await;
                let mtime = file_mtime(&path).await;
                if mtime.is_none() || mtime == last_mtime {
                    continue;
                }
                last_mtime = mtime;

                match AturConf::load_from_path(&path).await {
                    Ok(conf) => {
                        swap_bg.store(Arc::new(conf));
                        info!(path = %path.display(), "config reloaded");
                    }
                    Err(e) => warn!(error = %e, path = %path.display(), "config reload failed"),
                }
            }
        });

        Ok(swap)
    }
}

pub fn default_config_path() -> PathBuf {
    std::env::var_os("ATUR_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

async fn file_mtime(path: &Path) -> Option<SystemTime> {
    tokio::fs::metadata(path)
        .await
        .ok()
        .and_then(|meta| meta.modified().ok())
}
