//! Shared detector handle for the dataplane + CLI.

use std::sync::{Arc, OnceLock};

use arc_swap::ArcSwap;
use atur_detector::{Detector, DetectorConfig};
use tracing::{info, warn};

pub type SharedDetector = Arc<ArcSwap<Option<Arc<Detector>>>>;

static GLOBAL: OnceLock<SharedDetector> = OnceLock::new();

pub fn empty_detector() -> SharedDetector {
    Arc::new(ArcSwap::from_pointee(None))
}

/// Process-wide detector slot (set once from main / tests).
pub fn global() -> SharedDetector {
    GLOBAL.get_or_init(empty_detector).clone()
}

/// Replace the process-wide detector (idempotent slot; stores new value).
pub fn install_global(slot: SharedDetector) {
    let g = GLOBAL.get_or_init(empty_detector);
    g.store(slot.load_full());
}

/// Build detector from config (embedded stub / cache / asset_dir). Optionally auto-update.
pub fn init_detector(config: &DetectorConfig) -> SharedDetector {
    if !config.enabled {
        return empty_detector();
    }

    let cfg = config.clone();

    if cfg.auto_update {
        match atur_detector::update::update_from_feed(&cfg) {
            Ok(r) if r.changed => {
                info!(
                    pack_version = %r.pack_version,
                    sha256 = %r.sha256,
                    "detector pack updated"
                );
            }
            Ok(_) => {
                info!("detector pack up to date");
            }
            Err(e) => {
                warn!(error = %e, "detector auto_update failed; continuing with cache/stub");
            }
        }
    }

    match Detector::from_config(cfg) {
        Ok(det) => {
            info!(
                pack = %det.pack().manifest.pack_version,
                "detector enabled"
            );
            Arc::new(ArcSwap::from_pointee(Some(Arc::new(det))))
        }
        Err(e) => {
            warn!(error = %e, "detector init failed");
            if config.fail_open() {
                empty_detector()
            } else {
                let mut cfg = config.clone();
                cfg.asset_dir = None;
                match Detector::from_config(cfg) {
                    Ok(det) => Arc::new(ArcSwap::from_pointee(Some(Arc::new(det)))),
                    Err(_) => empty_detector(),
                }
            }
        }
    }
}

pub fn reload_from_config(config: &DetectorConfig) {
    if !config.enabled {
        global().store(Arc::new(None));
        return;
    }
    match Detector::from_config(config.clone()) {
        Ok(det) => global().store(Arc::new(Some(Arc::new(det)))),
        Err(e) => warn!(error = %e, "detector reload failed"),
    }
}
