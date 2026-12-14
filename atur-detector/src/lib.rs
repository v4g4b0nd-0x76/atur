//! Host/URL firewall detector: ROBERT-style categories, homograph/scam, asset packs.

pub mod browser;
pub mod category;
pub mod detector;
pub mod homograph;
pub mod normalize;
pub mod pack;
pub mod typosquat;
pub mod verdict;

#[cfg(feature = "update")]
pub mod update;

pub use category::{Category, CategorySet};
pub use detector::Detector;
pub use pack::{AssetPack, DEFAULT_FEED_URL, Manifest};
pub use verdict::{Action, DetectorConfig, EvaluateInput, Reason, Verdict};
