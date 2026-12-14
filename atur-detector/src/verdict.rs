//! Evaluation result types.

use crate::category::{Category, CategorySet};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
    Spoof { to: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Category(Category),
    Homograph {
        brand: String,
        skeleton: String,
        scripts: String,
    },
    Typosquat {
        brand: String,
        distance: u8,
    },
    CustomRule {
        id: String,
    },
    MalwareFeed,
    MixedScript {
        scripts: String,
    },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Category(c) => write!(f, "category:{c}"),
            Self::Homograph {
                brand, skeleton, ..
            } => write!(f, "homograph brand={brand} skeleton={skeleton}"),
            Self::Typosquat { brand, distance } => {
                write!(f, "typosquat brand={brand} distance={distance}")
            }
            Self::CustomRule { id } => write!(f, "custom:{id}"),
            Self::MalwareFeed => write!(f, "malware_feed"),
            Self::MixedScript { scripts } => write!(f, "mixed_script:{scripts}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub action: Action,
    pub reasons: Vec<Reason>,
    pub matched_brand: Option<String>,
    pub categories: CategorySet,
}

impl Verdict {
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            reasons: Vec::new(),
            matched_brand: None,
            categories: CategorySet::empty(),
        }
    }

    pub fn is_deny(&self) -> bool {
        matches!(self.action, Action::Deny)
    }

    pub fn explain(&self) -> String {
        if self.reasons.is_empty() {
            return "allow (no matches)".into();
        }
        self.reasons
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Debug, Clone, Default)]
pub struct EvaluateInput<'a> {
    pub host: &'a str,
    pub path: Option<&'a str>,
    pub url: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default = "default_true")]
    pub homograph: bool,
    #[serde(default = "default_true")]
    pub typosquat: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default = "default_update_hours")]
    pub update_interval_hours: u64,
    #[serde(default)]
    pub feed_url: Option<String>,
    #[serde(default)]
    pub asset_dir: Option<String>,
    #[serde(default)]
    pub custom_dir: Option<String>,
    #[serde(default = "default_on_error")]
    pub on_error: String,
    #[serde(default)]
    pub browser: BrowserCompanionConf,
}

fn default_true() -> bool {
    true
}
fn default_update_hours() -> u64 {
    24
}
fn default_on_error() -> String {
    "allow".into()
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            categories: vec!["malware".into(), "ads_trackers".into(), "phishing".into()],
            homograph: true,
            typosquat: true,
            auto_update: true,
            update_interval_hours: 24,
            feed_url: None,
            asset_dir: None,
            custom_dir: None,
            on_error: "allow".into(),
            browser: BrowserCompanionConf::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserCompanionConf {
    #[serde(default)]
    pub auto_install: bool,
    #[serde(default = "default_true")]
    pub open_subscribe: bool,
    #[serde(default = "default_true")]
    pub userscripts: bool,
    #[serde(default = "default_true")]
    pub managed_policy: bool,
}

impl Default for BrowserCompanionConf {
    fn default() -> Self {
        Self {
            auto_install: false,
            open_subscribe: true,
            userscripts: true,
            managed_policy: true,
        }
    }
}

impl DetectorConfig {
    pub fn enabled_categories(&self) -> CategorySet {
        let mut set = CategorySet::empty();
        for s in &self.categories {
            if let Some(c) = Category::parse(s) {
                set.insert_category(c);
            }
        }
        if set.is_empty() {
            // Safe default when enabled with empty list.
            set.insert_category(Category::Malware);
        }
        set
    }

    pub fn fail_open(&self) -> bool {
        !self.on_error.eq_ignore_ascii_case("deny")
    }
}
