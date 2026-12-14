//! ROBERT-style block categories.

use serde::{Deserialize, Serialize};
use std::fmt;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct CategorySet: u16 {
        const MALWARE = 1 << 0;
        const ADS_TRACKERS = 1 << 1;
        const SOCIAL = 1 << 2;
        const PORN = 1 << 3;
        const GAMBLING = 1 << 4;
        const FAKE_NEWS = 1 << 5;
        const CRYPTO = 1 << 6;
        const COMPETITORS_VPN = 1 << 7;
        const PHISHING = 1 << 8;
        const SCAM_COMMERCE = 1 << 9;
        const ADULT_ADJACENT = 1 << 10;
        const STREAMING_ADS_CDN = 1 << 11;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u16)]
pub enum Category {
    Malware = 1,
    AdsTrackers,
    Social,
    Porn,
    Gambling,
    FakeNews,
    Crypto,
    CompetitorsVpn,
    Phishing,
    ScamCommerce,
    AdultAdjacent,
    StreamingAdsCdn,
}

impl Category {
    pub fn all() -> &'static [Category] {
        &[
            Self::Malware,
            Self::AdsTrackers,
            Self::Social,
            Self::Porn,
            Self::Gambling,
            Self::FakeNews,
            Self::Crypto,
            Self::CompetitorsVpn,
            Self::Phishing,
            Self::ScamCommerce,
            Self::AdultAdjacent,
            Self::StreamingAdsCdn,
        ]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malware => "malware",
            Self::AdsTrackers => "ads_trackers",
            Self::Social => "social",
            Self::Porn => "porn",
            Self::Gambling => "gambling",
            Self::FakeNews => "fakenews",
            Self::Crypto => "crypto",
            Self::CompetitorsVpn => "competitors",
            Self::Phishing => "phishing",
            Self::ScamCommerce => "scam_commerce",
            Self::AdultAdjacent => "adult_adjacent",
            Self::StreamingAdsCdn => "streaming_ads_cdn",
        }
    }

    pub fn file_stem(self) -> &'static str {
        self.as_str()
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "malware" => Some(Self::Malware),
            "ads" | "ads_trackers" | "ad" | "trackers" => Some(Self::AdsTrackers),
            "social" | "social_networks" => Some(Self::Social),
            "porn" | "pornography" => Some(Self::Porn),
            "gambling" => Some(Self::Gambling),
            "fakenews" | "fake_news" | "clickbait" => Some(Self::FakeNews),
            "crypto" | "cryptominers" => Some(Self::Crypto),
            "competitors" | "competitors_vpn" | "vpn" => Some(Self::CompetitorsVpn),
            "phishing" => Some(Self::Phishing),
            "scam_commerce" | "scam" => Some(Self::ScamCommerce),
            "adult_adjacent" | "adult" => Some(Self::AdultAdjacent),
            "streaming_ads_cdn" | "streaming_ads" => Some(Self::StreamingAdsCdn),
            _ => None,
        }
    }

    pub fn to_set(self) -> CategorySet {
        match self {
            Self::Malware => CategorySet::MALWARE,
            Self::AdsTrackers => CategorySet::ADS_TRACKERS,
            Self::Social => CategorySet::SOCIAL,
            Self::Porn => CategorySet::PORN,
            Self::Gambling => CategorySet::GAMBLING,
            Self::FakeNews => CategorySet::FAKE_NEWS,
            Self::Crypto => CategorySet::CRYPTO,
            Self::CompetitorsVpn => CategorySet::COMPETITORS_VPN,
            Self::Phishing => CategorySet::PHISHING,
            Self::ScamCommerce => CategorySet::SCAM_COMMERCE,
            Self::AdultAdjacent => CategorySet::ADULT_ADJACENT,
            Self::StreamingAdsCdn => CategorySet::STREAMING_ADS_CDN,
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl CategorySet {
    pub fn from_categories(cats: &[Category]) -> Self {
        let mut s = Self::empty();
        for c in cats {
            s |= c.to_set();
        }
        s
    }

    pub fn insert_category(&mut self, c: Category) {
        *self |= c.to_set();
    }

    pub fn contains_category(self, c: Category) -> bool {
        self.contains(c.to_set())
    }

    pub fn iter_categories(self) -> impl Iterator<Item = Category> {
        Category::all()
            .iter()
            .copied()
            .filter(move |c| self.contains_category(*c))
    }
}
