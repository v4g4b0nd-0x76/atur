//! Regex filters for host/path/url and tab origin.

use regex::Regex;
use thiserror::Error;

use crate::event::TrackEvent;

#[derive(Debug, Error)]
pub enum FilterError {
    #[error("invalid regex: {0}")]
    Regex(#[from] regex::Error),
}

#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub match_re: Option<Regex>,
    pub origin_re: Option<Regex>,
    pub deny_re: Option<Regex>,
}

impl EventFilter {
    pub fn new(
        match_pat: Option<&str>,
        origin_pat: Option<&str>,
        deny_pat: Option<&str>,
    ) -> Result<Self, FilterError> {
        Ok(Self {
            match_re: match_pat.map(Regex::new).transpose()?,
            origin_re: origin_pat.map(Regex::new).transpose()?,
            deny_re: deny_pat.map(Regex::new).transpose()?,
        })
    }

    pub fn allows(&self, ev: &TrackEvent) -> bool {
        let hay = format!(
            "{} {} {} {}",
            ev.url,
            ev.host,
            ev.path.as_deref().unwrap_or(""),
            ev.tab_origin.as_deref().unwrap_or("")
        );
        if let Some(deny) = &self.deny_re {
            if deny.is_match(&hay) {
                return false;
            }
        }
        if let Some(origin) = &self.origin_re {
            let Some(tab) = ev.tab_origin.as_deref() else {
                return false;
            };
            if !origin.is_match(tab) {
                return false;
            }
        }
        if let Some(m) = &self.match_re {
            return m.is_match(&hay);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Source;

    #[test]
    fn match_and_origin() {
        let f = EventFilter::new(
            Some("doubleclick|ads"),
            Some("pornhub\\.com"),
            None,
        )
        .unwrap();
        let mut ev = TrackEvent::new("s", Source::BrowserCompanion, "https://doubleclick.net/x");
        ev.tab_origin = Some("https://www.pornhub.com/".into());
        assert!(f.allows(&ev));
        ev.tab_origin = Some("https://example.com/".into());
        assert!(!f.allows(&ev));
    }
}
