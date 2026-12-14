//! Practical UTS #39-style confusable skeleton + mixed-script detection.
//!
//! Uses a curated Latin←Cyrillic/Greek lookalike map (covers brand spoofs like
//! amazon with Greek/Cyrillic `a`) without shipping the full Unicode confusables dump.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

/// Build skeleton: map confusable codepoints to Latin prototypes, lowercase.
pub fn skeleton(s: &str) -> String {
    let map = confusable_map();
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let lower = ch.to_lowercase().next().unwrap_or(ch);
        if let Some(proto) = map.get(&lower) {
            out.push(*proto);
        } else if lower.is_ascii_alphanumeric() || lower == '-' || lower == '.' {
            out.push(lower);
        } else {
            out.extend(lower.to_lowercase());
        }
    }
    out
}

/// Return sorted unique script names present in `s` (approx via Unicode ranges).
pub fn scripts_in(s: &str) -> BTreeSet<&'static str> {
    let mut set = BTreeSet::new();
    for ch in s.chars() {
        if ch.is_ascii_alphabetic() {
            set.insert("Latin");
        } else if is_cyrillic(ch) {
            set.insert("Cyrillic");
        } else if is_greek(ch) {
            set.insert("Greek");
        } else if ch.is_alphabetic() {
            set.insert("Other");
        }
    }
    set
}

pub fn is_mixed_script(s: &str) -> bool {
    let scripts = scripts_in(s);
    scripts.into_iter().filter(|s| *s != "Other").count() > 1
}

fn is_cyrillic(ch: char) -> bool {
    matches!(ch, '\u{0400}'..='\u{04FF}' | '\u{0500}'..='\u{052F}')
}

fn is_greek(ch: char) -> bool {
    matches!(ch, '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}')
}

fn confusable_map() -> &'static HashMap<char, char> {
    static MAP: OnceLock<HashMap<char, char>> = OnceLock::new();
    MAP.get_or_init(|| {
        let pairs: &[(char, char)] = &[
            // Cyrillic lookalikes
            ('а', 'a'),
            ('е', 'e'),
            ('о', 'o'),
            ('р', 'p'),
            ('с', 'c'),
            ('у', 'y'),
            ('х', 'x'),
            ('ѕ', 's'),
            ('і', 'i'),
            ('ј', 'j'),
            ('һ', 'h'),
            ('ԛ', 'q'),
            ('ԝ', 'w'),
            // Greek lookalikes
            ('α', 'a'),
            ('ο', 'o'),
            ('ν', 'v'),
            ('ρ', 'p'),
            ('τ', 't'),
            ('υ', 'y'),
            ('χ', 'x'),
            ('ι', 'i'),
            ('η', 'n'),
            ('κ', 'k'),
            ('ε', 'e'),
            ('β', 'b'),
            // Latin confusable forms
            ('ɑ', 'a'),
            ('ɡ', 'g'),
            ('ɩ', 'i'),
            ('ⅼ', 'l'),
            ('ο', 'o'),
        ];
        pairs.iter().copied().collect()
    })
}

#[derive(Debug, Clone)]
pub struct Brand {
    pub name: String,
    pub domains: Vec<String>,
    pub skeletons: Vec<String>,
}

impl Brand {
    pub fn from_domains(name: impl Into<String>, domains: Vec<String>) -> Self {
        let name = name.into();
        let mut skeletons: Vec<String> = domains.iter().map(|d| skeleton(d)).collect();
        skeletons.push(skeleton(&name));
        // Also skeleton of registrable label for each domain.
        for d in &domains {
            if let Some(label) = d.split('.').next() {
                skeletons.push(skeleton(label));
            }
        }
        skeletons.sort();
        skeletons.dedup();
        Self {
            name,
            domains,
            skeletons,
        }
    }

    pub fn is_known_domain(&self, host: &str) -> bool {
        self.domains
            .iter()
            .any(|d| host.eq_ignore_ascii_case(d) || host.ends_with(&format!(".{d}")))
    }
}

/// If host looks like a brand spoof → `(brand, skeleton, scripts)`.
pub fn check_homograph(host: &str, brands: &[Brand]) -> Option<(String, String, String)> {
    let scripts = scripts_in(host);
    let script_str = scripts.iter().cloned().collect::<Vec<_>>().join("+");
    let host_skel = skeleton(host);
    let host_label = host.split('.').next().unwrap_or(host);
    let label_skel = skeleton(host_label);
    let tld = host.rsplit('.').next().unwrap_or("");
    let common_tld = matches!(tld, "com" | "net" | "org" | "io" | "co" | "app" | "dev");

    for brand in brands {
        if brand.domains.iter().any(|d| host.eq_ignore_ascii_case(d)) {
            return None;
        }

        let brand_label = brand.name.split('.').next().unwrap_or(&brand.name);
        let brand_label_skel = skeleton(brand_label);

        // Full-host or prefix skeleton match against brand domain skeletons.
        for bskel in &brand.skeletons {
            if bskel.len() < 4 {
                continue;
            }
            if (host_skel == *bskel || host_skel.starts_with(&format!("{bskel}.")))
                && !brand.is_known_domain(host)
            {
                return Some((brand.name.clone(), host_skel, script_str));
            }
        }

        // First-label vs brand name.
        if brand_label.len() >= 4 && label_skel == brand_label_skel && host_label != brand_label {
            if is_mixed_script(host_label) || scripts.len() > 1 {
                return Some((brand.name.clone(), label_skel, script_str));
            }
            if common_tld && !host_label.is_ascii() {
                return Some((brand.name.clone(), label_skel, script_str));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyrillic_a_maps_to_latin() {
        let spoof = "аmazon.com"; // Cyrillic а
        assert_eq!(skeleton(spoof), "amazon.com");
    }

    #[test]
    fn greek_a_maps() {
        let spoof = "αmazon.com"; // Greek alpha
        assert_eq!(skeleton(spoof), "amazon.com");
    }

    #[test]
    fn detects_amazon_homograph() {
        let brands = vec![Brand::from_domains(
            "amazon",
            vec!["amazon.com".into(), "amazon.co.uk".into()],
        )];
        let hit = check_homograph("аmazon.com", &brands);
        assert!(hit.is_some(), "expected homograph hit");
        assert_eq!(hit.unwrap().0, "amazon");
    }

    #[test]
    fn real_amazon_allowed() {
        let brands = vec![Brand::from_domains("amazon", vec!["amazon.com".into()])];
        assert!(check_homograph("amazon.com", &brands).is_none());
    }
}
