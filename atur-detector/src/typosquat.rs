//! Lightweight typosquat detection via Damerau–Levenshtein against brand labels.

use crate::homograph::Brand;

/// Return (brand, distance) if host's first label is within `max_dist` of a brand name.
pub fn check_typosquat(host: &str, brands: &[Brand], max_dist: u8) -> Option<(String, u8)> {
    let label = host.split('.').next()?.to_ascii_lowercase();
    if label.len() < 4 {
        return None;
    }
    let mut best: Option<(String, u8)> = None;
    for brand in brands {
        let b = brand.name.to_ascii_lowercase();
        // Skip exact match (legitimate).
        if label == b {
            return None;
        }
        // Skip if host is an exact brand domain.
        if brand.domains.iter().any(|d| host.eq_ignore_ascii_case(d)) {
            return None;
        }
        let d = damerau_levenshtein(&label, &b);
        if d > 0 && d <= max_dist as usize {
            let du = d as u8;
            if best.as_ref().map(|(_, bd)| du < *bd).unwrap_or(true) {
                best = Some((brand.name.clone(), du));
            }
        }
    }
    best
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let n = a.len();
    let m = b.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    let mut prev_prev = vec![0usize; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr = vec![0usize; m + 1];

    for i in 1..=n {
        curr[0] = i;
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                curr[j] = curr[j].min(prev_prev[j - 2] + 1);
            }
        }
        prev_prev.clone_from(&prev);
        prev.clone_from(&curr);
    }
    prev[m]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_amaz0n() {
        let brands = vec![Brand::from_domains("amazon", vec!["amazon.com".into()])];
        let hit = check_typosquat("amaz0n.com", &brands, 2);
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().0, "amazon");
    }

    #[test]
    fn exact_brand_not_typo() {
        let brands = vec![Brand::from_domains("amazon", vec!["amazon.com".into()])];
        assert!(check_typosquat("amazon.com", &brands, 2).is_none());
    }
}
