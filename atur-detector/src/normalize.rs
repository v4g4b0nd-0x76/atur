//! Host normalization (lowercase, strip trailing dots, IDNA ToUnicode).

/// Normalize a hostname for matching: lowercase, no trailing `.`, Unicode form.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return h;
    }
    let (unicode, _) = idna::domain_to_unicode(&h);
    unicode
}

/// Return host and all parent suffixes (`a.b.example.com` → … → `com`).
pub fn host_suffixes(host: &str) -> Vec<String> {
    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    let mut out = Vec::with_capacity(parts.len());
    for i in 0..parts.len() {
        out.push(parts[i..].join("."));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_dot_and_lowercases() {
        assert_eq!(normalize_host("Example.COM."), "example.com");
    }

    #[test]
    fn suffixes() {
        let s = host_suffixes("a.b.example.com");
        assert_eq!(s[0], "a.b.example.com");
        assert!(s.contains(&"example.com".to_string()));
        assert!(s.contains(&"com".to_string()));
    }
}
