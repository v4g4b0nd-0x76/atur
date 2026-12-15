//! Built-in bridge lines and normalization.
//!
//! Snowflake lines match Tor Browser Expert Bundle defaults.
//! obfs4 / webtunnel have no public always-on builtins here — pass `--bridge`.

/// Current built-in Snowflake bridges (CDN/fronting as shipped by TBB).
pub const BUILTIN_SNOWFLAKE_BRIDGES: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://voluble-torrone-fc39bf.netlify.app/ fronts=vuejs.org ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://voluble-torrone-fc39bf.netlify.app/ fronts=vuejs.org ice=stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
];

/// Strip optional leading `Bridge ` and trim.
pub fn normalize_bridge_line(line: &str) -> String {
    let t = line.trim();
    let t = t
        .strip_prefix("Bridge ")
        .or_else(|| t.strip_prefix("bridge "))
        .unwrap_or(t)
        .trim();
    t.to_string()
}

pub fn bridges_for_mode(mode: &str, overrides: &[String]) -> Result<Vec<String>, String> {
    if !overrides.is_empty() {
        let list: Vec<String> = overrides
            .iter()
            .map(|s| normalize_bridge_line(s))
            .filter(|s| !s.is_empty())
            .collect();
        if list.is_empty() {
            return Err("empty --bridge lines".into());
        }
        return Ok(list);
    }
    match mode {
        "vanilla" => Ok(Vec::new()),
        "snowflake" => Ok(BUILTIN_SNOWFLAKE_BRIDGES
            .iter()
            .map(|s| (*s).to_string())
            .collect()),
        "obfs4" => Err(
            "obfs4 needs bridge lines: get them from https://bridges.torproject.org/ \
             then: atur-proxy tor up --obfs4 --bridge 'obfs4 …'"
                .into(),
        ),
        "webtunnel" => Err(
            "webtunnel needs bridge lines: get them from https://bridges.torproject.org/ \
             then: atur-proxy tor up --webtunnel --bridge 'webtunnel …'"
                .into(),
        ),
        other => Err(format!("unknown tor mode `{other}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_bridge_prefix() {
        assert_eq!(
            normalize_bridge_line("Bridge snowflake 192.0.2.3:80 abcd"),
            "snowflake 192.0.2.3:80 abcd"
        );
    }

    #[test]
    fn builtins_look_like_snowflake() {
        assert_eq!(BUILTIN_SNOWFLAKE_BRIDGES.len(), 2);
        for line in BUILTIN_SNOWFLAKE_BRIDGES {
            assert!(line.starts_with("snowflake "));
        }
    }

    #[test]
    fn obfs4_requires_bridges() {
        assert!(bridges_for_mode("obfs4", &[]).is_err());
        assert!(bridges_for_mode("webtunnel", &[]).is_err());
        assert_eq!(bridges_for_mode("vanilla", &[]).unwrap().len(), 0);
        assert_eq!(bridges_for_mode("snowflake", &[]).unwrap().len(), 2);
        let one = bridges_for_mode("obfs4", &["Bridge obfs4 1.2.3.4:443 dead cert=x iat-mode=0".into()])
            .unwrap();
        assert_eq!(one.len(), 1);
        assert!(one[0].starts_with("obfs4 "));
    }
}
