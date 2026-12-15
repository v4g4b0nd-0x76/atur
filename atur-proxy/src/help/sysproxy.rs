//! Configure OS / app HTTP(S) proxy settings to point at atur (or clear them).
//!
//! ```text
//! atur-proxy sysproxy status
//! atur-proxy sysproxy app set browser --http http://127.0.0.1:8080
//! ```

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::AturError;
use crate::help::cli::clap_styles;
use crate::help::config::AturConf;

mod url {
    use crate::AturError;
    use std::net::SocketAddr;

    /// Turn an atur listen bind (`0.0.0.0:8080`) into a client proxy URL.
    pub fn listen_to_proxy_url(listen: &str) -> Result<String, AturError> {
        let addr: SocketAddr = listen.parse().map_err(|e| {
            AturError::config_with_hint(
                format!("invalid listen address `{listen}`: {e}"),
                "use host:port like `0.0.0.0:8080`, or pass --http/--https explicitly",
            )
        })?;
        let host = if addr.ip().is_unspecified() {
            "127.0.0.1".to_owned()
        } else {
            addr.ip().to_string()
        };
        Ok(format!("http://{host}:{}", addr.port()))
    }

    /// Ensure a proxy URL has an `http://` or `https://` scheme (default `http://`).
    pub fn normalize_proxy_url(raw: &str) -> Result<String, AturError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AturError::config_with_hint(
                "proxy URL is empty",
                "example: --http http://127.0.0.1:8080",
            ));
        }
        if trimmed.contains("://") {
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Err(AturError::config_with_hint(
                    format!("unsupported proxy scheme in `{trimmed}`"),
                    "use http:// or https:// (CONNECT/TLS is still served by an HTTP proxy URL)",
                ));
            }
            return Ok(trimmed.to_owned());
        }
        // host:port → http://host:port
        if trimmed.parse::<SocketAddr>().is_ok() || trimmed.contains(':') {
            return Ok(format!("http://{trimmed}"));
        }
        Err(AturError::config_with_hint(
            format!("invalid proxy URL `{trimmed}`"),
            "example: http://127.0.0.1:8080 or 127.0.0.1:8080",
        ))
    }

    /// Normalize a SOCKS5 URL (`socks5://host:port` or `host:port`).
    pub fn normalize_socks_url(raw: &str) -> Result<String, AturError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AturError::config_with_hint(
                "socks URL is empty",
                "example: --socks socks5://127.0.0.1:1080",
            ));
        }
        if trimmed.starts_with("socks5://") || trimmed.starts_with("socks://") {
            return Ok(trimmed.to_owned());
        }
        if trimmed.contains("://") {
            return Err(AturError::config_with_hint(
                format!("unsupported socks scheme in `{trimmed}`"),
                "use socks5://127.0.0.1:1080 or 127.0.0.1:1080",
            ));
        }
        if trimmed.parse::<SocketAddr>().is_ok() || trimmed.contains(':') {
            return Ok(format!("socks5://{trimmed}"));
        }
        Err(AturError::config_with_hint(
            format!("invalid socks URL `{trimmed}`"),
            "example: socks5://127.0.0.1:1080",
        ))
    }

    /// Split `http(s)://host:port` or `socks5://host:port` into (host, port).
    pub fn host_port(url: &str) -> Result<(String, u16), AturError> {
        let rest = url
            .strip_prefix("http://")
            .or_else(|| url.strip_prefix("https://"))
            .or_else(|| url.strip_prefix("socks5://"))
            .or_else(|| url.strip_prefix("socks://"))
            .unwrap_or(url);
        let (host, port_s) = rest.rsplit_once(':').ok_or_else(|| {
            AturError::config_with_hint(
                format!("proxy URL `{url}` is missing a port"),
                "example: http://127.0.0.1:8080",
            )
        })?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(AturError::config(format!(
                "proxy URL `{url}` has empty host"
            )));
        }
        let port: u16 = port_s.parse().map_err(|_| {
            AturError::config_with_hint(format!("invalid port in `{url}`"), "port must be 1–65535")
        })?;
        Ok((host.to_owned(), port))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn listen_unspecified_becomes_loopback() {
            assert_eq!(
                listen_to_proxy_url("0.0.0.0:8080").unwrap(),
                "http://127.0.0.1:8080"
            );
        }

        #[test]
        fn normalize_adds_scheme() {
            assert_eq!(
                normalize_proxy_url("127.0.0.1:8080").unwrap(),
                "http://127.0.0.1:8080"
            );
        }

        #[test]
        fn host_port_parses() {
            assert_eq!(
                host_port("http://127.0.0.1:8080").unwrap(),
                ("127.0.0.1".into(), 8080)
            );
        }
    }
}

mod os {
    use super::url::host_port;
    use super::{ProxyEndpoints, RunMode};
    use crate::AturError;
    use std::process::Command;

    /// Show what the OS currently has configured (best-effort).
    pub fn status(service: Option<&str>) -> Result<(), AturError> {
        #[cfg(target_os = "macos")]
        {
            return status_macos(service);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = service;
            return status_linux();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = service;
            println!("system proxy status: unsupported on this OS");
            println!("use: atur-proxy sysproxy app set env --http http://127.0.0.1:8080");
            Ok(())
        }
    }

    pub fn set(ep: &ProxyEndpoints, service: Option<&str>, mode: RunMode) -> Result<(), AturError> {
        #[cfg(target_os = "macos")]
        {
            return set_macos(ep, service, mode);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = service;
            return set_linux(ep, mode);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (ep, service, mode);
            Err(AturError::process_with_hint(
                "system proxy set is not supported on this OS",
                "use `atur-proxy sysproxy app set env` or a supported app",
            ))
        }
    }

    pub fn unset(service: Option<&str>, mode: RunMode) -> Result<(), AturError> {
        #[cfg(target_os = "macos")]
        {
            return unset_macos(service, mode);
        }
        #[cfg(target_os = "linux")]
        {
            let _ = service;
            return unset_linux(mode);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (service, mode);
            Err(AturError::process_with_hint(
                "system proxy unset is not supported on this OS",
                "use `atur-proxy sysproxy app unset env`",
            ))
        }
    }

    pub fn list_network_services() -> Result<(), AturError> {
        #[cfg(target_os = "macos")]
        {
            return list_macos_services();
        }
        #[cfg(not(target_os = "macos"))]
        {
            println!("network services listing is macOS-only (`networksetup`).");
            println!("On Linux, GNOME uses gsettings; KDE/other DEs are not auto-detected yet.");
            println!("Fallback: atur-proxy sysproxy app set env --http http://127.0.0.1:8080");
            Ok(())
        }
    }

    // --- Linux (GNOME gsettings) ------------------------------------------------

    #[cfg(target_os = "linux")]
    fn status_linux() -> Result<(), AturError> {
        if which("gsettings").is_none() {
            println!("backend: (gsettings not found — desktop system proxy unavailable)");
            println!("hint: atur-proxy sysproxy app set env --http http://127.0.0.1:8080");
            return Ok(());
        }
        println!("backend: gnome gsettings (org.gnome.system.proxy)");
        for key in [
            "org.gnome.system.proxy mode",
            "org.gnome.system.proxy.http host",
            "org.gnome.system.proxy.http port",
            "org.gnome.system.proxy.https host",
            "org.gnome.system.proxy.https port",
            "org.gnome.system.proxy ignore-hosts",
        ] {
            let mut parts = key.split_whitespace();
            let schema = parts.next().unwrap();
            let name = parts.next().unwrap();
            match run_capture(&["gsettings", "get", schema, name]) {
                Ok(v) => println!("  {schema} {name} = {v}"),
                Err(e) => println!("  {schema} {name} = (error: {e})"),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn set_linux(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        require_bin("gsettings")?;
        let (http_host, http_port) = host_port(&ep.http)?;
        let (https_host, https_port) = host_port(&ep.https)?;
        let ignore = gsettings_ignore_list(&ep.no_proxy);

        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy",
                "mode",
                "manual",
            ],
        )?;
        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy.http",
                "host",
                &http_host,
            ],
        )?;
        let port = http_port.to_string();
        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy.http",
                "port",
                &port,
            ],
        )?;
        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy.https",
                "host",
                &https_host,
            ],
        )?;
        let sport = https_port.to_string();
        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy.https",
                "port",
                &sport,
            ],
        )?;
        run_or_dry(
            mode,
            &[
                "gsettings",
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                &ignore,
            ],
        )?;

        if !ep.socks.is_empty() {
            let (socks_host, socks_port) = host_port(&ep.socks)?;
            run_or_dry(
                mode,
                &[
                    "gsettings",
                    "set",
                    "org.gnome.system.proxy.socks",
                    "host",
                    &socks_host,
                ],
            )?;
            let sport = socks_port.to_string();
            run_or_dry(
                mode,
                &[
                    "gsettings",
                    "set",
                    "org.gnome.system.proxy.socks",
                    "port",
                    &sport,
                ],
            )?;
            println!(
                "system: GNOME proxy manual → http://{http_host}:{http_port} https://{https_host}:{https_port} socks://{socks_host}:{socks_port}"
            );
        } else {
            println!(
                "system: GNOME proxy manual → http://{http_host}:{http_port} https://{https_host}:{https_port}"
            );
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn unset_linux(mode: RunMode) -> Result<(), AturError> {
        require_bin("gsettings")?;
        run_or_dry(
            mode,
            &["gsettings", "set", "org.gnome.system.proxy", "mode", "none"],
        )?;
        println!("system: GNOME proxy mode=none");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn gsettings_ignore_list(no_proxy: &str) -> String {
        let hosts: Vec<String> = no_proxy
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("'{s}'"))
            .collect();
        format!("[{}]", hosts.join(", "))
    }

    // --- macOS (networksetup) ---------------------------------------------------

    #[cfg(target_os = "macos")]
    fn list_macos_services() -> Result<(), AturError> {
        require_bin("networksetup")?;
        let out = run_capture(&["networksetup", "-listallnetworkservices"])?;
        println!("macOS network services (pass --service \"Name\"):\n");
        for line in out.lines() {
            if line.starts_with('*') || line.contains("An asterisk") {
                continue;
            }
            let name = line.trim();
            if !name.is_empty() {
                println!("  {name}");
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn resolve_service(service: Option<&str>) -> Result<String, AturError> {
        if let Some(s) = service {
            return Ok(s.to_owned());
        }
        // Prefer Wi-Fi / Ethernet when present.
        let out = run_capture(&["networksetup", "-listallnetworkservices"])?;
        let mut names = Vec::new();
        for line in out.lines() {
            if line.starts_with('*') || line.contains("An asterisk") {
                continue;
            }
            let name = line.trim();
            if !name.is_empty() {
                names.push(name.to_owned());
            }
        }
        for prefer in ["Wi-Fi", "WiFi", "Ethernet", "USB 10/100/1000 LAN"] {
            if let Some(n) = names.iter().find(|n| n.as_str() == prefer) {
                return Ok(n.clone());
            }
        }
        names.into_iter().next().ok_or_else(|| {
        AturError::process_with_hint(
            "no network services found",
            "atur-proxy sysproxy services\n  then: atur-proxy sysproxy set --service \"Wi-Fi\" --http …",
        )
    })
    }

    #[cfg(target_os = "macos")]
    fn status_macos(service: Option<&str>) -> Result<(), AturError> {
        require_bin("networksetup")?;
        let svc = resolve_service(service)?;
        println!("backend: networksetup");
        println!("service: {svc}");
        for (label, flag) in [("http", "-getwebproxy"), ("https", "-getsecurewebproxy")] {
            match run_capture(&["networksetup", flag, &svc]) {
                Ok(v) => {
                    println!("  {label}:");
                    for line in v.lines() {
                        println!("    {line}");
                    }
                }
                Err(e) => println!("  {label}: ({e})"),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn set_macos(
        ep: &ProxyEndpoints,
        service: Option<&str>,
        mode: RunMode,
    ) -> Result<(), AturError> {
        require_bin("networksetup")?;
        let svc = resolve_service(service)?;
        let (http_host, http_port) = host_port(&ep.http)?;
        let (https_host, https_port) = host_port(&ep.https)?;
        let hp = http_port.to_string();
        let sp = https_port.to_string();

        run_or_dry(
            mode,
            &["networksetup", "-setwebproxy", &svc, &http_host, &hp, "off"],
        )?;
        run_or_dry(mode, &["networksetup", "-setwebproxystate", &svc, "on"])?;
        run_or_dry(
            mode,
            &[
                "networksetup",
                "-setsecurewebproxy",
                &svc,
                &https_host,
                &sp,
                "off",
            ],
        )?;
        run_or_dry(
            mode,
            &["networksetup", "-setsecurewebproxystate", &svc, "on"],
        )?;

        if !ep.no_proxy.is_empty() {
            let bypass = ep.no_proxy.replace(',', " ");
            run_or_dry(
                mode,
                &["networksetup", "-setproxybypassdomains", &svc, &bypass],
            )?;
        }

        println!(
            "system: {svc} → http://{http_host}:{http_port} / https://{https_host}:{https_port}"
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn unset_macos(service: Option<&str>, mode: RunMode) -> Result<(), AturError> {
        require_bin("networksetup")?;
        let svc = resolve_service(service)?;
        run_or_dry(mode, &["networksetup", "-setwebproxystate", &svc, "off"])?;
        run_or_dry(
            mode,
            &["networksetup", "-setsecurewebproxystate", &svc, "off"],
        )?;
        println!("system: {svc} web/secure proxy off");
        Ok(())
    }

    // --- shared helpers (duplicated lightly to keep system self-contained) ------

    fn which(name: &str) -> Option<std::path::PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            None
        })
    }

    fn require_bin(name: &str) -> Result<(), AturError> {
        which(name).map(|_| ()).ok_or_else(|| {
            AturError::process_with_hint(
                format!("`{name}` not found on PATH"),
                "install the tool, or use `atur-proxy sysproxy app set env` instead",
            )
        })
    }

    fn run_or_dry(mode: RunMode, args: &[&str]) -> Result<(), AturError> {
        if mode.dry_run {
            crate::help::cli::dry_run(args.join(" "));
            return Ok(());
        }
        run_status(args)
    }

    fn run_status(args: &[&str]) -> Result<(), AturError> {
        let (bin, rest) = args
            .split_first()
            .ok_or_else(|| AturError::process("empty command"))?;
        let status = Command::new(bin)
            .args(rest)
            .status()
            .map_err(|e| AturError::process(format!("failed to run `{bin}`: {e}")))?;
        if !status.success() {
            return Err(AturError::process(format!(
                "`{}` exited with {status}",
                args.join(" ")
            )));
        }
        Ok(())
    }

    fn run_capture(args: &[&str]) -> Result<String, AturError> {
        let (bin, rest) = args
            .split_first()
            .ok_or_else(|| AturError::process("empty command"))?;
        let out = Command::new(bin)
            .args(rest)
            .output()
            .map_err(|e| AturError::process(format!("failed to run `{bin}`: {e}")))?;
        if !out.status.success() {
            return Err(AturError::process(format!("`{}` failed", args.join(" "))));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

mod browser {
    use super::url::host_port;
    use super::{ProxyEndpoints, RunMode};
    use crate::AturError;
    use std::fs;
    use std::path::{Path, PathBuf};

    const ATUR_MARK_BEGIN: &str = "// >>> atur-proxy sysproxy browser";
    const ATUR_MARK_END: &str = "// <<< atur-proxy sysproxy browser";
    const ATUR_POLICY_NAME: &str = "atur-proxy.json";

    pub fn options_help() -> &'static str {
        "Configures browsers to use atur:\n  \
     • OS system proxy (Chrome / Edge / Safari / Chromium when set to “system”)\n  \
     • Firefox: writes proxy prefs into each profile’s user.js\n  \
     • Chrome/Chromium: managed policy JSON under ~/.config/*/policies/managed/\n  \
     Restart the browser after set/unset. Use: app show browser"
    }

    pub fn show() -> Result<(), AturError> {
        println!("  detected:");
        for b in detect_browsers() {
            println!("    - {b}");
        }
        if detect_browsers().is_empty() {
            println!("    (none found under typical paths)");
        }

        println!("\n  system proxy:");
        let _ = super::os::status(None);

        println!("\n  firefox user.js:");
        let profiles = firefox_profiles();
        if profiles.is_empty() {
            println!("    (no Firefox profiles in ~/.mozilla/firefox)");
        }
        for p in profiles {
            let uj = p.join("user.js");
            if uj.is_file() && file_has_atur_block(&uj) {
                println!("    set  {}", uj.display());
            } else if uj.is_file() {
                println!("    file {} (no atur block)", uj.display());
            } else {
                println!("    unset {}", p.display());
            }
        }

        println!("\n  chrome/chromium policies:");
        for dir in chrome_policy_dirs() {
            let path = dir.join(ATUR_POLICY_NAME);
            if path.is_file() {
                println!("    set  {}", path.display());
            } else {
                println!("    path {} (no {})", dir.display(), ATUR_POLICY_NAME);
            }
        }
        Ok(())
    }

    pub fn set(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        // Chrome / Safari / Edge typically follow the desktop system proxy.
        match super::os::set(ep, None, mode) {
            Ok(()) => {}
            Err(e) => {
                println!("system proxy: skipped ({e})");
                println!("  hint: still configuring Firefox/Chrome files below");
            }
        }

        set_firefox(ep, mode)?;
        set_chrome(ep, mode)?;

        println!("browser: done — restart open browsers to pick up changes");
        Ok(())
    }

    pub fn unset(mode: RunMode) -> Result<(), AturError> {
        match super::os::unset(None, mode) {
            Ok(()) => {}
            Err(e) => println!("system proxy: skipped ({e})"),
        }
        unset_firefox(mode)?;
        unset_chrome(mode)?;
        println!("browser: proxy cleared — restart open browsers");
        Ok(())
    }

    pub fn set_firefox_only(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        set_firefox(ep, mode)
    }

    pub fn unset_firefox_only(mode: RunMode) -> Result<(), AturError> {
        unset_firefox(mode)
    }

    pub fn show_firefox_only() -> Result<(), AturError> {
        let profiles = firefox_profiles();
        if profiles.is_empty() {
            println!("  (no Firefox profiles found)");
            return Ok(());
        }
        for p in profiles {
            let uj = p.join("user.js");
            println!("  profile: {}", p.display());
            if uj.is_file() {
                for line in fs::read_to_string(&uj).unwrap_or_default().lines() {
                    if line.contains("network.proxy") || line.contains("atur-proxy") {
                        println!("    {line}");
                    }
                }
            } else {
                println!("    (no user.js)");
            }
        }
        Ok(())
    }

    pub fn set_chrome_only(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        // Prefer system proxy (what Chrome uses by default) + policy file.
        let _ = super::os::set(ep, None, mode);
        set_chrome(ep, mode)
    }

    pub fn unset_chrome_only(mode: RunMode) -> Result<(), AturError> {
        let _ = super::os::unset(None, mode);
        unset_chrome(mode)
    }

    pub fn show_chrome_only() -> Result<(), AturError> {
        println!("  note: Chrome/Edge usually follow the OS system proxy");
        let _ = super::os::status(None);
        for dir in chrome_policy_dirs() {
            let path = dir.join(ATUR_POLICY_NAME);
            println!("  policy dir: {}", dir.display());
            if path.is_file() {
                let body = fs::read_to_string(&path).unwrap_or_default();
                println!("    {body}");
            } else {
                println!("    (no {ATUR_POLICY_NAME} yet)");
            }
        }
        Ok(())
    }

    // --- Firefox ----------------------------------------------------------------

    fn set_firefox(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let (host, port) = host_port(&ep.http)?;
        let (shost, sport) = host_port(&ep.https)?;
        let block = format!(
            "{ATUR_MARK_BEGIN}\n\
         user_pref(\"network.proxy.type\", 1);\n\
         user_pref(\"network.proxy.http\", \"{host}\");\n\
         user_pref(\"network.proxy.http_port\", {port});\n\
         user_pref(\"network.proxy.ssl\", \"{shost}\");\n\
         user_pref(\"network.proxy.ssl_port\", {sport});\n\
         user_pref(\"network.proxy.share_proxy_settings\", true);\n\
         user_pref(\"network.proxy.no_proxies_on\", \"{no}\");\n\
         {ATUR_MARK_END}\n",
            no = ep.no_proxy.replace(',', ", ")
        );

        let profiles = firefox_profiles();
        if profiles.is_empty() {
            println!("firefox: no profiles under ~/.mozilla/firefox (skipped)");
            return Ok(());
        }

        for profile in profiles {
            let path = profile.join("user.js");
            let existing = fs::read_to_string(&path).unwrap_or_default();
            let stripped = strip_atur_block(&existing);
            let next = if stripped.trim().is_empty() {
                block.clone()
            } else {
                format!("{}\n{block}", stripped.trim_end())
            };
            write_text(&path, &next, mode)?;
            println!("firefox: {}", path.display());
        }
        Ok(())
    }

    fn unset_firefox(mode: RunMode) -> Result<(), AturError> {
        for profile in firefox_profiles() {
            let path = profile.join("user.js");
            if !path.is_file() {
                continue;
            }
            let existing = fs::read_to_string(&path)
                .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
            if !existing.contains(ATUR_MARK_BEGIN) {
                continue;
            }
            let next = strip_atur_block(&existing);
            if next.trim().is_empty() {
                if mode.dry_run {
                    crate::help::cli::dry_run(format!("would remove {}", path.display()));
                } else {
                    fs::remove_file(&path)
                        .map_err(|e| AturError::io(format!("remove {}: {e}", path.display())))?;
                    crate::help::cli::print_ok(format!("firefox: removed {}", path.display()));
                }
            } else {
                write_text(&path, &format!("{}\n", next.trim_end()), mode)?;
                println!("firefox: cleared atur block in {}", path.display());
            }
        }
        Ok(())
    }

    fn firefox_roots() -> Vec<PathBuf> {
        let home = home_dir();
        [
            home.join(".mozilla").join("firefox"),
            home.join("Library")
                .join("Application Support")
                .join("Firefox"),
        ]
        .into_iter()
        .filter(|p| p.is_dir())
        .collect()
    }

    fn firefox_profiles() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for root in firefox_roots() {
            let ini = root.join("profiles.ini");
            let Ok(body) = fs::read_to_string(&ini) else {
                continue;
            };

            let mut path: Option<String> = None;
            let mut is_relative = true;

            for line in body.lines() {
                let line = line.trim();
                if line.starts_with('[') {
                    if let Some(p) = path.take() {
                        push_firefox_profile(&mut paths, &root, &p, is_relative);
                    }
                    is_relative = true;
                    continue;
                }
                if let Some(v) = line.strip_prefix("Path=") {
                    path = Some(v.to_owned());
                } else if let Some(v) = line.strip_prefix("IsRelative=") {
                    is_relative = v != "0";
                }
            }
            if let Some(p) = path {
                push_firefox_profile(&mut paths, &root, &p, is_relative);
            }
        }

        paths.sort();
        paths.dedup();
        paths
    }

    fn push_firefox_profile(out: &mut Vec<PathBuf>, root: &Path, path: &str, relative: bool) {
        let full = if relative {
            root.join(path)
        } else {
            PathBuf::from(path)
        };
        if full.is_dir() {
            out.push(full);
        }
    }

    fn strip_atur_block(src: &str) -> String {
        let mut out = String::new();
        let mut skipping = false;
        for line in src.lines() {
            if line.contains(ATUR_MARK_BEGIN) {
                skipping = true;
                continue;
            }
            if line.contains(ATUR_MARK_END) {
                skipping = false;
                continue;
            }
            if !skipping {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    }

    fn file_has_atur_block(path: &Path) -> bool {
        fs::read_to_string(path)
            .map(|s| s.contains(ATUR_MARK_BEGIN))
            .unwrap_or(false)
    }

    // --- Chrome / Chromium ------------------------------------------------------

    fn set_chrome(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let (host, port) = host_port(&ep.http)?;
        // Prefer per-scheme list so HTTPS + SOCKS are explicit. Chrome still
        // needs QuicAllowed=false or YouTube/QUIC bypasses the HTTP proxy.
        let mut server = format!("http={host}:{port};https={host}:{port}");
        if !ep.socks.is_empty() {
            if let Ok((sh, sp)) = host_port(&ep.socks) {
                server.push_str(&format!(";socks={sh}:{sp}"));
            }
        } else {
            // Default atur SOCKS listen when caller only passed HTTP.
            server.push_str(&format!(";socks={host}:1080"));
        }
        let body = format!(
            "{{\n  \"ProxyMode\": \"fixed_servers\",\n  \"ProxyServer\": \"{server}\",\n  \"ProxyBypassList\": \"{bypass}\",\n  \"QuicAllowed\": false\n}}\n",
            bypass = ep.no_proxy
        );

        let dirs = chrome_policy_dirs();
        if dirs.is_empty() {
            println!("chrome: no config dirs found (system proxy still applies if set)");
            return Ok(());
        }

        for dir in dirs {
            let path = dir.join(ATUR_POLICY_NAME);
            if mode.dry_run {
                crate::help::cli::dry_run(format!("would write {}", path.display()));
                continue;
            }
            fs::create_dir_all(&dir)
                .map_err(|e| AturError::io(format!("mkdir {}: {e}", dir.display())))?;
            fs::write(&path, &body)
                .map_err(|e| AturError::io(format!("write {}: {e}", path.display())))?;
            crate::help::cli::print_ok(format!("chrome: {}", path.display()));
        }
        crate::help::cli::print_dim(
            "chrome: QuicAllowed=false (YouTube/QUIC otherwise bypasses HTTP proxy)",
        );
        crate::help::cli::print_dim("chrome: restart browser fully after policy change");
        crate::help::cli::print_dim(
            "FoxyProxy: host 127.0.0.1 (not 0.0.0.0) — HTTP :8080 or SOCKS5 :1080",
        );
        crate::help::cli::print_dim(
            "chrome: some builds only honor /etc policies; GNOME system proxy covers those",
        );
        Ok(())
    }

    fn unset_chrome(mode: RunMode) -> Result<(), AturError> {
        for dir in chrome_policy_dirs() {
            let path = dir.join(ATUR_POLICY_NAME);
            if !path.is_file() {
                continue;
            }
            if mode.dry_run {
                crate::help::cli::dry_run(format!("would remove {}", path.display()));
                continue;
            }
            fs::remove_file(&path)
                .map_err(|e| AturError::io(format!("remove {}: {e}", path.display())))?;
            crate::help::cli::print_ok(format!("chrome: removed {}", path.display()));
        }
        Ok(())
    }

    fn chrome_policy_dirs() -> Vec<PathBuf> {
        let cfg = dirs_config();
        let candidates = [
            cfg.join("google-chrome").join("policies").join("managed"),
            cfg.join("google-chrome-beta")
                .join("policies")
                .join("managed"),
            cfg.join("chromium").join("policies").join("managed"),
            cfg.join("chromium-browser")
                .join("policies")
                .join("managed"),
            cfg.join("microsoft-edge").join("policies").join("managed"),
            cfg.join("BraveSoftware")
                .join("Brave-Browser")
                .join("policies")
                .join("managed"),
            // macOS Chrome
            home_dir()
                .join("Library")
                .join("Application Support")
                .join("Google")
                .join("Chrome")
                .join("policies")
                .join("managed"),
            home_dir()
                .join("Library")
                .join("Application Support")
                .join("Chromium")
                .join("policies")
                .join("managed"),
        ];

        // Prefer dirs whose browser config root already exists; always include
        // google-chrome / chromium so first-time set can create policies/.
        let mut out = Vec::new();
        for dir in candidates {
            let browser_root = dir
                .ancestors()
                .nth(2)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| dir.clone());
            if browser_root.is_dir() || dir.is_dir() {
                out.push(dir);
            }
        }

        // If nothing installed yet, still offer chrome + chromium under XDG config
        // so `set` creates a ready path when the user installs later.
        if out.is_empty() {
            out.push(cfg.join("google-chrome").join("policies").join("managed"));
            out.push(cfg.join("chromium").join("policies").join("managed"));
        }
        out.sort();
        out.dedup();
        out
    }

    fn detect_browsers() -> Vec<&'static str> {
        let mut found = Vec::new();
        let home = home_dir();
        let cfg = dirs_config();

        if cfg.join("google-chrome").is_dir()
            || home
                .join("Library/Application Support/Google/Chrome")
                .is_dir()
        {
            found.push("chrome");
        }
        if cfg.join("chromium").is_dir() || cfg.join("chromium-browser").is_dir() {
            found.push("chromium");
        }
        if cfg.join("microsoft-edge").is_dir() {
            found.push("edge");
        }
        if cfg.join("BraveSoftware").join("Brave-Browser").is_dir() {
            found.push("brave");
        }
        if home.join(".mozilla").join("firefox").is_dir()
            || home.join("Library/Application Support/Firefox").is_dir()
        {
            found.push("firefox");
        }
        #[cfg(target_os = "macos")]
        {
            if Path::new("/Applications/Safari.app").is_dir() {
                found.push("safari (uses system proxy)");
            }
        }
        found
    }

    // --- helpers ----------------------------------------------------------------

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn dirs_config() -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from(".config"))
    }

    fn write_text(path: &Path, body: &str, mode: RunMode) -> Result<(), AturError> {
        if mode.dry_run {
            crate::help::cli::dry_run(format!(
                "would write {} ({} bytes)",
                path.display(),
                body.len()
            ));
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AturError::io(format!("mkdir {}: {e}", parent.display())))?;
        }
        fs::write(path, body).map_err(|e| AturError::io(format!("write {}: {e}", path.display())))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn strip_atur_block_removes_marked_section() {
            let src = "user_pref(\"a\", 1);\n\
                   // >>> atur-proxy sysproxy browser\n\
                   user_pref(\"network.proxy.type\", 1);\n\
                   // <<< atur-proxy sysproxy browser\n\
                   user_pref(\"b\", 2);\n";
            let out = strip_atur_block(src);
            assert!(out.contains("user_pref(\"a\", 1);"));
            assert!(out.contains("user_pref(\"b\", 2);"));
            assert!(!out.contains("network.proxy.type"));
        }
    }
}

mod apps {
    use super::url::host_port;
    use super::{ProxyEndpoints, RunMode};
    use crate::AturError;
    use clap::ValueEnum;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// Apps with a known proxy configuration surface.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
    pub enum ProxyApp {
        /// Browsers: OS system proxy + Firefox user.js + Chrome policies
        Browser,
        /// Firefox profiles only (`user.js` proxy prefs)
        Firefox,
        /// Chrome/Chromium/Edge: system proxy + managed policy JSON
        Chrome,
        /// Cursor IDE only (`settings.json` + `argv.json`) — does not touch OS default
        Cursor,
        /// Shell env file (`~/.config/atur/proxy.env`) + current process exports
        Env,
        /// `git config --global http.proxy` / `https.proxy`
        Git,
        /// `npm config` `proxy` / `https-proxy` / `noproxy`
        Npm,
        /// `~/.curlrc` `proxy=`
        Curl,
        /// `~/.wgetrc` `http_proxy` / `https_proxy`
        Wget,
        /// `~/.cargo/config.toml` `[http] proxy`
        Cargo,
    }

    impl ProxyApp {
        pub fn all() -> &'static [ProxyApp] {
            &[
                Self::Browser,
                Self::Firefox,
                Self::Chrome,
                Self::Cursor,
                Self::Env,
                Self::Git,
                Self::Npm,
                Self::Curl,
                Self::Wget,
                Self::Cargo,
            ]
        }

        pub fn id(self) -> &'static str {
            match self {
                Self::Browser => "browser",
                Self::Firefox => "firefox",
                Self::Chrome => "chrome",
                Self::Cursor => "cursor",
                Self::Env => "env",
                Self::Git => "git",
                Self::Npm => "npm",
                Self::Curl => "curl",
                Self::Wget => "wget",
                Self::Cargo => "cargo",
            }
        }

        pub fn summary(self) -> &'static str {
            match self {
                Self::Browser => "All browsers (system + Firefox + Chrome/Chromium policies)",
                Self::Firefox => "Firefox only (profile user.js proxy prefs)",
                Self::Chrome => "Chrome/Chromium/Edge (system proxy + policy JSON)",
                Self::Cursor => {
                    "Cursor IDE only (settings.json + argv.json; does not set OS default)"
                }
                Self::Env => "User env file (~/.config/atur/proxy.env) for HTTP_PROXY/HTTPS_PROXY",
                Self::Git => "Git global http.proxy / https.proxy",
                Self::Npm => "npm config proxy / https-proxy / noproxy",
                Self::Curl => "~/.curlrc proxy= line",
                Self::Wget => "~/.wgetrc http_proxy / https_proxy",
                Self::Cargo => "~/.cargo/config.toml [http] proxy",
            }
        }

        pub fn options_help(self) -> &'static str {
            match self {
                Self::Browser => super::browser::options_help(),
                Self::Firefox => {
                    "Writes network.proxy.* prefs into each Firefox profile user.js.\n  \
                 Restart Firefox after changes."
                }
                Self::Chrome => {
                    "Sets OS system proxy (what Chrome uses by default) and writes\n  \
                 ProxyMode fixed_servers policy under ~/.config/*/policies/managed/."
                }
                Self::Cursor => {
                    "App-scoped only — does not change the OS system proxy.\n  \
                 Writes http.proxy / http.proxySupport=override / http.noProxy to\n  \
                 ~/.config/Cursor/User/settings.json and proxy-server into ~/.cursor/argv.json.\n  \
                 Restart Cursor after set/unset. Some pinned TLS paths still bypass MITM."
                }
                Self::Env => {
                    "Writes export lines for HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY.\n  \
                 Source with:  . \"$HOME/.config/atur/proxy.env\""
                }
                Self::Git => {
                    "Sets git --global http.proxy and https.proxy.\n  \
                 Also respects NO_PROXY via http.noproxy when provided."
                }
                Self::Npm => {
                    "Sets npm config proxy, https-proxy, and optionally noproxy.\n  \
                 Requires `npm` on PATH."
                }
                Self::Curl => {
                    "Updates ~/.curlrc `proxy = <url>` (creates file if missing).\n  \
                 HTTPS uses the same HTTP proxy URL (CONNECT)."
                }
                Self::Wget => "Updates ~/.wgetrc http_proxy= and https_proxy= keys.",
                Self::Cargo => {
                    "Sets [http] proxy in ~/.cargo/config.toml (creates dirs/file as needed)."
                }
            }
        }
    }

    pub fn list_apps() {
        use crate::help::cli::{cmd, dim, paint, print_header, println_cmd_example, value};

        print_header("Available apps");
        anstream::println!(
            "{}",
            paint(dim(), "(atur-proxy sysproxy app … — tab-complete <APP>)")
        );
        anstream::println!();
        for app in ProxyApp::all() {
            anstream::println!(
                "  {:<8}  {}",
                paint(cmd(), app.id()),
                paint(value(), app.summary())
            );
        }
        anstream::println!();
        print_header("examples");
        println_cmd_example("atur-proxy sysproxy app show browser");
        println_cmd_example("atur-proxy sysproxy app set browser --http http://127.0.0.1:8080");
        println_cmd_example("atur-proxy sysproxy app set cursor --http http://127.0.0.1:8080");
        println_cmd_example("atur-proxy sysproxy app set firefox --http http://127.0.0.1:8080");
        println_cmd_example("atur-proxy sysproxy app unset chrome");
    }

    pub fn show_app(app: ProxyApp) -> Result<(), AturError> {
        use crate::help::cli::{print_header, println_kv};

        print_header(format!("app · {}", app.id()));
        println_kv("summary", app.summary());
        print_header("options");
        for line in app.options_help().lines() {
            anstream::println!("  {line}");
        }
        print_header("current");
        match app {
            ProxyApp::Browser => super::browser::show(),
            ProxyApp::Firefox => super::browser::show_firefox_only(),
            ProxyApp::Chrome => super::browser::show_chrome_only(),
            ProxyApp::Cursor => show_cursor(),
            ProxyApp::Env => show_env(),
            ProxyApp::Git => show_git(),
            ProxyApp::Npm => show_npm(),
            ProxyApp::Curl => show_curl(),
            ProxyApp::Wget => show_wget(),
            ProxyApp::Cargo => show_cargo(),
        }
    }

    pub fn set_app(app: ProxyApp, ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        match app {
            ProxyApp::Browser => super::browser::set(ep, mode),
            ProxyApp::Firefox => super::browser::set_firefox_only(ep, mode),
            ProxyApp::Chrome => super::browser::set_chrome_only(ep, mode),
            ProxyApp::Cursor => set_cursor(ep, mode),
            ProxyApp::Env => set_env(ep, mode),
            ProxyApp::Git => set_git(ep, mode),
            ProxyApp::Npm => set_npm(ep, mode),
            ProxyApp::Curl => set_curl(ep, mode),
            ProxyApp::Wget => set_wget(ep, mode),
            ProxyApp::Cargo => set_cargo(ep, mode),
        }
    }

    pub fn unset_app(app: ProxyApp, mode: RunMode) -> Result<(), AturError> {
        match app {
            ProxyApp::Browser => super::browser::unset(mode),
            ProxyApp::Firefox => super::browser::unset_firefox_only(mode),
            ProxyApp::Chrome => super::browser::unset_chrome_only(mode),
            ProxyApp::Cursor => unset_cursor(mode),
            ProxyApp::Env => unset_env(mode),
            ProxyApp::Git => unset_git(mode),
            ProxyApp::Npm => unset_npm(mode),
            ProxyApp::Curl => unset_curl(mode),
            ProxyApp::Wget => unset_wget(mode),
            ProxyApp::Cargo => unset_cargo(mode),
        }
    }

    // --- cursor -----------------------------------------------------------------

    fn cursor_settings_path() -> PathBuf {
        dirs_config()
            .join("Cursor")
            .join("User")
            .join("settings.json")
    }

    fn cursor_argv_path() -> PathBuf {
        home_dir().join(".cursor").join("argv.json")
    }

    fn show_cursor() -> Result<(), AturError> {
        let settings = cursor_settings_path();
        println!("  settings: {}", settings.display());
        if settings.is_file() {
            match fs::read_to_string(&settings) {
                Ok(body) => match serde_json::from_str::<serde_json::Value>(&body) {
                    Ok(v) => {
                        for key in ["http.proxy", "http.proxySupport", "http.noProxy"] {
                            match v.get(key) {
                                Some(val) => println!("    {key} = {val}"),
                                None => println!("    {key} = (unset)"),
                            }
                        }
                    }
                    Err(_) => println!("    (settings.json present but not valid JSON)"),
                },
                Err(e) => println!("    (read error: {e})"),
            }
        } else {
            println!("    (file not present)");
        }

        let argv = cursor_argv_path();
        println!("  argv: {}", argv.display());
        if argv.is_file() {
            let body = fs::read_to_string(&argv).unwrap_or_default();
            let mut found = false;
            for line in body.lines() {
                if line.contains("\"proxy-server\"") {
                    println!("    {}", line.trim());
                    found = true;
                }
            }
            if !found {
                println!("    proxy-server = (unset)");
            }
        } else {
            println!("    (file not present)");
        }
        println!("  note: app-scoped only — OS system proxy is left unchanged");
        Ok(())
    }

    fn set_cursor(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let settings_path = cursor_settings_path();
        let existing = if settings_path.is_file() {
            fs::read_to_string(&settings_path).unwrap_or_else(|_| "{\n}\n".to_owned())
        } else {
            "{\n}\n".to_owned()
        };
        let mut obj: serde_json::Map<String, serde_json::Value> =
            match serde_json::from_str(&existing) {
                Ok(serde_json::Value::Object(m)) => m,
                Ok(_) => serde_json::Map::new(),
                Err(_) => serde_json::Map::new(),
            };
        obj.insert(
            "http.proxy".into(),
            serde_json::Value::String(ep.http.clone()),
        );
        obj.insert(
            "http.proxySupport".into(),
            serde_json::Value::String("override".into()),
        );
        obj.insert(
            "http.noProxy".into(),
            serde_json::Value::String(ep.no_proxy.clone()),
        );
        let next = serde_json::to_string_pretty(&serde_json::Value::Object(obj))
            .map_err(|e| AturError::io(format!("serialize Cursor settings: {e}")))?
            + "\n";
        write_text(&settings_path, &next, mode)?;
        crate::help::cli::print_ok(format!("cursor: {}", settings_path.display()));

        let (host, port) = host_port(&ep.http)?;
        let proxy_server = format!("{host}:{port}");
        let argv_path = cursor_argv_path();
        let argv_body = if argv_path.is_file() {
            fs::read_to_string(&argv_path).unwrap_or_default()
        } else {
            "{\n}\n".to_owned()
        };
        let argv_next = upsert_jsonc_string_key(&argv_body, "proxy-server", Some(&proxy_server));
        write_text(&argv_path, &argv_next, mode)?;
        crate::help::cli::print_ok(format!(
            "cursor: {} (proxy-server={proxy_server})",
            argv_path.display()
        ));
        crate::help::cli::print_dim("cursor: OS system proxy unchanged — restart Cursor to apply");
        Ok(())
    }

    fn unset_cursor(mode: RunMode) -> Result<(), AturError> {
        let settings_path = cursor_settings_path();
        if settings_path.is_file() {
            let existing = fs::read_to_string(&settings_path).unwrap_or_default();
            if let Ok(serde_json::Value::Object(mut obj)) = serde_json::from_str(&existing) {
                obj.remove("http.proxy");
                obj.remove("http.proxySupport");
                obj.remove("http.noProxy");
                let next = serde_json::to_string_pretty(&serde_json::Value::Object(obj))
                    .map_err(|e| AturError::io(format!("serialize Cursor settings: {e}")))?
                    + "\n";
                write_text(&settings_path, &next, mode)?;
                crate::help::cli::print_ok(format!(
                    "cursor: cleared proxy keys in {}",
                    settings_path.display()
                ));
            } else {
                println!("cursor: settings.json not valid JSON (left untouched)");
            }
        } else {
            println!("cursor: settings already unset");
        }

        let argv_path = cursor_argv_path();
        if argv_path.is_file() {
            let body = fs::read_to_string(&argv_path).unwrap_or_default();
            let next = upsert_jsonc_string_key(&body, "proxy-server", None);
            write_text(&argv_path, &next, mode)?;
            crate::help::cli::print_ok(format!(
                "cursor: cleared proxy-server in {}",
                argv_path.display()
            ));
        } else {
            println!("cursor: argv already unset");
        }
        crate::help::cli::print_dim("cursor: restart Cursor to apply");
        Ok(())
    }

    /// Upsert or remove a top-level `"key": "value"` in JSONC (// comments ok).
    fn upsert_jsonc_string_key(existing: &str, key: &str, value: Option<&str>) -> String {
        let needle = format!("\"{key}\"");
        let mut out: Vec<String> = Vec::new();
        let mut replaced = false;
        for line in existing.lines() {
            if line.contains(&needle) {
                if let Some(v) = value {
                    let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                    let comma = if line.trim_end().ends_with(',') {
                        ","
                    } else {
                        ""
                    };
                    out.push(format!("{indent}\"{key}\": \"{v}\"{comma}"));
                    replaced = true;
                }
                continue;
            }
            out.push(line.to_owned());
        }

        if let Some(v) = value {
            if !replaced {
                if let Some(idx) = out.iter().rposition(|l| l.trim() == "}") {
                    // Ensure previous property line has a trailing comma.
                    if let Some(prev_idx) = (0..idx).rev().find(|&i| {
                        let t = out[i].trim();
                        !t.is_empty() && !t.starts_with("//") && t != "{"
                    }) {
                        let prev = out[prev_idx].trim_end().to_owned();
                        if !prev.ends_with(',') && prev != "{" {
                            let indent: String = out[prev_idx]
                                .chars()
                                .take_while(|c| c.is_whitespace())
                                .collect();
                            out[prev_idx] = format!("{indent}{},", prev.trim_start());
                        }
                    }
                    out.insert(idx, format!("\t\"{key}\": \"{v}\""));
                } else {
                    out = vec!["{".into(), format!("\t\"{key}\": \"{v}\""), "}".into()];
                }
            }
        }

        // Drop a trailing comma on the last property before `}` (strict JSON).
        if let Some(brace) = out.iter().rposition(|l| l.trim() == "}") {
            if let Some(prev_idx) = (0..brace).rev().find(|&i| {
                let t = out[i].trim();
                !t.is_empty() && !t.starts_with("//")
            }) {
                let trimmed = out[prev_idx].trim_end();
                if trimmed.ends_with(',') {
                    let indent: String = out[prev_idx]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .collect();
                    out[prev_idx] =
                        format!("{indent}{}", trimmed.trim_start().trim_end_matches(','));
                }
            }
        }

        let mut s = out.join("\n");
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    }

    // --- env --------------------------------------------------------------------

    fn env_file_path() -> PathBuf {
        dirs_config().join("atur").join("proxy.env")
    }

    fn dirs_config() -> PathBuf {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from(".config"))
    }

    fn show_env() -> Result<(), AturError> {
        let path = env_file_path();
        println!("  file: {}", path.display());
        if path.is_file() {
            let body = fs::read_to_string(&path)
                .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
            for line in body.lines() {
                println!("  {line}");
            }
        } else {
            println!("  (file not present)");
        }
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
        ] {
            match std::env::var(key) {
                Ok(v) => println!("  env {key}={v}"),
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn set_env(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let path = env_file_path();
        let body = format!(
            "# Generated by atur-proxy sysproxy — source from your shell\n\
         export HTTP_PROXY={h}\n\
         export HTTPS_PROXY={s}\n\
         export ALL_PROXY={h}\n\
         export http_proxy={h}\n\
         export https_proxy={s}\n\
         export NO_PROXY={n}\n\
         export no_proxy={n}\n",
            h = shell_quote(&ep.http),
            s = shell_quote(&ep.https),
            n = shell_quote(&ep.no_proxy),
        );
        write_text(&path, &body, mode)?;
        println!("wrote {}", path.display());
        println!("source with: . {}", path.display());
        Ok(())
    }

    fn unset_env(mode: RunMode) -> Result<(), AturError> {
        let path = env_file_path();
        if mode.dry_run {
            crate::help::cli::dry_run(format!("would remove {}", path.display()));
            return Ok(());
        }
        if path.is_file() {
            fs::remove_file(&path)
                .map_err(|e| AturError::io(format!("remove {}: {e}", path.display())))?;
            crate::help::cli::print_ok(format!("removed {}", path.display()));
        } else {
            crate::help::cli::print_dim(format!("already unset ({})", path.display()));
        }
        Ok(())
    }

    fn shell_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\\''"))
    }

    // --- git --------------------------------------------------------------------

    fn show_git() -> Result<(), AturError> {
        for key in ["http.proxy", "https.proxy", "http.noproxy"] {
            match run_capture(&["git", "config", "--global", "--get", key]) {
                Ok(v) => println!("  {key}={v}"),
                Err(_) => println!("  {key}=(unset)"),
            }
        }
        Ok(())
    }

    fn set_git(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        run_or_dry(mode, &["git", "config", "--global", "http.proxy", &ep.http])?;
        run_or_dry(
            mode,
            &["git", "config", "--global", "https.proxy", &ep.https],
        )?;
        if !ep.no_proxy.is_empty() {
            run_or_dry(
                mode,
                &["git", "config", "--global", "http.noproxy", &ep.no_proxy],
            )?;
        }
        println!("git: http.proxy={} https.proxy={}", ep.http, ep.https);
        Ok(())
    }

    fn unset_git(mode: RunMode) -> Result<(), AturError> {
        for key in ["http.proxy", "https.proxy", "http.noproxy"] {
            let args = ["git", "config", "--global", "--unset", key];
            if mode.dry_run {
                crate::help::cli::dry_run(args.join(" "));
                continue;
            }
            let _ = run_status(&args);
        }
        crate::help::cli::print_ok("git: proxy keys unset (global)");
        Ok(())
    }

    // --- npm --------------------------------------------------------------------

    fn show_npm() -> Result<(), AturError> {
        for key in ["proxy", "https-proxy", "noproxy"] {
            match run_capture(&["npm", "config", "get", key]) {
                Ok(v) if v != "null" && !v.is_empty() => println!("  {key}={v}"),
                _ => println!("  {key}=(unset)"),
            }
        }
        Ok(())
    }

    fn set_npm(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        require_bin("npm")?;
        run_or_dry(mode, &["npm", "config", "set", "proxy", &ep.http])?;
        run_or_dry(mode, &["npm", "config", "set", "https-proxy", &ep.https])?;
        if !ep.no_proxy.is_empty() {
            run_or_dry(mode, &["npm", "config", "set", "noproxy", &ep.no_proxy])?;
        }
        println!("npm: proxy={} https-proxy={}", ep.http, ep.https);
        Ok(())
    }

    fn unset_npm(mode: RunMode) -> Result<(), AturError> {
        require_bin("npm")?;
        for key in ["proxy", "https-proxy", "noproxy"] {
            let args = ["npm", "config", "delete", key];
            if mode.dry_run {
                crate::help::cli::dry_run(args.join(" "));
                continue;
            }
            let _ = run_status(&args);
        }
        crate::help::cli::print_ok("npm: proxy keys deleted");
        Ok(())
    }

    // --- curl -------------------------------------------------------------------

    fn curlrc_path() -> PathBuf {
        home_dir().join(".curlrc")
    }

    fn show_curl() -> Result<(), AturError> {
        let path = curlrc_path();
        println!("  file: {}", path.display());
        if let Ok(body) = fs::read_to_string(&path) {
            for line in body.lines() {
                if line.trim_start().starts_with("proxy") {
                    println!("  {line}");
                }
            }
        } else {
            println!("  (no ~/.curlrc)");
        }
        Ok(())
    }

    fn set_curl(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let path = curlrc_path();
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let filtered: String = existing
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("proxy") || t.starts_with("# atur-proxy"))
            })
            .map(|l| format!("{l}\n"))
            .collect();
        let body = format!(
            "{filtered}# atur-proxy sysproxy\nproxy = {url}\n",
            url = ep.http
        );
        write_text(&path, &body, mode)?;
        println!("curl: proxy={} ({})", ep.http, path.display());
        Ok(())
    }

    fn unset_curl(mode: RunMode) -> Result<(), AturError> {
        let path = curlrc_path();
        if !path.is_file() {
            println!("curl: already unset");
            return Ok(());
        }
        let existing = fs::read_to_string(&path)
            .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
        let filtered: String = existing
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("proxy") || t.starts_with("# atur-proxy"))
            })
            .map(|l| format!("{l}\n"))
            .collect();
        write_text(&path, &filtered, mode)?;
        println!("curl: proxy line removed from {}", path.display());
        Ok(())
    }

    // --- wget -------------------------------------------------------------------

    fn wgetrc_path() -> PathBuf {
        home_dir().join(".wgetrc")
    }

    fn show_wget() -> Result<(), AturError> {
        let path = wgetrc_path();
        println!("  file: {}", path.display());
        if let Ok(body) = fs::read_to_string(&path) {
            for line in body.lines() {
                let t = line.trim_start();
                if t.starts_with("http_proxy")
                    || t.starts_with("https_proxy")
                    || t.starts_with("use_proxy")
                {
                    println!("  {line}");
                }
            }
        } else {
            println!("  (no ~/.wgetrc)");
        }
        Ok(())
    }

    fn set_wget(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let path = wgetrc_path();
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let filtered: String = existing
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("http_proxy")
                    || t.starts_with("https_proxy")
                    || t.starts_with("use_proxy")
                    || t.starts_with("# atur-proxy"))
            })
            .map(|l| format!("{l}\n"))
            .collect();
        let body = format!(
            "{filtered}# atur-proxy sysproxy\nuse_proxy = on\nhttp_proxy = {h}\nhttps_proxy = {s}\n",
            h = ep.http,
            s = ep.https
        );
        write_text(&path, &body, mode)?;
        println!("wget: http_proxy={} ({})", ep.http, path.display());
        Ok(())
    }

    fn unset_wget(mode: RunMode) -> Result<(), AturError> {
        let path = wgetrc_path();
        if !path.is_file() {
            println!("wget: already unset");
            return Ok(());
        }
        let existing = fs::read_to_string(&path)
            .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
        let filtered: String = existing
            .lines()
            .filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("http_proxy")
                    || t.starts_with("https_proxy")
                    || t.starts_with("use_proxy")
                    || t.starts_with("# atur-proxy"))
            })
            .map(|l| format!("{l}\n"))
            .collect();
        write_text(&path, &filtered, mode)?;
        println!("wget: proxy keys removed from {}", path.display());
        Ok(())
    }

    // --- cargo ------------------------------------------------------------------

    fn cargo_config_path() -> PathBuf {
        home_dir().join(".cargo").join("config.toml")
    }

    fn show_cargo() -> Result<(), AturError> {
        let path = cargo_config_path();
        println!("  file: {}", path.display());
        if let Ok(body) = fs::read_to_string(&path) {
            let mut in_http = false;
            for line in body.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_http = t == "[http]";
                } else if in_http && t.starts_with("proxy") {
                    println!("  [http] {t}");
                }
            }
        } else {
            println!("  (no ~/.cargo/config.toml)");
        }
        Ok(())
    }

    fn set_cargo(ep: &ProxyEndpoints, mode: RunMode) -> Result<(), AturError> {
        let path = cargo_config_path();
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let next = upsert_toml_http_proxy(&existing, Some(&ep.http));
        write_text(&path, &next, mode)?;
        println!("cargo: [http] proxy={} ({})", ep.http, path.display());
        Ok(())
    }

    fn unset_cargo(mode: RunMode) -> Result<(), AturError> {
        let path = cargo_config_path();
        if !path.is_file() {
            println!("cargo: already unset");
            return Ok(());
        }
        let existing = fs::read_to_string(&path)
            .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
        let next = upsert_toml_http_proxy(&existing, None);
        write_text(&path, &next, mode)?;
        println!("cargo: [http] proxy removed from {}", path.display());
        Ok(())
    }

    /// Minimal TOML edit: set or clear `[http] proxy = "…"` without a full parser.
    fn upsert_toml_http_proxy(existing: &str, proxy: Option<&str>) -> String {
        let mut out = String::new();
        let mut in_http = false;
        let mut http_seen = false;
        let mut proxy_written = false;
        let mut last_was_blank = false;

        for line in existing.lines() {
            let t = line.trim();
            if t.starts_with('[') {
                if in_http && !proxy_written {
                    if let Some(p) = proxy {
                        out.push_str(&format!("proxy = \"{p}\"\n"));
                        proxy_written = true;
                    }
                }
                in_http = t == "[http]";
                if in_http {
                    http_seen = true;
                }
                out.push_str(line);
                out.push('\n');
                last_was_blank = false;
                continue;
            }
            if in_http && t.starts_with("proxy") {
                if let Some(p) = proxy {
                    out.push_str(&format!("proxy = \"{p}\"\n"));
                    proxy_written = true;
                }
                // skip old proxy line when unsetting
                continue;
            }
            out.push_str(line);
            out.push('\n');
            last_was_blank = t.is_empty();
        }

        if in_http && !proxy_written {
            if let Some(p) = proxy {
                out.push_str(&format!("proxy = \"{p}\"\n"));
                proxy_written = true;
            }
        }

        if !http_seen {
            if let Some(p) = proxy {
                if !out.is_empty() && !last_was_blank && !out.ends_with('\n') {
                    out.push('\n');
                }
                if !out.is_empty() && !out.ends_with("\n\n") {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push('\n');
                }
                out.push_str("[http]\n");
                out.push_str(&format!("proxy = \"{p}\"\n"));
                let _ = proxy_written;
            }
        }

        out
    }

    // --- helpers ----------------------------------------------------------------

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn write_text(path: &Path, body: &str, mode: RunMode) -> Result<(), AturError> {
        if mode.dry_run {
            crate::help::cli::dry_run(format!(
                "would write {} ({} bytes)",
                path.display(),
                body.len()
            ));
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AturError::io(format!("mkdir {}: {e}", parent.display())))?;
        }
        fs::write(path, body).map_err(|e| AturError::io(format!("write {}: {e}", path.display())))
    }

    fn require_bin(name: &str) -> Result<(), AturError> {
        if which(name).is_none() {
            return Err(AturError::process_with_hint(
                format!("`{name}` not found on PATH"),
                format!("install {name}, or use a different app (atur-proxy sysproxy app list)"),
            ));
        }
        Ok(())
    }

    fn which(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            None
        })
    }

    fn run_or_dry(mode: RunMode, args: &[&str]) -> Result<(), AturError> {
        if mode.dry_run {
            crate::help::cli::dry_run(args.join(" "));
            return Ok(());
        }
        run_status(args)?;
        Ok(())
    }

    fn run_status(args: &[&str]) -> Result<(), AturError> {
        let (bin, rest) = args
            .split_first()
            .ok_or_else(|| AturError::process("empty command"))?;
        let status = Command::new(bin)
            .args(rest)
            .status()
            .map_err(|e| AturError::process(format!("failed to run `{bin}`: {e}")))?;
        if !status.success() {
            return Err(AturError::process(format!(
                "`{}` exited with {}",
                args.join(" "),
                status
            )));
        }
        Ok(())
    }

    fn run_capture(args: &[&str]) -> Result<String, AturError> {
        let (bin, rest) = args
            .split_first()
            .ok_or_else(|| AturError::process("empty command"))?;
        let out = Command::new(bin)
            .args(rest)
            .output()
            .map_err(|e| AturError::process(format!("failed to run `{bin}`: {e}")))?;
        if !out.status.success() {
            return Err(AturError::process(format!("`{}` failed", args.join(" "))));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Resolve endpoints from CLI flags / config listen.
    pub fn resolve_endpoints(
        http: Option<&str>,
        https: Option<&str>,
        no_proxy: Option<&str>,
        listen_fallback: Option<&str>,
    ) -> Result<ProxyEndpoints, AturError> {
        resolve_endpoints_with_socks(http, https, None, no_proxy, listen_fallback, None)
    }

    pub fn resolve_endpoints_with_socks(
        http: Option<&str>,
        https: Option<&str>,
        socks: Option<&str>,
        no_proxy: Option<&str>,
        listen_fallback: Option<&str>,
        socks_listen_fallback: Option<&str>,
    ) -> Result<ProxyEndpoints, AturError> {
        let default = match listen_fallback {
            Some(listen) => Some(super::url::listen_to_proxy_url(listen)?),
            None => None,
        };
        let http = match http {
            Some(v) => super::url::normalize_proxy_url(v)?,
            None => default.clone().ok_or_else(|| {
                AturError::config_with_hint(
                    "missing --http (and no listen to derive from)",
                    "atur-proxy sysproxy app set browser\n  \
                 or: atur-proxy sysproxy app set browser --http http://127.0.0.1:8080",
                )
            })?,
        };
        let https = match https {
            Some(v) => super::url::normalize_proxy_url(v)?,
            None => http.clone(),
        };
        let socks = match socks {
            Some(v) => super::url::normalize_socks_url(v)?,
            None => match socks_listen_fallback {
                Some(listen) => {
                    let u = super::url::listen_to_proxy_url(listen)?;
                    // listen_to_proxy_url yields http:// — convert to socks5://
                    let (h, p) = super::url::host_port(&u)?;
                    format!("socks5://{h}:{p}")
                }
                None => {
                    let (h, _) = super::url::host_port(&http)?;
                    format!("socks5://{h}:1080")
                }
            },
        };
        let no_proxy = no_proxy.unwrap_or("localhost,127.0.0.1,::1").to_owned();
        Ok(ProxyEndpoints {
            http,
            https,
            no_proxy,
            socks,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn upsert_adds_http_section() {
            let next = upsert_toml_http_proxy("", Some("http://127.0.0.1:8080"));
            assert!(next.contains("[http]"));
            assert!(next.contains("proxy = \"http://127.0.0.1:8080\""));
        }

        #[test]
        fn upsert_replaces_existing_proxy() {
            let src = "[http]\nproxy = \"old\"\nmultiplexing = false\n";
            let next = upsert_toml_http_proxy(src, Some("http://127.0.0.1:9"));
            assert!(next.contains("proxy = \"http://127.0.0.1:9\""));
            assert!(next.contains("multiplexing = false"));
            assert!(!next.contains("\"old\""));
        }

        #[test]
        fn upsert_removes_proxy() {
            let src = "[http]\nproxy = \"http://x:1\"\n";
            let next = upsert_toml_http_proxy(src, None);
            assert!(!next.contains("proxy"));
            assert!(next.contains("[http]"));
        }

        #[test]
        fn app_ids_match_value_enum() {
            for app in ProxyApp::all() {
                assert!(!app.id().is_empty());
                assert!(!app.summary().is_empty());
            }
        }

        #[test]
        fn upsert_jsonc_sets_and_clears_proxy_server() {
            let src = "{\n\t\"enable-crash-reporter\": true\n}\n";
            let set = upsert_jsonc_string_key(src, "proxy-server", Some("127.0.0.1:8080"));
            assert!(set.contains("\"proxy-server\": \"127.0.0.1:8080\""));
            assert!(set.contains("\"enable-crash-reporter\": true"));
            let cleared = upsert_jsonc_string_key(&set, "proxy-server", None);
            assert!(!cleared.contains("proxy-server"));
            assert!(cleared.contains("enable-crash-reporter"));
        }
    }
}

pub use apps::ProxyApp;

/// Shared HTTP/HTTPS endpoints applied to system or an app.
#[derive(Debug, Clone)]
pub struct ProxyEndpoints {
    pub http: String,
    pub https: String,
    pub no_proxy: String,
    /// Optional SOCKS5 URL (`socks5://host:port`); empty = leave OS SOCKS unchanged.
    pub socks: String,
}

#[derive(Debug, Clone, Copy)]
pub struct RunMode {
    pub dry_run: bool,
}

/// System / app proxy helper (does not start the dataplane).
#[derive(Debug, Args)]
#[command(
    about = "Set or clear HTTP/HTTPS proxy on the OS or specific apps",
    styles = clap_styles(),
    after_help = "Examples:\n  \
        atur-proxy sysproxy status\n  \
        atur-proxy sysproxy set --http http://127.0.0.1:8080\n  \
        atur-proxy sysproxy set --dry-run\n  \
        atur-proxy sysproxy unset\n  \
        atur-proxy sysproxy services\n  \
        atur-proxy sysproxy app list\n  \
        atur-proxy sysproxy app set browser --http http://127.0.0.1:8080\n  \
        atur-proxy sysproxy app set cursor --http http://127.0.0.1:8080\n  \
        atur-proxy sysproxy app show browser\n  \
        atur-proxy sysproxy app set firefox --http 127.0.0.1:8080\n  \
        atur-proxy sysproxy app unset chrome\n"
)]
pub struct SysproxyCli {
    #[command(subcommand)]
    pub cmd: SysproxyCmd,
}

#[derive(Debug, Subcommand)]
pub enum SysproxyCmd {
    /// Show current OS system proxy settings
    Status {
        /// macOS network service name (default: Wi-Fi / first service)
        #[arg(long)]
        service: Option<String>,
    },
    /// Set OS system HTTP/HTTPS proxy (GNOME gsettings / macOS networksetup)
    Set {
        /// HTTP proxy URL (default: config listen, else 0.0.0.0:8080 → http://127.0.0.1:8080)
        #[arg(long)]
        http: Option<String>,
        /// HTTPS proxy URL (default: same as --http)
        #[arg(long)]
        https: Option<String>,
        /// SOCKS5 proxy URL (sets GNOME/macOS SOCKS when provided)
        #[arg(long)]
        socks: Option<String>,
        /// Comma-separated bypass hosts
        #[arg(long, default_value = "localhost,127.0.0.1,::1")]
        no_proxy: String,
        /// macOS network service (see `sysproxy services`)
        #[arg(long)]
        service: Option<String>,
        /// Also write ~/.config/atur/proxy.env
        #[arg(long)]
        also_env: bool,
        /// Print actions without applying
        #[arg(long)]
        dry_run: bool,
        /// Config used to derive default proxy URL from `http_proxy.listen`
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Disable OS system HTTP/HTTPS proxy
    Unset {
        #[arg(long)]
        service: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// List macOS network services (for `--service`)
    Services,
    /// Per-application proxy backends
    App {
        #[command(subcommand)]
        cmd: AppCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum AppCmd {
    /// List apps with known proxy options
    List,
    /// Show options + current settings for one app
    Show {
        #[arg(value_enum)]
        app: ProxyApp,
    },
    /// Point an app at an HTTP/HTTPS proxy
    Set {
        /// One or more apps (e.g. `browser` or `firefox chrome`)
        #[arg(value_enum, num_args = 1.., value_name = "APP")]
        apps: Vec<ProxyApp>,
        #[arg(long)]
        http: Option<String>,
        #[arg(long)]
        https: Option<String>,
        /// SOCKS5 for Chrome policy / FoxyProxy (default: 127.0.0.1:1080)
        #[arg(long)]
        socks: Option<String>,
        #[arg(long, default_value = "localhost,127.0.0.1,::1")]
        no_proxy: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Clear an app's proxy settings
    Unset {
        /// One or more apps (e.g. `browser` or `firefox chrome`)
        #[arg(value_enum, num_args = 1.., value_name = "APP")]
        apps: Vec<ProxyApp>,
        #[arg(long)]
        dry_run: bool,
    },
}

pub async fn run(cli: SysproxyCli) -> Result<(), AturError> {
    match cli.cmd {
        SysproxyCmd::Status { service } => os::status(service.as_deref()),
        SysproxyCmd::Services => os::list_network_services(),
        SysproxyCmd::Set {
            http,
            https,
            socks,
            no_proxy,
            service,
            also_env,
            dry_run,
            config,
        } => {
            let listen = load_listen(config.as_deref()).await?;
            let mut ep = apps::resolve_endpoints(
                http.as_deref(),
                https.as_deref(),
                Some(no_proxy.as_str()),
                listen.as_deref(),
            )?;
            if let Some(s) = socks {
                ep.socks = url::normalize_socks_url(&s)?;
            }
            let mode = RunMode { dry_run };
            os::set(&ep, service.as_deref(), mode)?;
            if also_env {
                apps::set_app(ProxyApp::Env, &ep, mode)?;
            }
            Ok(())
        }
        SysproxyCmd::Unset { service, dry_run } => {
            os::unset(service.as_deref(), RunMode { dry_run })
        }
        SysproxyCmd::App { cmd } => match cmd {
            AppCmd::List => {
                apps::list_apps();
                Ok(())
            }
            AppCmd::Show { app } => apps::show_app(app),
            AppCmd::Set {
                apps,
                http,
                https,
                socks,
                no_proxy,
                dry_run,
                config,
            } => {
                let (http_listen, socks_listen) = load_listens(config.as_deref()).await?;
                let ep = apps::resolve_endpoints_with_socks(
                    http.as_deref(),
                    https.as_deref(),
                    socks.as_deref(),
                    Some(no_proxy.as_str()),
                    http_listen.as_deref(),
                    socks_listen.as_deref(),
                )?;
                let mode = RunMode { dry_run };
                for app in dedupe_apps(apps) {
                    apps::set_app(app, &ep, mode)?;
                }
                Ok(())
            }
            AppCmd::Unset { apps, dry_run } => {
                let mode = RunMode { dry_run };
                for app in dedupe_apps(apps) {
                    apps::unset_app(app, mode)?;
                }
                Ok(())
            }
        },
    }
}

fn dedupe_apps(apps: Vec<ProxyApp>) -> Vec<ProxyApp> {
    let mut out = Vec::with_capacity(apps.len());
    for app in apps {
        if !out.contains(&app) {
            out.push(app);
        }
    }
    out
}

async fn load_listen(config: Option<&std::path::Path>) -> Result<Option<String>, AturError> {
    Ok(load_listens(config).await?.0)
}

async fn load_listens(
    config: Option<&std::path::Path>,
) -> Result<(Option<String>, Option<String>), AturError> {
    let path = match config {
        Some(p) => {
            if !p.is_file() {
                return Ok((None, None));
            }
            p.to_path_buf()
        }
        None => {
            let soft = crate::help::config::default_config_path();
            if soft.is_file() {
                soft
            } else {
                return Ok((
                    Some(crate::help::config::DEFAULT_HTTP_LISTEN.to_owned()),
                    Some(crate::help::config::DEFAULT_SOCKS_LISTEN.to_owned()),
                ));
            }
        }
    };
    let conf = AturConf::load_from_path(&path).await?;
    Ok((Some(conf.http_proxy.listen), Some(conf.socks_proxy.listen)))
}
