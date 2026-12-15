//! `atur-proxy dns …` — secure DNS setup, resolve, autotune, local DoH.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use atur_dns::discovery::{
    EMBEDDED_SOURCES, pack_path, parse_sources, update_from_feed, update_from_sources,
};
use atur_dns::local_doh::{advertise_url, hosts_line, serve_http};
use atur_dns::{
    DnsConfig, RELAY_GOOGLE_SCRIPT_JS, RELAY_WORKER_JS, Resolver, SOURCES_TOML, generate_relay_key,
};
use clap::{Args, Subcommand, ValueHint};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, println_cmd_example, println_kv,
};
use crate::help::complete_vals::DnsProfileArg;
use crate::help::config::AturConf;
use crate::help::dns_runtime;
use crate::help::wait_anim::with_wait_async;

#[derive(Debug, Args)]
#[command(
    name = "dns",
    about = "Secure DNS: DoH, Cloudflare Worker, autotune, local DoH for VPNs",
    styles = clap_styles(),
    arg_required_else_help = true,
    after_help = "Examples:\n  \
        atur-proxy dns gen-key\n  \
        atur-proxy dns setup worker\n  \
        atur-proxy dns autotune --country IR --apply\n  \
        atur-proxy dns setup doh-bind\n  \
        atur-proxy dns resolve example.com\n  \
        atur-proxy dns serve\n"
)]
pub struct DnsCli {
    #[command(subcommand)]
    pub cmd: DnsCmd,
}

#[derive(Debug, Subcommand)]
pub enum DnsCmd {
    /// Show active DNS config / runtime status
    Status {
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Resolve a hostname through atur-dns
    Resolve {
        host: String,
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Compare system DNS vs atur-dns
    Test {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        autotune: bool,
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Detect country, race resolvers, optionally write conf
    Autotune {
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        apply: bool,
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Manage host→IP overrides
    Override {
        #[command(subcommand)]
        cmd: OverrideCmd,
        #[arg(long, short = 'c', global = true, value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Refresh resolver pack from feed or sources.toml
    Update {
        #[arg(
            long,
            help = "Rebuild from embedded sources.toml instead of dns-latest feed"
        )]
        from_sources: bool,
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// List / probe discovered resolvers
    Resolvers {
        #[command(subcommand)]
        cmd: ResolversCmd,
        #[arg(long, short = 'c', global = true, value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Guided setup helpers
    Setup {
        #[command(subcommand)]
        cmd: SetupCmd,
        #[arg(long, short = 'c', global = true, value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Print a new AES-256-GCM relay key (base64)
    GenKey,
    /// Run local DoH listener (not port 53)
    Serve {
        #[arg(long, short = 'c', value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
        #[arg(long)]
        bind: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum OverrideCmd {
    Set { entry: String },
    Unset { host: String },
    List,
}

#[derive(Debug, Subcommand)]
pub enum ResolversCmd {
    List,
    Probe,
}

#[derive(Debug, Subcommand)]
pub enum SetupCmd {
    /// Write seed IP-literal DoH URLs into conf
    Doh,
    /// Print Worker script + custom-domain checklist; optional --url/--key
    Worker {
        #[arg(long, value_hint = ValueHint::Url)]
        url: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        print_script: bool,
    },
    /// Print Apps Script hop and optionally record URL
    AppsScript {
        #[arg(long, value_hint = ValueHint::Url)]
        url: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        print_script: bool,
    },
    /// Apply iran | china | secure profile
    Profile {
        #[arg(value_enum)]
        name: DnsProfileArg,
    },
    /// Enable local DoH bind + print Windscribe-ready URL
    DohBind {
        #[arg(long)]
        bind: Option<String>,
    },
}

pub async fn run(cli: DnsCli) -> Result<(), AturError> {
    match cli.cmd {
        DnsCmd::GenKey => {
            println!("{}", generate_relay_key());
            Ok(())
        }
        DnsCmd::Status { config } => {
            let conf = load_dns_conf(config.as_deref()).await?;
            print_header("atur-dns status");
            println_kv("enabled", conf.enabled.to_string());
            println_kv("profile", &conf.profile);
            println_kv("secure_only", conf.secure_only.to_string());
            println_kv("doh", conf.doh.len().to_string());
            println_kv("relays", conf.relays.len().to_string());
            println_kv(
                "local_doh",
                format!("{} ({})", conf.local_doh.enabled, conf.local_doh.bind),
            );
            if let Some(cc) = &conf.detected_country {
                println_kv("detected_country", cc);
            }
            if conf.enabled {
                let res = Resolver::from_config(conf).await.map_err(map_dns)?;
                for line in res.status_lines() {
                    print_dim(line);
                }
            }
            Ok(())
        }
        DnsCmd::Resolve { host, config } => {
            let conf = load_dns_conf(config.as_deref()).await?;
            let mut conf = conf;
            conf.enabled = true;
            let res = Resolver::from_config(conf).await.map_err(map_dns)?;
            let ans = res.lookup_host(&host).await.map_err(map_dns)?;
            print_header(format!("resolve {host}"));
            println_kv("backend", &ans.backend);
            println_kv("rtt_ms", ans.rtt_ms.to_string());
            for ip in &ans.ips {
                println_kv("ip", ip.to_string());
            }
            Ok(())
        }
        DnsCmd::Test {
            host,
            autotune,
            config,
        } => {
            let host = host.unwrap_or_else(|| "example.com".into());
            print_header("dns test");
            let sys = system_ips(&host);
            println_kv("system", format!("{:?}", sys));
            let mut conf = load_dns_conf(config.as_deref()).await?;
            conf.enabled = true;
            match Resolver::from_config(conf).await {
                Ok(res) => match res.lookup_host(&host).await {
                    Ok(ans) => {
                        println_kv("atur-dns", format!("{:?} via {}", ans.ips, ans.backend));
                        if let (Ok(s), Some(a)) = (&sys, ans.ips.first()) {
                            if !s.is_empty() && !s.contains(a) {
                                print_dim(
                                    "note: system and atur-dns disagree (possible ISP poison)",
                                );
                            }
                        }
                    }
                    Err(e) => println_kv("atur-dns", format!("ERR {e}")),
                },
                Err(e) => println_kv("atur-dns", format!("ERR {e}")),
            }
            if autotune {
                run_autotune_inner(None, false, config.as_deref()).await?;
            }
            Ok(())
        }
        DnsCmd::Autotune {
            country,
            apply,
            config,
        } => run_autotune_inner(country.as_deref(), apply, config.as_deref()).await,
        DnsCmd::Override { cmd, config } => {
            let path = conf_path(config.as_deref());
            let mut full = load_full_conf(Some(&path)).await?;
            match cmd {
                OverrideCmd::Set { entry } => {
                    if !full.dns.overrides.iter().any(|e| e == &entry) {
                        full.dns.overrides.push(entry.clone());
                    }
                    write_dns_section(&path, &full.dns)?;
                    print_ok(format!("override set: {entry}"));
                }
                OverrideCmd::Unset { host } => {
                    full.dns.overrides.retain(|e| {
                        !e.to_ascii_lowercase()
                            .starts_with(&(host.to_ascii_lowercase() + "="))
                            && !e
                                .to_ascii_lowercase()
                                .starts_with(&(host.to_ascii_lowercase() + ":"))
                    });
                    write_dns_section(&path, &full.dns)?;
                    print_ok(format!("override unset: {host}"));
                }
                OverrideCmd::List => {
                    print_header("overrides");
                    if full.dns.overrides.is_empty() {
                        print_dim("(none)");
                    }
                    for e in &full.dns.overrides {
                        println!("  {e}");
                    }
                }
            }
            Ok(())
        }
        DnsCmd::Update {
            from_sources,
            config,
        } => {
            let conf = load_dns_conf(config.as_deref()).await?;
            let dest = pack_path(conf.assets_dir.as_deref());
            let (pack, feed_err) = with_wait_async("updating DNS resolver pack…", || async {
                if from_sources {
                    let sources = parse_sources(EMBEDDED_SOURCES).map_err(map_dns)?;
                    let pack = update_from_sources(&sources, &dest)
                        .await
                        .map_err(map_dns)?;
                    Ok::<_, AturError>((pack, None))
                } else {
                    match update_from_feed(&conf.feed_url, &dest).await {
                        Ok(p) => Ok((p, None)),
                        Err(e) => {
                            let sources = parse_sources(SOURCES_TOML).map_err(map_dns)?;
                            let pack = update_from_sources(&sources, &dest)
                                .await
                                .map_err(map_dns)?;
                            Ok((pack, Some(e.to_string())))
                        }
                    }
                }
            })
            .await?;
            if let Some(e) = feed_err {
                print_dim(format!("feed failed ({e}); fell back to sources.toml"));
            }
            print_ok(format!(
                "pack → {} ({} resolvers)",
                dest.display(),
                pack.resolvers.len()
            ));
            Ok(())
        }
        DnsCmd::Resolvers { cmd, config } => {
            let conf = load_dns_conf(config.as_deref()).await?;
            let dest = pack_path(conf.assets_dir.as_deref());
            match cmd {
                ResolversCmd::List => {
                    match atur_dns::discovery::load_pack(&dest) {
                        Ok(pack) => {
                            print_header(format!("resolvers ({})", pack.resolvers.len()));
                            for r in pack.resolvers.iter().take(40) {
                                println!(
                                    "  {:4}  {}  {}",
                                    r.score,
                                    r.rtt_ms
                                        .map(|m| format!("{m}ms"))
                                        .unwrap_or_else(|| "-".into()),
                                    r.url
                                );
                            }
                        }
                        Err(_) => {
                            print_dim("no pack yet — run: atur-proxy dns update");
                        }
                    }
                    Ok(())
                }
                ResolversCmd::Probe => {
                    let sources = parse_sources(SOURCES_TOML).map_err(map_dns)?;
                    let pack = update_from_sources(&sources, &dest)
                        .await
                        .map_err(map_dns)?;
                    print_ok(format!("probed → {} resolvers", pack.resolvers.len()));
                    Ok(())
                }
            }
        }
        DnsCmd::Setup { cmd, config } => setup(cmd, config.as_deref()).await,
        DnsCmd::Serve { config, bind } => {
            let mut conf = load_dns_conf(config.as_deref()).await?;
            conf.enabled = true;
            if let Some(b) = bind {
                conf.local_doh.bind = b;
            }
            conf.local_doh.enabled = true;
            let url = advertise_url(&conf.local_doh.bind, conf.local_doh.tls);
            print_header("local DoH");
            println_kv("bind", &conf.local_doh.bind);
            println_kv("url", &url);
            println_kv(
                "hosts",
                hosts_line(&conf.local_doh.hostname, &conf.local_doh.bind),
            );
            print_dim("Ctrl+C to stop");
            let res = Arc::new(Resolver::from_config(conf.clone()).await.map_err(map_dns)?);
            dns_runtime::install_global(Arc::new(arc_swap::ArcSwap::from_pointee(Some(
                res.clone(),
            ))));
            serve_http(&conf.local_doh.bind, res).await.map_err(map_dns)
        }
    }
}

async fn setup(cmd: SetupCmd, config: Option<&Path>) -> Result<(), AturError> {
    let path = conf_path(config);
    let mut full = load_full_conf(Some(&path)).await.unwrap_or_default();
    match cmd {
        SetupCmd::Doh => {
            full.dns.enabled = true;
            full.dns.doh = vec![
                "https://1.1.1.1/dns-query".into(),
                "https://8.8.8.8/dns-query".into(),
                "https://9.9.9.9/dns-query".into(),
            ];
            write_dns_section(&path, &full.dns)?;
            print_ok(format!("wrote seed DoH → {}", path.display()));
            Ok(())
        }
        SetupCmd::Worker {
            url,
            key,
            print_script,
        } => {
            print_header("Cloudflare Worker setup");
            print_dim(
                "1. Create a Worker (prefer custom domain + Orange Cloud; *.workers.dev often blocked in Iran)",
            );
            print_dim("2. Paste assets/relay_worker.js (or --print-script)");
            print_dim("3. Set secret RELAY_KEY to the key below");
            print_dim(
                "4. Deploy, then: atur-proxy dns setup worker --url https://dns.example.com/",
            );
            let key = key.unwrap_or_else(generate_relay_key);
            println_kv("RELAY_KEY", &key);
            if print_script {
                println!("\n{}", RELAY_WORKER_JS);
            } else {
                println_cmd_example("atur-proxy dns setup worker --print-script");
            }
            if let Some(url) = url {
                full.dns.enabled = true;
                full.dns.relays.retain(|r| r.transport != "direct");
                full.dns.relays.push(atur_dns::RelayConfig {
                    transport: "direct".into(),
                    url: url.clone(),
                    key,
                    resolve_manual: true,
                });
                write_dns_section(&path, &full.dns)?;
                print_ok(format!("relay saved → {}", path.display()));
            }
            Ok(())
        }
        SetupCmd::AppsScript {
            url,
            key,
            print_script,
        } => {
            print_header("Google Apps Script hop");
            print_dim("Set Script Property CF_WORKER_URL to your Worker URL");
            if print_script {
                println!("\n{}", RELAY_GOOGLE_SCRIPT_JS);
            } else {
                println_cmd_example("atur-proxy dns setup apps-script --print-script");
            }
            let key = key.unwrap_or_else(|| {
                full.dns
                    .relays
                    .first()
                    .map(|r| r.key.clone())
                    .unwrap_or_else(generate_relay_key)
            });
            if let Some(url) = url {
                full.dns.enabled = true;
                full.dns.relays.push(atur_dns::RelayConfig {
                    transport: "apps_script".into(),
                    url,
                    key,
                    resolve_manual: false,
                });
                write_dns_section(&path, &full.dns)?;
                print_ok(format!("apps_script relay saved → {}", path.display()));
            }
            Ok(())
        }
        SetupCmd::Profile { name } => {
            full.dns.enabled = true;
            full.dns.profile = name.as_str().to_string();
            full.dns.secure_only = true;
            write_dns_section(&path, &full.dns)?;
            print_ok(format!("profile `{name}` → {}", path.display()));
            Ok(())
        }
        SetupCmd::DohBind { bind } => {
            full.dns.enabled = true;
            full.dns.local_doh.enabled = true;
            if let Some(b) = bind {
                full.dns.local_doh.bind = b;
            }
            write_dns_section(&path, &full.dns)?;
            let url = advertise_url(&full.dns.local_doh.bind, full.dns.local_doh.tls);
            print_ok("local DoH enabled");
            println_kv("url", &url);
            println_kv(
                "hosts_line",
                hosts_line(&full.dns.local_doh.hostname, &full.dns.local_doh.bind),
            );
            print_dim("Paste the URL into Windscribe (or similar) custom DoH");
            println_cmd_example("atur-proxy dns serve");
            Ok(())
        }
    }
}

async fn run_autotune_inner(
    country: Option<&str>,
    apply: bool,
    config: Option<&Path>,
) -> Result<(), AturError> {
    let path = conf_path(config);
    let mut full = load_full_conf(Some(&path)).await.unwrap_or_default();
    let pack = atur_dns::discovery::load_pack(&pack_path(full.dns.assets_dir.as_deref())).ok();
    let label = match country {
        Some(c) => format!("autotuning DNS resolvers ({c})…"),
        None => "autotuning DNS resolvers…".into(),
    };
    let report = with_wait_async(&label, || async {
        atur_dns::autotune::run_autotune(country, pack.as_ref(), &full.dns.doh)
            .await
            .map_err(map_dns)
    })
    .await?;
    print_header("autotune");
    println_kv("country", &report.country);
    println_kv("suggested_profile", &report.suggested_profile);
    for (i, r) in report.ranked.iter().take(12).enumerate() {
        println!(
            "  {:>2}. {} {:>5}ms  {}  {}",
            i + 1,
            if r.ok { "OK" } else { "FAIL" },
            r.rtt_ms,
            if r.nofilter { "nofilter" } else { "      " },
            r.url
        );
    }
    if apply {
        atur_dns::autotune::apply_to_config(&mut full.dns, &report);
        full.dns.enabled = true;
        write_dns_section(&path, &full.dns)?;
        print_ok(format!("applied → {}", path.display()));
    } else {
        print_dim("dry-run — pass --apply to write profile + doh list");
    }
    Ok(())
}

fn map_dns(e: atur_dns::DnsError) -> AturError {
    AturError::config(e.to_string())
}

fn conf_path(config: Option<&Path>) -> PathBuf {
    config
        .map(Path::to_path_buf)
        .unwrap_or_else(crate::help::config::default_config_path)
}

async fn load_dns_conf(config: Option<&Path>) -> Result<DnsConfig, AturError> {
    Ok(load_full_conf(config).await?.dns)
}

async fn load_full_conf(config: Option<&Path>) -> Result<AturConf, AturError> {
    let path = conf_path(config);
    if path.is_file() {
        AturConf::load_from_path(&path).await
    } else {
        Ok(AturConf::default())
    }
}

fn write_dns_section(path: &Path, dns: &DnsConfig) -> Result<(), AturError> {
    let mut full = if path.is_file() {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
        toml::from_str::<AturConf>(&raw).unwrap_or_default()
    } else {
        AturConf::default()
    };
    full.dns = dns.clone();
    // Serialize whole conf — AturConf may not implement Serialize.
    // Write a sidecar dns overlay merged by appending [dns] table via json→ manual toml.
    write_atur_conf_with_dns(path, &full)
}

fn write_atur_conf_with_dns(path: &Path, conf: &AturConf) -> Result<(), AturError> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let dns_toml =
        toml::to_string_pretty(&conf.dns).map_err(|e| AturError::config(e.to_string()))?;
    let mut body = if path.is_file() {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| AturError::io(format!("read {}: {e}", path.display())))?;
        // Strip existing [dns] … until next top-level [section] that isn't dns.
        strip_dns_tables(&raw)
    } else {
        String::from("# atur.toml — managed sections may be rewritten by CLI helpers\n\n")
    };
    if !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str("\n# --- atur-dns (managed) ---\n[dns]\n");
    let _ = dns_toml;
    body.push_str(&format_dns_toml(conf.dns.clone())?);
    std::fs::write(path, body)
        .map_err(|e| AturError::io(format!("write {}: {e}", path.display())))?;
    Ok(())
}

fn format_dns_toml(dns: DnsConfig) -> Result<String, AturError> {
    // Serialize as value and prefix
    let value = toml::Value::try_from(&dns).map_err(|e| AturError::config(e.to_string()))?;
    let mut out = String::new();
    emit_toml_table(&mut out, "", &value)?;
    Ok(out)
}

fn emit_toml_table(out: &mut String, prefix: &str, value: &toml::Value) -> Result<(), AturError> {
    let Some(table) = value.as_table() else {
        return Err(AturError::config("dns serialize expected table"));
    };
    // First pass: scalars
    for (k, v) in table {
        if v.as_table().is_some()
            || v.as_array()
                .map(|a| a.iter().any(|x| x.as_table().is_some()))
                .unwrap_or(false)
        {
            continue;
        }
        out.push_str(&format!("{k} = {}\n", value_to_toml(v)));
    }
    // Nested tables
    for (k, v) in table {
        if let Some(t) = v.as_table() {
            if t.values().any(|x| x.as_table().is_some()) || k == "local_doh" {
                let header = if prefix.is_empty() {
                    format!("[dns.{k}]\n")
                } else {
                    format!("[{prefix}.{k}]\n")
                };
                // local_doh is single table
                if !v.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                    out.push('\n');
                    if prefix.is_empty() {
                        out.push_str(&format!("[dns.{k}]\n"));
                    } else {
                        out.push_str(&header);
                    }
                    for (sk, sv) in t {
                        if sv.as_table().is_none() {
                            out.push_str(&format!("{sk} = {}\n", value_to_toml(sv)));
                        }
                    }
                }
            }
        }
        if let Some(arr) = v.as_array() {
            if arr.iter().any(|x| x.as_table().is_some()) {
                for item in arr {
                    out.push('\n');
                    out.push_str(&format!("[[dns.{k}]]\n"));
                    if let Some(t) = item.as_table() {
                        for (sk, sv) in t {
                            out.push_str(&format!("{sk} = {}\n", value_to_toml(sv)));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn value_to_toml(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('\"', "\\\"")),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Array(a) => {
            let parts: Vec<_> = a.iter().map(value_to_toml).collect();
            format!("[{}]", parts.join(", "))
        }
        other => other.to_string(),
    }
}

fn strip_dns_tables(raw: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "[dns]" || trimmed.starts_with("[dns.") || trimmed.starts_with("[[dns.") {
            skipping = true;
            continue;
        }
        if skipping {
            if trimmed.starts_with('[')
                && !trimmed.starts_with("[dns")
                && !trimmed.starts_with("[[dns")
            {
                skipping = false;
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    // Also drop managed comment
    out
}

fn system_ips(host: &str) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    (host, 0u16)
        .to_socket_addrs()
        .map_err(|e| e.to_string())
        .map(|it| it.map(|s| s.ip()).collect())
}
