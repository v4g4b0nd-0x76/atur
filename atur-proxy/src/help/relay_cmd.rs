//! `atur-proxy relay setup` — deploy the traffic Worker and the Apps Script hop.
//!
//! The DNS worker only resolves names. This worker carries bytes (WebSocket TCP
//! tunnel, plus an encrypted fetch fallback). Same `RELAY_KEY` as DNS.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::{Args, Subcommand, ValueHint};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, print_warn, println_cmd_example, println_kv,
};
use crate::help::complete_vals::RelayModeArg;
use crate::help::config::default_config_path;
use crate::help::traffic_relay::{self, CheckRow};

#[derive(Debug, Args)]
#[command(
    name = "relay",
    about = "Traffic relay through a Cloudflare Worker (optional Google Apps Script hop)",
    styles = clap_styles(),
    arg_required_else_help = true,
    after_help = "Examples:\n  \
        atur-proxy relay setup worker --deploy\n  \
        atur-proxy relay setup worker --url https://relay.yourdomain.com --mode auto\n  \
        atur-proxy relay setup worker --direct example.org --no-sni-front\n  \
        atur-proxy relay setup apps-script --print-script\n  \
        atur-proxy relay setup apps-script --url 'https://script.google.com/macros/s/.../exec'\n  \
        atur-proxy relay check\n  \
        atur-proxy relay qa --url https://relay.yourdomain.com\n  \
        atur-proxy --relay cf --relay-worker-url https://relay.yourdomain.com\n"
)]
pub struct RelayCli {
    #[command(subcommand)]
    pub cmd: RelayCmd,
}

#[derive(Debug, Subcommand)]
pub enum RelayCmd {
    /// Print, deploy, or save the proxy Worker / Apps Script
    Setup {
        #[command(subcommand)]
        cmd: SetupCmd,
    },
    /// Probe the saved Worker: health, auth, TCP tunnel, encrypted fetch
    #[command(
        visible_aliases = ["qa", "qc"],
        after_help = "Examples:\n  \
            atur-proxy relay check\n  \
            atur-proxy relay qa\n  \
            atur-proxy relay qc --url https://relay.yourdomain.com --key \"$RELAY_KEY\"\n  \
            atur-proxy relay check -c ~/.config/atur/atur.toml\n"
    )]
    Check {
        /// Worker origin (default: worker_url in atur.toml)
        #[arg(long, value_hint = ValueHint::Url)]
        url: Option<String>,
        /// Base64 AES-256-GCM key (default: key in atur.toml)
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// Apps Script URL to probe instead of script_urls in atur.toml
        #[arg(long, value_hint = ValueHint::Url)]
        script_url: Option<String>,
        #[arg(long, short = 'c', value_name = "FILE", value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SetupCmd {
    /// Cloudflare Worker that tunnels TCP and fetches HTTP
    #[command(after_help = "Examples:\n  \
        atur-proxy relay setup worker --deploy\n  \
        atur-proxy relay setup worker --url https://relay.yourdomain.com --mode cf\n  \
        atur-proxy relay setup worker --mode chain --no-check\n  \
        atur-proxy relay setup worker --front-ip 216.239.38.120 --front-sni www.google.com\n  \
        atur-proxy relay setup worker --direct example.org --direct .internal\n  \
        atur-proxy relay setup worker --no-sni-front\n  \
        atur-proxy relay setup worker --print-script\n")]
    Worker {
        /// Public origin to save (your domain, or the workers.dev URL from --deploy)
        #[arg(long, value_hint = ValueHint::Url)]
        url: Option<String>,
        /// Base64 AES-256-GCM key (default: existing relay key, else a new one)
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        /// `auto` (Worker, else script), `cf` (Worker only), or `chain` (script only)
        #[arg(long, value_enum, value_name = "MODE")]
        mode: Option<RelayModeArg>,
        /// `wrangler deploy` this Worker, store RELAY_KEY, save the URL, then check it
        #[arg(long)]
        deploy: bool,
        /// Google frontend IP for YouTube/Google and the script hop
        #[arg(long, value_name = "IP")]
        front_ip: Option<String>,
        /// TLS SNI when the script hop is dialed through the Google frontend
        #[arg(long, value_name = "HOST")]
        front_sni: Option<String>,
        /// Host that always dials clearnet (repeatable; exact or suffix). Replaces the saved list.
        #[arg(long, value_name = "HOST")]
        direct: Vec<String>,
        /// Send Google and YouTube through the relay instead of the Google frontend
        #[arg(long)]
        no_sni_front: bool,
        /// Save the URL and options without probing the Worker
        #[arg(long)]
        no_check: bool,
        /// Print the Worker script
        #[arg(long)]
        print_script: bool,
        #[arg(long, short = 'c', value_name = "FILE", value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
    /// Apps Script that only forwards opaque blobs to the Worker
    #[command(after_help = "Examples:\n  \
        atur-proxy relay setup apps-script --print-script\n  \
        atur-proxy relay setup apps-script --worker-url https://relay.yourdomain.com/fetch\n  \
        atur-proxy relay setup apps-script --url 'https://script.google.com/macros/s/.../exec'\n")]
    AppsScript {
        /// Deployed /exec URL (saved into atur.toml)
        #[arg(long, value_hint = ValueHint::Url)]
        url: Option<String>,
        /// Worker /fetch URL written into the setup notes (Script Property CF_PROXY_URL)
        #[arg(long, value_hint = ValueHint::Url)]
        worker_url: Option<String>,
        #[arg(long)]
        print_script: bool,
        #[arg(long, short = 'c', value_name = "FILE", value_hint = ValueHint::FilePath)]
        config: Option<PathBuf>,
    },
}

pub fn run(cli: RelayCli) -> Result<(), AturError> {
    match cli.cmd {
        RelayCmd::Setup { cmd } => setup(cmd),
        RelayCmd::Check {
            url,
            key,
            script_url,
            config,
        } => {
            let path = config.unwrap_or_else(default_config_path);
            let saved = load_relay(&path);
            let url = url.unwrap_or(saved.worker_url);
            let key = key.unwrap_or(saved.key);
            let scripts = match script_url {
                Some(u) => vec![u],
                None => saved.script_urls,
            };
            print_header("traffic relay check");
            let report = block_on(traffic_relay::qc(&url, &key, &scripts))?;
            finish_qc(report)
        }
    }
}

fn setup(cmd: SetupCmd) -> Result<(), AturError> {
    match cmd {
        SetupCmd::Worker {
            url,
            key,
            mode,
            deploy,
            front_ip,
            front_sni,
            direct,
            no_sni_front,
            no_check,
            print_script,
            config,
        } => {
            let path = config.unwrap_or_else(default_config_path);
            let mut saved = load_relay(&path);
            print_header("traffic relay Worker");
            print_dim("This is not the DNS worker. It tunnels bytes.");
            let key = key.unwrap_or_else(|| {
                if saved.key.is_empty() {
                    atur_dns::generate_relay_key()
                } else {
                    saved.key.clone()
                }
            });
            println_kv("RELAY_KEY", &key);
            if print_script {
                println!("\n{}", atur_dns::RELAY_PROXY_WORKER_JS);
            }
            let mut deployed = None;
            if deploy {
                deployed = Some(deploy_worker(&key)?);
                println_kv("deployed", deployed.as_deref().unwrap_or(""));
            }
            let touched = mode.is_some()
                || front_ip.is_some()
                || front_sni.is_some()
                || !direct.is_empty()
                || no_sni_front;
            let mut sample_rejected = false;
            let chosen = match url.as_deref() {
                Some(u) if !traffic_relay::is_placeholder(u) => {
                    Some(u.trim_end_matches('/').to_string())
                }
                Some(u) => match deployed.as_deref() {
                    Some(live) => {
                        print_warn(format!(
                            "{u} is a sample hostname; using the deployed Worker"
                        ));
                        Some(live.to_string())
                    }
                    None => {
                        print_warn(format!("{u} is a sample hostname. It was not saved."));
                        println_cmd_example("atur-proxy relay setup worker --deploy");
                        sample_rejected = true;
                        None
                    }
                },
                None => deployed.clone(),
            };
            apply_relay_opts(&mut saved, mode, front_ip, front_sni, &direct, no_sni_front);
            if let Some(url) = chosen {
                saved.worker_url = url;
                saved.key = key;
                if saved.mode.is_empty() {
                    saved.mode = "auto".into();
                }
                write_relay(&path, &saved)?;
                print_ok(format!("relay worker saved → {}", path.display()));
                println_kv("mode", &saved.mode);
                println_kv("ws", format!("{}/ws", saved.worker_url));
                println_kv("fetch", format!("{}/fetch", saved.worker_url));
                if no_check {
                    print_dim("skipped check (--no-check). Run: atur-proxy relay check");
                    return Ok(());
                }
                print_header("traffic relay check");
                let mut report = block_on(traffic_relay::qc(
                    &saved.worker_url,
                    &saved.key,
                    &saved.script_urls,
                ))?;
                if deploy && traffic_relay::qc_failed(&report) {
                    print_dim("secret may still be propagating; checking again");
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    report = block_on(traffic_relay::qc(
                        &saved.worker_url,
                        &saved.key,
                        &saved.script_urls,
                    ))?;
                }
                return finish_qc(report);
            }
            if touched && !sample_rejected {
                if saved.key.is_empty() {
                    saved.key = key;
                }
                if saved.mode.is_empty() {
                    saved.mode = "auto".into();
                }
                write_relay(&path, &saved)?;
                print_ok(format!("relay options saved → {}", path.display()));
                println_kv("mode", &saved.mode);
                return Ok(());
            }
            if sample_rejected {
                return Ok(());
            }
            print_dim("Deploy and check in one step (needs `wrangler login`):");
            println_cmd_example("atur-proxy relay setup worker --deploy");
            print_dim("Or save a domain you already bound, then check it:");
            println_cmd_example("atur-proxy relay setup worker --url https://relay.yourdomain.com");
            Ok(())
        }
        SetupCmd::AppsScript {
            url,
            worker_url,
            print_script,
            config,
        } => {
            let path = config.unwrap_or_else(default_config_path);
            let mut saved = load_relay(&path);
            print_header("traffic relay Apps Script");
            print_dim("The script does not fetch the target. It forwards one encrypted blob.");
            let fetch_url = worker_url.unwrap_or_else(|| {
                if saved.worker_url.is_empty() {
                    "https://<your-worker>/fetch".into()
                } else {
                    format!("{}/fetch", saved.worker_url.trim_end_matches('/'))
                }
            });
            println_kv("CF_PROXY_URL", &fetch_url);
            print_dim(
                "Script property CF_PROXY_URL = that value. Deploy as Web app, access Anyone.",
            );
            if print_script {
                println!("\n{}", atur_dns::RELAY_PROXY_GOOGLE_SCRIPT_JS);
            } else {
                println_cmd_example("atur-proxy relay setup apps-script --print-script");
            }
            if let Some(url) = url {
                let url = url.trim().to_string();
                if !saved.script_urls.iter().any(|u| u == &url) {
                    saved.script_urls.push(url);
                }
                if saved.mode.is_empty() || saved.mode == "cf" {
                    saved.mode = "chain".into();
                }
                write_relay(&path, &saved)?;
                print_ok(format!("apps script hop saved → {}", path.display()));
            }
            Ok(())
        }
    }
}

fn apply_relay_opts(
    saved: &mut RelaySaved,
    mode: Option<RelayModeArg>,
    front_ip: Option<String>,
    front_sni: Option<String>,
    direct: &[String],
    no_sni_front: bool,
) {
    if let Some(mode) = mode {
        saved.mode = mode.as_str().to_string();
    }
    if let Some(ip) = front_ip {
        saved.front_ip = ip;
    }
    if let Some(sni) = front_sni {
        saved.front_sni = sni;
    }
    if !direct.is_empty() {
        saved.direct = direct.to_vec();
    }
    if no_sni_front {
        saved.sni_front = false;
    }
}

fn finish_qc(rows: Vec<CheckRow>) -> Result<(), AturError> {
    for row in &rows {
        let line = row.to_string();
        if row.ok {
            print_ok(line);
        } else {
            print_warn(line);
        }
    }
    if traffic_relay::qc_failed(&rows) {
        Err(AturError::io("relay check failed"))
    } else {
        print_ok("relay check passed");
        Ok(())
    }
}

fn block_on<F: std::future::Future>(fut: F) -> Result<F::Output, AturError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AturError::process(format!("runtime: {e}")))?;
    Ok(rt.block_on(fut))
}

fn deploy_worker(key: &str) -> Result<String, AturError> {
    let tool = find_wrangler()?;
    let dir = std::env::temp_dir().join(format!("atur-relay-{}", std::process::id()));
    std::fs::create_dir_all(&dir)
        .map_err(|e| AturError::io(format!("mkdir {}: {e}", dir.display())))?;
    let script = dir.join("worker.js");
    let toml = dir.join("wrangler.toml");
    std::fs::write(&script, atur_dns::RELAY_PROXY_WORKER_JS)
        .map_err(|e| AturError::io(format!("write {}: {e}", script.display())))?;
    std::fs::write(
        &toml,
        "name = \"atur-relay-proxy\"\nmain = \"worker.js\"\ncompatibility_date = \"2024-11-01\"\nworkers_dev = true\n",
    )
    .map_err(|e| AturError::io(format!("write {}: {e}", toml.display())))?;

    print_dim("deploying atur-relay-proxy (wrangler login required)");
    let deployed = run_wrangler(&tool, &dir, &["deploy", "--config", "wrangler.toml"], None)?;
    let url = workers_dev_url(&deployed).ok_or_else(|| {
        AturError::io_with_hint(
            "wrangler deploy finished without a workers.dev URL",
            deployed,
        )
    })?;
    print_dim("storing RELAY_KEY on the Worker");
    run_wrangler(
        &tool,
        &dir,
        &["secret", "put", "RELAY_KEY", "--config", "wrangler.toml"],
        Some(key.as_bytes()),
    )?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(url)
}

fn workers_dev_url(output: &str) -> Option<String> {
    let re = regex::Regex::new(r"https://[a-zA-Z0-9.-]+\.workers\.dev").ok()?;
    re.find(output)
        .map(|m| m.as_str().trim_end_matches('/').to_string())
}

enum Wrangler {
    Bin,
    Npx,
}

fn find_wrangler() -> Result<Wrangler, AturError> {
    if Command::new("wrangler")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Ok(Wrangler::Bin);
    }
    if Command::new("npx")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Ok(Wrangler::Npx);
    }
    Err(AturError::config_with_hint(
        "wrangler is not installed",
        "npm i -g wrangler && wrangler login\n           then: atur-proxy relay setup worker --deploy",
    ))
}

fn run_wrangler(
    tool: &Wrangler,
    dir: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<String, AturError> {
    let (bin, full) = match tool {
        Wrangler::Bin => (
            "wrangler".to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ),
        Wrangler::Npx => {
            let mut full = vec!["--yes".into(), "wrangler".into()];
            full.extend(args.iter().map(|s| (*s).to_string()));
            ("npx".to_string(), full)
        }
    };
    let mut cmd = Command::new(&bin);
    cmd.args(&full).current_dir(dir);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| AturError::io(format!("spawn {bin}: {e}")))?;
    if let Some(bytes) = stdin_bytes {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .map_err(|e| AturError::io(format!("wrangler stdin: {e}")))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AturError::io(format!("wrangler: {e}")))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(AturError::io_with_hint(
            format!("wrangler {} failed", args.first().unwrap_or(&"")),
            text.trim(),
        ));
    }
    Ok(text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RelaySaved {
    mode: String,
    worker_url: String,
    key: String,
    script_urls: Vec<String>,
    front_ip: String,
    front_sni: String,
    direct: Vec<String>,
    sni_front: bool,
}

impl Default for RelaySaved {
    fn default() -> Self {
        Self {
            mode: String::new(),
            worker_url: String::new(),
            key: String::new(),
            script_urls: Vec::new(),
            front_ip: String::new(),
            front_sni: String::new(),
            direct: Vec::new(),
            sni_front: true,
        }
    }
}

fn load_relay(path: &Path) -> RelaySaved {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return RelaySaved::default();
    };
    parse_relay(&raw)
}

fn parse_relay(raw: &str) -> RelaySaved {
    let mut saved = RelaySaved::default();
    let mut in_relay = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_relay = t == "[relay]";
            continue;
        }
        if !in_relay || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = unquote(v.trim());
        match k {
            "mode" => saved.mode = v,
            "worker_url" => saved.worker_url = v,
            "key" => saved.key = v,
            "script_urls" => saved.script_urls = parse_string_array(&v),
            "front_ip" => saved.front_ip = v,
            "front_sni" => saved.front_sni = v,
            "direct" => saved.direct = parse_string_array(&v),
            "sni_front" => saved.sni_front = !v.eq_ignore_ascii_case("false"),
            _ => {}
        }
    }
    saved
}

fn parse_string_array(v: &str) -> Vec<String> {
    let inner = v.trim().trim_start_matches('[').trim_end_matches(']');
    if inner.trim().is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|p| unquote(p.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn unquote(v: &str) -> String {
    let t = v.trim().trim_end_matches(',');
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        t.to_string()
    }
}

fn write_relay(path: &Path, saved: &RelaySaved) -> Result<(), AturError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| AturError::io(format!("mkdir {}: {e}", parent.display())))?;
        }
    }
    let mut body = if path.is_file() {
        strip_relay(&std::fs::read_to_string(path).map_err(|e| AturError::io(e.to_string()))?)
    } else {
        "# atur.toml — managed sections may be rewritten by CLI helpers\n".into()
    };
    if !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str("\n# --- atur traffic relay (managed) ---\n[relay]\n");
    body.push_str(&format!("mode = \"{}\"\n", escape(&saved.mode)));
    body.push_str(&format!("worker_url = \"{}\"\n", escape(&saved.worker_url)));
    body.push_str(&format!("key = \"{}\"\n", escape(&saved.key)));
    let urls: Vec<String> = saved
        .script_urls
        .iter()
        .map(|u| format!("\"{}\"", escape(u)))
        .collect();
    body.push_str(&format!("script_urls = [{}]\n", urls.join(", ")));
    let front_ip = if saved.front_ip.is_empty() {
        "216.239.38.120"
    } else {
        saved.front_ip.as_str()
    };
    let front_sni = if saved.front_sni.is_empty() {
        "www.google.com"
    } else {
        saved.front_sni.as_str()
    };
    body.push_str(&format!("front_ip = \"{}\"\n", escape(front_ip)));
    body.push_str(&format!("front_sni = \"{}\"\n", escape(front_sni)));
    body.push_str(&format!("sni_front = {}\n", saved.sni_front));
    let direct: Vec<String> = saved
        .direct
        .iter()
        .map(|h| format!("\"{}\"", escape(h)))
        .collect();
    body.push_str(&format!("direct = [{}]\n", direct.join(", ")));
    std::fs::write(path, body).map_err(|e| AturError::io(format!("write {}: {e}", path.display())))
}

fn strip_relay(raw: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in raw.lines() {
        let t = line.trim();
        if t == "[relay]" || t.starts_with("[relay.") || t.starts_with("[[relay.") {
            skipping = true;
            continue;
        }
        if t.starts_with("# --- atur traffic relay") {
            continue;
        }
        if skipping {
            if t.starts_with('[') && !t.starts_with("[relay") && !t.starts_with("[[relay") {
                skipping = false;
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_section_roundtrip() {
        let raw = "\
[http_proxy]\nlisten = \"127.0.0.1:8080\"\n\n\
[relay]\nmode = \"auto\"\nworker_url = \"https://relay.example.com\"\n\
key = \"abc\"\nscript_urls = [\"https://script.google.com/a\", \"https://script.google.com/b\"]\n";
        let saved = parse_relay(raw);
        assert_eq!(saved.mode, "auto");
        assert_eq!(saved.worker_url, "https://relay.example.com");
        assert_eq!(saved.script_urls.len(), 2);
        assert!(saved.sni_front);
        let with_opts = "\
[relay]\nmode = \"cf\"\nfront_ip = \"1.2.3.4\"\nfront_sni = \"www.google.com\"\n\
sni_front = false\ndirect = [\"example.org\", \".internal\"]\n";
        let opts = parse_relay(with_opts);
        assert_eq!(opts.mode, "cf");
        assert_eq!(opts.front_ip, "1.2.3.4");
        assert!(!opts.sni_front);
        assert_eq!(opts.direct, vec!["example.org", ".internal"]);
        let stripped = strip_relay(raw);
        assert!(stripped.contains("[http_proxy]"));
        assert!(!stripped.contains("worker_url"));
    }

    #[test]
    fn deploy_output_url_is_workers_dev() {
        let text = "Published atur-relay-proxy\n  https://atur-relay-proxy.example.workers.dev\n";
        assert_eq!(
            workers_dev_url(text).as_deref(),
            Some("https://atur-relay-proxy.example.workers.dev")
        );
        assert!(workers_dev_url("no url here").is_none());
    }
}
