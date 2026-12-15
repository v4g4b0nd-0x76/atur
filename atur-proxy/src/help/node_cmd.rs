//! `atur-proxy node …` — v2rayN-style nodes, engines, subscriptions.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand, ValueHint};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, println_cmd_example, println_kv,
};
use crate::help::complete_vals::{EngineInstallArg, NodeEngineArg, NodeProtocolArg};
use crate::help::node::engines::{engines_status, resolve_bin};
use crate::help::node::parse::{parse_file_contents, parse_share_line, parse_subscription_body};
use crate::help::node::probe::{
    LatencyProbeOpts, best_node, default_latency_urls, rank_nodes, rank_nodes_with_latency,
};
use crate::help::node::runtime::{connect_isolated, disconnect, fetch_subscription, status_lines};
use crate::help::node::store::{
    EngineKind, Protocol, ensure_dirs, load, save, store_path, upsert_node,
};
use crate::help::wait_anim::{with_wait, with_wait_async};

#[derive(Debug, Args)]
#[command(
    name = "node",
    about = "V2RayN-style nodes: import, subscriptions, Xray/sing-box, test & connect (isolated)",
    styles = clap_styles(),
    arg_required_else_help = true,
    after_help = "Examples:\n  \
        atur-proxy node sub add 'https://…'\n  \
        atur-proxy node test --top 5\n  \
        atur-proxy node test --tcp-only\n  \
        atur-proxy node test --url https://www.cloudflare.com/cdn-cgi/trace\n  \
        atur-proxy node connect --best\n  \
        atur-proxy --upstream 127.0.0.1:11080\n"
)]
pub struct NodeCli {
    #[command(subcommand)]
    pub cmd: NodeCmd,
}

#[derive(Debug, Subcommand)]
pub enum NodeCmd {
    /// List persisted nodes
    List {
        #[arg(long)]
        ok_only: bool,
    },
    /// Import share links from a file or stdin lines
    Import {
        #[arg(long, value_hint = ValueHint::FilePath)]
        file: Option<PathBuf>,
        /// Single share link
        #[arg(long, value_hint = ValueHint::Url)]
        link: Option<String>,
    },
    /// Subscription management
    Sub {
        #[command(subcommand)]
        cmd: SubCmd,
    },
    /// Probe TCP (+ optional HTTP-via-SOCKS) latency for all nodes
    Test {
        #[arg(long, default_value_t = 5)]
        top: usize,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
        /// Skip HTTP latency; TCP connect to node host:port only
        #[arg(long)]
        tcp_only: bool,
        /// Force HTTP latency probe via temporary SOCKS (default: on unless --tcp-only)
        #[arg(long)]
        latency: bool,
        /// Latency URL (repeatable). Default: Cloudflare + Google
        #[arg(long = "url", value_name = "URL", value_hint = ValueHint::Url)]
        urls: Vec<String>,
        /// Max TCP-ok nodes to HTTP-probe [default: 25]
        #[arg(long, default_value_t = 25)]
        latency_limit: usize,
        #[arg(long, default_value_t = 8)]
        latency_timeout_secs: u64,
    },
    /// Start Xray/sing-box SOCKS (isolated) for a node
    Connect {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        best: bool,
        /// Skip HTTP latency when ranking --best
        #[arg(long)]
        tcp_only: bool,
        #[arg(long)]
        latency: bool,
        #[arg(long = "url", value_name = "URL", value_hint = ValueHint::Url)]
        urls: Vec<String>,
        /// System-wide tunnel (requires root + explicit flag)
        #[arg(long)]
        system: bool,
        #[arg(long)]
        i_understand_system_tunnel: bool,
    },
    /// Stop active engine
    Disconnect,
    /// Show active connection / store summary
    Status,
    /// Engine map / binary detection
    Engines {
        #[command(subcommand)]
        cmd: EnginesCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum SubCmd {
    Add {
        #[arg(value_hint = ValueHint::Url)]
        url: String,
        #[arg(long, default_value = "main")]
        name: String,
    },
    List,
    Update {
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum EnginesCmd {
    Status,
    /// Set default engine for a protocol (xray | sing-box)
    Set {
        #[arg(value_enum)]
        protocol: NodeProtocolArg,
        #[arg(value_enum)]
        engine: NodeEngineArg,
    },
    /// Download Xray / sing-box into ~/.local/share/atur/engines/
    Install {
        #[arg(long, value_enum, default_value_t = EngineInstallArg::Both)]
        which: EngineInstallArg,
    },
}

pub async fn run(cli: NodeCli) -> Result<(), AturError> {
    ensure_dirs().map_err(AturError::config)?;
    match cli.cmd {
        NodeCmd::List { ok_only } => {
            let store = load().map_err(AturError::config)?;
            print_header(format!("nodes ({})", store.nodes.len()));
            for n in &store.nodes {
                if ok_only && !n.last_ok {
                    continue;
                }
                println!(
                    "  {}  {:12}  {:>5}ms  {}  {}:{}  {}",
                    n.id,
                    n.protocol.as_str(),
                    n.latency_ms.unwrap_or(0),
                    if n.last_ok { "OK  " } else { "fail" },
                    n.server,
                    n.port,
                    n.name
                );
            }
            Ok(())
        }
        NodeCmd::Import { file, link } => {
            let mut store = load().map_err(AturError::config)?;
            let mut added = 0;
            let had_link = link.is_some();
            let had_file = file.is_some();
            if let Some(link) = link {
                if let Some(n) = parse_share_line(&link) {
                    upsert_node(&mut store, n);
                    added += 1;
                } else {
                    return Err(AturError::config("could not parse --link"));
                }
            }
            if let Some(file) = file {
                let text = std::fs::read_to_string(&file)
                    .map_err(|e| AturError::io(format!("{}: {e}", file.display())))?;
                for n in parse_file_contents(&text) {
                    upsert_node(&mut store, n);
                    added += 1;
                }
            }
            if added == 0 && !had_link && !had_file {
                return Err(AturError::config("pass --file or --link"));
            }
            save(&store).map_err(AturError::config)?;
            print_ok(format!("imported {added} → {}", store_path().display()));
            Ok(())
        }
        NodeCmd::Sub { cmd } => match cmd {
            SubCmd::Add { url, name } => {
                let mut store = load().map_err(AturError::config)?;
                store.subscriptions.retain(|s| s.name != name);
                store
                    .subscriptions
                    .push(crate::help::node::store::Subscription {
                        name: name.clone(),
                        url,
                        last_fetch: String::new(),
                    });
                save(&store).map_err(AturError::config)?;
                print_ok(format!("subscription `{name}` saved"));
                println_cmd_example("atur-proxy node sub update");
                Ok(())
            }
            SubCmd::List => {
                let store = load().map_err(AturError::config)?;
                print_header("subscriptions");
                for s in &store.subscriptions {
                    println!("  {}  {}  ({})", s.name, s.url, s.last_fetch);
                }
                Ok(())
            }
            SubCmd::Update { name } => {
                let mut store = load().map_err(AturError::config)?;
                let subs: Vec<_> = store
                    .subscriptions
                    .iter()
                    .filter(|s| name.as_ref().map(|n| n == &s.name).unwrap_or(true))
                    .cloned()
                    .collect();
                if subs.is_empty() {
                    return Err(AturError::config("no subscriptions — node sub add URL"));
                }
                let mut total = 0;
                for sub in subs {
                    let label = format!("fetching subscription {}…", sub.name);
                    let body = with_wait_async(&label, || async {
                        fetch_subscription(&sub.url)
                            .await
                            .map_err(AturError::config)
                    })
                    .await?;
                    let nodes = parse_subscription_body(&body, &sub.name);
                    total += nodes.len();
                    for n in nodes {
                        upsert_node(&mut store, n);
                    }
                    if let Some(s) = store.subscriptions.iter_mut().find(|s| s.name == sub.name) {
                        s.last_fetch = chrono_now();
                    }
                }
                save(&store).map_err(AturError::config)?;
                print_ok(format!("updated — {total} nodes in store"));
                Ok(())
            }
        },
        NodeCmd::Test {
            top,
            timeout_secs,
            latency,
            tcp_only,
            urls,
            latency_limit,
            latency_timeout_secs,
        } => {
            let mut store = load().map_err(AturError::config)?;
            if store.nodes.is_empty() {
                return Err(AturError::config("no nodes — import or sub update first"));
            }
            // HTTP latency on by default; --tcp-only disables.
            let _ = latency; // clap flag for discoverability / future force-on
            let do_http = !tcp_only;
            print_header(if do_http {
                "probing (TCP + HTTP latency)"
            } else {
                "probing (TCP)"
            });
            if do_http {
                let opts = LatencyProbeOpts {
                    timeout: Duration::from_secs(latency_timeout_secs),
                    http_limit: latency_limit,
                    urls: if urls.is_empty() {
                        default_latency_urls()
                    } else {
                        urls
                    },
                    socks_base: 12100,
                };
                let notes = with_wait_async("probing node latency…", || async {
                    Ok::<_, AturError>(
                        rank_nodes_with_latency(
                            &mut store.nodes,
                            &store.engines,
                            Duration::from_secs(timeout_secs),
                            &opts,
                        )
                        .await,
                    )
                })
                .await?;
                for n in notes {
                    print_dim(n);
                }
            } else {
                with_wait("probing nodes (TCP)…", || {
                    rank_nodes(&mut store.nodes, Duration::from_secs(timeout_secs));
                    Ok::<(), AturError>(())
                })?;
            }
            save(&store).map_err(AturError::config)?;
            for (i, n) in store.nodes.iter().take(top).enumerate() {
                println!(
                    "  {:>2}. {} {:>5}ms  {}  {}",
                    i + 1,
                    if n.last_ok { "OK" } else { "FAIL" },
                    n.latency_ms.unwrap_or(0),
                    n.id,
                    n.name
                );
            }
            Ok(())
        }
        NodeCmd::Connect {
            id,
            best,
            latency: _,
            tcp_only,
            urls,
            system,
            i_understand_system_tunnel,
        } => {
            if system {
                return system_connect(i_understand_system_tunnel).await;
            }
            let mut store = load().map_err(AturError::config)?;
            let node = if best || id.is_none() {
                let need_probe = store.nodes.iter().all(|n| n.latency_ms.is_none())
                    || store.nodes.iter().all(|n| !n.last_ok);
                if need_probe {
                    let do_http = !tcp_only;
                    if do_http {
                        let opts = LatencyProbeOpts {
                            timeout: Duration::from_secs(8),
                            http_limit: 15,
                            urls: if urls.is_empty() {
                                default_latency_urls()
                            } else {
                                urls
                            },
                            socks_base: 12200,
                        };
                        let notes = with_wait_async(
                            "ranking with HTTP latency (cloudflare + google)…",
                            || async {
                                Ok::<_, AturError>(
                                    rank_nodes_with_latency(
                                        &mut store.nodes,
                                        &store.engines,
                                        Duration::from_secs(3),
                                        &opts,
                                    )
                                    .await,
                                )
                            },
                        )
                        .await?;
                        for n in notes.iter().take(5) {
                            print_dim(n);
                        }
                    } else {
                        with_wait("ranking nodes (TCP)…", || {
                            rank_nodes(&mut store.nodes, Duration::from_secs(3));
                            Ok::<(), AturError>(())
                        })?;
                    }
                    save(&store).map_err(AturError::config)?;
                }
                best_node(&store.nodes)
                    .cloned()
                    .ok_or_else(|| AturError::config("no nodes"))?
            } else {
                let id = id.unwrap();
                store
                    .nodes
                    .iter()
                    .find(|n| n.id == id || n.name == id)
                    .cloned()
                    .ok_or_else(|| AturError::config(format!("node `{id}` not found")))?
            };
            let label = format!("connecting {}…", node.name);
            let msg = with_wait_async(&label, || async {
                connect_isolated(&mut store, &node)
                    .await
                    .map_err(AturError::config)
            })
            .await?;
            for line in msg.lines() {
                if line.starts_with("health: FAIL") || line.starts_with("warn:") {
                    print_dim(line);
                } else {
                    print_ok(line);
                }
            }
            println_kv("hint", "run proxy with upstream socks:");
            println_cmd_example("atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5");
            Ok(())
        }
        NodeCmd::Disconnect => {
            let mut store = load().map_err(AturError::config)?;
            disconnect(&mut store).map_err(AturError::config)?;
            print_ok("disconnected");
            Ok(())
        }
        NodeCmd::Status => {
            for line in status_lines().map_err(AturError::config)? {
                println_kv(
                    line.split_once(':').map(|(a, _)| a).unwrap_or("info"),
                    line.split_once(':').map(|(_, b)| b.trim()).unwrap_or(&line),
                );
            }
            Ok(())
        }
        NodeCmd::Engines { cmd } => match cmd {
            EnginesCmd::Status => {
                let store = load().map_err(AturError::config)?;
                print_header("engines");
                for (k, v) in engines_status(&store.engines) {
                    println_kv(k, v);
                }
                println_kv("vmess", &store.engines.vmess);
                println_kv("vless", &store.engines.vless);
                println_kv("hysteria2", &store.engines.hysteria2);
                let _ = resolve_bin(EngineKind::Xray, &store.engines);
                Ok(())
            }
            EnginesCmd::Set { protocol, engine } => {
                let mut store = load().map_err(AturError::config)?;
                let p = Protocol::parse(protocol.as_str()).ok_or_else(|| {
                    AturError::config(format!("unknown protocol `{}`", protocol.as_str()))
                })?;
                let eng = engine.as_str().to_string();
                match p {
                    Protocol::Vmess => store.engines.vmess = eng.clone(),
                    Protocol::Vless => store.engines.vless = eng.clone(),
                    Protocol::Shadowsocks => store.engines.shadowsocks = eng.clone(),
                    Protocol::Trojan => store.engines.trojan = eng.clone(),
                    Protocol::Socks => store.engines.socks = eng.clone(),
                    Protocol::Hysteria2 => store.engines.hysteria2 = eng.clone(),
                    Protocol::Wireguard => store.engines.wireguard = eng.clone(),
                    Protocol::Custom => store.engines.custom = eng.clone(),
                }
                save(&store).map_err(AturError::config)?;
                print_ok(format!("{} → {eng}", p.as_str()));
                Ok(())
            }
            EnginesCmd::Install { which } => {
                crate::help::node::engines::install_engines(which.as_str())
                    .await
                    .map_err(AturError::config)?;
                Ok(())
            }
        },
    }
}

async fn system_connect(flag: bool) -> Result<(), AturError> {
    if !flag {
        return Err(AturError::config_with_hint(
            "system tunnel refused without consent",
            "this changes the host default route / TUN and requires root.\n  \
             re-run with: atur-proxy node connect --best --system --i-understand-system-tunnel\n  \
             prefer isolated mode (default) unless you need whole-device routing",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        return Err(AturError::config(
            "system-wide tunnel is not supported on this OS yet; use isolated mode (default)",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        crate::help::vpn::system_linux::up_with_best_node(flag).await
    }
}

fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}
