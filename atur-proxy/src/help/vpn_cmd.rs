//! `atur-proxy vpn …` — providers + system tunnel + doctor.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueHint};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, println_cmd_example, println_kv,
};
use crate::help::complete_vals::VpnProviderArg;
use crate::help::node::probe::{best_node, rank_nodes};
use crate::help::node::runtime::connect_isolated;
use crate::help::node::store::{load, save};
use crate::help::vpn::doctor;
use crate::help::vpn::providers::{
    all_providers, discover_tunnel_ifaces, mullvad_connect, mullvad_disconnect, which,
    windscribe_connect, windscribe_connect_best, windscribe_disconnect, wireguard_up,
};
use crate::help::wait_anim::{with_wait, with_wait_async};
use std::time::Duration;

#[derive(Debug, Args)]
#[command(
    name = "vpn",
    about = "VPN providers (Windscribe/WireGuard/Mullvad) + optional system tunnel",
    styles = clap_styles(),
    arg_required_else_help = true,
    after_help = "Examples:\n  \
        atur-proxy vpn providers\n  \
        atur-proxy vpn up --node-best\n  \
        atur-proxy vpn up --node-best\n  \
        atur-proxy vpn up --provider windscribe --best\n  \
        atur-proxy vpn up --system --i-understand-system-tunnel\n  \
        atur-proxy vpn doctor\n"
)]
pub struct VpnCli {
    #[command(subcommand)]
    pub cmd: VpnCmd,
}

#[derive(Debug, Subcommand)]
pub enum VpnCmd {
    /// List legacy providers and install status
    Providers,
    /// Bring up a provider or best v2ray node (isolated by default)
    Up {
        #[arg(long, value_enum)]
        provider: Option<VpnProviderArg>,
        /// Alias: connect best ranked v2ray node (isolated)
        #[arg(long)]
        node_best: bool,
        /// Provider best-location (Windscribe: latency-ranked `connect best`)
        #[arg(long)]
        best: bool,
        /// Country / city / nickname (Windscribe). Use `best` or pass `--best`
        #[arg(long)]
        location: Option<String>,
        /// WireGuard conf path (provider=wireguard)
        #[arg(long, value_hint = ValueHint::FilePath)]
        conf: Option<PathBuf>,
        /// Existing TUN/utun name (provider=generic-iface)
        #[arg(long, value_hint = ValueHint::Other)]
        iface: Option<String>,
        /// System-wide / netns path (Linux; requires consent + root)
        #[arg(long)]
        system: bool,
        /// Consent for `--system` netns/TUN path (Linux, root)
        #[arg(long)]
        i_understand_system_tunnel: bool,
        /// After netns setup, spawn atur-proxy inside the ns (Linux, root)
        #[arg(long)]
        in_ns: bool,
    },
    /// Tear down provider / node engine / netns
    Down {
        #[arg(long, value_enum)]
        provider: Option<VpnProviderArg>,
    },
    /// Status of providers + active node
    Status,
    /// Diagnose helpers / netns / engines
    Doctor,
}

pub async fn run(cli: VpnCli) -> Result<(), AturError> {
    match cli.cmd {
        VpnCmd::Providers => {
            print_header("vpn providers");
            for p in all_providers() {
                let st = if p.detect_installed() {
                    "installed"
                } else {
                    "missing"
                };
                println_kv(p.name(), st);
                print_dim(format!("  {}", p.login_hint()));
            }
            print_dim("v2ray nodes: atur-proxy node … (isolated SOCKS by default)");
            Ok(())
        }
        VpnCmd::Up {
            provider,
            node_best,
            best,
            location,
            conf,
            iface,
            system,
            i_understand_system_tunnel,
            in_ns,
        } => {
            if best {
                if let Some(loc) = location.as_deref() {
                    if !loc.eq_ignore_ascii_case("best") {
                        return Err(AturError::config(
                            "use either --best or --location <place>, not both",
                        ));
                    }
                }
            }
            let location = if best {
                Some("best".to_string())
            } else {
                location
            };
            if system {
                let r = system_up(
                    i_understand_system_tunnel,
                    provider.map(|p| p.as_str()),
                    location.as_deref(),
                    conf.as_deref(),
                )
                .await;
                if r.is_ok() && in_ns {
                    #[cfg(target_os = "linux")]
                    {
                        crate::help::vpn::system_linux::spawn_atur_in_ns(&[])?;
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        print_dim("--in-ns is Linux-only");
                    }
                }
                return r;
            }
            if in_ns {
                return Err(AturError::config(
                    "--in-ns requires --system --i-understand-system-tunnel (Linux)",
                ));
            }
            if node_best || matches!(provider, Some(VpnProviderArg::Node)) {
                return up_node_best().await;
            }
            let Some(provider) = provider else {
                return Err(AturError::config_with_hint(
                    "pass --provider or --node-best",
                    "atur-proxy vpn up --node-best\n  \
                     atur-proxy vpn up --provider windscribe --best\n  \
                     atur-proxy vpn up --provider wireguard --conf PATH",
                ));
            };
            match provider {
                VpnProviderArg::Windscribe => {
                    warn_system_vpn_before("windscribe");
                    let use_best = location
                        .as_deref()
                        .is_some_and(|l| l.eq_ignore_ascii_case("best"));
                    let loc = location.clone();
                    let label = if use_best {
                        "windscribe connecting (best latency)…".into()
                    } else {
                        match loc.as_deref() {
                            Some(l) => format!("windscribe connecting ({l})…"),
                            None => "windscribe connecting (last used)…".into(),
                        }
                    };
                    let out = with_wait(&label, || {
                        if use_best {
                            windscribe_connect_best().map_err(AturError::config)
                        } else {
                            windscribe_connect(loc.as_deref()).map_err(AturError::config)
                        }
                    })?;
                    print_ok(format!("windscribe: {out}"));
                    warn_system_vpn_active("windscribe");
                    Ok(())
                }
                VpnProviderArg::Mullvad => {
                    warn_system_vpn_before("mullvad");
                    let loc = location.clone();
                    let label = match loc.as_deref() {
                        Some(l) => format!("mullvad connecting ({l})…"),
                        None => "mullvad connecting…".into(),
                    };
                    let out = with_wait(&label, || {
                        mullvad_connect(loc.as_deref()).map_err(AturError::config)
                    })?;
                    print_ok(format!("mullvad: {out}"));
                    warn_system_vpn_active("mullvad");
                    Ok(())
                }
                VpnProviderArg::Wireguard => {
                    warn_system_vpn_before("wireguard");
                    let conf =
                        conf.ok_or_else(|| AturError::config("wireguard requires --conf PATH"))?;
                    let label = format!("wireguard up {}…", conf.display());
                    with_wait(&label, || wireguard_up(&conf).map_err(AturError::config))?;
                    print_ok(format!("wg-quick up {}", conf.display()));
                    warn_system_vpn_active("wireguard");
                    Ok(())
                }
                VpnProviderArg::GenericIface => {
                    let iface = iface
                        .ok_or_else(|| AturError::config("generic-iface requires --iface NAME"))?;
                    println_kv("outbound_interface", &iface);
                    println_cmd_example(format!(
                        "atur-proxy --outbound-interface {iface} --dns --dns-profile iran"
                    ));
                    print_ok("use the iface with --outbound-interface (no tunnel created)");
                    Ok(())
                }
                VpnProviderArg::Node => up_node_best().await,
            }
        }
        VpnCmd::Down { provider } => {
            match provider {
                Some(VpnProviderArg::Windscribe) | None => {
                    let _ = windscribe_disconnect();
                }
                Some(VpnProviderArg::Mullvad) => {
                    let _ = mullvad_disconnect();
                }
                Some(VpnProviderArg::Wireguard) => {
                    print_dim("wireguard: wg-quick down <conf> (pass same --conf used on up)");
                }
                Some(other) => print_dim(format!("no teardown for `{}`", other.as_str())),
            }
            let mut store = load().unwrap_or_default();
            let _ = crate::help::node::runtime::disconnect(&mut store);
            #[cfg(target_os = "linux")]
            {
                if unsafe { libc::geteuid() } == 0 {
                    let _ = crate::help::vpn::system_linux::down_system();
                }
            }
            print_ok("vpn down attempted");
            Ok(())
        }
        VpnCmd::Status => {
            print_header("vpn status");
            for p in all_providers() {
                if p.detect_installed() {
                    let text = p.status_text();
                    let brief = text.lines().next().unwrap_or("").trim();
                    println_kv(p.name(), if brief.is_empty() { "(empty)" } else { brief });
                }
            }
            for line in crate::help::node::runtime::status_lines().unwrap_or_default() {
                if let Some((k, v)) = line.split_once(':') {
                    println_kv(k.trim(), v.trim());
                }
            }
            let ifaces = discover_tunnel_ifaces();
            if !ifaces.is_empty() {
                println_kv("tunnel_ifaces", ifaces.join(", "));
            }
            Ok(())
        }
        VpnCmd::Doctor => doctor::run_doctor(),
    }
}

async fn up_node_best() -> Result<(), AturError> {
    let mut store = load().map_err(AturError::config)?;
    if store.nodes.is_empty() {
        return Err(AturError::config(
            "no nodes — atur-proxy node sub add URL && node sub update",
        ));
    }
    with_wait("ranking nodes…", || {
        rank_nodes(&mut store.nodes, Duration::from_secs(3));
        Ok::<(), AturError>(())
    })?;
    save(&store).map_err(AturError::config)?;
    let node = best_node(&store.nodes)
        .cloned()
        .ok_or_else(|| AturError::config("no nodes"))?;
    let label = format!("connecting {}…", node.name);
    let msg = with_wait_async(&label, || async {
        connect_isolated(&mut store, &node)
            .await
            .map_err(AturError::config)
    })
    .await?;
    for line in msg.lines() {
        print_ok(line);
    }
    println_cmd_example("atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5");
    Ok(())
}

async fn system_up(
    consented: bool,
    provider: Option<&str>,
    location: Option<&str>,
    conf: Option<&std::path::Path>,
) -> Result<(), AturError> {
    if !consented {
        return Err(AturError::config_with_hint(
            "system tunnel refused without consent",
            "changes host routing / TUN and requires root.\n  \
             re-run with: --system --i-understand-system-tunnel\n  \
             prefer: atur-proxy vpn up --node-best  (isolated)",
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (provider, location, conf);
        return Err(AturError::config(
            "system-wide tunnel is not supported on this OS; use isolated mode (--node-best)",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        match provider {
            Some("windscribe") => {
                crate::help::vpn::system_linux::up_windscribe(location, true, consented)
            }
            Some("wireguard") => {
                crate::help::vpn::netns::require_root().map_err(AturError::config)?;
                crate::help::vpn::netns::setup_veth(crate::help::vpn::netns::DEFAULT_NS)
                    .map_err(AturError::config)?;
                let conf = conf.ok_or_else(|| AturError::config("--conf required"))?;
                // Bring WG up inside netns when possible
                let conf_s = conf.to_string_lossy();
                let _ = crate::help::vpn::netns::exec_in_ns(
                    crate::help::vpn::netns::DEFAULT_NS,
                    "wg-quick",
                    &["up", conf_s.as_ref()],
                );
                // also try host wg-quick as fallback for conf that expects host
                let _ = wireguard_up(conf);
                print_ok("wireguard system path prepared (netns + wg-quick)");
                crate::help::vpn::system_linux::publish_atur_in_ns_hint();
                Ok(())
            }
            Some("mullvad") => {
                crate::help::vpn::netns::require_root().map_err(AturError::config)?;
                let out = mullvad_connect(location).map_err(AturError::config)?;
                print_ok(out);
                warn_system_vpn_active("mullvad");
                Ok(())
            }
            _ => crate::help::vpn::system_linux::up_with_best_node(consented).await,
        }
    }
}

fn warn_system_vpn_before(provider: &str) {
    use crate::help::cli::print_warn;
    print_warn(format!(
        "{provider} routes the whole host (not isolated) — Ctrl+C to abort"
    ));
    print_dim("isolated SOCKS: atur-proxy vpn up --node-best");
}

fn warn_system_vpn_active(provider: &str) {
    use crate::help::cli::print_warn;
    print_warn(format!(
        "{provider}: whole-host tunnel is up — this is NOT atur isolated mode"
    ));
    print_dim("host clearnet apps already exit via the VPN TUN");
    print_dim("atur --outbound-interface only binds atur's own sockets to that TUN (optional)");
    let ifaces = discover_tunnel_ifaces();
    if let Some(iface) = ifaces.first() {
        println_kv("tunnel_iface", iface);
        println_cmd_example(format!(
            "atur-proxy --outbound-interface {iface}   # optional; host is already on VPN"
        ));
    } else {
        print_dim("no TUN detected yet — check provider status / ip link");
    }
    print_dim("isolated instead: atur-proxy vpn down && atur-proxy vpn up --node-best");
    println_cmd_example("atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5");
    let _ = which("atur-proxy");
}
