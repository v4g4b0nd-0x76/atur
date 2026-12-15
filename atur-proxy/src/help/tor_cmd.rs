//! `atur-proxy tor …` — managed Tor (vanilla / snowflake / obfs4 / webtunnel).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueHint};

use crate::AturError;
use crate::help::cli::{
    clap_styles, print_dim, print_header, print_ok, print_warn, println_cmd_example, println_kv,
};
use crate::help::complete_vals::TorTransportArg;
use crate::help::tor::{
    DEFAULT_SOCKS_PORT, TorMode, TorStartOpts, check_socks_health, doctor_rows, down, install_pt,
    load, start, status_lines,
};
use crate::help::wait_anim::{with_wait, with_wait_async};

#[derive(Debug, Args)]
#[command(
    name = "tor",
    about = "Managed Tor client (vanilla / snowflake / obfs4 / webtunnel → loopback SOCKS)",
    styles = clap_styles(),
    arg_required_else_help = true,
    after_help = "Examples:\n  \
        atur-proxy tor doctor\n  \
        atur-proxy tor install-pt\n  \
        atur-proxy tor up --vanilla\n  \
        atur-proxy tor up --snowflake\n  \
        atur-proxy tor up --obfs4 --bridge 'obfs4 …'\n  \
        atur-proxy tor up --webtunnel --bridge 'webtunnel …'\n  \
        atur-proxy --upstream 127.0.0.1:19050 --upstream-kind socks5\n  \
        atur-proxy tor check\n  \
        atur-proxy tor status\n  \
        atur-proxy tor down\n"
)]
pub struct TorCli {
    #[command(subcommand)]
    pub cmd: TorCmd,
}

#[derive(Debug, Subcommand)]
pub enum TorCmd {
    /// Check `tor` and pluggable-transport binaries
    Doctor,
    /// Install lyrebird into ~/.local/share/atur/tor/bin (needs Go)
    #[command(name = "install-pt")]
    InstallPt,
    /// Start managed Tor and wait for SOCKS
    #[command(
        after_help = "Examples:\n  \
        atur-proxy tor up --vanilla\n  \
        atur-proxy tor up --snowflake\n  \
        atur-proxy tor up --transport snowflake\n  \
        atur-proxy tor up --obfs4 --bridge 'obfs4 IP:PORT FINGERPRINT cert=… iat-mode=0'\n  \
        atur-proxy tor up --webtunnel --bridge 'webtunnel IP:PORT FINGERPRINT url=https://…'\n  \
        atur-proxy tor up --snowflake --socks-port 19050 --pt-bin ~/.local/share/atur/tor/bin/lyrebird\n  \
        atur-proxy tor up --vanilla --no-check\n"
    )]
    Up {
        /// Direct Tor (no bridges / no PT)
        #[arg(long, group = "mode")]
        vanilla: bool,
        /// Snowflake bridges (built-in CDN lines)
        #[arg(long, group = "mode")]
        snowflake: bool,
        /// obfs4 bridges (requires `--bridge`)
        #[arg(long, group = "mode")]
        obfs4: bool,
        /// WebTunnel bridges (requires `--bridge`)
        #[arg(long, group = "mode")]
        webtunnel: bool,
        /// Explicit transport (tab-completes); alternative to --vanilla/--snowflake/…
        #[arg(long, value_enum, group = "mode")]
        transport: Option<TorTransportArg>,
        /// Loopback SOCKS port [default: 19050]
        #[arg(long, default_value_t = DEFAULT_SOCKS_PORT)]
        socks_port: u16,
        /// Path to `tor` binary
        #[arg(long, value_name = "PATH", value_hint = ValueHint::FilePath)]
        tor_bin: Option<PathBuf>,
        /// Path to lyrebird / snowflake-client / obfs4proxy
        #[arg(long, value_name = "PATH", value_hint = ValueHint::FilePath)]
        pt_bin: Option<PathBuf>,
        /// Bridge line(s). Required for obfs4/webtunnel; optional override for snowflake.
        #[arg(long = "bridge", value_name = "LINE")]
        bridges: Vec<String>,
        /// Skip the post-start Cloudflare check through SOCKS
        #[arg(long)]
        no_check: bool,
    },
    /// Stop the managed Tor process
    Down,
    /// Show pid / SOCKS / log tail
    Status,
    /// Probe the managed SOCKS hop
    Check,
}

fn resolve_up_mode(
    vanilla: bool,
    snowflake: bool,
    obfs4: bool,
    webtunnel: bool,
    transport: Option<TorTransportArg>,
) -> Result<TorMode, AturError> {
    if vanilla {
        return Ok(TorMode::Vanilla);
    }
    if snowflake {
        return Ok(TorMode::Snowflake);
    }
    if obfs4 {
        return Ok(TorMode::Obfs4);
    }
    if webtunnel {
        return Ok(TorMode::WebTunnel);
    }
    if let Some(t) = transport {
        return TorMode::parse(t.as_str()).map_err(AturError::config);
    }
    Err(AturError::config_with_hint(
        "pick a Tor mode",
        "atur-proxy tor up --vanilla | --snowflake | --obfs4 --bridge '…' | --webtunnel --bridge '…'",
    ))
}

pub async fn run(cli: TorCli) -> Result<(), AturError> {
    match cli.cmd {
        TorCmd::Doctor => {
            print_header("tor doctor");
            for (k, v) in doctor_rows() {
                if v.starts_with("ok") {
                    println_kv(&k, &v);
                } else {
                    print_warn(format!("{k}: {v}"));
                }
            }
            print_dim("Linux: sudo apt install tor");
            print_dim("PT all-in-one: atur-proxy tor install-pt  (lyrebird via Go)");
            print_dim("Or apt: sudo apt install snowflake-client obfs4proxy  (no webtunnel)");
            print_dim("Bridges: https://bridges.torproject.org/ (obfs4 / webtunnel)");
            Ok(())
        }
        TorCmd::InstallPt => {
            print_header("tor install-pt");
            let path = with_wait("go install lyrebird…", || {
                install_pt().map_err(AturError::config)
            })?;
            print_ok(format!("lyrebird → {}", path.display()));
            print_dim("covers: snowflake, obfs4, webtunnel");
            Ok(())
        }
        TorCmd::Up {
            vanilla,
            snowflake,
            obfs4,
            webtunnel,
            transport,
            socks_port,
            tor_bin,
            pt_bin,
            bridges,
            no_check,
        } => {
            let mode = resolve_up_mode(vanilla, snowflake, obfs4, webtunnel, transport)?;
            let opts = TorStartOpts {
                mode: Some(mode),
                socks_port,
                tor_bin,
                pt_bin,
                bridges,
            };
            let label = format!("tor {} connecting…", mode.as_str());
            let store = with_wait(&label, || start(&opts).map_err(AturError::config))?;
            let socks = store
                .socks_addr
                .clone()
                .unwrap_or_else(|| format!("127.0.0.1:{socks_port}"));
            print_ok(format!("tor {} up → {socks}", mode.as_str()));
            println_kv(
                "pid",
                store
                    .pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".into()),
            );
            if mode.needs_pt() {
                println_kv("pt", store.pt_bin.as_deref().unwrap_or("-"));
            }
            print_dim("point atur listeners at this hop:");
            println_cmd_example(format!(
                "atur-proxy --upstream {socks} --upstream-kind socks5"
            ));
            if !no_check {
                let label = format!("checking tor socks {socks}…");
                match with_wait_async(&label, || async {
                    check_socks_health(&socks).await.map_err(AturError::io)
                })
                .await
                {
                    Ok((ms, ip)) => print_ok(format!("socks health ok ({ms}ms) egress_ip={ip}")),
                    Err(e) => {
                        print_warn(format!(
                            "socks accepted but egress check failed (still bootstrapping?): {e}"
                        ));
                        print_dim("retry: atur-proxy tor check");
                    }
                }
            }
            Ok(())
        }
        TorCmd::Down => {
            down().map_err(AturError::config)?;
            print_ok("tor stopped");
            Ok(())
        }
        TorCmd::Status => {
            print_header("tor status");
            for line in status_lines().map_err(AturError::config)? {
                print_dim(line);
            }
            Ok(())
        }
        TorCmd::Check => {
            let store = load().map_err(AturError::config)?;
            let socks = store.socks_addr.ok_or_else(|| {
                AturError::config_with_hint(
                    "no managed tor SOCKS",
                    "atur-proxy tor up --vanilla | --snowflake | …",
                )
            })?;
            print_header("tor check");
            let (ms, ip) = with_wait_async(&format!("checking {socks}…"), || async {
                check_socks_health(&socks).await.map_err(AturError::io)
            })
            .await?;
            print_ok(format!("ok ({ms}ms) egress_ip={ip}"));
            Ok(())
        }
    }
}
