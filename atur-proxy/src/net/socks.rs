//! SOCKS5 inbound dataplane (RFC 1928): no-auth greeting + CONNECT only.
//!
//! Handshake uses stack buffers (exact reads/writes). After a successful CONNECT
//! reply the byte path is shared with HTTP CONNECT via [`crate::net::relay`].

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::AturError;
use crate::help::config::AturConf;
use crate::help::system::egress::{self, EgressPlan};
use crate::net::policy::Policy;
use crate::net::relay::relay_bidirectional;

const VER: u8 = 0x05;
const CMD_CONNECT: u8 = 0x01;
const ATYP_V4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_V6: u8 = 0x04;
const REP_OK: u8 = 0x00;
const REP_GENERAL: u8 = 0x01;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_NET_UNREACH: u8 = 0x03;
const REP_HOST_UNREACH: u8 = 0x04;
const REP_REFUSED: u8 = 0x05;
const REP_CMD: u8 = 0x07;
const REP_ATYP: u8 = 0x08;

/// Handle one SOCKS5 client connection (single CONNECT then tunnel).
pub async fn handle_socks_stream(
    mut client: TcpStream,
    conf: Arc<ArcSwap<AturConf>>,
    egress: Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    if let Err(e) = socks5_handshake_and_tunnel(&mut client, &conf, &egress).await {
        debug!(error = %e, "socks5 session ended");
    }
    Ok(())
}

async fn socks5_handshake_and_tunnel(
    client: &mut TcpStream,
    conf: &Arc<ArcSwap<AturConf>>,
    egress: &Arc<ArcSwap<EgressPlan>>,
) -> Result<(), AturError> {
    // --- method negotiation (stack only) ------------------------------------
    let mut hdr = [0u8; 2];
    client
        .read_exact(&mut hdr)
        .await
        .map_err(|e| AturError::io(format!("socks5 greeting header: {e}")))?;
    if hdr[0] != VER {
        return Err(AturError::io(format!(
            "socks5 unsupported version {}",
            hdr[0]
        )));
    }
    let nmethods = hdr[1] as usize;
    if nmethods == 0 || nmethods > 64 {
        return Err(AturError::io("socks5 invalid nmethods"));
    }
    let mut methods = [0u8; 64];
    client
        .read_exact(&mut methods[..nmethods])
        .await
        .map_err(|e| AturError::io(format!("socks5 methods: {e}")))?;
    if !methods[..nmethods].contains(&0x00) {
        let _ = client.write_all(&[VER, 0xFF]).await;
        return Err(AturError::io(
            "socks5 client requires auth (only no-auth supported)",
        ));
    }
    client
        .write_all(&[VER, 0x00])
        .await
        .map_err(|e| AturError::io(format!("socks5 method select write: {e}")))?;

    // --- CONNECT request ----------------------------------------------------
    let mut req = [0u8; 4];
    client
        .read_exact(&mut req)
        .await
        .map_err(|e| AturError::io(format!("socks5 request header: {e}")))?;
    if req[0] != VER {
        return Err(AturError::io("socks5 bad request version"));
    }
    if req[1] != CMD_CONNECT {
        write_reply(client, REP_CMD, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        return Err(AturError::io(format!("socks5 unsupported cmd {}", req[1])));
    }

    let (host, port) = match req[3] {
        ATYP_V4 => {
            let mut raw = [0u8; 4];
            client
                .read_exact(&mut raw)
                .await
                .map_err(|e| AturError::io(format!("socks5 ipv4: {e}")))?;
            let mut p = [0u8; 2];
            client
                .read_exact(&mut p)
                .await
                .map_err(|e| AturError::io(format!("socks5 port: {e}")))?;
            (Ipv4Addr::from(raw).to_string(), u16::from_be_bytes(p))
        }
        ATYP_V6 => {
            let mut raw = [0u8; 16];
            client
                .read_exact(&mut raw)
                .await
                .map_err(|e| AturError::io(format!("socks5 ipv6: {e}")))?;
            let mut p = [0u8; 2];
            client
                .read_exact(&mut p)
                .await
                .map_err(|e| AturError::io(format!("socks5 port: {e}")))?;
            (Ipv6Addr::from(raw).to_string(), u16::from_be_bytes(p))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            client
                .read_exact(&mut len)
                .await
                .map_err(|e| AturError::io(format!("socks5 domain len: {e}")))?;
            let n = len[0] as usize;
            if n == 0 {
                write_reply(client, REP_ATYP, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
                return Err(AturError::io("socks5 empty domain"));
            }
            let mut name = [0u8; 255];
            client
                .read_exact(&mut name[..n])
                .await
                .map_err(|e| AturError::io(format!("socks5 domain: {e}")))?;
            let mut p = [0u8; 2];
            client
                .read_exact(&mut p)
                .await
                .map_err(|e| AturError::io(format!("socks5 port: {e}")))?;
            let host = std::str::from_utf8(&name[..n])
                .map_err(|_| AturError::io("socks5 domain not utf-8"))?
                .to_owned();
            (host, u16::from_be_bytes(p))
        }
        other => {
            write_reply(client, REP_ATYP, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err(AturError::io(format!("socks5 bad atyp {other}")));
        }
    };

    let snap = conf.load();
    let plan = egress.load();
    if plan.acl_active || plan.detector_active {
        let det = crate::help::detector_runtime::global();
        let guard = det.load();
        let ok = Policy::host_allowed_by_detector(
            &host,
            &snap.socks_proxy.policy,
            guard.as_ref().as_ref().map(|d| d.as_ref()),
        );
        if !ok {
            write_reply(client, REP_NOT_ALLOWED, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
            return Err(AturError::io(format!("socks5 denied host `{host}`")));
        }
    }

    let upstream = match egress::open_pipe(&plan, &host, port, true).await {
        Ok(s) => s,
        Err(e) => {
            let rep = classify_connect_err(&e);
            let _ = write_reply(client, rep, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return Err(e);
        }
    };

    // BND.ADDR/PORT: report unspecified (clients rarely use it for CONNECT).
    write_reply(client, REP_OK, SocketAddr::from(([0, 0, 0, 0], 0))).await?;
    debug!(%host, port, "socks5 CONNECT tunnel");

    let mut upstream = upstream;
    match relay_bidirectional(client, &mut upstream).await {
        Ok(()) => Ok(()),
        Err(e) if e.is_benign_tunnel_close() => {
            debug!(error = %e, %host, port, "socks5 tunnel closed (benign)");
            Ok(())
        }
        Err(e) => {
            warn!(error = %e, %host, port, "socks5 tunnel closed with error");
            Err(e)
        }
    }
}

fn classify_connect_err(err: &AturError) -> u8 {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("dns") || msg.contains("resolve") || msg.contains("no addresses") {
        REP_HOST_UNREACH
    } else if msg.contains("network") {
        REP_NET_UNREACH
    } else if msg.contains("refused") || msg.contains("reset") {
        REP_REFUSED
    } else {
        REP_GENERAL
    }
}

async fn write_reply(client: &mut TcpStream, rep: u8, bind: SocketAddr) -> Result<(), AturError> {
    // Fixed-size IPv4 reply (10 bytes) — least I/O, always valid for CONNECT.
    let mut buf = [0u8; 10];
    buf[0] = VER;
    buf[1] = rep;
    buf[2] = 0x00;
    buf[3] = ATYP_V4;
    match bind {
        SocketAddr::V4(v4) => {
            buf[4..8].copy_from_slice(&v4.ip().octets());
            buf[8..10].copy_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(_) => {
            // Still answer with IPv4-mapped zero; keeps reply size constant.
            buf[8..10].copy_from_slice(&bind.port().to_be_bytes());
        }
    }
    client
        .write_all(&buf)
        .await
        .map_err(|e| AturError::io(format!("socks5 reply write: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::help::config::{AturConf, ProxyPolicyConf};
    use crate::help::system::EgressPlan;
    use std::time::Duration;
    use tokio::net::TcpListener;

    async fn socks_client_connect(
        proxy: SocketAddr,
        dest: SocketAddr,
    ) -> Result<TcpStream, AturError> {
        let mut s = TcpStream::connect(proxy)
            .await
            .map_err(|e| AturError::io(e.to_string()))?;
        s.write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| AturError::io(e.to_string()))?;
        let mut m = [0u8; 2];
        s.read_exact(&mut m)
            .await
            .map_err(|e| AturError::io(e.to_string()))?;
        assert_eq!(m, [0x05, 0x00]);

        let ip = match dest {
            SocketAddr::V4(v) => v.ip().octets(),
            SocketAddr::V6(_) => panic!("test uses v4"),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&dest.port().to_be_bytes());
        s.write_all(&req)
            .await
            .map_err(|e| AturError::io(e.to_string()))?;
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep)
            .await
            .map_err(|e| AturError::io(e.to_string()))?;
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00, "socks CONNECT failed rep={}", rep[1]);
        Ok(s)
    }

    #[tokio::test]
    async fn socks5_connect_relays_bytes() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 4];
            c.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            c.write_all(b"pong").await.unwrap();
        });

        let proxy_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_l.local_addr().unwrap();
        let conf = Arc::new(ArcSwap::from_pointee(AturConf::default()));
        let egress = Arc::new(ArcSwap::from_pointee(EgressPlan::default()));
        tokio::spawn(async move {
            let (stream, _) = proxy_l.accept().await.unwrap();
            let _ = handle_socks_stream(stream, conf, egress).await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut client = socks_client_connect(proxy_addr, origin_addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
    }

    #[tokio::test]
    async fn socks5_acl_denies() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        let proxy_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_l.local_addr().unwrap();
        let mut atur = AturConf::default();
        atur.socks_proxy.policy.deny_hosts = vec![origin_addr.ip().to_string()];
        let plan = EgressPlan::from_policy(&atur.socks_proxy.policy).unwrap();
        let conf = Arc::new(ArcSwap::from_pointee(atur));
        let egress = Arc::new(ArcSwap::from_pointee(plan));
        tokio::spawn(async move {
            let (stream, _) = proxy_l.accept().await.unwrap();
            let _ = handle_socks_stream(stream, conf, egress).await;
        });
        // Keep origin alive so connect would succeed without ACL.
        tokio::spawn(async move {
            let _ = origin.accept().await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut s = TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s.read_exact(&mut m).await.unwrap();
        let ip = match origin_addr {
            SocketAddr::V4(v) => v.ip().octets(),
            _ => unreachable!(),
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip);
        req.extend_from_slice(&origin_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], REP_NOT_ALLOWED);
        let _ = ProxyPolicyConf::default();
    }
}
