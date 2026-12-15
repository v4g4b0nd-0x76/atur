//! Shared clap `ValueEnum` types so shell completions list concrete suggestions.

use clap::ValueEnum;
use std::fmt;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DnsProfileArg {
    Iran,
    China,
    Secure,
}

impl DnsProfileArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Iran => "iran",
            Self::China => "china",
            Self::Secure => "secure",
        }
    }
}

impl fmt::Display for DnsProfileArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum VpnProviderArg {
    Windscribe,
    Mullvad,
    Wireguard,
    #[value(name = "generic-iface")]
    GenericIface,
    /// v2ray node path (same as --node-best)
    Node,
}

impl VpnProviderArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Windscribe => "windscribe",
            Self::Mullvad => "mullvad",
            Self::Wireguard => "wireguard",
            Self::GenericIface => "generic-iface",
            Self::Node => "node",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NodeProtocolArg {
    Vmess,
    Vless,
    Shadowsocks,
    Trojan,
    Socks,
    Hysteria2,
    Wireguard,
    Custom,
}

impl NodeProtocolArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Shadowsocks => "shadowsocks",
            Self::Trojan => "trojan",
            Self::Socks => "socks",
            Self::Hysteria2 => "hysteria2",
            Self::Wireguard => "wireguard",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NodeEngineArg {
    Xray,
    #[value(name = "sing-box", alias = "singbox")]
    SingBox,
}

impl NodeEngineArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EngineInstallArg {
    Xray,
    #[value(name = "sing-box")]
    SingBox,
    Both,
}

impl EngineInstallArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
            Self::Both => "both",
        }
    }
}

/// Traffic relay path. Tab-completes as `auto`, `cf`, `chain`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RelayModeArg {
    /// Worker WebSocket, then Apps Script if that dial fails
    Auto,
    /// Worker WebSocket only
    Cf,
    /// Apps Script hop only
    Chain,
}

impl RelayModeArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cf => "cf",
            Self::Chain => "chain",
        }
    }
}

impl fmt::Display for RelayModeArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Managed Tor transport / PT mode.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TorTransportArg {
    /// Direct Tor consensus (no bridges / no PT)
    Vanilla,
    /// Snowflake CDN bridges (built-in lines)
    Snowflake,
    /// obfs4 bridges (requires `--bridge`)
    Obfs4,
    /// WebTunnel bridges (requires `--bridge`)
    Webtunnel,
}

impl TorTransportArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vanilla => "vanilla",
            Self::Snowflake => "snowflake",
            Self::Obfs4 => "obfs4",
            Self::Webtunnel => "webtunnel",
        }
    }
}

impl fmt::Display for TorTransportArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
