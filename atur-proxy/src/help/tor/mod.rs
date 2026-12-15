//! Managed Tor client (vanilla / Snowflake / obfs4 / WebTunnel → loopback SOCKS).

pub mod bridges;
pub mod runtime;
pub mod store;

pub use bridges::{BUILTIN_SNOWFLAKE_BRIDGES, bridges_for_mode, normalize_bridge_line};
pub use runtime::{
    TorMode, TorStartOpts, check_socks_health, doctor_rows, down, generate_torrc, install_pt,
    resolve_pt_bin, resolve_pt_for_mode, resolve_tor_bin, start, start_snowflake, status_lines,
};
pub use store::{DEFAULT_SOCKS_PORT, TorStore, load, save};
