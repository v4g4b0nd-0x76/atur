use thiserror::Error;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("config: {0}")]
    Config(String),
    #[error("resolve failed: {0}")]
    Resolve(String),
    #[error("poisoned / sinkhole answer rejected")]
    Poisoned,
    #[error("no healthy backends")]
    NoBackends,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(String),
    #[error("crypto: {0}")]
    Crypto(String),
    #[error("wire: {0}")]
    Wire(String),
    #[error("discovery: {0}")]
    Discovery(String),
}

impl DnsError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn resolve(msg: impl Into<String>) -> Self {
        Self::Resolve(msg.into())
    }
    pub fn http(msg: impl Into<String>) -> Self {
        Self::Http(msg.into())
    }
    pub fn io(msg: impl Into<String>) -> Self {
        Self::Io(std::io::Error::other(msg.into()))
    }
}
