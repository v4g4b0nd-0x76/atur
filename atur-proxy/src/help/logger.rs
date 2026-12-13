use std::path::{Path, PathBuf};

use file_rotate::{
    compression::Compression, suffix::AppendCount, ContentLimit, FileRotate,
};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

pub const LOG_DIR: &str = "logs";
pub const LOG_FILE: &str = "atur-proxy.log";
/// Rotate when the active log file reaches 1 GiB.
const MAX_LOG_BYTES: usize = 1024 * 1024 * 1024;
const MAX_ROTATED_FILES: usize = 5;

pub fn log_path() -> PathBuf {
    Path::new(LOG_DIR).join(LOG_FILE)
}

/// Initialize tracing with optional stdout + size-rotated file logging.
///
/// Keep the returned [`WorkerGuard`] alive for the process lifetime so
/// buffered log lines flush on shutdown.
///
/// `level` is a tracing directive such as `info`, `warn`, `error`, or `debug`.
/// When `to_stdout` is false (e.g. daemon mode), only the file layer is installed.
pub fn init(level: &str, to_stdout: bool) -> WorkerGuard {
    std::fs::create_dir_all(LOG_DIR).expect("failed to create log directory");

    let file = FileRotate::new(
        Path::new(LOG_DIR).join(LOG_FILE),
        AppendCount::new(MAX_ROTATED_FILES),
        ContentLimit::Bytes(MAX_LOG_BYTES),
        Compression::None,
        None,
    );

    let (non_blocking, guard) = tracing_appender::non_blocking(file);

    let env_filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));

    let registry = tracing_subscriber::registry().with(env_filter).with(
        fmt::layer()
            .with_writer(non_blocking)
            .with_ansi(false)
            .with_target(true),
    );

    if to_stdout {
        registry
            .with(
                fmt::layer()
                    .with_writer(std::io::stdout)
                    .with_ansi(true)
                    .with_target(true),
            )
            .init();
    } else {
        registry.init();
    }

    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_path_is_under_logs_dir() {
        let path = log_path();
        assert_eq!(path, PathBuf::from("logs/atur-proxy.log"));
    }
}
