use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::AturError;

/// Install OS signal handlers that cancel `token` on the first shutdown signal.
///
/// Returns a clone of `token` so callers can await [`CancellationToken::cancelled`]
/// or pass child tokens into worker tasks.
pub fn install(token: CancellationToken) -> CancellationToken {
    let listener = token.clone();
    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            tracing::error!(error = %e, "shutdown signal listener failed");
        }
        listener.cancel();
    });
    token
}

/// Block until the process should shut down, then return.
pub async fn cancelled(token: &CancellationToken) {
    token.cancelled().await;
    info!("shutdown requested");
}

#[cfg(unix)]
async fn wait_for_signal() -> Result<(), AturError> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).map_err(|e| {
        AturError::process(format!("could not install SIGTERM handler: {e}"))
    })?;
    let mut sigint = signal(SignalKind::interrupt()).map_err(|e| {
        AturError::process(format!("could not install SIGINT handler: {e}"))
    })?;
    let mut sighup = signal(SignalKind::hangup()).map_err(|e| {
        AturError::process(format!("could not install SIGHUP handler: {e}"))
    })?;

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                info!(signal = "SIGINT", "received shutdown signal");
                return Ok(());
            }
            _ = sigterm.recv() => {
                info!(signal = "SIGTERM", "received shutdown signal");
                return Ok(());
            }
            // Consume SIGHUP so a closed terminal does not kill the process.
            _ = sighup.recv() => {
                info!(signal = "SIGHUP", "ignored hangup signal");
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() -> Result<(), AturError> {
    tokio::signal::ctrl_c()
        .await
        .map_err(|e| AturError::process(format!("could not listen for Ctrl+C: {e}")))?;
    info!(signal = "ctrl_c", "received shutdown signal");
    Ok(())
}
