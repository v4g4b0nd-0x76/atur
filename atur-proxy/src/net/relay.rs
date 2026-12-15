//! Bidirectional byte relay for HTTP CONNECT and SOCKS5 tunnels.
//!
//! Uses a 64 KiB Tokio copy in each direction (few syscalls / userspace copies).
//! Handshake paths elsewhere stay on stack buffers so only the payload plane
//! pays for buffering.

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional_with_sizes};

use crate::AturError;

/// Read/write chunk sized to keep socket buffers busy without huge stacks.
const COPY_BUF: usize = 64 * 1024;

/// Relay until either side EOFs or errors.
#[inline]
pub async fn relay_bidirectional<L, R>(left: &mut L, right: &mut R) -> Result<(), AturError>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_sizes(left, right, COPY_BUF, COPY_BUF)
        .await
        .map(|_| ())
        .map_err(|e| AturError::io(format!("tunnel relay failed: {e}")))
}
