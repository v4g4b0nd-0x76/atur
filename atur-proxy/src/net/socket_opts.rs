//! OS-specific socket2 / libc tweaks for listen and outbound sockets.

use socket2::Socket;

use crate::AturError;

/// Apply listen-socket options shared across workers (`SO_REUSEADDR` already set by caller).
pub fn tune_listen_socket(socket: &Socket) -> Result<(), AturError> {
    // macOS / BSD / Linux: SO_REUSEPORT for one listen fd per pinned worker.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    {
        socket
            .set_reuse_port(true)
            .map_err(|e| AturError::io(format!("failed to set SO_REUSEPORT: {e}")))?;
    }

    #[cfg(target_os = "macos")]
    {
        // Avoid SIGPIPE on dead peers (Darwin does not ignore by default like Linux MSG_NOSIGNAL).
        set_nosigpipe(socket)?;
    }

    Ok(())
}

/// Apply options on freshly accepted or outbound-connected streams.
pub fn tune_stream_socket(socket: &Socket) -> Result<(), AturError> {
    socket
        .set_nodelay(true)
        .map_err(|e| AturError::io(format!("failed to set TCP_NODELAY: {e}")))?;

    #[cfg(target_os = "macos")]
    {
        set_nosigpipe(socket)?;
    }

    // Larger kernel buffers help bulk proxy transfers on both platforms.
    let _ = socket.set_recv_buffer_size(512 * 1024);
    let _ = socket.set_send_buffer_size(512 * 1024);

    Ok(())
}

#[cfg(target_os = "macos")]
fn set_nosigpipe(socket: &Socket) -> Result<(), AturError> {
    use std::os::fd::{AsFd, AsRawFd};
    let fd = socket.as_fd().as_raw_fd();
    let on: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of_val(&on) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(AturError::io(format!(
            "SO_NOSIGPIPE failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
