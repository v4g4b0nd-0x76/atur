use std::path::{Path, PathBuf};
use std::time::Duration;

use anstyle::{AnsiColor, Color, Style};
use tokio_util::sync::CancellationToken;

use crate::AturError;
use crate::help::logger::{self, LOG_DIR};

const PID_FILE: &str = "atur-proxy.pid";

pub fn pid_path() -> PathBuf {
    Path::new(LOG_DIR).join(PID_FILE)
}

pub fn write_pid() -> Result<(), AturError> {
    std::fs::create_dir_all(LOG_DIR).map_err(|e| {
        AturError::io_with_hint(
            format!("could not create log directory `{LOG_DIR}`: {e}"),
            format!("ensure the working directory is writable, or create `{LOG_DIR}` manually"),
        )
    })?;
    let pid = std::process::id();
    let path = pid_path();
    std::fs::write(&path, format!("{pid}\n")).map_err(|e| {
        AturError::io_with_hint(
            format!("could not write pid file `{}`: {e}", path.display()),
            "check permissions on the logs directory",
        )
    })
}

pub fn remove_pid() {
    let _ = std::fs::remove_file(pid_path());
}

pub fn read_pid() -> Result<u32, AturError> {
    let path = pid_path();
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AturError::process_with_hint(
                "no background atur-proxy process is running",
                format!(
                    "start a daemon first, then attach:\n           atur-proxy --background\n           atur-proxy --foreground\n         looked for pid file: {}",
                    path.display()
                ),
            )
        } else {
            AturError::io_with_hint(
                format!("could not read pid file `{}`: {e}", path.display()),
                "check that the pid file is readable",
            )
        }
    })?;

    raw.trim().parse::<u32>().map_err(|_| {
        AturError::process_with_hint(
            format!("pid file `{}` is corrupt or empty", path.display()),
            format!(
                "remove it with `rm {}` and restart with `atur-proxy --background`",
                path.display()
            ),
        )
    })
}

#[cfg(unix)]
pub fn is_running(pid: u32) -> bool {
    // signal 0 checks existence / permission without delivering a signal
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(not(unix))]
pub fn is_running(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn signal_process(pid: u32, sig: i32) -> Result<(), AturError> {
    if unsafe { libc::kill(pid as libc::pid_t, sig) } != 0 {
        return Err(AturError::process_with_hint(
            format!(
                "could not signal process {pid}: {}",
                std::io::Error::last_os_error()
            ),
            "the process may have already exited; try `atur-proxy --background` again",
        ));
    }
    Ok(())
}

/// Attach to a background daemon: stream its log file and forward Ctrl+C as SIGTERM.
pub async fn run_foreground() -> Result<(), AturError> {
    let pid = read_pid()?;
    if !is_running(pid) {
        let path = pid_path();
        remove_pid();
        return Err(AturError::process_with_hint(
            format!("found stale pid file for process {pid}, but that process is not running"),
            format!(
                "removed `{}`; start a new daemon with `atur-proxy --background`",
                path.display()
            ),
        ));
    }

    let log_path = logger::log_path();
    let ok = Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Green)));
    let dim = Style::new().dimmed();
    anstream::println!(
        "{ok}attached{ok:#} to atur-proxy {dim}(pid {pid}){dim:#}\n  following {}\n  {dim}Ctrl+C stops the daemon{dim:#}",
        log_path.display()
    );

    let shutdown = CancellationToken::new();
    crate::help::shutdown::install(shutdown.clone());

    let follow = shutdown.child_token();
    let follow_task = tokio::spawn(async move { follow_log(&log_path, follow).await });

    shutdown.cancelled().await;

    #[cfg(unix)]
    {
        let _ = signal_process(pid, libc::SIGTERM);
        wait_until_stopped(pid, Duration::from_secs(10)).await;
    }

    follow_task.abort();
    remove_pid();

    let ok = Style::new()
        .bold()
        .fg_color(Some(Color::Ansi(AnsiColor::Green)));
    anstream::println!("{ok}stopped{ok:#} background daemon");
    Ok(())
}

async fn follow_log(path: &Path, cancel: CancellationToken) -> Result<(), AturError> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let mut offset = tokio::fs::metadata(path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    let mut interval = tokio::time::interval(Duration::from_millis(200));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = interval.tick() => {}
        }

        let mut file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(_) => continue,
        };

        let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);

        // Rotated or truncated.
        if len < offset {
            offset = 0;
        }
        if len == offset {
            continue;
        }

        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|e| {
                AturError::io(format!(
                    "could not seek in log file `{}`: {e}",
                    path.display()
                ))
            })?;

        let mut buf = Vec::new();
        file.read_to_end(&mut buf).await.map_err(|e| {
            AturError::io(format!(
                "could not read log file `{}`: {e}",
                path.display()
            ))
        })?;
        offset += buf.len() as u64;

        if !buf.is_empty() {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut tokio::io::stdout(), &buf).await;
            let _ = tokio::io::AsyncWriteExt::flush(&mut tokio::io::stdout()).await;
        }
    }
}

#[cfg(unix)]
async fn wait_until_stopped(pid: u32, timeout: Duration) {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        if !is_running(pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(unix)]
pub fn daemonize() -> Result<(), AturError> {
    use std::os::unix::io::AsRawFd;

    match unsafe { libc::fork() } {
        -1 => {
            return Err(AturError::process_with_hint(
                format!(
                    "failed to fork into background: {}",
                    std::io::Error::last_os_error()
                ),
                "check system process limits (`ulimit -u`)",
            ));
        }
        0 => {}
        _ => std::process::exit(0),
    }

    if unsafe { libc::setsid() } < 0 {
        return Err(AturError::process(format!(
            "failed to create a new session: {}",
            std::io::Error::last_os_error()
        )));
    }

    match unsafe { libc::fork() } {
        -1 => {
            return Err(AturError::process(format!(
                "failed second fork into background: {}",
                std::io::Error::last_os_error()
            )));
        }
        0 => {}
        _ => std::process::exit(0),
    }

    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|e| AturError::io(format!("could not open /dev/null: {e}")))?;
    let fd = null.as_raw_fd();

    for std_fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if unsafe { libc::dup2(fd, std_fd) } < 0 {
            return Err(AturError::io(format!(
                "could not redirect fd {std_fd} to /dev/null: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

#[cfg(not(unix))]
pub fn daemonize() -> Result<(), AturError> {
    Err(AturError::process_with_hint(
        "--background is only supported on Unix",
        "run without --background on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_path_is_under_logs() {
        assert_eq!(pid_path(), PathBuf::from("logs/atur-proxy.pid"));
    }

    #[test]
    fn write_read_remove_pid_roundtrip() {
        let _ = std::fs::remove_file(pid_path());
        write_pid().expect("write_pid");
        let pid = read_pid().expect("read_pid");
        assert_eq!(pid, std::process::id());
        assert!(is_running(pid));
        remove_pid();
        assert!(read_pid().is_err());
    }

    #[test]
    fn read_pid_missing_is_process_error() {
        let _ = std::fs::remove_file(pid_path());
        let err = read_pid().unwrap_err();
        assert!(matches!(err.kind(), crate::AturErrorKind::Process));
        assert!(err.hint().is_some());
    }

    #[test]
    fn is_running_detects_current_process() {
        assert!(is_running(std::process::id()));
    }
}
