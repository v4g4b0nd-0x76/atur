//! Cozy waiting animation for slow CLI work (vpn up, node probe, …).
//!
//! One-line rainbow cat on stderr; disabled when not a TTY or `NO_COLOR` is set.

use std::io::{self, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anstyle::{AnsiColor, Color, Style};

const CATS: &[&str] = &[
    "(=^･ω･^=)",
    "(=^｡･^=)",
    "(=^･ᴥ･^=)",
    "(=^･ｪ･^=)",
    "(=^･ω･^=)",
    "(=^◕ᴥ◕^=)",
];

const TRAIL: &str = "∽∽∽∽∽∽∽∽";

const RAINBOW: [AnsiColor; 6] = [
    AnsiColor::Red,
    AnsiColor::Yellow,
    AnsiColor::Green,
    AnsiColor::Cyan,
    AnsiColor::Blue,
    AnsiColor::Magenta,
];

fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var_os("ATUR_NO_WAIT_ANIM").is_some() {
        return false;
    }
    io::stderr().is_terminal()
}

fn paint_rainbow_trail(phase: usize) -> String {
    let mut out = String::new();
    for (i, ch) in TRAIL.chars().enumerate() {
        let c = RAINBOW[(phase + i) % RAINBOW.len()];
        let style = Style::new().fg_color(Some(Color::Ansi(c)));
        out.push_str(&format!("{style}{ch}{}", style.render_reset()));
    }
    out
}

fn paint_cat(frame: usize) -> String {
    let cat = CATS[frame % CATS.len()];
    let c = RAINBOW[frame % RAINBOW.len()];
    let style = Style::new().bold().fg_color(Some(Color::Ansi(c)));
    format!("{style}{cat}{}", style.render_reset())
}

fn render_line(msg: &str, tick: usize) -> String {
    let cat = paint_cat(tick);
    let trail = paint_rainbow_trail(tick);
    let dim = Style::new().dimmed();
    format!("  {cat} {trail}  {dim}{msg}{}  ", dim.render_reset())
}

/// Background one-line spinner. Call [`CozyWait::finish`] (or drop) when done.
pub struct CozyWait {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    active: bool,
}

impl CozyWait {
    /// Start animating `message` on stderr (no-op if not a color TTY).
    pub fn start(message: impl Into<String>) -> Self {
        let message = message.into();
        if !color_enabled() {
            let _ = writeln!(io::stderr(), "  … {message}");
            return Self {
                stop: Arc::new(AtomicBool::new(true)),
                handle: None,
                active: false,
            };
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut tick = 0usize;
            let mut stderr = io::stderr();
            while !stop_t.load(Ordering::Relaxed) {
                let line = render_line(&message, tick);
                let _ = write!(stderr, "\r{line}");
                let _ = stderr.flush();
                tick = tick.wrapping_add(1);
                thread::sleep(Duration::from_millis(110));
            }
            // Clear the animation line.
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        });

        Self {
            stop,
            handle: Some(handle),
            active: true,
        }
    }

    /// Stop the animation and clear the line.
    pub fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.active = false;
    }
}

impl Drop for CozyWait {
    fn drop(&mut self) {
        if self.active {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

/// Run a blocking closure while the rainbow cat waits.
pub fn with_wait<T, E>(message: &str, f: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    let wait = CozyWait::start(message);
    let result = f();
    wait.finish();
    result
}

/// Run an async future while the rainbow cat waits.
pub async fn with_wait_async<T, E, F, Fut>(message: &str, f: F) -> Result<T, E>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let wait = CozyWait::start(message);
    let result = f().await;
    wait.finish();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_line_includes_cat_and_message() {
        let line = render_line("windscribe connecting…", 0);
        assert!(line.contains("(=^"));
        assert!(line.contains("windscribe connecting…"));
        assert!(line.contains('∽'));
    }

    #[test]
    fn with_wait_returns_inner_result() {
        let got = with_wait("testing…", || Ok::<_, ()>(42));
        assert_eq!(got, Ok(42));
        let err = with_wait("testing…", || Err::<(), _>("nope"));
        assert_eq!(err, Err("nope"));
    }
}
