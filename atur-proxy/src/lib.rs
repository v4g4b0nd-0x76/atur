use std::error::Error;
use std::fmt::{Display, Formatter, Result as FmtResult};
use std::io::{self, Write};

use anstyle::{AnsiColor, Color, Style};

pub mod help;
pub mod net;

#[derive(Debug)]
pub struct AturError {
    kind: AturErrorKind,
    message: String,
    hint: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum AturErrorKind {
    Config,
    Io,
    Process,
}

impl AturError {
    pub fn config(message: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Config,
            message: message.into(),
            hint: None,
        }
    }

    pub fn config_with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Config,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Io,
            message: message.into(),
            hint: None,
        }
    }

    pub fn io_with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Io,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn process(message: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Process,
            message: message.into(),
            hint: None,
        }
    }

    pub fn process_with_hint(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind: AturErrorKind::Process,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn kind(&self) -> AturErrorKind {
        self.kind
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Client/peer closed mid-stream (YouTube cancels parallel CDN fetches, tab close, etc.).
    pub fn is_benign_tunnel_close(&self) -> bool {
        let m = self.message.to_ascii_lowercase();
        m.contains("broken pipe")
            || m.contains("connection reset")
            || m.contains("connection aborted")
            || m.contains("unexpected eof")
            || m.contains("os error 32")
            || m.contains("os error 104")
            || m.contains("os error 54") // macOS ECONNRESET
            || m.contains("os error 107") // ENOTCONN mid-close
    }

    /// Print a colored, human-friendly error to stderr.
    pub fn report(&self) {
        let error = Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Red)));
        let label = Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Cyan)));
        let dim = Style::new().dimmed();

        let kind = match self.kind {
            AturErrorKind::Config => "config",
            AturErrorKind::Io => "io",
            AturErrorKind::Process => "process",
        };

        // anstream respects NO_COLOR / CLICOLOR
        let mut out = anstream::stderr();
        let _ = writeln!(
            out,
            "{error}error{error:#}{dim}[{kind}]{dim:#}: {}",
            self.message
        );
        if let Some(hint) = &self.hint {
            let _ = writeln!(out, "  {label}hint{label:#}: {hint}");
        }
    }
}

impl Display for AturError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        write!(f, "{}", self.message)?;
        if let Some(hint) = &self.hint {
            write!(f, " ({hint})")?;
        }
        Ok(())
    }
}

impl Error for AturError {}

impl From<io::Error> for AturError {
    fn from(value: io::Error) -> Self {
        Self::io(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_includes_hint() {
        let err = AturError::config_with_hint("missing file", "create atur.toml");
        let text = err.to_string();
        assert!(text.contains("missing file"));
        assert!(text.contains("create atur.toml"));
        assert!(matches!(err.kind(), AturErrorKind::Config));
        assert_eq!(err.hint(), Some("create atur.toml"));
    }

    #[test]
    fn io_error_from_std() {
        let err = AturError::from(io::Error::other("boom"));
        assert!(matches!(err.kind(), AturErrorKind::Io));
        assert!(err.to_string().contains("boom"));
    }

    #[test]
    fn process_and_io_constructors() {
        assert!(matches!(
            AturError::process("x").kind(),
            AturErrorKind::Process
        ));
        assert!(matches!(AturError::io("y").kind(), AturErrorKind::Io));
        assert!(AturError::io_with_hint("a", "b").hint().is_some());
        assert!(AturError::process_with_hint("a", "b").hint().is_some());
    }
}
