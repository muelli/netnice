// SPDX-License-Identifier: AGPL-3.0-or-later
//! Error type with hints that tell the user what to do next.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error {
    msg: String,
    hints: Vec<String>,
    code: i32,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

/// Exit status when netnice itself fails, as in env(1) and nice(1).
pub const EXIT_FAILURE: i32 = 125;
/// Exit status when COMMAND exists but cannot run.
pub const EXIT_CANNOT_RUN: i32 = 126;
/// Exit status when COMMAND does not exist.
pub const EXIT_NOT_FOUND: i32 = 127;

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error {
            msg: msg.into(),
            hints: Vec::new(),
            code: EXIT_FAILURE,
            source: None,
        }
    }

    /// Set the exit status of netnice for this error.
    pub fn code(mut self, code: i32) -> Self {
        self.code = code;
        self
    }

    pub fn exit_code(&self) -> i32 {
        self.code
    }

    /// Add a suggestion. Write it as an instruction, for example "Run `netnice check`".
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hints.push(hint.into());
        self
    }

    pub fn with_source(mut self, e: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(e));
        self
    }

    pub fn hints(&self) -> &[String] {
        &self.hints
    }

    /// Print the error, its causes and its hints to stderr.
    pub fn report(&self) {
        eprintln!("netnice: error: {self}");
        for hint in &self.hints {
            eprintln!("  hint: {hint}");
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)?;
        if let Some(src) = &self.source {
            write!(f, ": {src}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::new("I/O error").with_source(e)
    }
}

/// Attach a message to a foreign error.
pub trait Context<T> {
    fn context(self, msg: impl Into<String>) -> Result<T>;
    fn with_context<S: Into<String>>(self, f: impl FnOnce() -> S) -> Result<T>;
}

impl<T, E: std::error::Error + Send + Sync + 'static> Context<T> for std::result::Result<T, E> {
    fn context(self, msg: impl Into<String>) -> Result<T> {
        self.map_err(|e| Error::new(msg).with_source(e))
    }

    fn with_context<S: Into<String>>(self, f: impl FnOnce() -> S) -> Result<T> {
        self.map_err(|e| Error::new(f()).with_source(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_source() {
        let e: Result<()> = Err(std::io::Error::from_raw_os_error(libc::ENOENT)).context("open x");
        let s = e.unwrap_err().to_string();
        assert!(s.starts_with("open x: "), "{s}");
    }
}
