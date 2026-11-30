// SPDX-License-Identifier: AGPL-3.0-or-later
//! Small stderr logger. Default level is "warn". Use -v up to -vvv, or NETNICE_LOG=trace.

use log::{LevelFilter, Log, Metadata, Record};

struct Stderr;

impl Log for Stderr {
    fn enabled(&self, metadata: &Metadata) -> bool {
        // Show debug output of libraries such as aya only at trace level.
        let own = metadata.target().starts_with("netnice");
        let max = if own { log::max_level() } else { log::max_level().min(LevelFilter::Info) };
        metadata.level() <= max || (log::max_level() == LevelFilter::Trace && !own)
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let level = record.level().as_str().to_ascii_lowercase();
            eprintln!("netnice: {level}: {}", record.args());
        }
    }

    fn flush(&self) {}
}

static LOGGER: Stderr = Stderr;

/// Select the level from the flags. NETNICE_LOG overrides the flags.
pub fn level(verbose: u8, quiet: bool, env: Option<&str>) -> LevelFilter {
    if let Some(lvl) = env.and_then(|v| v.parse().ok()) {
        return lvl;
    }
    match (quiet, verbose) {
        (true, _) => LevelFilter::Error,
        (false, 0) => LevelFilter::Warn,
        (false, 1) => LevelFilter::Info,
        (false, 2) => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

pub fn init(verbose: u8, quiet: bool) {
    let env = std::env::var("NETNICE_LOG").ok();
    log::set_max_level(level(verbose, quiet, env.as_deref()));
    // Ignore the error: a second init keeps the first logger.
    let _ = log::set_logger(&LOGGER);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_overrides_flags() {
        assert_eq!(level(0, false, None), LevelFilter::Warn);
        assert_eq!(level(3, false, None), LevelFilter::Trace);
        assert_eq!(level(0, true, Some("trace")), LevelFilter::Trace);
        assert_eq!(level(2, false, Some("bogus")), LevelFilter::Debug);
    }
}
