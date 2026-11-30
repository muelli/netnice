// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bandwidth values such as "10mbit" or "2MB/s".

use std::fmt;
use std::str::FromStr;

/// A rate in bits per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub bits_per_sec: u64,
}

impl Rate {
    pub fn bytes_per_sec(self) -> u64 {
        self.bits_per_sec / 8
    }

    /// Format for `tc`, for example "8000000bit".
    pub fn to_tc(self) -> String {
        format!("{}bit", self.bits_per_sec)
    }
}

pub const RATE_HELP: &str = "examples: 500kbit, 10mbit, 1gbit, 2MB/s, 512KiB/s";

impl FromStr for Rate {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let split = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        let (num, unit) = s.split_at(split);
        let value: f64 = num
            .parse()
            .map_err(|_| format!("'{s}' does not start with a number ({RATE_HELP})"))?;
        let unit = unit.trim().trim_end_matches("/s").trim_end_matches("ps");
        let (prefix, bits) = match unit {
            u if u.ends_with("bit") => (&u[..u.len() - 3], true),
            u if u.ends_with('b') => (&u[..u.len() - 1], true),
            u if u.ends_with('B') => (&u[..u.len() - 1], false),
            u => (u, true),
        };
        let scale: f64 = match prefix {
            "" => 1.0,
            "k" | "K" => 1e3,
            "m" | "M" => 1e6,
            "g" | "G" => 1e9,
            "Ki" => 1024.0,
            "Mi" => 1024.0 * 1024.0,
            "Gi" => 1024.0 * 1024.0 * 1024.0,
            _ => return Err(format!("unknown unit in '{s}' ({RATE_HELP})")),
        };
        let bps = value * scale * if bits { 1.0 } else { 8.0 };
        if !(bps >= 8.0 && bps <= u64::MAX as f64) {
            return Err(format!(
                "'{s}' is out of range; use at least 8bit ({RATE_HELP})"
            ));
        }
        Ok(Rate {
            bits_per_sec: bps as u64,
        })
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.bits_per_sec;
        match b {
            _ if b % 1_000_000_000 == 0 => write!(f, "{}gbit", b / 1_000_000_000),
            _ if b % 1_000_000 == 0 => write!(f, "{}mbit", b / 1_000_000),
            _ if b % 1000 == 0 => write!(f, "{}kbit", b / 1000),
            _ => write!(f, "{b}bit"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> Rate {
        s.parse().unwrap()
    }

    fn bps(s: &str) -> u64 {
        r(s).bits_per_sec
    }

    #[test]
    fn parses_units() {
        assert_eq!(bps("500kbit"), 500_000);
        assert_eq!(bps("10mbit"), 10_000_000);
        assert_eq!(bps("10Mbit/s"), 10_000_000);
        assert_eq!(bps("1gbit"), 1_000_000_000);
        assert_eq!(bps("2MB/s"), 16_000_000);
        assert_eq!(bps("512KiB/s"), 512 * 1024 * 8);
        assert_eq!(bps("1.5mbit"), 1_500_000);
        assert_eq!(bps("64k"), 64_000);
        assert_eq!(bps("1000"), 1000);
        assert_eq!(bps("1Mbps"), 1_000_000);
        assert_eq!(bps("1MBps"), 8_000_000);
    }

    #[test]
    fn rejects_bad_input() {
        for s in ["", "fast", "10xbit", "0", "1bit", "-5mbit"] {
            assert!(s.parse::<Rate>().is_err(), "{s}");
        }
    }

    #[test]
    fn displays_and_formats_for_tc() {
        assert_eq!(r("10mbit").to_string(), "10mbit");
        assert_eq!(r("1500k").to_string(), "1500kbit");
        assert_eq!("10mbit".parse::<Rate>().unwrap().to_tc(), "10000000bit");
    }
}
