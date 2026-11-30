// SPDX-License-Identifier: AGPL-3.0-or-later
//! The TCP congestion control that netnice sets on the TCP sockets of COMMAND.
//! TCP-LP ("lp", the kernel module tcp_lp) makes a TCP sender give way to other traffic,
//! wherever the queue forms. It needs no rate. It works on the sending side only.

use std::fmt;
use std::io;
use std::str::FromStr;

use crate::backend::Finding;

/// The kernel accepts names of up to 15 bytes (TCP_CA_NAME_MAX is 16, with the NUL byte).
pub const NAME_MAX: usize = 15;
/// TCP-LP, the default.
pub const LP: &str = "lp";
/// The value of --tcp-cc that does not change the congestion control.
pub const KEEP: &str = "keep";
pub const AVAILABLE: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";
/// Unprivileged processes can select only these names. BPF programs can select all available names.
pub const ALLOWED: &str = "/proc/sys/net/ipv4/tcp_allowed_congestion_control";
pub const ALLOWED_SYSCTL: &str = "net.ipv4.tcp_allowed_congestion_control";

/// The value of --tcp-cc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpCc {
    /// Do not change the congestion control.
    Keep,
    /// Set this congestion control, for example "lp".
    Name(String),
}

impl TcpCc {
    /// The name to set, or None for keep.
    pub fn name(&self) -> Option<&str> {
        match self {
            TcpCc::Keep => None,
            TcpCc::Name(n) => Some(n),
        }
    }
}

impl Default for TcpCc {
    fn default() -> Self {
        TcpCc::Name(LP.into())
    }
}

impl FromStr for TcpCc {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == KEEP {
            return Ok(TcpCc::Keep);
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
        if s.is_empty() || s.len() > NAME_MAX || !s.chars().all(plain) {
            return Err(format!(
                "'{s}' is not a congestion control name; use {LP}, {KEEP}, or a name from {AVAILABLE}"
            ));
        }
        Ok(TcpCc::Name(s.to_string()))
    }
}

impl fmt::Display for TcpCc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name().unwrap_or(KEEP))
    }
}

/// Read a list of names, such as /proc/sys/net/ipv4/tcp_available_congestion_control.
pub fn read_list(path: &str) -> io::Result<Vec<String>> {
    Ok(std::fs::read_to_string(path)?.split_whitespace().map(String::from).collect())
}

/// Findings for `netnice check`: is tcp_lp loaded, and can unprivileged sockets use it?
pub fn findings() -> Vec<Finding> {
    let lists = read_list(AVAILABLE).and_then(|a| Ok((a, read_list(ALLOWED)?)));
    match lists {
        Ok((available, allowed)) => lp_findings(&available, &allowed),
        Err(e) => vec![Finding::warn(format!("cannot read the TCP congestion control lists: {e}"), "Mount /proc")],
    }
}

fn lp_findings(available: &[String], allowed: &[String]) -> Vec<Finding> {
    let has = |list: &[String]| list.iter().any(|n| n == LP);
    if !has(available) {
        return vec![Finding::warn(
            "tcp_lp is not available, so TCP uploads keep the default congestion control",
            "Run `sudo modprobe tcp_lp`, or `sudo netnice setup`",
        )];
    }
    if !has(allowed) {
        return vec![Finding::warn(
            format!("tcp_lp is available, but not allowed ({ALLOWED_SYSCTL}): the seccomp backend cannot use it"),
            "Run `sudo netnice setup`. It allows lp",
        )];
    }
    vec![Finding::ok("tcp_lp is available and allowed")]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_names() {
        assert_eq!("keep".parse(), Ok(TcpCc::Keep));
        assert_eq!("lp".parse(), Ok(TcpCc::Name("lp".into())));
        assert_eq!("cubic".parse::<TcpCc>().unwrap().name(), Some("cubic"));
        assert_eq!(TcpCc::default().to_string(), "lp");
        assert_eq!(TcpCc::Keep.to_string(), "keep");
        for bad in ["", "a b", "x/y", "sixteen_chars_xx"] {
            assert!(bad.parse::<TcpCc>().is_err(), "{bad}");
        }
    }

    #[test]
    fn reports_lp() {
        use crate::backend::Status;
        let status = |a: &str, b: &str| lp_findings(&list(a), &list(b))[0].status;
        assert_eq!(status("reno cubic lp", "reno cubic lp"), Status::Ok);
        assert_eq!(status("reno cubic lp", "reno cubic"), Status::Warn);
        assert_eq!(status("reno cubic", "reno cubic"), Status::Warn);
        let f = &lp_findings(&list("reno"), &list("reno"))[0];
        assert!(f.hint.as_deref().unwrap().contains("modprobe tcp_lp"));
        let f = &lp_findings(&list("reno lp"), &list("reno"))[0];
        assert!(f.hint.as_deref().unwrap().contains("netnice setup"));
    }
}
