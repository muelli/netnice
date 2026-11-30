// SPDX-License-Identifier: AGPL-3.0-or-later
//! Bandwidth limits with tc(8) in the namespace.
//! Upload: tbf on the egress of the tap device.
//! Download: tbf on an ifb device that gets all ingress packets of the tap device.
//!
//! The TCP of pasta does not recover well from lost packets, so the queues never drop TCP.
//! Instead, TCP sysctls in the namespace keep the queue of each connection short.

use std::path::{Path, PathBuf};

use super::nsproc::{self, NsFiles};
use super::{IFACE, find_program};
use crate::cli::RunArgs;
use crate::error::{Error, Result};
use crate::rate::Rate;

/// MTU of the tap device with limits. Small packets make the shaping smooth at low rates.
pub const MTU: u32 = 1500;
const IFB: &str = "ifb0";
const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

pub struct Shaper {
    tc: PathBuf,
    ip: PathBuf,
    down: Option<Rate>,
    up: Option<Rate>,
}

impl Shaper {
    pub fn new(args: &RunArgs) -> Result<Option<Shaper>> {
        if !args.wants_limits() {
            return Ok(None);
        }
        let find = |name: &str| {
            find_program(name).ok_or_else(|| {
                Error::new(format!("{name} not found, so netnice cannot apply --down-limit and --up-limit"))
                    .hint("Install the iproute2 package")
            })
        };
        Ok(Some(Shaper { tc: find("tc")?, ip: find("ip")?, down: args.down_limit, up: args.up_limit }))
    }

    /// Sysctls for the namespace, as (name, value).
    pub fn sysctls(&self) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        if let Some(rate) = self.down {
            // The receive buffer limits the TCP window, and so the queue of each connection.
            let max = flow_bytes(rate);
            out.push(("net.ipv4.tcp_rmem", format!("4096 {} {max}", max.min(128 * KIB))));
        }
        if let Some(rate) = self.up {
            out.push(("net.ipv4.tcp_limit_output_bytes", flow_bytes(rate).to_string()));
        }
        out
    }

    pub fn apply(&self, ns: &NsFiles) -> Result<()> {
        if let Some(rate) = self.up {
            self.tbf(ns, IFACE, rate)?;
            log::debug!("limited the upload to {rate}");
        }
        if let Some(rate) = self.down {
            let ifb = run(ns, &self.ip, &["link", "add", "name", IFB, "up", "type", "ifb"]);
            ifb.map_err(|e| e.hint("Run `sudo modprobe ifb`"))?;
            self.tbf(ns, IFB, rate)?;
            self.tc(ns, &["qdisc", "add", "dev", IFACE, "handle", "ffff:", "ingress"])?;
            let all = ["parent", "ffff:", "protocol", "all", "u32", "match", "u32", "0", "0"];
            let redirect = ["action", "mirred", "egress", "redirect", "dev", IFB];
            self.tc(ns, &[&["filter", "add", "dev", IFACE][..], &all, &redirect].concat())?;
            log::debug!("limited the download to {rate}");
        }
        Ok(())
    }

    fn tbf(&self, ns: &NsFiles, dev: &str, rate: Rate) -> Result<()> {
        let (r, b, l) = (rate.to_tc(), burst(rate).to_string(), queue_limit(rate).to_string());
        self.tc(ns, &["qdisc", "replace", "dev", dev, "root", "tbf", "rate", &r, "burst", &b, "limit", &l])
    }

    fn tc(&self, ns: &NsFiles, args: &[&str]) -> Result<()> {
        run(ns, &self.tc, args)
    }
}

/// Bucket size: the traffic of 10 ms at `rate`, but at least 4 packets.
fn burst(rate: Rate) -> u64 {
    (rate.bytes_per_sec() / 100).max(4 * u64::from(MTU))
}

/// Queue size of one TCP connection: the traffic of 50 ms at `rate`.
fn flow_bytes(rate: Rate) -> u64 {
    (rate.bytes_per_sec() / 20).clamp(32 * KIB, 16 * MIB)
}

/// Queue size of tbf: room for 32 connections, so that TCP packets are not dropped.
fn queue_limit(rate: Rate) -> u64 {
    (32 * flow_bytes(rate)).min(64 * MIB)
}

fn run(ns: &NsFiles, program: &Path, args: &[&str]) -> Result<()> {
    let out = nsproc::run_net_admin(ns, program, args)?;
    if out.status.success() {
        return Ok(());
    }
    let name = program.file_name().unwrap_or_default().to_string_lossy();
    let msg = String::from_utf8_lossy(&out.stderr);
    Err(Error::new(format!("`{name} {}` failed in the namespace: {}", args.join(" "), msg.trim())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(s: &str) -> Rate {
        s.parse().unwrap()
    }

    #[test]
    fn sizes_grow_with_rate() {
        assert_eq!(burst(rate("1mbit")), 6000);
        assert_eq!(burst(rate("100mbit")), 125_000);
        assert_eq!(flow_bytes(rate("1mbit")), 32 * KIB);
        assert_eq!(flow_bytes(rate("8mbit")), 50_000);
        assert_eq!(queue_limit(rate("1mbit")), MIB);
        assert_eq!(queue_limit(rate("8mbit")), 1_600_000);
        assert_eq!(queue_limit(rate("10gbit")), 64 * MIB);
    }
}
