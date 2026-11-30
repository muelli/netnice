// SPDX-License-Identifier: AGPL-3.0-or-later
//! Root qdisc of an interface: check if it honors the marks, install one, remove it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::backend::ebpf::which;
use crate::backend::{Finding, Status};
use crate::error::{Context, Error, Result};

const SYS_NET: &str = "/sys/class/net";

/// tc is often in sbin, which is not in the PATH of all users.
pub fn tc_path() -> Option<PathBuf> {
    which("tc", &["/usr/sbin", "/sbin"])
}

pub fn tc(args: &[&str]) -> Result<Output> {
    let tc = tc_path().ok_or_else(|| {
        Error::new("tc not found").hint("Install iproute2 (the package that has `ip` and `tc`)")
    })?;
    log::debug!("running {} {}", tc.display(), args.join(" "));
    let out = Command::new(&tc)
        .args(args)
        .output()
        .context("cannot run tc")?;
    log::trace!(
        "tc: {:?} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(out)
}

pub fn interfaces() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(SYS_NET)
        .map(|d| {
            d.filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

pub fn exists(iface: &str) -> bool {
    !iface.is_empty()
        && !iface.contains('/')
        && iface != "."
        && iface != ".."
        && Path::new(SYS_NET).join(iface).exists()
}

pub fn missing_interface(iface: &str) -> (String, String) {
    (
        format!("interface {iface} does not exist"),
        format!("Use one of: {}", interfaces().join(", ")),
    )
}

fn is_wireless(iface: &str) -> bool {
    let dir = Path::new(SYS_NET).join(iface);
    dir.join("wireless").exists() || dir.join("phy80211").exists()
}

/// Classify one line of `tc qdisc show dev IFACE root`.
/// Return Ok or Warn, and a description.
pub fn classify(line: &str) -> (Status, String) {
    let words: Vec<&str> = line.split_whitespace().collect();
    let kind = words.get(1).copied().unwrap_or("unknown");
    match kind {
        "cake" => {
            let mode = words
                .iter()
                .find(|w| {
                    matches!(
                        **w,
                        "diffserv3" | "diffserv4" | "diffserv8" | "besteffort" | "precedence"
                    )
                })
                .copied()
                .unwrap_or("diffserv3");
            if mode.starts_with("diffserv") {
                (
                    Status::Ok,
                    format!("root qdisc is cake {mode}: CS1 traffic goes to the bulk tin"),
                )
            } else {
                (
                    Status::Warn,
                    format!("root qdisc is cake {mode}: it ignores CS1"),
                )
            }
        }
        "prio" | "pfifo_fast" => match priomap_bands(&words) {
            Some((bulk, normal)) if bulk > normal => (
                Status::Ok,
                format!(
                    "root qdisc is {kind}: priority 2 goes to band {bulk}, after band {normal}"
                ),
            ),
            _ => (
                Status::Warn,
                format!("root qdisc is {kind}, but its priomap does not put priority 2 last"),
            ),
        },
        "noqueue" => (
            Status::Warn,
            "root qdisc is noqueue: nothing sorts the traffic".to_string(),
        ),
        _ => (
            Status::Warn,
            format!("root qdisc is {kind}: it ignores CS1 and SO_PRIORITY"),
        ),
    }
}

/// Bands of priority 2 (bulk) and priority 0 (best effort), from "priomap a b c ...".
fn priomap_bands(words: &[&str]) -> Option<(u32, u32)> {
    let i = words.iter().position(|w| *w == "priomap")?;
    let map: Vec<u32> = words[i + 1..]
        .iter()
        .map_while(|w| w.parse().ok())
        .collect();
    Some((*map.get(2)?, *map.first()?))
}

/// Check if the root qdisc of `iface` honors DSCP CS1 or SO_PRIORITY.
pub fn check_interface(iface: &str) -> Vec<Finding> {
    if !exists(iface) {
        let (text, hint) = missing_interface(iface);
        return vec![Finding::fail(text, hint)];
    }
    let fix = format!("Run `sudo netnice setup --interface {iface}` to install cake");
    let out = match tc(&["qdisc", "show", "dev", iface, "root"]) {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            return vec![Finding::warn(
                format!("cannot read the qdisc of {iface}: {err}"),
                "Check the interface name",
            )];
        }
        Err(e) => {
            let hint = e.hints().first().cloned().unwrap_or_default();
            return vec![Finding::warn(
                format!("cannot read the qdisc of {iface}: {e}"),
                hint,
            )];
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    log::debug!("{iface}: {line}");
    let (status, desc) = classify(line);
    let mut findings = Vec::new();
    if is_wireless(iface) {
        // mac80211 maps DSCP CS1 to the WMM background access category.
        findings.push(Finding::ok(format!(
            "{iface} is Wi-Fi: the driver sends CS1 traffic in the WMM background queue"
        )));
        findings.push(Finding::ok(desc));
    } else if status == Status::Ok {
        findings.push(Finding::ok(desc));
    } else {
        findings.push(Finding::warn(desc, fix));
    }
    findings
}

#[cfg(feature = "ebpf")]
pub use install::{install, remove, require};

#[cfg(feature = "ebpf")]
mod install {
    use super::*;
    use crate::cli::Qdisc;

    /// Fail if `iface` does not exist or tc is missing.
    pub fn require(iface: &str) -> Result<()> {
        if !exists(iface) {
            let (text, hint) = missing_interface(iface);
            return Err(Error::new(text).hint(hint));
        }
        if tc_path().is_none() {
            return Err(Error::new("tc not found").hint("Install iproute2, or use --qdisc none"));
        }
        Ok(())
    }

    /// Install the root qdisc. Return a description, or None for --qdisc none.
    pub fn install(iface: &str, qdisc: Qdisc) -> Result<Option<String>> {
        let (kind, args): (&str, &[&str]) = match qdisc {
            Qdisc::None => return Ok(None),
            Qdisc::Cake => ("cake", &["cake", "diffserv4"]),
            Qdisc::Prio => ("prio", &["prio"]),
        };
        require(iface)?;
        let mut cmd = vec!["qdisc", "replace", "dev", iface, "root"];
        cmd.extend_from_slice(args);
        let out = tc(&cmd)?;
        if out.status.success() {
            return Ok(Some(args.join(" ")));
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let mut e = Error::new(format!("cannot install the {kind} qdisc on {iface}: {err}"));
        if err.contains("unknown") || err.contains("Unknown") {
            let other = if qdisc == Qdisc::Cake { "prio" } else { "cake" };
            e = e
                .hint(format!(
                    "The kernel has no sch_{kind} module. Run `modprobe sch_{kind}` and try again"
                ))
                .hint(format!("Or use --qdisc {other}, or --qdisc none"));
        }
        Err(e)
    }

    /// Remove the root qdisc. The kernel then uses its default qdisc.
    /// Return false if there was no qdisc to remove.
    pub fn remove(iface: &str) -> Result<bool> {
        require(iface)?;
        let out = tc(&["qdisc", "del", "dev", iface, "root"])?;
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.success() {
            Ok(true)
        } else if err.contains("handle of zero")
            || err.contains("No such file")
            || err.contains("Invalid handle")
        {
            log::debug!("no root qdisc on {iface}: {}", err.trim());
            Ok(false)
        } else {
            Err(Error::new(format!(
                "cannot remove the root qdisc of {iface}: {}",
                err.trim()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(line: &str) -> Status {
        classify(line).0
    }

    #[test]
    fn classifies_qdiscs() {
        assert_eq!(
            status(
                "qdisc cake 8001: root refcnt 2 bandwidth unlimited diffserv4 triple-isolate nonat"
            ),
            Status::Ok
        );
        assert_eq!(
            status("qdisc cake 8001: root refcnt 2 bandwidth unlimited besteffort"),
            Status::Warn
        );
        assert_eq!(
            status("qdisc cake 8001: root refcnt 2 bandwidth unlimited precedence"),
            Status::Warn
        );
        assert_eq!(
            status(
                "qdisc prio 8001: root refcnt 2 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1"
            ),
            Status::Ok
        );
        assert_eq!(
            status(
                "qdisc pfifo_fast 0: root refcnt 2 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1"
            ),
            Status::Ok
        );
        assert_eq!(
            status(
                "qdisc prio 8001: root refcnt 2 bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1"
            ),
            Status::Warn
        );
        for line in [
            "qdisc noqueue 0: root refcnt 2",
            "qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024",
            "qdisc fq 8001: root refcnt 2 limit 10000p",
            "qdisc mq 0: root",
            "",
        ] {
            assert_eq!(status(line), Status::Warn, "{line}");
        }
    }

    #[test]
    fn rejects_bad_interface_names() {
        assert!(!exists(""));
        assert!(!exists(".."));
        assert!(!exists("../net/lo"));
        assert!(!exists("netnice-no-such-if"));
        let f = check_interface("netnice-no-such-if");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Fail);
    }
}
