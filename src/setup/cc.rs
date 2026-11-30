// SPDX-License-Identifier: AGPL-3.0-or-later
//! The TCP congestion control steps of `netnice setup` and `netnice teardown`.
//! setup loads the module (tcp_lp for lp) and adds the name to net.ipv4.tcp_allowed_congestion_control,
//! so that unprivileged sockets can select it. The seccomp backend as a user needs this.
//! The eBPF programs do not: in BPF, the kernel does not check the allowed list.

use std::process::Command;

use crate::backend::ebpf::which;
use crate::tcpcc::{self, ALLOWED, ALLOWED_SYSCTL, AVAILABLE};

/// The result of `enable`.
pub struct Enabled {
    /// Lines for the summary of setup.
    pub summary: Vec<String>,
    /// The allowed list before netnice changed it, for teardown.
    pub allowed_before: Option<String>,
}

/// Load the module of `name` if necessary, and allow `name` for all users.
/// `before` is the allowed list that an earlier setup in this boot saved. Keep it.
/// Problems give warnings only. The marks work without the congestion control.
pub fn enable(name: &str, before: Option<String>) -> Enabled {
    let mut out = Enabled { summary: Vec::new(), allowed_before: before };
    let mut available = tcpcc::read_list(AVAILABLE).unwrap_or_default();
    if !available.iter().any(|n| n == name) {
        if let Err(why) = load_module(name) {
            log::warn!(
                "the TCP congestion control {name} is not available: {why}. TCP connections keep the default. \
                 Load the module tcp_{name}, then run `sudo netnice setup` again"
            );
            out.summary
                .push(format!("TCP congestion control: {name} is not available. TCP connections keep the default"));
            return out;
        }
        available = tcpcc::read_list(AVAILABLE).unwrap_or_default();
        if !available.iter().any(|n| n == name) {
            log::warn!("modprobe tcp_{name} succeeded, but {AVAILABLE} does not list {name}");
            return out;
        }
    }
    let allowed = match tcpcc::read_list(ALLOWED) {
        Ok(list) => list,
        Err(e) => {
            log::warn!("cannot read {ALLOWED}: {e}");
            return out;
        }
    };
    if allowed.iter().any(|n| n == name) {
        out.summary.push(format!("TCP congestion control: {name} (all users may select it)"));
        return out;
    }
    let new = allowed.iter().map(String::as_str).chain([name]).collect::<Vec<_>>().join(" ");
    log::debug!("writing \"{new}\" to {ALLOWED}");
    match std::fs::write(ALLOWED, &new) {
        Ok(()) => {
            out.allowed_before.get_or_insert_with(|| allowed.join(" "));
            out.summary.push(format!(
                "TCP congestion control: {name}. Added it to {ALLOWED_SYSCTL}, so that all users may select it. \
                 teardown removes it again"
            ));
        }
        Err(e) => {
            log::warn!("cannot add {name} to {ALLOWED_SYSCTL}: {e}. The seccomp backend can set {name} only as root");
        }
    }
    out
}

/// Run `modprobe tcp_<name>`. Return why it failed.
fn load_module(name: &str) -> Result<(), String> {
    let module = format!("tcp_{name}");
    let Some(modprobe) = which("modprobe", &["/sbin", "/usr/sbin"]) else {
        return Err(format!("modprobe is missing, so netnice cannot load {module}"));
    };
    log::debug!("running {} {module}", modprobe.display());
    match Command::new(&modprobe).arg(&module).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("modprobe {module} failed: {}", String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => Err(format!("cannot run {}: {e}", modprobe.display())),
    }
}

/// Remove the names that were not in the allowed list before setup. Keep the order of the list.
/// Return a line for the summary of teardown, if the list changed.
pub fn restore(before: &str) -> Option<String> {
    let current = match tcpcc::read_list(ALLOWED) {
        Ok(list) => list,
        Err(e) => {
            log::warn!("cannot read {ALLOWED}: {e}");
            return None;
        }
    };
    let kept = restored_list(&current, before);
    if kept == current {
        return None;
    }
    let text = kept.join(" ");
    log::debug!("writing \"{text}\" to {ALLOWED}");
    match std::fs::write(ALLOWED, &text) {
        Ok(()) => Some(format!("Restored {ALLOWED_SYSCTL}: {text}")),
        Err(e) => {
            log::warn!("cannot restore {ALLOWED_SYSCTL} to \"{before}\": {e}");
            None
        }
    }
}

/// The names of `current` that are also in `before`.
fn restored_list(current: &[String], before: &str) -> Vec<String> {
    let before: Vec<&str> = before.split_whitespace().collect();
    current.iter().filter(|n| before.contains(&n.as_str())).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_only_the_names_that_setup_added() {
        let list = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(restored_list(&list("reno bbr lp"), "reno bbr"), list("reno bbr"));
        assert_eq!(restored_list(&list("reno lp"), "reno bbr"), list("reno"));
        assert_eq!(restored_list(&list("reno bbr"), "reno bbr"), list("reno bbr"));
    }
}
