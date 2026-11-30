// SPDX-License-Identifier: AGPL-3.0-or-later
//! The steps of `netnice setup` and `netnice teardown`.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{bpf, cc, qdisc, unit};
use crate::backend::ebpf::{self, CGROUP_ROOT_ENV, State};
use crate::cli::{Qdisc, SetupArgs, TeardownArgs};
use crate::error::{Context, Error, Result};
use crate::tcpcc::TcpCc;

/// Arguments that reproduce `args` on the command line.
pub fn setup_cli_args(args: &SetupArgs) -> Vec<String> {
    let mut v = vec!["setup".to_string()];
    if let Some(iface) = &args.interface {
        let q = match args.qdisc {
            Qdisc::Cake => "cake",
            Qdisc::Prio => "prio",
            Qdisc::None => "none",
        };
        v.extend(["--interface".into(), iface.clone(), "--qdisc".into(), q.into()]);
        if let Some(rate) = args.bandwidth {
            v.extend(["--bandwidth".into(), rate.to_string()]);
        }
    }
    if args.tcp_cc != TcpCc::default() {
        v.extend(["--tcp-cc".into(), args.tcp_cc.to_string()]);
    }
    if args.persist {
        v.push("--persist".into());
    }
    v
}

/// Arguments of ExecStart= in the boot unit. The unit itself must not run with --persist.
pub fn unit_cli_args(args: &SetupArgs) -> Vec<String> {
    let mut v = setup_cli_args(args);
    v.retain(|a| a != "--persist");
    v
}

pub fn teardown_cli_args(args: &TeardownArgs) -> Vec<String> {
    let mut v = vec!["teardown".to_string()];
    if let Some(iface) = &args.interface {
        v.extend(["--interface".into(), iface.clone()]);
    }
    v
}

/// Quote a word for a POSIX shell, but only if necessary.
pub fn shell_quote(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./=:@+,%".contains(c);
    if !s.is_empty() && s.chars().all(plain) { s.to_string() } else { format!("'{}'", s.replace('\'', r"'\''")) }
}

/// Fail unless we run as root. The hint repeats the command with sudo.
fn require_root(cli_args: &[String]) -> Result<()> {
    // SAFETY: geteuid(2) has no failure modes.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    let argv0 = std::env::args().next().unwrap_or_default();
    let prog = if argv0.contains('/') { argv0 } else { "netnice".into() };
    let words: Vec<String> = std::iter::once(prog).chain(cli_args.iter().cloned()).map(|w| shell_quote(&w)).collect();
    Err(Error::new(format!("`netnice {}` needs root", cli_args[0])).hint(format!("Run: sudo {}", words.join(" "))))
}

fn cgroup_root() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os(CGROUP_ROOT_ENV).filter(|v| !v.is_empty()) {
        log::info!("{CGROUP_ROOT_ENV} is set: attaching to {}", Path::new(&p).display());
        return Ok(p.into());
    }
    ebpf::cgroup2_mount().ok_or_else(|| {
        Error::new("no cgroup2 file system is mounted")
            .hint("Mount it with `mount -t cgroup2 none /sys/fs/cgroup`, or use --backend seccomp")
    })
}

/// Write the state file atomically, readable by all users.
fn write_state(path: &Path, st: &State) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    log::debug!("writing {}", path.display());
    std::fs::write(&tmp, st.render()).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("cannot set the mode of {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
}

pub fn setup(args: &SetupArgs) -> Result<()> {
    require_root(&setup_cli_args(args))?;
    // Find a bad interface name before anything changes.
    if let Some(iface) = args.interface.as_deref().filter(|_| args.qdisc != Qdisc::None) {
        qdisc::require(iface)?;
    }
    let boot_id = ebpf::boot_id().context("cannot read the boot ID")?;
    let cgroup_root = cgroup_root()?;
    let bpf_dir = ebpf::bpf_dir();
    let state_path = ebpf::state_file();
    // A setup earlier in this boot saved the allowed list before netnice changed it. Keep that list.
    let allowed_before = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|t| State::parse(&t).ok())
        .filter(|st| st.boot_id == boot_id)
        .and_then(|st| st.tcp_allowed_before);
    let tcp_cc = args.tcp_cc.name().unwrap_or("");
    let programs = bpf::install(&cgroup_root, &bpf_dir, tcp_cc)?;
    let skipped: Vec<&str> = bpf::HOOKS.iter().map(|h| h.name).filter(|n| !programs.contains(n)).collect();

    let mut summary = vec![format!(
        "eBPF hook: {} programs attached to {}, pinned in {}",
        programs.len(),
        cgroup_root.display(),
        bpf_dir.display()
    )];
    if !skipped.is_empty() {
        summary.push(format!("Skipped (the kernel does not support them): {}", skipped.join(", ")));
    }
    let enabled = match args.tcp_cc.name() {
        Some(name) => cc::enable(name, allowed_before),
        None => {
            cc::Enabled { summary: vec!["TCP congestion control: unchanged (--tcp-cc keep)".into()], allowed_before }
        }
    };
    summary.extend(enabled.summary);
    let mut state = State {
        version: env!("CARGO_PKG_VERSION").to_string(),
        boot_id,
        cgroup_root,
        bpf_dir,
        programs: programs.iter().map(|p| p.to_string()).collect(),
        interface: None,
        bandwidth: None,
        tcp_cc: tcp_cc.to_string(),
        tcp_allowed_before: enabled.allowed_before,
    };
    // Write the state before the qdisc step, so that the hook is usable if that step fails.
    write_state(&state_path, &state)?;
    let mut warning = None;
    if let Some(iface) = &args.interface {
        if let Some(desc) = qdisc::install(iface, args.qdisc, args.bandwidth)? {
            summary.push(format!("Qdisc on {iface}: {desc}"));
            state.interface = Some(iface.clone());
            state.bandwidth = args.bandwidth;
            write_state(&state_path, &state)?;
            warning = qdisc::shaping_warning(iface, args.qdisc, args.bandwidth);
        }
    }

    if args.persist {
        let unit_args = unit_cli_args(args);
        let iface = args.interface.clone().filter(|_| args.qdisc != Qdisc::None);
        let stop = teardown_cli_args(&TeardownArgs { interface: iface.clone() });
        summary.push(unit::install(&unit_args, &stop, iface.as_deref())?);
    } else if std::env::var_os(unit::FROM_UNIT_ENV).is_none() {
        summary.push("The hook stays until the next reboot. Add --persist to install it at each boot.".into());
    }
    for line in summary {
        println!("{line}");
    }
    println!();
    println!("Now run: netnice -- <command>");
    println!("Verify:  netnice check");
    if let Some(w) = warning {
        log::warn!("{w}");
    }
    Ok(())
}

/// Remove `path`. Return false if it did not exist.
fn remove_file(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

pub fn teardown(args: &TeardownArgs) -> Result<()> {
    require_root(&teardown_cli_args(args))?;
    let mut done = Vec::new();
    let state_path = ebpf::state_file();
    let state = std::fs::read_to_string(&state_path).ok().and_then(|t| State::parse(&t).ok());

    let bpf_dir = ebpf::bpf_dir();
    let pins = bpf::remove_pins(&bpf_dir)?;
    if !pins.is_empty() {
        done.push(format!("Removed the eBPF hook ({} pins in {})", pins.len(), bpf_dir.display()));
    }
    if let Err(e) = std::fs::remove_dir(&bpf_dir) {
        if e.kind() != io::ErrorKind::NotFound {
            log::warn!("cannot remove {}: {e}", bpf_dir.display());
        }
    }
    if let Some(line) = state.as_ref().and_then(|s| s.tcp_allowed_before.as_deref()).and_then(cc::restore) {
        done.push(line);
    }
    if remove_file(&state_path)? {
        done.push(format!("Removed {}", state_path.display()));
    }
    if state_path == Path::new(ebpf::STATE_FILE) {
        // Leave the directory if it is not empty.
        let _ = std::fs::remove_dir("/run/netnice");
    }
    // ExecStop of the unit runs teardown too. The unit must stay for the next boot.
    if std::env::var_os(unit::FROM_UNIT_ENV).is_none() && unit::remove()? {
        done.push(format!("Disabled and removed {}", unit::UNIT_FILE));
    }
    match &args.interface {
        Some(iface) if qdisc::remove(iface)? => {
            done.push(format!("Removed the root qdisc of {iface}. The kernel default applies again"));
        }
        Some(iface) => done.push(format!("{iface} has no root qdisc to remove")),
        None => {
            if let Some(iface) = state.and_then(|s| s.interface) {
                done.push(format!(
                    "The qdisc on {iface} stays. Run `netnice teardown --interface {iface}` to remove it"
                ));
            }
        }
    }
    if done.is_empty() {
        println!("Nothing to remove: the eBPF hook is not installed");
    }
    for line in done {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Sub};
    use clap::Parser;

    fn setup_args(argv: &[&str]) -> SetupArgs {
        match Cli::try_parse_from(argv).unwrap().subcommand {
            Some(Sub::Setup(a)) => a,
            _ => unreachable!(),
        }
    }

    #[test]
    fn reproduces_cli_args() {
        let a = setup_args(&["netnice", "setup", "-i", "eth0", "--persist"]);
        assert_eq!(setup_cli_args(&a), ["setup", "--interface", "eth0", "--qdisc", "cake", "--persist"]);
        let a = setup_args(&["netnice", "setup", "-i", "eth0", "--qdisc", "prio"]);
        assert_eq!(setup_cli_args(&a), ["setup", "--interface", "eth0", "--qdisc", "prio"]);
        let a = setup_args(&["netnice", "setup", "--persist", "-i", "eth0", "--bandwidth", "37Mbit/s"]);
        let want = ["setup", "--interface", "eth0", "--qdisc", "cake", "--bandwidth", "37mbit", "--persist"];
        assert_eq!(setup_cli_args(&a), want);
        let a = setup_args(&["netnice", "setup", "-i", "eth0", "--bandwidth", "1234567bit"]);
        assert_eq!(setup_cli_args(&a)[5..], ["--bandwidth", "1234567bit"]);
        let words = setup_cli_args(&a);
        let again = setup_args(&std::iter::once("netnice").chain(words.iter().map(String::as_str)).collect::<Vec<_>>());
        assert_eq!(again.bandwidth, a.bandwidth);
        assert_eq!(setup_cli_args(&setup_args(&["netnice", "setup"])), ["setup"]);
        assert_eq!(setup_cli_args(&setup_args(&["netnice", "setup", "--tcp-cc", "lp"])), ["setup"]);
        let a = setup_args(&["netnice", "setup", "--tcp-cc", "keep", "--persist"]);
        assert_eq!(setup_cli_args(&a), ["setup", "--tcp-cc", "keep", "--persist"]);
        assert_eq!(unit_cli_args(&a), ["setup", "--tcp-cc", "keep"]);
        let a = setup_args(&["netnice", "setup", "--tcp-cc", "cubic"]);
        assert_eq!(setup_cli_args(&a), ["setup", "--tcp-cc", "cubic"]);
        let t = TeardownArgs { interface: Some("wlan0".into()) };
        assert_eq!(teardown_cli_args(&t), ["teardown", "--interface", "wlan0"]);
    }

    #[test]
    fn unit_keeps_bandwidth() {
        let a = setup_args(&["netnice", "setup", "-i", "eth0", "--bandwidth", "37mbit", "--persist"]);
        let stop = teardown_cli_args(&TeardownArgs { interface: Some("eth0".into()) });
        let text = unit::unit_text(Path::new("/usr/bin/netnice"), &unit_cli_args(&a), &stop, Some("eth0"));
        assert!(
            text.contains("\nExecStart=/usr/bin/netnice setup --interface eth0 --qdisc cake --bandwidth 37mbit\n"),
            "{text}"
        );
        assert!(text.contains("\nExecStop=/usr/bin/netnice teardown --interface eth0\n"), "{text}");
    }

    #[test]
    fn quotes_for_shell() {
        assert_eq!(shell_quote("eth0"), "eth0");
        assert_eq!(shell_quote("./target/debug/netnice"), "./target/debug/netnice");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }
}
