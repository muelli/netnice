// SPDX-License-Identifier: AGPL-3.0-or-later
//! The netns backend. COMMAND runs in new user and network namespaces, as the same uid and gid.
//! pasta(1) or slirp4netns(1) connects the namespace to the host network.
//! tc(8) caps the bandwidth on the tap device in the namespace.
//!
//! Set NETNICE_NETNS_HELPER to `pasta` or `slirp4netns` to force a helper.
//!
//! This backend cannot set the TCP congestion control (--tcp-cc): pasta or slirp4netns
//! makes the TCP connections on the host, not COMMAND.

mod dns;
mod drain;
mod helper;
mod nsproc;
mod shape;

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use super::{Finding, Probe, Status};
use crate::cli::{BackendKind, RunArgs};
use crate::error::{Context, Error, Result};

/// Name of the tap device in the namespace.
const IFACE: &str = "tap0";
const HELPER_ENV: &str = "NETNICE_NETNS_HELPER";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperKind {
    Pasta,
    Slirp4netns,
}

impl HelperKind {
    fn name(self) -> &'static str {
        match self {
            HelperKind::Pasta => "pasta",
            HelperKind::Slirp4netns => "slirp4netns",
        }
    }

    fn package(self) -> &'static str {
        match self {
            HelperKind::Pasta => "passt",
            HelperKind::Slirp4netns => "slirp4netns",
        }
    }
}

/// The program that connects the namespace to the host network.
#[derive(Debug, Clone)]
struct Helper {
    kind: HelperKind,
    path: PathBuf,
}

pub fn probe() -> Probe {
    let helper = find_helper();
    let iproute2 = find_program("tc").zip(find_program("ip"));
    let mut findings = vec![match &helper {
        Ok(h) => Finding::ok(format!("{} found: {}", h.kind.name(), h.path.display())),
        Err(f) => f.clone(),
    }];
    findings.push(check_tun());
    findings.push(match nsproc::try_unshare() {
        Ok(()) => Finding::ok("unprivileged user and network namespaces work"),
        Err(errno) => Finding::fail(unshare_failure(errno), userns_hint()),
    });
    findings.push(match &iproute2 {
        Some((tc, ip)) => Finding::ok(format!("tc and ip found: {}, {}", tc.display(), ip.display())),
        None => Finding::warn(
            "tc or ip not found, so --down-limit and --up-limit do not work",
            "Install the iproute2 package",
        ),
    });
    let ready = findings.iter().all(|f| f.status != Status::Fail);
    Probe { kind: BackendKind::Netns, findings, limits: ready && iproute2.is_some(), tcp_cc: None }
}

pub fn run(args: &RunArgs) -> Result<ExitStatus> {
    let helper = find_helper().map_err(into_error)?;
    let shaper = shape::Shaper::new(args)?;
    let dns_server = match helper.kind {
        HelperKind::Pasta => dns::PASTA_SERVER,
        HelperKind::Slirp4netns => dns::SLIRP_SERVER,
    };
    let resolv = dns::namespace_resolv_conf(dns_server);
    let opts = helper::Options {
        mtu: shaper.as_ref().map(|_| shape::MTU),
        isolate_loopback: shaper.is_some(),
        dns_forward: resolv.as_ref().map(|_| dns_server),
    };
    let sysctls = shaper.as_ref().map(shape::Shaper::sysctls).unwrap_or_default();
    let ns = nsproc::NsProcess::spawn(&args.command, resolv, &sysctls)?;
    ns.map_ids()?;
    let mut tcp = drain::TcpTables::open(ns.pid())?;
    let net = helper::start(&helper, ns.pid(), &opts)?;
    if let Some(shaper) = &shaper {
        shaper.apply(&ns.files()?)?;
    }
    let status = ns.exec_and_wait();
    if status.is_ok() {
        tcp.wait_until_sent();
    }
    drop(net);
    status
}

fn find_helper() -> std::result::Result<Helper, Finding> {
    let forced = std::env::var(HELPER_ENV).ok().filter(|v| !v.is_empty());
    let kinds = match forced.as_deref() {
        None => vec![HelperKind::Pasta, HelperKind::Slirp4netns],
        Some("pasta") => vec![HelperKind::Pasta],
        Some("slirp4netns") => vec![HelperKind::Slirp4netns],
        Some(other) => {
            return Err(Finding::fail(
                format!("{HELPER_ENV} has the unknown value '{other}'"),
                format!("Set {HELPER_ENV} to pasta or slirp4netns, or unset it"),
            ));
        }
    };
    let found = kinds.iter().find_map(|&kind| Some(Helper { kind, path: find_program(kind.name())? }));
    found.ok_or_else(|| match forced {
        Some(_) => Finding::fail(
            format!("{} not found ({HELPER_ENV} selects it)", kinds[0].name()),
            format!("Install the {} package, or unset {HELPER_ENV}", kinds[0].package()),
        ),
        None => Finding::fail(
            "neither pasta nor slirp4netns found",
            "Install the passt package (it contains pasta) or the slirp4netns package",
        ),
    })
}

/// Find `name` in PATH, then in the usual directories. Some systems keep tc in /usr/sbin,
/// which is not in the PATH of users.
fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let usual = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
    std::env::split_paths(&path)
        .chain(usual.into_iter().map(PathBuf::from))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn check_tun() -> Finding {
    const TUN: &str = "/dev/net/tun";
    match std::fs::OpenOptions::new().read(true).write(true).open(TUN) {
        Ok(_) => Finding::ok(format!("{TUN} can be opened")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            Finding::fail(format!("{TUN} does not exist"), "Run `sudo modprobe tun`")
        }
        Err(e) => Finding::fail(
            format!("cannot open {TUN}: {e}"),
            format!("Run `sudo chmod 0666 {TUN}`. Most distributions use this mode"),
        ),
    }
}

fn unshare_failure(errno: i32) -> String {
    format!("cannot create user and network namespaces: {}", io::Error::from_raw_os_error(errno))
}

/// Tell how to permit unprivileged user namespaces. Use the sysctls that this kernel has.
fn userns_hint() -> String {
    let sysctl = |name: &str| -> Option<i64> {
        std::fs::read_to_string(format!("/proc/sys/{}", name.replace('.', "/"))).ok()?.trim().parse().ok()
    };
    let mut hints = Vec::new();
    if sysctl("kernel.apparmor_restrict_unprivileged_userns") == Some(1) {
        hints.push(
            "Run `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`, \
             or add an AppArmor profile for netnice with the userns permission",
        );
    }
    if sysctl("kernel.unprivileged_userns_clone") == Some(0) {
        hints.push("Run `sudo sysctl kernel.unprivileged_userns_clone=1`");
    }
    if sysctl("user.max_user_namespaces") == Some(0) {
        hints.push("Run `sudo sysctl user.max_user_namespaces=15000`");
    }
    if hints.is_empty() {
        return "Permit unprivileged user namespaces in the kernel and in the security policy \
                (for example seccomp of a container)"
            .to_string();
    }
    hints.join(". ")
}

fn into_error(f: Finding) -> Error {
    let err = Error::new(f.text);
    match f.hint {
        Some(h) => err.hint(h),
        None => err,
    }
}

/// Make a pipe. Both ends close on exec.
fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has space for two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error()).context("cannot make a pipe");
    }
    // SAFETY: pipe2(2) returned two new descriptors that nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}
