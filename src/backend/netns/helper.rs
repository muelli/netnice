// SPDX-License-Identifier: AGPL-3.0-or-later
//! Start pasta(1) or slirp4netns(1) for the namespace and wait until the network is configured.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Helper, HelperKind, IFACE};
use crate::error::{Context, Error, Result};

const TIMEOUT: Duration = Duration::from_secs(10);
const RTF_UP: u32 = libc::RTF_UP as u32;

pub struct Options {
    /// MTU of the tap device. None selects 65520.
    pub mtu: Option<u32>,
    /// Do not forward host loopback ports into the namespace. That traffic does not go
    /// through the tap device, so the limits do not apply to it.
    pub isolate_loopback: bool,
    /// Address in the namespace that forwards DNS queries to the host resolver.
    pub dns_forward: Option<&'static str>,
}

/// A running helper. Drop stops it.
pub struct Running {
    name: &'static str,
    child: Child,
    /// slirp4netns stops when this pipe closes, also if netnice is killed.
    _exit_pipe: Option<OwnedFd>,
    stderr: Option<JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(thread) = self.stderr.take() {
            let _ = thread.join();
        }
        log::debug!("stopped {}", self.name);
    }
}

/// Start the helper for the namespace of `pid` and wait until it configured the network.
pub fn start(helper: &Helper, pid: libc::pid_t, opts: &Options) -> Result<Running> {
    match helper.kind {
        HelperKind::Pasta => start_pasta(&helper.path, pid, opts),
        HelperKind::Slirp4netns => start_slirp4netns(&helper.path, pid, opts),
    }
}

fn start_pasta(path: &Path, pid: libc::pid_t, opts: &Options) -> Result<Running> {
    let host = default_routes("/proc/net");
    let mut cmd = Command::new(path);
    cmd.args(["--config-net", "--foreground", "--quiet", "--ns-ifname", IFACE]);
    // netnice stops pasta after the queued data left the namespace, not when COMMAND exits.
    cmd.arg("--no-netns-quit");
    // Do not expose ports of the namespace on the host.
    cmd.args(["--tcp-ports", "none", "--udp-ports", "none"]);
    // As root, pasta changes to nobody by default, and then it cannot join the namespace.
    // SAFETY: geteuid(2) and getegid(2) cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    cmd.arg("--runas").arg(format!("{uid}:{gid}"));
    if opts.isolate_loopback {
        cmd.args(["--tcp-ns", "none", "--udp-ns", "none"]);
    }
    if let Some(mtu) = opts.mtu {
        cmd.arg("--mtu").arg(mtu.to_string());
    }
    // This prevents a warning about the missing address family.
    match host {
        (true, false) => cmd.arg("--ipv4-only"),
        (false, true) => cmd.arg("--ipv6-only"),
        _ => &mut cmd,
    };
    if let Some(addr) = opts.dns_forward {
        cmd.args(["--dns-forward", addr]);
    }
    cmd.arg(pid.to_string());
    let child = spawn(cmd, "pasta", Vec::new())?;
    let mut running = Running { name: "pasta", child, _exit_pipe: None, stderr: None };

    // pasta configures the routes last. Wait for the default routes that the host has.
    let deadline = Instant::now() + TIMEOUT;
    let ns_net = format!("/proc/{pid}/net");
    loop {
        if let Some(status) = running.child.try_wait().context("cannot wait for pasta")? {
            return Err(
                Error::new(format!("pasta stopped during setup ({status})")).hint("Read the messages from pasta above")
            );
        }
        let ns = default_routes(&ns_net);
        let ready = match host {
            (false, false) => has_iface(&ns_net),
            (v4, v6) => (ns.0 || !v4) && (ns.1 || !v6),
        };
        if ready {
            log::debug!("pasta configured the namespace");
            return Ok(running);
        }
        if Instant::now() >= deadline {
            return Err(timeout("pasta"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn start_slirp4netns(path: &Path, pid: libc::pid_t, opts: &Options) -> Result<Running> {
    let (ready_r, ready_w) = super::pipe()?;
    let (exit_r, exit_w) = super::pipe()?;
    let mut cmd = Command::new(path);
    cmd.arg("--configure")
        .arg(format!("--mtu={}", opts.mtu.unwrap_or(65520)))
        .arg("--disable-host-loopback")
        .arg(format!("--ready-fd={}", ready_w.as_raw_fd()))
        .arg(format!("--exit-fd={}", exit_r.as_raw_fd()))
        .arg(pid.to_string())
        .arg(IFACE)
        .stderr(Stdio::piped());
    let mut child = spawn(cmd, "slirp4netns", vec![ready_w.as_raw_fd(), exit_r.as_raw_fd()])?;
    drop((ready_w, exit_r));
    let stderr = child.stderr.take().map(|pipe| std::thread::spawn(move || filter_slirp_stderr(pipe)));
    let mut running = Running { name: "slirp4netns", child, _exit_pipe: Some(exit_w), stderr };

    if !wait_readable(&ready_r, TIMEOUT)? {
        return Err(timeout("slirp4netns"));
    }
    let mut byte = [0u8; 1];
    let n = File::from(ready_r).read(&mut byte).context("cannot read from slirp4netns")?;
    if n == 0 {
        let status = running.child.wait().context("cannot wait for slirp4netns")?;
        return Err(Error::new(format!("slirp4netns stopped during setup ({status})"))
            .hint("Read the messages from slirp4netns above"));
    }
    log::debug!("slirp4netns configured the namespace");
    Ok(running)
}

/// Copy the messages of slirp4netns to stderr, but not the two lines that it always prints.
fn filter_slirp_stderr(pipe: ChildStderr) {
    for line in BufReader::new(pipe).lines().map_while(io::Result::ok) {
        if !line.starts_with("sent tapfd=") && !line.starts_with("received tapfd=") {
            eprintln!("slirp4netns: {line}");
        }
    }
}

/// Spawn a helper that gets SIGTERM when netnice stops. Keep the descriptors in `keep` open in it.
fn spawn(mut cmd: Command, name: &str, keep: Vec<RawFd>) -> Result<Child> {
    // SAFETY: getpid(2) cannot fail.
    let parent = unsafe { libc::getpid() };
    cmd.stdin(Stdio::null()).stdout(Stdio::null());
    // SAFETY: the closure makes only async-signal-safe syscalls and does not allocate.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(io::Error::last_os_error());
            }
            // netnice stopped before prctl(2), so the signal does not come.
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            for &fd in &keep {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        })
    };
    log::debug!("running {cmd:?}");
    cmd.spawn().with_context(|| format!("cannot start {name}"))
}

fn timeout(name: &str) -> Error {
    Error::new(format!("{name} did not configure the network in {} seconds", TIMEOUT.as_secs()))
        .hint("Run netnice with -vv to see the helper command")
}

/// Wait until `fd` is readable. Return false after `timeout`.
fn wait_readable(fd: &OwnedFd, timeout: Duration) -> Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut pfd = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `pfd` is one valid pollfd.
        let rc = unsafe { libc::poll(&mut pfd, 1, left.as_millis() as libc::c_int) };
        match rc {
            0 => return Ok(false),
            n if n > 0 => return Ok(true),
            _ => {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err).context("poll failed");
                }
            }
        }
    }
}

/// Tell if the routing tables in `net_dir` (a /proc/.../net directory) have an IPv4 and
/// an IPv6 default route.
fn default_routes(net_dir: &str) -> (bool, bool) {
    let read = |name: &str| std::fs::read_to_string(Path::new(net_dir).join(name)).unwrap_or_default();
    (has_v4_default(&read("route")), has_v6_default(&read("ipv6_route")))
}

fn has_v4_default(table: &str) -> bool {
    table.lines().skip(1).any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() > 7 && f[1] == "00000000" && f[7] == "00000000" && hex_flags(f[3]) & RTF_UP != 0
    })
}

fn has_v6_default(table: &str) -> bool {
    table.lines().any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() > 9 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" && f[9] != "lo" && hex_flags(f[8]) & RTF_UP != 0
    })
}

fn hex_flags(s: &str) -> u32 {
    u32::from_str_radix(s, 16).unwrap_or(0)
}

fn has_iface(net_dir: &str) -> bool {
    let dev = std::fs::read_to_string(Path::new(net_dir).join("dev")).unwrap_or_default();
    dev.lines().any(|line| line.trim_start().starts_with(&format!("{IFACE}:")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_default_routes() {
        let header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n";
        let v4 = "tap0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        let net = "tap0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        assert!(has_v4_default(&format!("{header}{net}{v4}")));
        assert!(!has_v4_default(&format!("{header}{net}")));
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                  fe800000000000000000000000000001 00000400 00000001 00000000 00000003 tap0\n";
        let reject = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
                      00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert!(has_v6_default(v6));
        assert!(!has_v6_default(reject));
    }
}
