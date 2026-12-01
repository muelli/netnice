// SPDX-License-Identifier: AGPL-3.0-or-later
//! The ebpf backend. `netnice setup` attaches eBPF programs to the cgroup2 root.
//! These programs mark the sockets of all processes in cgroups named "netnice-*"
//! or "netnice.*". This backend runs COMMAND in such a cgroup with
//! `systemd-run --user --scope`, so it needs no privileges.
//! If `setup --tcp-cc NAME` chose a TCP congestion control, the programs also set it, except in
//! cgroups named "netnice-keepcc-*". `--tcp-cc keep`, the default, selects such a name.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use super::{Finding, Probe};
use crate::cli::{BackendKind, RunArgs};
use crate::error::{Error, Result};
use crate::exec;
use crate::rate::Rate;
use crate::tcpcc::TcpCc;

/// World-readable record of the installed hook. bpffs is often mode 0700, so users cannot see the pins.
pub const STATE_FILE: &str = "/run/netnice/ebpf";
#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub const BPF_DIR: &str = "/sys/fs/bpf/netnice";
/// Test override for STATE_FILE.
pub const STATE_FILE_ENV: &str = "NETNICE_STATE_FILE";
/// Test override for BPF_DIR.
#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub const BPF_DIR_ENV: &str = "NETNICE_BPF_DIR";
/// Test override for the attach point. Use a sub-cgroup so that tests do not change the host.
#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub const CGROUP_ROOT_ENV: &str = "NETNICE_CGROUP_ROOT";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
const SETUP_HINT: &str = "Run `sudo netnice setup`";

pub fn state_file() -> PathBuf {
    env_path(STATE_FILE_ENV, STATE_FILE)
}

#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub fn bpf_dir() -> PathBuf {
    env_path(BPF_DIR_ENV, BPF_DIR)
}

fn env_path(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var).filter(|v| !v.is_empty()).map_or_else(|| default.into(), PathBuf::from)
}

/// Content of the state file. One `key=value` per line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub version: String,
    pub boot_id: String,
    pub cgroup_root: PathBuf,
    pub bpf_dir: PathBuf,
    /// Names of the attached hooks, for example "sock_create" and "connect4".
    pub programs: Vec<String>,
    /// The interface that got a qdisc, so that teardown can remind the user.
    pub interface: Option<String>,
    /// The shaping rate of the cake qdisc on `interface`.
    pub bandwidth: Option<Rate>,
    /// The TCP congestion control that the programs set. Empty if they set none.
    pub tcp_cc: String,
    /// net.ipv4.tcp_allowed_congestion_control before setup changed it. Teardown restores it.
    pub tcp_allowed_before: Option<String>,
}

impl State {
    #[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
    pub fn render(&self) -> String {
        format!(
            "# Written by `netnice setup`. Removed by `netnice teardown`.\n\
             version={}\nboot_id={}\ncgroup_root={}\nbpf_dir={}\nprograms={}\ntcp_cc={}\n",
            self.version,
            self.boot_id,
            self.cgroup_root.display(),
            self.bpf_dir.display(),
            self.programs.join(" "),
            self.tcp_cc
        ) + &self.interface.as_ref().map_or(String::new(), |i| format!("interface={i}\n"))
            + &self.bandwidth.map_or(String::new(), |b| format!("bandwidth={b}\n"))
            + &self.tcp_allowed_before.as_ref().map_or(String::new(), |l| format!("tcp_allowed_before={l}\n"))
    }

    pub fn parse(text: &str) -> std::result::Result<State, String> {
        let mut st = State {
            version: String::new(),
            boot_id: String::new(),
            cgroup_root: PathBuf::new(),
            bpf_dir: PathBuf::new(),
            programs: Vec::new(),
            interface: None,
            bandwidth: None,
            tcp_cc: String::new(),
            tcp_allowed_before: None,
        };
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("bad line: {line}"));
            };
            match key {
                "version" => st.version = value.to_string(),
                "boot_id" => st.boot_id = value.to_string(),
                "cgroup_root" => st.cgroup_root = value.into(),
                "bpf_dir" => st.bpf_dir = value.into(),
                "programs" => st.programs = value.split_whitespace().map(String::from).collect(),
                "interface" => st.interface = Some(value.to_string()),
                "bandwidth" => st.bandwidth = Some(value.parse().map_err(|e| format!("bad bandwidth: {e}"))?),
                "tcp_cc" => st.tcp_cc = value.to_string(),
                "tcp_allowed_before" => st.tcp_allowed_before = Some(value.to_string()),
                // Ignore keys from newer versions.
                _ => log::trace!("state file: unknown key {key}"),
            }
        }
        if st.boot_id.is_empty() || st.cgroup_root.as_os_str().is_empty() {
            return Err("boot_id or cgroup_root is missing".into());
        }
        if !st.programs.iter().any(|p| p == "sock_create") {
            return Err("the sock_create program is missing".into());
        }
        Ok(st)
    }
}

pub fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string(BOOT_ID)?.trim().to_string())
}

/// Find the cgroup2 mount point in the text of /proc/self/mountinfo.
pub fn parse_cgroup2_mount(mountinfo: &str) -> Option<PathBuf> {
    mountinfo.lines().find_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        if right.split(' ').next()? != "cgroup2" {
            return None;
        }
        left.split(' ').nth(4).map(|m| PathBuf::from(OsString::from_vec(unescape_octal(m))))
    })
}

/// mountinfo writes space, tab, newline and backslash as \ooo.
fn unescape_octal(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let oct = b.get(i + 1..i + 4).filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match oct {
            Some(d) if b[i] == b'\\' => {
                out.push(d.iter().fold(0u8, |acc, c| acc.wrapping_mul(8) + (c - b'0')));
                i += 4;
            }
            _ => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    out
}

/// The cgroup2 mount point of this host.
pub fn cgroup2_mount() -> Option<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    parse_cgroup2_mount(&text)
}

fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Find `name` in PATH, then in `extra`. Return the first executable file.
pub fn which(name: &str, extra: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(extra.iter().map(PathBuf::from))
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .find(|p| is_executable(p))
}

/// Find COMMAND like execvp(3) does. Return NotFound or PermissionDenied on failure.
pub fn resolve_command(program: &OsStr, path_var: Option<&OsStr>) -> io::Result<PathBuf> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    if program.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    if program.as_bytes().contains(&b'/') {
        let p = PathBuf::from(program);
        return match p.metadata() {
            Ok(_) if is_executable(&p) => Ok(p),
            Ok(_) => Err(denied()),
            Err(e) => Err(e),
        };
    }
    let default = OsStr::new("/usr/local/bin:/usr/bin:/bin");
    let mut found = false;
    for dir in std::env::split_paths(path_var.unwrap_or(default)) {
        let dir = if dir.as_os_str().is_empty() { PathBuf::from(".") } else { dir };
        let p = dir.join(program);
        if is_executable(&p) {
            return Ok(p);
        }
        found |= p.is_file();
    }
    Err(if found { denied() } else { io::ErrorKind::NotFound.into() })
}

/// Name of the scope unit. It starts with "netnice-", so the eBPF programs match it.
/// With "netnice-keepcc-", the programs do not change the TCP congestion control.
pub fn unit_name(tcp_cc: &TcpCc, pid: u32, suffix: &str) -> String {
    match tcp_cc {
        TcpCc::Keep => format!("netnice-keepcc-{pid}-{suffix}"),
        TcpCc::Name(_) => format!("netnice-{pid}-{suffix}"),
    }
}

/// Arguments for systemd-run.
pub fn systemd_run_args(unit: &str, command: &[OsString]) -> Vec<OsString> {
    let mut v: Vec<OsString> =
        ["--user", "--scope", "--collect", "--quiet", "--slice=netnice"].into_iter().map(OsString::from).collect();
    v.push(format!("--unit={unit}").into());
    v.push("--".into());
    v.extend(command.iter().cloned());
    v
}

/// Eight random hex digits. They make the unit name unique.
fn random_hex() -> String {
    let mut buf = [0u8; 4];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf));
    if let Err(e) = read {
        log::debug!("cannot read /dev/urandom ({e}); using the clock");
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        buf = nanos.to_le_bytes();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_state(path: &Path) -> std::result::Result<State, Finding> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Finding::fail(
                format!("eBPF hook is not installed ({} is missing)", path.display()),
                no_ebpf_hint(),
            ));
        }
        Err(e) => {
            return Err(Finding::fail(format!("cannot read {}: {e}", path.display()), SETUP_HINT));
        }
    };
    let st = State::parse(&text).map_err(|e| {
        Finding::fail(format!("bad state file {}: {e}", path.display()), "Run `sudo netnice setup` again")
    })?;
    match boot_id() {
        Ok(id) if id == st.boot_id => Ok(st),
        Ok(_) => Err(Finding::fail(
            "eBPF hook was installed before the last reboot, so it is gone",
            "Run `sudo netnice setup`, or `sudo netnice setup --persist` to install it at each boot",
        )),
        Err(e) => Err(Finding::fail(format!("cannot read {BOOT_ID}: {e}"), "Mount /proc")),
    }
}

fn no_ebpf_hint() -> &'static str {
    if cfg!(feature = "ebpf") {
        SETUP_HINT
    } else {
        "This netnice build has no eBPF support. Install a build with the \"ebpf\" feature and \
         run `sudo netnice setup`, or use another backend"
    }
}

fn hook_findings(st: &State, out: &mut Vec<Finding>) {
    out.push(Finding::ok(format!("eBPF hook installed on {} ({})", st.cgroup_root.display(), st.programs.join(", "))));
    let missing: Vec<&str> = ["connect4", "connect6", "sendmsg4", "sendmsg6"]
        .into_iter()
        .filter(|p| !st.programs.iter().any(|q| q == p))
        .collect();
    if !missing.is_empty() {
        out.push(Finding::warn(
            format!("the kernel did not accept {}: some sockets get no DSCP mark", missing.join(", ")),
            "Use a newer kernel. SO_PRIORITY still works",
        ));
    }
    if !st.tcp_cc.is_empty() {
        out.push(Finding::ok(format!("eBPF hook sets the TCP congestion control {}", st.tcp_cc)));
    }
    if let Some(mount) = cgroup2_mount().filter(|m| *m != st.cgroup_root) {
        out.push(Finding::warn(
            format!("hook covers {} only, not all of {}", st.cgroup_root.display(), mount.display()),
            "Run `sudo netnice setup` without NETNICE_CGROUP_ROOT",
        ));
    }
    // SAFETY: geteuid(2) has no failure modes.
    if unsafe { libc::geteuid() } == 0 {
        let lost: Vec<&str> = st.programs.iter().filter(|p| !st.bpf_dir.join(p).exists()).map(String::as_str).collect();
        if !lost.is_empty() {
            out.push(Finding::fail(
                format!("pins missing in {}: {}", st.bpf_dir.display(), lost.join(", ")),
                SETUP_HINT,
            ));
        }
    }
}

fn systemd_findings(out: &mut Vec<Finding>) {
    match which("systemd-run", &[]) {
        Some(p) => log::debug!("found {}", p.display()),
        None => {
            out.push(Finding::fail("systemd-run not found", "Install systemd, or use --backend seccomp"));
            return;
        }
    }
    let private = std::env::var_os("XDG_RUNTIME_DIR").map(|d| Path::new(&d).join("systemd/private"));
    let bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").filter(|v| !v.is_empty());
    if private.as_deref().is_some_and(Path::exists) || bus.is_some() {
        out.push(Finding::ok("systemd user manager reachable"));
    } else {
        out.push(Finding::fail(
            "cannot reach the systemd user manager (no $XDG_RUNTIME_DIR/systemd/private, \
             no $DBUS_SESSION_BUS_ADDRESS)",
            "Log in with a session (desktop or ssh), or run `loginctl enable-linger $USER` \
             and set XDG_RUNTIME_DIR=/run/user/$(id -u)",
        ));
    }
}

pub fn probe() -> Probe {
    let mut findings = Vec::new();
    let mut tcp_cc = None;
    let path = state_file();
    log::debug!("ebpf: reading {}", path.display());
    match read_state(&path) {
        Ok(st) => {
            hook_findings(&st, &mut findings);
            tcp_cc = Some(st.tcp_cc).filter(|n| !n.is_empty());
        }
        Err(f) => findings.push(f),
    }
    systemd_findings(&mut findings);
    Probe { kind: BackendKind::Ebpf, findings, limits: false, tcp_cc }
}

pub fn run(args: &RunArgs) -> Result<ExitStatus> {
    let program = &args.command[0];
    let resolved =
        resolve_command(program, std::env::var_os("PATH").as_deref()).map_err(|e| exec::spawn_error(program, e))?;
    log::debug!("COMMAND is {}", resolved.display());
    let systemd_run = which("systemd-run", &[])
        .ok_or_else(|| Error::new("systemd-run not found").hint("Install systemd, or use --backend seccomp"))?;
    let unit = unit_name(&args.tcp_cc(), std::process::id(), &random_hex());
    let mut cmd = Command::new(systemd_run);
    cmd.args(systemd_run_args(&unit, &args.command));
    exec::run(&mut cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> State {
        State {
            version: "0.1.0".into(),
            boot_id: "3944f029-93a6-4fa2-807d-4435afb45427".into(),
            cgroup_root: "/sys/fs/cgroup".into(),
            bpf_dir: "/sys/fs/bpf/netnice".into(),
            programs: vec!["sock_create".into(), "connect4".into()],
            interface: Some("eth0".into()),
            bandwidth: Some("37mbit".parse().unwrap()),
            tcp_cc: "lp".into(),
            tcp_allowed_before: Some("reno cubic".into()),
        }
    }

    #[test]
    fn state_round_trip() {
        let st = sample();
        assert!(st.render().contains("\nbandwidth=37mbit\n"));
        assert_eq!(State::parse(&st.render()).unwrap(), st);
        let odd = State { bandwidth: Some("1234567bit".parse().unwrap()), ..sample() };
        assert_eq!(State::parse(&odd.render()).unwrap(), odd);
        assert!(st.render().contains("\ntcp_cc=lp\n") && st.render().contains("\ntcp_allowed_before=reno cubic\n"));
        let plain =
            State { interface: None, bandwidth: None, tcp_cc: String::new(), tcp_allowed_before: None, ..sample() };
        assert!(!plain.render().contains("bandwidth"));
        assert!(!plain.render().contains("tcp_allowed_before"));
        assert_eq!(State::parse(&plain.render()).unwrap(), plain);
        // A state file of an older netnice has no tcp_cc. Its programs set none.
        let old = plain.render().replace("tcp_cc=\n", "");
        assert_eq!(State::parse(&old).unwrap(), plain);
        assert!(State::parse(&sample().render().replace("37mbit", "fast")).is_err());
    }

    #[test]
    fn state_ignores_unknown_keys_and_rejects_bad_files() {
        let text = format!("{}future=1\n", sample().render());
        assert_eq!(State::parse(&text).unwrap(), sample());
        assert!(State::parse("").is_err());
        assert!(State::parse("garbage").is_err());
        let no_sock = sample().render().replace("sock_create ", "");
        assert!(State::parse(&no_sock).is_err());
    }

    #[test]
    fn finds_cgroup2_mount() {
        let text = "\
30 23 0:26 / /sys/fs/cgroup ro,nosuid shared:4 - tmpfs tmpfs ro,mode=755
40 30 0:35 / /sys/fs/cgroup/unified rw,relatime shared:5 - cgroup2 cgroup2 rw
";
        assert_eq!(parse_cgroup2_mount(text), Some("/sys/fs/cgroup/unified".into()));
        let escaped = "40 30 0:35 / /mnt/my\\040cg rw - cgroup2 cgroup2 rw\n";
        assert_eq!(parse_cgroup2_mount(escaped), Some("/mnt/my cg".into()));
        assert_eq!(parse_cgroup2_mount("1 2 0:1 / /x rw - tmpfs tmpfs rw\n"), None);
    }

    #[test]
    fn builds_systemd_run_args() {
        let cmd: Vec<OsString> = vec!["curl".into(), "-O".into(), "--unit=x".into()];
        let v = systemd_run_args("netnice-42-0a0b0c0d", &cmd);
        let v: Vec<&str> = v.iter().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(
            v,
            [
                "--user",
                "--scope",
                "--collect",
                "--quiet",
                "--slice=netnice",
                "--unit=netnice-42-0a0b0c0d",
                "--",
                "curl",
                "-O",
                "--unit=x"
            ]
        );
    }

    #[test]
    fn unit_name_tells_the_programs_to_keep_the_congestion_control() {
        assert_eq!(unit_name(&TcpCc::Name("lp".into()), 42, "0a0b0c0d"), "netnice-42-0a0b0c0d");
        assert_eq!(unit_name(&TcpCc::default(), 42, "0a0b0c0d"), "netnice-keepcc-42-0a0b0c0d");
    }

    #[test]
    fn unit_suffix_is_hex() {
        let h = random_hex();
        assert_eq!(h.len(), 8);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn resolves_commands() {
        let path = OsStr::new("/nonexistent:/bin:/usr/bin");
        assert!(resolve_command(OsStr::new("sh"), Some(path)).unwrap().ends_with("sh"));
        let err = resolve_command(OsStr::new("netnice-no-such-cmd"), Some(path)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let err = resolve_command(OsStr::new("/nonexistent/x"), None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let err = resolve_command(OsStr::new("/proc/version"), None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn missing_command_exits_127() {
        let e = resolve_command(OsStr::new("netnice-no-such-cmd"), Some(OsStr::new("/bin")))
            .map_err(|e| exec::spawn_error(OsStr::new("netnice-no-such-cmd"), e))
            .unwrap_err();
        assert_eq!(e.exit_code(), crate::error::EXIT_NOT_FOUND);
    }
}
