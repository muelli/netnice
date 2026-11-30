// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `netnice setup` and `netnice teardown` on the real kernel.
//! They need root, BTF and cgroup2. Otherwise they print "skipped: <reason>" and pass.
//! Each test attaches to its own sub-cgroup and uses its own pin directory and state file.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_netnice");
const HOOKS: [(&str, u32); 7] = [
    ("sock_create", 2),
    ("connect4", 10),
    ("connect6", 11),
    ("bind4", 8),
    ("bind6", 9),
    ("sendmsg4", 14),
    ("sendmsg6", 15),
];

fn cgroup2_mount() -> Option<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    text.lines().find_map(|l| {
        let (left, right) = l.split_once(" - ")?;
        right
            .starts_with("cgroup2 ")
            .then(|| left.split(' ').nth(4).map(PathBuf::from))?
    })
}

fn is_root() -> bool {
    // SAFETY: geteuid(2) has no failure modes.
    unsafe { libc::geteuid() == 0 }
}

/// Return why the kernel tests cannot run here, or None.
fn skip_reason() -> Option<&'static str> {
    if !cfg!(feature = "ebpf") {
        return Some("built without the ebpf feature");
    }
    if !is_root() {
        return Some("needs root");
    }
    if !Path::new("/sys/kernel/btf/vmlinux").exists() {
        return Some("kernel has no BTF");
    }
    if cgroup2_mount().is_none() {
        return Some("no cgroup2 mount");
    }
    if !Path::new("/sys/fs/bpf").is_dir() {
        return Some("no /sys/fs/bpf");
    }
    None
}

macro_rules! require_kernel {
    () => {
        if let Some(reason) = skip_reason() {
            println!("skipped: {reason}");
            return;
        }
    };
}

/// A private attach point, pin directory and state file. Drop removes all of them.
struct Sandbox {
    cgroup: PathBuf,
    bpf_dir: PathBuf,
    state_dir: PathBuf,
}

impl Sandbox {
    fn new(tag: &str) -> Sandbox {
        // The name must not start with "netnice", else the programs match all of the sandbox.
        let name = format!("nntest-{}-{tag}", std::process::id());
        let cgroup = cgroup2_mount().unwrap().join(&name);
        std::fs::create_dir_all(&cgroup).unwrap();
        let state_dir = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&state_dir).unwrap();
        Sandbox {
            cgroup,
            bpf_dir: Path::new("/sys/fs/bpf").join(&name),
            state_dir,
        }
    }

    fn state_file(&self) -> PathBuf {
        self.state_dir.join("ebpf")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("NETNICE_CGROUP_ROOT", &self.cgroup)
            .env("NETNICE_BPF_DIR", &self.bpf_dir)
            .env("NETNICE_STATE_FILE", self.state_file())
            .env_remove("NETNICE_FROM_UNIT")
            .env_remove("NETNICE_LOG");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = self.cmd(args).output().unwrap();
        eprintln!(
            "netnice {}: {}\n{}{}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn pins(&self) -> usize {
        std::fs::read_dir(&self.bpf_dir).map_or(0, |d| d.count())
    }

    /// Number of programs attached to the sandbox cgroup, per hook.
    fn attached(&self) -> Vec<u32> {
        HOOKS
            .iter()
            .map(|(_, t)| prog_query(&self.cgroup, *t))
            .collect()
    }

    /// Run the marks helper in the child cgroup `sub` and return (tcp, udp) marks.
    fn marks(&self, sub: &str) -> Marks {
        let dir = self.cgroup.join(sub);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        let out = Command::new("/bin/sh")
            .args([
                "-c",
                r#"echo $$ > "$1/cgroup.procs" && shift && exec "$@""#,
                "sh",
            ])
            .arg(&dir)
            .arg(exe)
            .args(["--exact", "marks_helper", "--nocapture", "--test-threads=1"])
            .env("NETNICE_MARKS_HELPER", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find_map(|l| l.split_once("MARKS ").map(|(_, m)| m))
            .unwrap_or_else(|| {
                panic!(
                    "helper failed: {text}{}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        let v: Vec<i32> = line
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        Marks {
            tcp: (v[0], v[1]),
            udp: (v[2], v[3]),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.cmd(&["teardown"]).output();
        let _ = std::fs::remove_dir_all(&self.state_dir);
        // Remove the deepest cgroups first. rmdir works on empty cgroups only.
        let mut dirs = Vec::new();
        collect_dirs(&self.cgroup, &mut dirs);
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = std::fs::remove_dir(&d);
        }
    }
}

fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    out.push(dir.to_path_buf());
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            collect_dirs(&e.path(), out);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Marks {
    /// (SO_PRIORITY, IP_TOS)
    tcp: (i32, i32),
    udp: (i32, i32),
}

const MARKED: Marks = Marks {
    tcp: (2, 0x20),
    udp: (2, 0x20),
};
const UNMARKED: Marks = Marks {
    tcp: (0, 0),
    udp: (0, 0),
};

/// Leading fields of union bpf_attr for BPF_PROG_QUERY.
#[repr(C)]
#[derive(Default)]
struct ProgQueryAttr {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    pad: u32,
    tail: [u64; 4],
}

fn prog_query(cgroup: &Path, attach_type: u32) -> u32 {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(cgroup).unwrap();
    let mut attr = ProgQueryAttr {
        target_fd: f.as_raw_fd() as u32,
        attach_type,
        ..Default::default()
    };
    // SAFETY: `attr` is a valid, zero-padded prefix of union bpf_attr. prog_ids is 0, so the kernel only writes prog_cnt.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            16,
            &mut attr as *mut ProgQueryAttr,
            std::mem::size_of::<ProgQueryAttr>(),
        )
    };
    assert_eq!(rc, 0, "BPF_PROG_QUERY: {}", std::io::Error::last_os_error());
    attr.prog_cnt
}

fn getsockopt(fd: i32, level: i32, opt: i32) -> i32 {
    let mut v: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` are valid for writes and `len` is the size of `v`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
    v
}

/// Not a real test. Sandbox::marks runs it in a child cgroup to read the socket marks.
#[test]
fn marks_helper() {
    use std::os::fd::AsRawFd;
    if std::env::var_os("NETNICE_MARKS_HELPER").is_none() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.send_to(b"x", listener.local_addr().unwrap()).unwrap();
    let m = |fd: i32| {
        (
            getsockopt(fd, libc::SOL_SOCKET, libc::SO_PRIORITY),
            getsockopt(fd, libc::IPPROTO_IP, libc::IP_TOS),
        )
    };
    let (t, u) = (m(tcp.as_raw_fd()), m(udp.as_raw_fd()));
    println!("MARKS {} {} {} {}", t.0, t.1, u.0, u.1);
}

#[test]
fn setup_marks_netnice_cgroups_and_teardown_removes_all() {
    require_kernel!();
    let sb = Sandbox::new("marks");
    assert!(sb.run(&["setup"]).status.success());
    assert_eq!(sb.pins(), HOOKS.len());
    assert_eq!(sb.attached(), [1; 7]);
    let mode = std::fs::metadata(sb.state_file()).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
        0o644
    );

    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);
    assert_eq!(sb.marks("netnice.slice/deep/deeper"), MARKED);
    assert_eq!(sb.marks("other.scope"), UNMARKED);

    // A second setup replaces the links. It must not add a second set.
    assert!(sb.run(&["setup"]).status.success());
    assert_eq!(sb.pins(), HOOKS.len());
    assert_eq!(sb.attached(), [1; 7]);
    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);

    let out = sb.run(&["teardown"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Removed the eBPF hook"));
    assert!(!sb.bpf_dir.exists());
    assert!(!sb.state_file().exists());
    assert_eq!(sb.attached(), [0; 7]);
    assert_eq!(sb.marks("netnice-1-a.scope"), UNMARKED);

    let out = sb.run(&["teardown"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Nothing to remove"));
}

#[test]
fn check_reads_the_state_file() {
    require_kernel!();
    let sb = Sandbox::new("probe");
    let check = |sb: &Sandbox| String::from_utf8_lossy(&sb.run(&["check"]).stdout).into_owned();
    assert!(check(&sb).contains("eBPF hook is not installed"));
    assert!(sb.run(&["setup"]).status.success());
    assert!(check(&sb).contains("eBPF hook installed on"));

    std::fs::remove_file(sb.bpf_dir.join("connect4")).unwrap();
    assert!(check(&sb).contains("pins missing"));

    let st = std::fs::read_to_string(sb.state_file()).unwrap();
    let old = st.lines().find(|l| l.starts_with("boot_id=")).unwrap();
    std::fs::write(
        sb.state_file(),
        st.replace(old, "boot_id=00000000-0000-0000-0000-000000000000"),
    )
    .unwrap();
    assert!(check(&sb).contains("before the last reboot"));
}

#[test]
fn run_reports_missing_command_as_127() {
    require_kernel!();
    if !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .any(|d| d.join("systemd-run").exists())
    {
        println!("skipped: no systemd-run");
        return;
    }
    let sb = Sandbox::new("run");
    assert!(sb.run(&["setup"]).status.success());
    // Make the probe pass. The command check comes before systemd-run starts.
    let out = sb
        .cmd(&["-b", "ebpf", "--", "netnice-no-such-command"])
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(127),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn setup_rejects_missing_interface_before_any_change() {
    require_kernel!();
    let sb = Sandbox::new("iface");
    let out = sb.run(&["setup", "--interface", "netnice-nope0"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not exist"));
    assert_eq!(sb.pins(), 0);
    assert!(!sb.state_file().exists());
}

#[test]
fn check_reports_missing_interface() {
    let out = Command::new(BIN)
        .args(["check", "--interface", "netnice-nope0"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("interface netnice-nope0 does not exist"),
        "{text}"
    );
    assert!(text.contains("Use one of:"), "{text}");
}

#[test]
fn setup_without_root_suggests_sudo() {
    if is_root() || !cfg!(feature = "ebpf") {
        println!("skipped: needs a user without root and the ebpf feature");
        return;
    }
    let out = Command::new(BIN)
        .args(["setup", "--interface", "eth0", "--qdisc", "prio"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("sudo") && text.contains("setup --interface eth0 --qdisc prio"),
        "{text}"
    );
}

#[test]
fn setup_without_ebpf_feature_explains() {
    if cfg!(feature = "ebpf") {
        println!("skipped: built with the ebpf feature");
        return;
    }
    let out = Command::new(BIN).arg("setup").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no eBPF support"));
}
