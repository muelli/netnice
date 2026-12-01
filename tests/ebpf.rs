// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `netnice setup` and `netnice teardown` on the real kernel.
//! They need root, BTF and cgroup2. Otherwise they print "skipped: <reason>" and pass.
//! Each test attaches to its own sub-cgroup and uses its own pin directory and state file.
//! setup also changes net.ipv4.tcp_allowed_congestion_control, so the tests take a lock.

use std::ffi::CString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};

const BIN: &str = env!("CARGO_BIN_EXE_netnice");
const AVAILABLE: &str = "/proc/sys/net/ipv4/tcp_available_congestion_control";
const ALLOWED: &str = "/proc/sys/net/ipv4/tcp_allowed_congestion_control";
/// The user "nobody". The tests use it to run without privileges.
const NOBODY: u32 = 65534;
static SYSCTL_LOCK: Mutex<()> = Mutex::new(());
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
        right.starts_with("cgroup2 ").then(|| left.split(' ').nth(4).map(PathBuf::from))?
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
    _lock: MutexGuard<'static, ()>,
}

impl Sandbox {
    fn new(tag: &str) -> Sandbox {
        // The name must not start with "netnice", else the programs match all of the sandbox.
        let name = format!("nntest-{}-{tag}", std::process::id());
        let cgroup = cgroup2_mount().unwrap().join(&name);
        std::fs::create_dir_all(&cgroup).unwrap();
        let state_dir = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&state_dir).unwrap();
        let _lock = SYSCTL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Sandbox { cgroup, bpf_dir: Path::new("/sys/fs/bpf").join(&name), state_dir, _lock }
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
    /// Wait up to 2 s for `want`: the kernel can release a replaced link after setup returns.
    fn wait_attached(&self, want: [u32; 7]) -> Vec<u32> {
        for _ in 0..40 {
            if self.attached() == want {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.attached()
    }

    fn attached(&self) -> Vec<u32> {
        HOOKS.iter().map(|(_, t)| prog_query(&self.cgroup, *t)).collect()
    }

    /// Run the marks helper in the child cgroup `sub` and return (tcp, udp) marks.
    fn marks(&self, sub: &str) -> Marks {
        let v: Vec<i32> = self.helper(sub, None, "MARKS").split_whitespace().map(|w| w.parse().unwrap()).collect();
        Marks { tcp: (v[0], v[1]), udp: (v[2], v[3]) }
    }

    /// Run the marks helper in the child cgroup `sub`, as `uid` if given.
    /// Return the TCP congestion control of the listener, of the client before and after
    /// connect(2), and of the accepted socket.
    fn cc(&self, sub: &str, uid: Option<u32>) -> [String; 4] {
        let words: Vec<String> = self.helper(sub, uid, "CC").split_whitespace().map(String::from).collect();
        words.try_into().unwrap()
    }

    /// Run the marks helper in the child cgroup `sub` and return its line that starts with `tag`.
    fn helper(&self, sub: &str, uid: Option<u32>, tag: &str) -> String {
        let dir = self.cgroup.join(sub);
        std::fs::create_dir_all(&dir).unwrap();
        let procs = CString::new(dir.join("cgroup.procs").into_os_string().into_encoded_bytes()).unwrap();
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "marks_helper", "--nocapture", "--test-threads=1"]).env("NETNICE_MARKS_HELPER", "1");
        // SAFETY: the closure makes only async-signal-safe system calls and does not allocate.
        unsafe { cmd.pre_exec(move || enter_cgroup(&procs, uid)) };
        let out = cmd.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let prefix = format!("{tag} ");
        text.lines()
            .find_map(|l| l.split_once(&prefix).map(|(_, rest)| rest))
            .unwrap_or_else(|| panic!("helper failed: {text}{}", String::from_utf8_lossy(&out.stderr)))
            .to_string()
    }
}

/// Move this process into the cgroup of `procs`, then drop root if `uid` is given.
fn enter_cgroup(procs: &CString, uid: Option<u32>) -> std::io::Result<()> {
    let check = |rc: libc::c_int| if rc < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) };
    // SAFETY: plain system calls. In cgroup2, "0" moves the process that writes it.
    unsafe {
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        check(fd)?;
        let rc = libc::write(fd, c"0".as_ptr().cast(), 1);
        libc::close(fd);
        check(rc as libc::c_int)?;
        if let Some(uid) = uid {
            check(libc::setgroups(0, std::ptr::null()))?;
            check(libc::setgid(uid))?;
            check(libc::setuid(uid))?;
        }
    }
    Ok(())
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

const MARKED: Marks = Marks { tcp: (2, 0x20), udp: (2, 0x20) };
const UNMARKED: Marks = Marks { tcp: (0, 0), udp: (0, 0) };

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
    let mut attr = ProgQueryAttr { target_fd: f.as_raw_fd() as u32, attach_type, ..Default::default() };
    // SAFETY: `attr` is a valid, zero-padded prefix of union bpf_attr. prog_ids is 0, so the kernel only writes prog_cnt.
    let rc = unsafe {
        libc::syscall(libc::SYS_bpf, 16, &mut attr as *mut ProgQueryAttr, std::mem::size_of::<ProgQueryAttr>())
    };
    assert_eq!(rc, 0, "BPF_PROG_QUERY: {}", std::io::Error::last_os_error());
    attr.prog_cnt
}

fn getsockopt(fd: i32, level: i32, opt: i32) -> i32 {
    let mut v: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` and `len` are valid for writes and `len` is the size of `v`.
    let rc = unsafe { libc::getsockopt(fd, level, opt, (&mut v as *mut libc::c_int).cast(), &mut len) };
    assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
    v
}

/// The TCP congestion control of a socket.
fn congestion_control(fd: i32) -> String {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` and `len` are valid for writes and `len` is the size of `buf`.
    let rc =
        unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, buf.as_mut_ptr().cast(), &mut len) };
    assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
    String::from_utf8_lossy(&buf[..len as usize]).trim_end_matches('\0').to_string()
}

/// Make a TCP socket and connect it to `addr`. Return the socket and its congestion control before connect(2).
fn connect(addr: std::net::SocketAddr) -> (std::net::TcpStream, String) {
    use std::os::fd::FromRawFd;
    let std::net::SocketAddr::V4(v4) = addr else { panic!("not IPv4: {addr}") };
    // SAFETY: socket(2) with integer arguments only.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    // SAFETY: socket(2) returned a new fd that nothing else owns.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    let before = congestion_control(fd);
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: v4.port().to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() },
        sin_zero: [0; 8],
    };
    let len = std::mem::size_of_val(&sa) as libc::socklen_t;
    // SAFETY: `sa` is a valid sockaddr_in of `len` bytes.
    let rc = unsafe { libc::connect(fd, (&sa as *const libc::sockaddr_in).cast(), len) };
    assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
    (stream, before)
}

/// Not a real test. Sandbox::marks and Sandbox::cc run it in a child cgroup to read the sockets.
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
    let m =
        |fd: i32| (getsockopt(fd, libc::SOL_SOCKET, libc::SO_PRIORITY), getsockopt(fd, libc::IPPROTO_IP, libc::IP_TOS));
    let (t, u) = (m(tcp.as_raw_fd()), m(udp.as_raw_fd()));
    println!("MARKS {} {} {} {}", t.0, t.1, u.0, u.1);

    let (client, before) = connect(listener.local_addr().unwrap());
    let _first = listener.accept().unwrap();
    let (accepted, _) = listener.accept().unwrap();
    let cc = |fd: i32| congestion_control(fd);
    println!("CC {} {before} {} {}", cc(listener.as_raw_fd()), cc(client.as_raw_fd()), cc(accepted.as_raw_fd()));
}

fn read_list(path: &str) -> Vec<String> {
    std::fs::read_to_string(path).unwrap_or_default().split_whitespace().map(String::from).collect()
}

fn default_cc() -> String {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control").unwrap().trim().to_string()
}

/// An available congestion control that is not the default. Prefer one that users may not select,
/// so that the test also covers the allowed list.
fn other_cc() -> Option<String> {
    let (default, allowed) = (default_cc(), read_list(ALLOWED));
    let others: Vec<String> = read_list(AVAILABLE).into_iter().filter(|n| *n != default).collect();
    others.iter().find(|n| !allowed.contains(n)).or(others.first()).cloned()
}

/// True if `uid` can run the test binaries. A home directory with mode 0700 can prevent it.
fn can_run_as(uid: u32) -> bool {
    Command::new(BIN).arg("--version").uid(uid).gid(uid).output().is_ok_and(|o| o.status.success())
}

#[test]
fn setup_marks_netnice_cgroups_and_teardown_removes_all() {
    require_kernel!();
    let sb = Sandbox::new("marks");
    assert!(sb.run(&["setup"]).status.success());
    assert_eq!(sb.pins(), HOOKS.len());
    assert_eq!(sb.attached(), [1; 7]);
    let mode = std::fs::metadata(sb.state_file()).unwrap();
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777, 0o644);

    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);
    assert_eq!(sb.marks("netnice.slice/deep/deeper"), MARKED);
    assert_eq!(sb.marks("other.scope"), UNMARKED);

    // A second setup replaces the links. It must not add a second set.
    assert!(sb.run(&["setup"]).status.success());
    assert_eq!(sb.pins(), HOOKS.len());
    assert_eq!(sb.wait_attached([1; 7]), [1; 7]);
    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);

    let out = sb.run(&["teardown"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Removed the eBPF hook"));
    assert!(!sb.bpf_dir.exists());
    assert!(!sb.state_file().exists());
    assert_eq!(sb.wait_attached([0; 7]), [0; 7]);
    assert_eq!(sb.marks("netnice-1-a.scope"), UNMARKED);

    let out = sb.run(&["teardown"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Nothing to remove"));
}

#[test]
fn setup_sets_the_tcp_congestion_control_and_teardown_restores_the_allowed_list() {
    require_kernel!();
    let sb = Sandbox::new("cc");
    let Some(cc) = other_cc() else {
        println!("skipped: the kernel has only one TCP congestion control");
        return;
    };
    let default = default_cc();
    let allowed_before = std::fs::read_to_string(ALLOWED).unwrap();
    assert!(sb.run(&["setup", "--tcp-cc", &cc]).status.success());
    let state = std::fs::read_to_string(sb.state_file()).unwrap();
    assert!(state.contains(&format!("\ntcp_cc={cc}\n")), "{state}");
    assert!(read_list(ALLOWED).contains(&cc));

    // connect(2) and bind(2) set it. An accepted socket inherits it from the listener.
    let set = [cc.clone(), default.clone(), cc.clone(), cc.clone()];
    assert_eq!(sb.cc("netnice-1-a.scope", None), set);
    assert_eq!(sb.cc("netnice.slice/deep", None), set);
    let unchanged = [default.clone(), default.clone(), default.clone(), default.clone()];
    assert_eq!(sb.cc("netnice-keepcc-1-a.scope", None), unchanged);
    assert_eq!(sb.cc("netnice.slice/netnice-keepcc-2-b.scope", None), unchanged);
    assert_eq!(sb.marks("netnice-keepcc-1-a.scope"), MARKED);
    assert_eq!(sb.cc("other.scope", None), unchanged);

    let out = sb.run(&["teardown"]);
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(ALLOWED).unwrap(), allowed_before);
    let text = String::from_utf8_lossy(&out.stdout);
    let added = !allowed_before.split_whitespace().any(|n| n == cc);
    assert_eq!(text.contains("Restored net.ipv4.tcp_allowed_congestion_control"), added, "{text}");
}

#[test]
fn bpf_sets_a_congestion_control_that_users_may_not_select() {
    require_kernel!();
    let sb = Sandbox::new("allowed");
    let allowed = read_list(ALLOWED);
    let Some(cc) = other_cc().filter(|n| !allowed.contains(n)) else {
        println!("skipped: users may select each available TCP congestion control");
        return;
    };
    if !can_run_as(NOBODY) {
        println!("skipped: the user nobody cannot run the test binaries");
        return;
    }
    assert!(sb.run(&["setup", "--tcp-cc", &cc]).status.success());
    // Remove it from the allowed list again. In BPF, the kernel does not check that list.
    std::fs::write(ALLOWED, allowed.join(" ")).unwrap();
    assert_eq!(sb.cc("netnice-1-a.scope", Some(NOBODY))[2], cc);
}

#[test]
fn seccomp_as_a_user_needs_the_allowed_list_that_setup_extends() {
    require_kernel!();
    let sb = Sandbox::new("seccomp");
    let allowed = read_list(ALLOWED);
    let Some(cc) = other_cc().filter(|n| !allowed.contains(n)) else {
        println!("skipped: users may select each available TCP congestion control");
        return;
    };
    if !can_run_as(NOBODY) {
        println!("skipped: the user nobody cannot run the test binaries");
        return;
    }
    let default = default_cc();
    let script = "import socket; s = socket.socket(); \
        print(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).rstrip(b'\\0').decode(), \
        s.getsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY))";
    let seccomp = |sb: &Sandbox| {
        let out = sb
            .cmd(&["-b", "seccomp", "--tcp-cc", &cc, "--", "python3", "-c", script])
            .uid(NOBODY)
            .gid(NOBODY)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let before = seccomp(&sb);
    if before.is_empty() {
        println!("skipped: the seccomp backend or python3 does not work here");
        return;
    }
    // The kernel refuses the name for a user. The socket works and has its marks.
    assert_eq!(before, format!("{default} 2\n"));
    assert!(sb.run(&["setup", "--tcp-cc", &cc]).status.success());
    assert_eq!(seccomp(&sb), format!("{cc} 2\n"));
    assert!(sb.run(&["teardown"]).status.success());
    assert_eq!(seccomp(&sb), format!("{default} 2\n"));
}

#[test]
fn setup_with_keep_changes_no_congestion_control() {
    require_kernel!();
    let sb = Sandbox::new("keep");
    let allowed_before = std::fs::read_to_string(ALLOWED).unwrap();
    let out = sb.run(&["setup", "--tcp-cc", "keep"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("TCP congestion control: unchanged"));
    assert_eq!(std::fs::read_to_string(ALLOWED).unwrap(), allowed_before);
    let default = default_cc();
    assert_eq!(sb.cc("netnice-1-a.scope", None), [default.clone(), default.clone(), default.clone(), default]);
    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);
}

#[test]
fn setup_with_a_missing_congestion_control_still_marks() {
    require_kernel!();
    let sb = Sandbox::new("missing");
    let out = sb.run(&["setup", "--tcp-cc", "nnfake"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nnfake is not available"));
    assert_eq!(sb.cc("netnice-1-a.scope", None)[2], default_cc());
    assert_eq!(sb.marks("netnice-1-a.scope"), MARKED);
}

/// Real TCP-LP. GitHub runners have the module tcp_lp, and setup --tcp-cc lp loads it.
#[test]
fn setup_sets_tcp_lp_if_the_kernel_has_it() {
    require_kernel!();
    let sb = Sandbox::new("lp");
    assert!(sb.run(&["setup", "--tcp-cc", "lp"]).status.success());
    if !read_list(AVAILABLE).iter().any(|n| n == "lp") {
        println!("skipped: the kernel has no tcp_lp");
        return;
    }
    assert!(read_list(ALLOWED).iter().any(|n| n == "lp"));
    let cc = sb.cc("netnice-1-a.scope", None);
    assert_eq!([&cc[0], &cc[2], &cc[3]], ["lp", "lp", "lp"]);
    let check = String::from_utf8_lossy(&sb.run(&["check"]).stdout).into_owned();
    assert!(check.contains("tcp_lp is available and allowed"), "{check}");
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
    std::fs::write(sb.state_file(), st.replace(old, "boot_id=00000000-0000-0000-0000-000000000000")).unwrap();
    assert!(check(&sb).contains("before the last reboot"));
}

#[test]
fn run_reports_missing_command_as_127() {
    require_kernel!();
    if !std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).any(|d| d.join("systemd-run").exists()) {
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
    assert_eq!(out.status.code(), Some(127), "{}", String::from_utf8_lossy(&out.stderr));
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
    let out = Command::new(BIN).args(["check", "--interface", "netnice-nope0"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("interface netnice-nope0 does not exist"), "{text}");
    assert!(text.contains("Use one of:"), "{text}");
}

#[test]
fn setup_without_root_suggests_sudo() {
    if is_root() || !cfg!(feature = "ebpf") {
        println!("skipped: needs a user without root and the ebpf feature");
        return;
    }
    let out = Command::new(BIN).args(["setup", "--interface", "eth0", "--qdisc", "prio"]).output().unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("sudo") && text.contains("setup --interface eth0 --qdisc prio"), "{text}");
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
