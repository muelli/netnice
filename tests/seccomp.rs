// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of the seccomp backend with the real binary. They need python3 and seccomp user notification.

use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const NETNICE: &str = env!("CARGO_BIN_EXE_netnice");

/// Python helper: print "<SO_PRIORITY> <IP_TOS>" of a socket.
const MARKS: &str = "import socket
def marks(s):
    return '%d %d' % (s.getsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY), s.getsockopt(socket.IPPROTO_IP, socket.IP_TOS))
";

fn skip_reason(needs_python: bool) -> Option<&'static str> {
    if needs_python
        && !Command::new("python3")
            .args(["-c", ""])
            .status()
            .is_ok_and(|s| s.success())
    {
        return Some("python3 is missing");
    }
    let out = Command::new(NETNICE)
        .arg("check")
        .output()
        .expect("run netnice check");
    let text = String::from_utf8_lossy(&out.stdout);
    let ready = text
        .lines()
        .any(|l| l.split_whitespace().eq(["seccomp", "ready"]));
    if !ready {
        Some("the seccomp backend does not work here")
    } else {
        None
    }
}

macro_rules! require {
    ($python:expr) => {
        if let Some(reason) = skip_reason($python) {
            eprintln!("skipped: {reason}");
            return;
        }
    };
}

fn netnice(extra: &[&str], command: &[&str]) -> Output {
    Command::new(NETNICE)
        .args(["-b", "seccomp"])
        .args(extra)
        .arg("--")
        .args(command)
        .output()
        .unwrap()
}

fn python(script: &str) -> String {
    stdout(netnice(
        &[],
        &["python3", "-c", &format!("{MARKS}{script}")],
    ))
}

fn stdout(out: Output) -> String {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn unique_path(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("netnice-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn tcp_and_udp_sockets_are_marked() {
    require!(true);
    let out = python(
        "for t in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    print(marks(socket.socket(socket.AF_INET, t)))
srv = socket.create_server(('127.0.0.1', 0))
c = socket.create_connection(srv.getsockname())
a, _ = srv.accept()
c.sendall(b'hi')
print(a.recv(2).decode(), marks(c))",
    );
    assert_eq!(out, "2 32\n2 32\nhi 2 32\n");
}

#[test]
fn unix_sockets_are_untouched() {
    require!(true);
    let out = python(
        "a, b = socket.socketpair()
a.sendall(b'ok')
print(b.recv(2).decode(), a.getsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY))",
    );
    assert_eq!(out, "ok 0\n");
}

#[test]
fn sockets_of_forked_child_and_thread_are_marked() {
    require!(true);
    let out = python(
        "import os, threading
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.write(w, marks(socket.socket()).encode())
    os._exit(0)
os.waitpid(pid, 0)
print(os.read(r, 100).decode())
res = []
t = threading.Thread(target=lambda: res.append(marks(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))))
t.start()
t.join()
print(res[0])",
    );
    assert_eq!(out, "2 32\n2 32\n");
}

#[test]
fn socket_flags_are_kept() {
    require!(true);
    let out = python(
        "import ctypes, fcntl, os
libc = ctypes.CDLL(None, use_errno=True)
def flags(t):
    fd = libc.socket(socket.AF_INET, t, 0)
    assert fd >= 0, ctypes.get_errno()
    cloexec = fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC != 0
    nonblock = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK != 0
    return '%s %s %s' % (cloexec, nonblock, marks(socket.socket(fileno=fd)))
print(flags(socket.SOCK_STREAM))
print(flags(socket.SOCK_STREAM | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK))
print(flags(socket.SOCK_DGRAM | socket.SOCK_NONBLOCK))",
    );
    assert_eq!(out, "False False 2 32\nTrue True 2 32\nFalse True 2 32\n");
}

#[test]
fn ipv6_is_marked_or_gives_the_same_errno() {
    require!(true);
    let script = "import socket
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    print(s.getsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY), s.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS))
except OSError as e:
    print('errno', e.errno)";
    let direct = stdout(
        Command::new("python3")
            .args(["-c", script])
            .output()
            .unwrap(),
    );
    let marked = stdout(netnice(&[], &["python3", "-c", script]));
    if direct.starts_with("errno") {
        assert_eq!(marked, direct);
    } else {
        assert_eq!(marked, "2 32\n");
    }
}

#[test]
fn block_io_uring_gives_enosys() {
    require!(true);
    let script = "import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
buf = ctypes.create_string_buffer(120)
fd = libc.syscall(425, 1, buf)
print(ctypes.get_errno() if fd < 0 else 'ok')
if fd >= 0:
    os.close(fd)";
    let direct = stdout(
        Command::new("python3")
            .args(["-c", script])
            .output()
            .unwrap(),
    );
    assert_eq!(stdout(netnice(&[], &["python3", "-c", script])), direct);
    assert_eq!(
        stdout(netnice(&["--block-io-uring"], &["python3", "-c", script])),
        "38\n"
    );
}

#[test]
fn exit_status_is_passed_on() {
    require!(false);
    assert_eq!(netnice(&[], &["sh", "-c", "exit 7"]).status.code(), Some(7));
    assert_eq!(
        netnice(&[], &["sh", "-c", "kill -TERM $$"]).status.signal(),
        Some(libc::SIGTERM)
    );
}

#[test]
fn missing_command_gives_127() {
    require!(false);
    let out = netnice(&[], &["/nonexistent/netnice-test"]);
    assert_eq!(out.status.code(), Some(127), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("command not found"));
}

#[test]
fn signals_are_forwarded() {
    require!(false);
    let mut child = Command::new(NETNICE)
        .args(["-b", "seccomp", "--", "sleep", "30"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    // SAFETY: kill with the PID of our own child.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGTERM));
}

#[test]
fn background_supervisor_serves_daemons() {
    require!(true);
    let path = unique_path("daemon");
    let tmp = path.with_extension("tmp");
    let py = format!(
        "{MARKS}open('{t}', 'w').write(marks(socket.socket()))",
        t = tmp.display()
    );
    let job = format!(
        "(sleep 1; python3 -c \"{py}\"; mv {t} {p}) </dev/null >/dev/null 2>&1 &",
        t = tmp.display(),
        p = path.display()
    );
    let start = Instant::now();
    let out = Command::new(NETNICE)
        .args(["-b", "seccomp", "--", "sh", "-c", &job])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "netnice waited for the daemon"
    );
    assert!(!path.exists());

    while !path.exists() && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "2 32");
    std::fs::remove_file(&path).unwrap();

    // The background supervisor exits when the daemon is gone.
    let marker = path.to_string_lossy().into_owned();
    while supervisor_alive(&marker) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "background supervisor did not exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// True if a netnice process with `marker` in its command line exists.
fn supervisor_alive(marker: &str) -> bool {
    let exe = std::fs::canonicalize(NETNICE).unwrap();
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        let dir = entry.path();
        let cmdline = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        std::fs::read_link(dir.join("exe")).is_ok_and(|e| e == exe)
            && String::from_utf8_lossy(&cmdline).contains(marker)
    })
}
