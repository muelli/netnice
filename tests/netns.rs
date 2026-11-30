// SPDX-License-Identifier: AGPL-3.0-or-later
//! Integration tests for the netns backend. A test skips a helper that `netnice check` does
//! not report as ready, for example when the host blocks unprivileged user namespaces.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_netnice");
const TIMEOUT: Duration = Duration::from_secs(30);

fn netnice(helper: &str) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("NETNICE_NETNS_HELPER", helper).env_remove("NETNICE_BACKEND").args(["-b", "netns"]);
    cmd
}

/// Return the helpers that work on this host. Print the reason for each skipped helper.
fn helpers() -> Vec<&'static str> {
    let ready = |helper: &&str| {
        let out = Command::new(BIN).arg("check").env("NETNICE_NETNS_HELPER", helper).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let section: Vec<&str> =
            text.lines().skip_while(|l| !l.starts_with("netns")).take_while(|l| !l.is_empty()).collect();
        let ok = section.first().is_some_and(|l| l.ends_with(" ready"));
        if !ok {
            println!("skipped {helper}: {}", section.join(" ").split_whitespace().collect::<Vec<_>>().join(" "));
        }
        ok
    };
    ["pasta", "slirp4netns"].into_iter().filter(ready).collect()
}

fn run(helper: &str, args: &[&str]) -> Output {
    let out = netnice(helper).args(args).output().unwrap();
    eprintln!("{helper}: {args:?}: {:?}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn exit_status_propagates() {
    for h in helpers() {
        assert_eq!(run(h, &["sh", "-c", "exit 7"]).status.code(), Some(7));
        assert_eq!(run(h, &["sh", "-c", "kill -TERM $$"]).status.signal(), Some(libc::SIGTERM));
    }
}

#[test]
fn missing_command_is_127() {
    for h in helpers() {
        let out = run(h, &["netnice-test-no-such-command"]);
        assert_eq!(out.status.code(), Some(127));
        assert!(String::from_utf8_lossy(&out.stderr).contains("command not found"));
    }
}

#[test]
fn ids_are_the_same_inside() {
    let outside = Command::new("sh").args(["-c", "id -u; id -g"]).output().unwrap();
    for h in helpers() {
        let out = run(h, &["sh", "-c", "id -u; id -g"]);
        assert!(out.status.success());
        assert_eq!(stdout(&out), stdout(&outside));
    }
}

#[test]
fn loopback_is_up() {
    for h in helpers() {
        // On a down device the connect fails with "Network is unreachable".
        let out = run(h, &["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/1"]);
        assert!(String::from_utf8_lossy(&out.stderr).contains("Connection refused"));
    }
}

#[test]
fn resolv_conf_has_no_loopback_server() {
    if std::fs::metadata("/etc/resolv.conf").is_err() {
        println!("skipped: no /etc/resolv.conf");
        return;
    }
    for h in helpers() {
        let out = run(h, &["cat", "/etc/resolv.conf"]);
        assert!(out.status.success());
        for line in stdout(&out).lines().filter(|l| l.starts_with("nameserver")) {
            assert!(!line.contains(" 127.") && !line.contains(" ::1"), "{h}: {line}");
        }
    }
}

#[test]
fn reaches_host_server() {
    for h in helpers() {
        let Some((addr, listener)) = server(h) else { continue };
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || accept(&listener).map(|mut s| s.write_all(b"hello\n").unwrap()));
        let script = format!("exec 3<>/dev/tcp/{addr}/{port}; head -n 1 <&3");
        let out = run(h, &["bash", "-c", &script]);
        assert_eq!(stdout(&out), "hello\n");
        server.join().unwrap().unwrap();
    }
}

const LIMIT: &str = "4mbit";
const BYTES: usize = 600_000;

#[test]
fn download_limit_is_enforced() {
    for h in helpers() {
        let Some((addr, listener)) = server(h) else { continue };
        let port = listener.local_addr().unwrap().port();
        let server = timed(listener, |mut s| {
            s.write_all(&vec![b'x'; BYTES]).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            // The client closes the connection after it read all data.
            s.read_to_end(&mut Vec::new()).unwrap();
        });
        let script = format!("exec 3<>/dev/tcp/{addr}/{port}; cat <&3 >/dev/null");
        assert!(run(h, &["--down-limit", LIMIT, "bash", "-c", &script]).status.success());
        check_rate(h, "download", server.join().unwrap());
    }
}

#[test]
fn upload_limit_is_enforced() {
    for h in helpers() {
        let Some((addr, listener)) = server(h) else { continue };
        let port = listener.local_addr().unwrap().port();
        let server = timed(listener, |s| {
            let n = s.take(BYTES as u64).read_to_end(&mut Vec::new()).unwrap();
            assert_eq!(n, BYTES);
        });
        let script = format!("exec 3<>/dev/tcp/{addr}/{port}; head -c {BYTES} /dev/zero >&3");
        assert!(run(h, &["--up-limit", LIMIT, "bash", "-c", &script]).status.success());
        check_rate(h, "upload", server.join().unwrap());
    }
}

#[test]
fn helper_stops_with_command() {
    for h in helpers() {
        let mut child = netnice(h)
            .args(["sh", "-c", "echo $$; read x"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let pid = line.trim().to_string();
        assert_eq!(helper_processes(h, &pid), 1, "{h} does not run for {pid}");
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(helper_processes(h, &pid), 0, "{h} still runs after the command");
    }
}

/// Count the processes of `helper` that have the argument `pid`.
fn helper_processes(helper: &str, pid: &str) -> usize {
    let procs = std::fs::read_dir("/proc").unwrap().filter_map(|e| std::fs::read(e.ok()?.path().join("cmdline")).ok());
    procs
        .filter(|cmdline| {
            let args: Vec<&[u8]> = cmdline.split(|&b| b == 0).collect();
            args[0].ends_with(helper.as_bytes()) && args.contains(&pid.as_bytes())
        })
        .count()
}

/// Listen on the host. Return the address under which the namespace reaches the listener.
/// pasta maps its gateway address to the host. slirp4netns reaches the host address with NAT.
fn server(helper: &str) -> Option<(Ipv4Addr, TcpListener)> {
    let gateway = std::fs::read_to_string("/proc/net/route").ok()?.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let gw = u32::from_str_radix(f.get(2)?, 16).ok()?;
        (f[1] == "00000000").then(|| Ipv4Addr::from(gw.swap_bytes()))
    });
    let Some(gateway) = gateway else {
        println!("skipped {helper}: the host has no IPv4 default route");
        return None;
    };
    let addr = if helper == "pasta" {
        gateway
    } else {
        let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect((gateway, 9)).ok()?;
        match sock.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(a) => a,
            std::net::IpAddr::V6(_) => return None,
        }
    };
    Some((addr, TcpListener::bind("0.0.0.0:0").unwrap()))
}

fn accept(listener: &TcpListener) -> Option<TcpStream> {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        if let Ok((s, _)) = listener.accept() {
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(TIMEOUT)).unwrap();
            s.set_write_timeout(Some(TIMEOUT)).unwrap();
            return Some(s);
        }
        thread::sleep(Duration::from_millis(10));
    }
    None
}

/// Serve one connection with `f` and return the time from accept until `f` returns.
fn timed(listener: TcpListener, f: impl FnOnce(TcpStream) + Send + 'static) -> JoinHandle<Duration> {
    thread::spawn(move || {
        let stream = accept(&listener).expect("no connection from the namespace");
        let start = Instant::now();
        f(stream);
        start.elapsed()
    })
}

fn check_rate(helper: &str, what: &str, took: Duration) {
    let rate: f64 = LIMIT.trim_end_matches("mbit").parse::<f64>().unwrap() * 1e6;
    let want = BYTES as f64 * 8.0 / rate;
    let got = took.as_secs_f64();
    println!("{helper} {what}: {BYTES} bytes in {got:.2} s at {LIMIT} (expected {want:.2} s)");
    assert!((0.7 * want..1.3 * want).contains(&got), "{helper} {what}: took {got:.2} s, expected {want:.2} s");
}
