// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seccomp backend. A seccomp filter sends each socket(AF_INET or AF_INET6) of COMMAND
//! to netnice. netnice makes the socket, marks it, and puts it into the fd table of COMMAND.
//! The kernel does not tell the supervisor the fd of a socket(2) that it lets continue,
//! so netnice does not use pidfd_getfd on the result. SECCOMP_IOCTL_NOTIF_ADDFD installs it.
//! The child sends the listener with SCM_RIGHTS: Command::spawn blocks until exec,
//! so a pidfd_getfd handshake would need a second thread.
//!
//! Limits: io_uring IORING_OP_SOCKET bypasses the filter; use --block-io-uring to prevent it.
//! 32-bit compat processes (i386 on x86_64, arm on aarch64) are not supervised.
//! Sockets that a process makes in another network namespace stay unmarked.
//! netnice makes the sockets, so they have the credentials of netnice, not of COMMAND.

mod filter;
mod supervisor;

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus};

use libc::c_int;

use self::filter::{STEP_NO_NEW_PRIVS, errno};
use self::supervisor::Supervisor;
use super::{Finding, Probe};
use crate::cli::{BackendKind, RunArgs};
use crate::error::{Context, Error, Result};
use crate::exec;

pub fn probe() -> Probe {
    Probe {
        kind: BackendKind::Seccomp,
        findings: findings(),
        limits: false,
    }
}

fn findings() -> Vec<Finding> {
    let Some(arch) = filter::NATIVE_ARCH else {
        let text = format!(
            "the seccomp backend does not support {}",
            std::env::consts::ARCH
        );
        return vec![Finding::fail(text, "Use --backend ebpf or --backend netns")];
    };
    let version = kernel_version();
    let linux = version.map_or_else(
        || "unknown Linux version".to_string(),
        |(a, b)| format!("Linux {a}.{b}"),
    );
    let mut out = Vec::new();
    match version {
        Some(v) if v < (5, 9) => {
            let text = format!("{linux} is too old: the seccomp backend needs Linux 5.9 or later");
            return vec![Finding::fail(text, "Upgrade the kernel, or use --backend netns")];
        }
        Some(v) if v < (5, 14) => out.push(Finding::warn(
            format!("{linux} has no atomic SECCOMP_ADDFD_FLAG_SEND, so a signal can rarely leak an fd into COMMAND"),
            "Upgrade to Linux 5.14 or later",
        )),
        _ => {}
    }
    match test_filter(arch) {
        Ok(()) => out.push(Finding::ok(format!(
            "seccomp user notification works ({linux})"
        ))),
        Err((text, hint)) => out.push(Finding::fail(text, hint)),
    }
    out
}

/// Install the real filter in a short-lived child. This shows if seccomp works here.
fn test_filter(arch: u32) -> std::result::Result<(), (String, String)> {
    let prog = filter::program(arch, false);
    // SAFETY: the child makes only async-signal-safe calls, then calls _exit.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let code = match filter::install(&prog) {
            Ok(_) => 0,
            Err((STEP_NO_NEW_PRIVS, _)) => 255,
            Err((_, e)) => e.clamp(1, 254),
        };
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(code) };
    }
    if pid < 0 {
        let err = io::Error::last_os_error();
        return Err((
            format!("cannot fork to test seccomp: {err}"),
            "Try again".into(),
        ));
    }
    let status = exec::wait_pid(pid).map_err(|e| (e.to_string(), "Try again".to_string()))?;
    match (status.code(), status.signal()) {
        (Some(0), _) => Ok(()),
        (Some(255), _) => Err(no_new_privs_problem()),
        (Some(e), _) => Err(seccomp_problem(e)),
        (None, sig) => Err((
            format!("the seccomp test process got signal {}", sig.unwrap_or(0)),
            "Check the seccomp profile of the container or sandbox, or use --backend netns".into(),
        )),
    }
}

/// Text and hint for a failure of seccomp(SECCOMP_SET_MODE_FILTER).
fn seccomp_problem(errno: c_int) -> (String, String) {
    let (text, hint) = match errno {
        libc::EBUSY => (
            "another seccomp supervisor already watches this process".to_string(),
            "If an outer netnice runs this command, its sockets are already marked. Else use --backend ebpf or netns",
        ),
        libc::EINVAL | libc::ENOSYS => (
            "the kernel does not support seccomp user notification".to_string(),
            "Use a kernel with CONFIG_SECCOMP_FILTER=y, or use --backend netns",
        ),
        libc::EPERM | libc::EACCES => (
            "a security policy blocks seccomp(2)".to_string(),
            "Permit seccomp(2) in the profile of the container or sandbox, or use --backend netns",
        ),
        e => (
            format!("seccomp(2) fails: {}", io::Error::from_raw_os_error(e)),
            "Use --backend ebpf or netns",
        ),
    };
    (text, hint.to_string())
}

fn no_new_privs_problem() -> (String, String) {
    (
        "cannot set no_new_privs with prctl(2)".into(),
        "Use --backend ebpf or netns".into(),
    )
}

fn kernel_version() -> Option<(u32, u32)> {
    // SAFETY: a zeroed utsname is valid, and uname fills it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `uts` is a valid utsname.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    // SAFETY: uname writes a NUL-terminated string.
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) };
    parse_version(release.to_str().ok()?)
}

fn parse_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

pub fn run(args: &RunArgs) -> Result<ExitStatus> {
    let arch = filter::NATIVE_ARCH.ok_or_else(|| {
        Error::new(format!(
            "the seccomp backend does not support {}",
            std::env::consts::ARCH
        ))
        .hint("Use --backend ebpf or --backend netns")
    })?;
    let prog = filter::program(arch, args.block_io_uring);
    let (ours, theirs) = socket_pair().context("cannot create a socket pair")?;
    let mut cmd = Command::new(&args.command[0]);
    cmd.args(&args.command[1..]);
    let child_end = theirs.as_raw_fd();
    // SAFETY: the closure makes only async-signal-safe system calls and does not allocate.
    unsafe { cmd.pre_exec(move || child_setup(&prog, child_end)) };
    log::debug!("running {cmd:?}");
    let spawned = cmd.spawn();
    drop(theirs);
    let child = match spawned {
        Ok(child) => child,
        Err(e) => {
            return Err(
                setup_error(&ours).unwrap_or_else(|| exec::spawn_error(cmd.get_program(), e))
            );
        }
    };
    let pid = child.id() as libc::pid_t;
    let (listener, pidfd) = match receive_listener(&ours).and_then(|l| Ok((l, pidfd_open(pid)?))) {
        Ok(fds) => fds,
        Err(e) => {
            kill_and_reap(pid);
            return Err(e);
        }
    };
    drop(ours);
    exec::forward_signals_to(pid)?;
    let mut sup = Supervisor::new(listener);
    if let Err(e) = sup.serve_until_exit(pidfd.as_fd()) {
        kill_and_reap(pid);
        return Err(e);
    }
    let status = exec::wait_pid(pid)?;
    // The PID is free now. Do not send signals to it.
    exec::forward_signals_to(0)?;
    drop(pidfd);
    if !sup.has_users() {
        log::debug!("no process has the filter now");
    } else if let Err(e) = sup.detach() {
        // The command is done. Its descendants get ENOSYS from socket(2) when netnice exits.
        log::warn!("{e}");
    }
    Ok(status)
}

fn kill_and_reap(pid: libc::pid_t) {
    // SAFETY: `pid` is our child, and nothing has reaped it.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let _ = exec::wait_pid(pid);
}

// The child sends [STEP, errno]. STEP_OK carries the listener with SCM_RIGHTS, not pidfd_getfd.
const STEP_OK: c_int = 0;

#[repr(C, align(8))]
struct CmsgBuf([u8; 64]);

/// The pre_exec hook. Do not allocate or log here.
fn child_setup(prog: &[libc::sock_filter], sock: RawFd) -> io::Result<()> {
    match filter::install(prog) {
        Ok(fd) => {
            let sent = send(sock, [STEP_OK, 0], Some(fd));
            // SAFETY: `fd` is the listener, which this process owns. The message keeps its own copy.
            unsafe { libc::close(fd) };
            sent
        }
        Err((step, err)) => {
            let _ = send(sock, [step, err], None);
            Err(io::Error::from_raw_os_error(err))
        }
    }
}

fn send(sock: RawFd, msg: [c_int; 2], fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: msg.as_ptr().cast_mut().cast(),
        iov_len: size_of_val(&msg),
    };
    let mut buf = CmsgBuf([0; 64]);
    // SAFETY: a zeroed msghdr is valid.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    if let Some(fd) = fd {
        hdr.msg_control = buf.0.as_mut_ptr().cast();
        // SAFETY: CMSG_* only compute sizes and pointers inside `buf`, which is large enough.
        unsafe {
            hdr.msg_controllen = libc::CMSG_SPACE(size_of::<c_int>() as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&hdr);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<c_int>() as u32) as _;
            libc::CMSG_DATA(cmsg).cast::<c_int>().write_unaligned(fd);
        }
    }
    loop {
        // SAFETY: `hdr` points to valid buffers.
        if unsafe { libc::sendmsg(sock, &hdr, libc::MSG_NOSIGNAL) } >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Read the message of the child without waiting. Return the step, the errno and the fd.
fn receive(sock: &OwnedFd) -> io::Result<(c_int, c_int, Option<OwnedFd>)> {
    let mut msg = [0 as c_int; 2];
    let mut iov = libc::iovec {
        iov_base: msg.as_mut_ptr().cast(),
        iov_len: size_of_val(&msg),
    };
    let mut buf = CmsgBuf([0; 64]);
    // SAFETY: a zeroed msghdr is valid.
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = buf.0.as_mut_ptr().cast();
    hdr.msg_controllen = size_of_val(&buf.0) as _;
    let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
    // SAFETY: `hdr` points to valid buffers.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut hdr, flags) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fd = None;
    // SAFETY: the kernel filled the control buffer; CMSG_* stay inside it.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        if !cmsg.is_null()
            && (*cmsg).cmsg_level == libc::SOL_SOCKET
            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
        {
            let raw = libc::CMSG_DATA(cmsg).cast::<c_int>().read_unaligned();
            fd = Some(OwnedFd::from_raw_fd(raw));
        }
    }
    if n as usize != size_of_val(&msg) {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    Ok((msg[0], msg[1], fd))
}

fn receive_listener(sock: &OwnedFd) -> Result<OwnedFd> {
    match receive(sock).context("cannot receive the seccomp listener from the child")? {
        (STEP_OK, _, Some(fd)) => Ok(fd),
        _ => Err(Error::new("the child did not send the seccomp listener")),
    }
}

/// If the pre_exec hook failed, return an error that explains it.
fn setup_error(sock: &OwnedFd) -> Option<Error> {
    let (text, hint) = match receive(sock).ok()? {
        (STEP_OK, _, _) => return None,
        (STEP_NO_NEW_PRIVS, _, _) => no_new_privs_problem(),
        (_, err, _) => seccomp_problem(err),
    };
    Some(
        Error::new(text)
            .hint(hint)
            .hint("Run `netnice check` for details"),
    )
}

fn socket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as c_int; 2];
    // SAFETY: `fds` has room for two fds.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socketpair returned two new fds that nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn pidfd_open(pid: libc::pid_t) -> Result<OwnedFd> {
    // SAFETY: pidfd_open with integer arguments only.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(errno())).context("pidfd_open failed");
    }
    // SAFETY: pidfd_open returned a new fd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_release() {
        assert_eq!(parse_version("6.18.44-fc-v880"), Some((6, 18)));
        assert_eq!(parse_version("5.9.0"), Some((5, 9)));
        assert_eq!(parse_version("6.0-rc1"), Some((6, 0)));
        assert_eq!(parse_version("garbage"), None);
    }

    #[test]
    fn probe_is_fast() {
        let start = std::time::Instant::now();
        let p = probe();
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "{:?}",
            start.elapsed()
        );
        assert!(!p.findings.is_empty());
    }
}
