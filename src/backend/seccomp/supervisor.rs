// SPDX-License-Identifier: AGPL-3.0-or-later
//! The supervisor. It makes the sockets for COMMAND, marks them and gives them to COMMAND.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

use libc::c_int;

use super::filter::errno;
use crate::error::{Context, Result};
use crate::exec;

/// DSCP CS1 (lower effort) in the TOS or traffic class byte.
const CS1: c_int = 0x20;
const ECN_MASK: c_int = 0x03;
/// TC_PRIO_BULK.
const PRIORITY_BULK: c_int = 2;
/// From <linux/seccomp.h>. libc uses c_ulong, but the structs have u32 fields.
const FLAG_CONTINUE: u32 = 1;
const ADDFD_FLAG_SEND: u32 = 2;

pub struct Supervisor {
    listener: OwnedFd,
    /// Device and inode of the network namespace of netnice.
    netns: Option<(u64, u64)>,
    /// False after the kernel rejects SECCOMP_ADDFD_FLAG_SEND (before Linux 5.14).
    atomic_addfd: bool,
    /// The TCP congestion control for TCP sockets, for example "lp". None keeps the default.
    tcp_cc: Option<CString>,
    /// True after the first failure to set `tcp_cc`. Log it only once.
    tcp_cc_failed: bool,
}

impl Supervisor {
    pub fn new(listener: OwnedFd, tcp_cc: Option<&str>) -> Self {
        let netns = netns_of("self");
        if netns.is_none() {
            log::debug!("cannot read /proc/self/ns/net, so netnice does not compare network namespaces");
        }
        let tcp_cc = tcp_cc.and_then(|n| CString::new(n).ok());
        Supervisor { listener, netns, atomic_addfd: true, tcp_cc, tcp_cc_failed: false }
    }

    /// Serve notifications until the process of `pidfd` exits.
    pub fn serve_until_exit(&mut self, pidfd: BorrowedFd) -> Result<()> {
        let mut fds = [pollfd(self.listener.as_raw_fd()), pollfd(pidfd.as_raw_fd())];
        loop {
            poll(&mut fds, -1).context("poll failed")?;
            if fds[0].revents & libc::POLLIN != 0 {
                self.handle();
            } else if fds[0].revents != 0 {
                // Do not poll a hung-up listener again: poll would return at once.
                fds[0].fd = -1;
            }
            if fds[1].revents != 0 {
                return Ok(());
            }
        }
    }

    /// True if a live process still has the filter. The kernel reports POLLHUP when none has it.
    pub fn has_users(&self) -> bool {
        let mut fds = [pollfd(self.listener.as_raw_fd())];
        poll(&mut fds, 0).is_ok() && fds[0].revents & libc::POLLHUP == 0
    }

    /// Fork a background process that serves the descendants that are still alive.
    /// Return in the parent at once.
    pub fn detach(self) -> Result<()> {
        // SAFETY: netnice has one thread here, so the child can run normal Rust code.
        match unsafe { libc::fork() } {
            -1 => Err(io::Error::last_os_error()).context("cannot fork the background supervisor"),
            0 => self.background(),
            pid => {
                log::debug!("background supervisor {pid} serves the processes that are still alive");
                Ok(())
            }
        }
    }

    fn background(mut self) -> ! {
        // The listener can have the number 0, 1 or 2 if stdio was closed. Move it out of the way.
        // SAFETY: fcntl on an fd that we own.
        let high = unsafe { libc::fcntl(self.listener.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if high >= 3 {
            // SAFETY: fcntl returned a new fd that nothing else owns.
            self.listener = unsafe { OwnedFd::from_raw_fd(high) };
        }
        let keep = self.listener.as_raw_fd();
        // Do not keep the terminal, pipes or the current directory busy.
        // SAFETY: plain system calls on fds and static C strings.
        unsafe {
            libc::setsid();
            libc::chdir(c"/".as_ptr());
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
            if null >= 0 {
                for fd in 0..3 {
                    libc::dup2(null, fd);
                }
            }
            if keep > 3 {
                libc::syscall(libc::SYS_close_range, 3u32, (keep - 1) as u32, 0u32);
            }
            libc::syscall(libc::SYS_close_range, (keep + 1) as u32, u32::MAX, 0u32);
            for sig in exec::FORWARDED_SIGNALS {
                libc::signal(sig, libc::SIG_DFL);
            }
        }
        self.serve_until_hup();
        // SAFETY: _exit ends the process without destructors. The parent owns the other fds.
        unsafe { libc::_exit(0) }
    }

    fn serve_until_hup(&mut self) {
        let mut fds = [pollfd(self.listener.as_raw_fd())];
        loop {
            if let Err(e) = poll(&mut fds, -1) {
                log::warn!("background supervisor: poll failed: {e}");
                return;
            }
            if fds[0].revents & libc::POLLIN != 0 {
                self.handle();
            } else if fds[0].revents != 0 {
                return;
            }
        }
    }

    fn handle(&mut self) {
        // SAFETY: a zeroed seccomp_notif is valid. The kernel requires it zeroed.
        let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
        // SAFETY: NOTIF_RECV takes a seccomp_notif.
        if let Err(e) = unsafe { self.ioctl(libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } {
            log_ioctl("receive a notification", &e);
            return;
        }
        let [domain, ty, proto] = [0, 1, 2].map(|i| req.data.args[i] as c_int);
        let tid = req.pid;
        log::trace!("thread {tid} calls socket({domain}, {ty:#x}, {proto})");

        let same_netns = self.netns.is_none() || netns_of(&tid.to_string()) == self.netns;
        // The thread can exit, and a new thread can get its ID. Make sure that /proc showed our thread.
        let mut id = req.id;
        // SAFETY: NOTIF_ID_VALID takes a u64.
        if let Err(e) = unsafe { self.ioctl(libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) } {
            log_ioctl("check the notification", &e);
            return;
        }
        if !same_netns {
            log::debug!("thread {tid} is in a different network namespace; its socket stays unmarked");
            return self.reply(req.id, 0, 0, FLAG_CONTINUE);
        }
        if ty & 0xf == libc::SOCK_RAW {
            // The kernel must check the privileges of the thread, not of netnice.
            log::debug!("thread {tid} makes a raw socket; it stays unmarked");
            return self.reply(req.id, 0, 0, FLAG_CONTINUE);
        }

        // Make the socket here. With SECCOMP_USER_NOTIF_FLAG_CONTINUE, the kernel makes it, but
        // netnice then does not know the fd number, so it cannot get the socket with pidfd_getfd.
        // SAFETY: socket(2) with integer arguments only.
        let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            let err = errno();
            log::trace!("socket() fails: {}", io::Error::from_raw_os_error(err));
            return self.reply(req.id, 0, -err, 0);
        }
        // SAFETY: socket(2) returned a new fd that nothing else owns.
        let sock = unsafe { OwnedFd::from_raw_fd(fd) };
        mark(&sock, domain);
        if ty & 0xf == libc::SOCK_STREAM && (proto == 0 || proto == libc::IPPROTO_TCP) {
            self.set_tcp_cc(&sock);
        }
        self.hand_over(req.id, &sock, ty & libc::SOCK_CLOEXEC != 0);
    }

    /// Set the TCP congestion control. The socket works without it, so only log a failure.
    fn set_tcp_cc(&mut self, sock: &OwnedFd) {
        let Some(name) = &self.tcp_cc else { return };
        let bytes = name.as_bytes_with_nul();
        // SAFETY: `bytes` is valid for its length.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                bytes.as_ptr().cast(),
                bytes.len() as libc::socklen_t,
            )
        };
        if rc != 0 && !self.tcp_cc_failed {
            self.tcp_cc_failed = true;
            let err = io::Error::last_os_error();
            let why = match err.raw_os_error() {
                Some(libc::EPERM) => " (it is not in net.ipv4.tcp_allowed_congestion_control)",
                Some(libc::ENOENT) => " (the kernel module is not loaded)",
                _ => "",
            };
            log::debug!("cannot set the TCP congestion control {name:?}: {err}{why}; TCP sockets keep the default");
        }
    }

    /// Put the socket into the fd table of the thread, and complete its system call.
    /// O_NONBLOCK is a property of the open file, so the copy keeps it.
    fn hand_over(&mut self, id: u64, sock: &OwnedFd, cloexec: bool) {
        let mut add = libc::seccomp_notif_addfd {
            id,
            flags: 0,
            srcfd: sock.as_raw_fd() as u32,
            newfd: 0,
            newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
        };
        if self.atomic_addfd {
            add.flags = ADDFD_FLAG_SEND;
            // SAFETY: NOTIF_ADDFD takes a seccomp_notif_addfd.
            match unsafe { self.ioctl(libc::SECCOMP_IOCTL_NOTIF_ADDFD, &mut add) } {
                Ok(fd) => return log::trace!("thread gets socket {fd}"),
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    log::debug!("no SECCOMP_ADDFD_FLAG_SEND (it needs Linux 5.14); use ADDFD and SEND");
                    self.atomic_addfd = false;
                    add.flags = 0;
                }
                Err(e) => return self.fail(id, &e),
            }
        }
        // If a signal interrupts the thread between these two steps, the thread keeps an unused fd.
        // SAFETY: NOTIF_ADDFD takes a seccomp_notif_addfd.
        match unsafe { self.ioctl(libc::SECCOMP_IOCTL_NOTIF_ADDFD, &mut add) } {
            Ok(fd) => {
                log::trace!("thread gets socket {fd}");
                self.reply(id, i64::from(fd), 0, 0);
            }
            Err(e) => self.fail(id, &e),
        }
    }

    /// Give the error to the thread, so that it does not wait forever.
    fn fail(&self, id: u64, err: &io::Error) {
        log_ioctl("give the socket to the thread", err);
        if err.raw_os_error() != Some(libc::ENOENT) {
            self.reply(id, 0, -err.raw_os_error().unwrap_or(libc::EIO), 0);
        }
    }

    fn reply(&self, id: u64, val: i64, error: c_int, flags: u32) {
        let mut resp = libc::seccomp_notif_resp { id, val, error, flags };
        // SAFETY: NOTIF_SEND takes a seccomp_notif_resp.
        if let Err(e) = unsafe { self.ioctl(libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) } {
            log_ioctl("reply to the notification", &e);
        }
    }

    /// # Safety
    /// `arg` must have the type that `request` expects.
    unsafe fn ioctl<T>(&self, request: libc::Ioctl, arg: &mut T) -> io::Result<c_int> {
        loop {
            // SAFETY: the caller makes sure that `arg` matches `request`.
            let rc = unsafe { libc::ioctl(self.listener.as_raw_fd(), request, arg as *mut T) };
            if rc >= 0 {
                return Ok(rc);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// ENOENT means that the thread exited, or that a signal interrupted its system call.
fn log_ioctl(what: &str, err: &io::Error) {
    match err.raw_os_error() {
        Some(libc::ENOENT) => log::debug!("cannot {what}: the thread is gone or was interrupted"),
        _ => log::warn!("cannot {what}: {err}"),
    }
}

/// Mark the socket as bulk traffic. Errors only reduce the effect, so log them and continue.
fn mark(sock: &OwnedFd, domain: c_int) {
    let fd = sock.as_raw_fd();
    if domain == libc::AF_INET6 {
        set_dscp(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, "IPV6_TCLASS");
    }
    // On an AF_INET6 socket, IP_TOS applies to IPv4-mapped addresses.
    set_dscp(fd, libc::IPPROTO_IP, libc::IP_TOS, "IP_TOS");
    // Set the priority last: IP_TOS also sets it, with rt_tos2priority().
    if let Err(e) = set_int(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, PRIORITY_BULK) {
        log::debug!("cannot set SO_PRIORITY: {e}");
    }
}

/// Set DSCP CS1 and keep the ECN bits.
fn set_dscp(fd: RawFd, level: c_int, name: c_int, label: &str) {
    let old = get_int(fd, level, name).unwrap_or(0);
    if let Err(e) = set_int(fd, level, name, CS1 | (old & ECN_MASK)) {
        log::debug!("cannot set {label}: {e}");
    }
}

fn get_int(fd: RawFd, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>() as libc::socklen_t;
    // SAFETY: `val` and `len` are valid for an int option.
    let rc = unsafe { libc::getsockopt(fd, level, name, (&mut val as *mut c_int).cast(), &mut len) };
    if rc == 0 { Ok(val) } else { Err(io::Error::last_os_error()) }
}

fn set_int(fd: RawFd, level: c_int, name: c_int, val: c_int) -> io::Result<()> {
    let len = size_of::<c_int>() as libc::socklen_t;
    // SAFETY: `val` is valid for an int option.
    let rc = unsafe { libc::setsockopt(fd, level, name, (&val as *const c_int).cast(), len) };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Device and inode of /proc/<task>/ns/net. They identify the network namespace.
fn netns_of(task: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(format!("/proc/{task}/ns/net")).ok()?;
    Some((meta.dev(), meta.ino()))
}

fn pollfd(fd: RawFd) -> libc::pollfd {
    libc::pollfd { fd, events: libc::POLLIN, revents: 0 }
}

/// poll(2) that continues after EINTR. Forwarded signals cause EINTR.
fn poll(fds: &mut [libc::pollfd], timeout: c_int) -> io::Result<()> {
    loop {
        // SAFETY: `fds` is a valid slice of pollfd.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) } >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}
