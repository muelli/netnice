// SPDX-License-Identifier: AGPL-3.0-or-later
//! The namespace process. It unshares the namespaces, waits until the parent connects the
//! network, and then executes COMMAND. This module also runs tools in the namespaces with
//! CAP_NET_ADMIN.

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};

use crate::error::{Context, EXIT_FAILURE, Error, Result};
use crate::exec;

// Messages from the namespace process: a stage and an errno value.
const READY: i32 = 0;
const UNSHARE: i32 = 1;
const LOOPBACK: i32 = 2;
const RESOLV: i32 = 3;
const EXEC: i32 = 4;
/// SYSCTL + i: the child cannot set sysctl i. This is not fatal.
const SYSCTL: i32 = 100;

/// Unshare user and network namespaces in a short-lived child. Return the errno on failure.
pub fn try_unshare() -> std::result::Result<(), i32> {
    // SAFETY: the child calls only unshare(2) and _exit(2), which are async-signal-safe.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(errno());
    }
    if pid == 0 {
        // SAFETY: unshare(2) and _exit(2) are async-signal-safe.
        unsafe {
            let rc = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
            libc::_exit(if rc == 0 { 0 } else { errno() });
        }
    }
    match exec::wait_pid(pid).map(|s| s.code()) {
        Ok(Some(0)) => Ok(()),
        Ok(Some(e)) => Err(e),
        _ => Err(libc::ECHILD),
    }
}

/// Data for the child. Prepare all of it before fork(2), because the child must not allocate.
struct Plan {
    argv: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    resolv: Option<Vec<u8>>,
    sysctls: Vec<(CString, String)>,
}

/// The child process that becomes COMMAND.
pub struct NsProcess {
    pid: libc::pid_t,
    report: File,
    go: Option<File>,
    program: OsString,
    sysctls: Vec<String>,
    reaped: bool,
}

impl NsProcess {
    /// Fork the child and wait until it is in its new namespaces.
    /// With `resolv`, the child also gets a mount namespace and this /etc/resolv.conf.
    /// The child sets `sysctls` (name, value) in its network namespace.
    pub fn spawn(command: &[OsString], resolv: Option<Vec<u8>>, sysctls: &[(&str, String)]) -> Result<Self> {
        let argv = command
            .iter()
            .map(|a| CString::new(a.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("the command contains a NUL byte")?;
        let mut argv_ptrs: Vec<_> = argv.iter().map(|a| a.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());
        let sysctl_paths = sysctls.iter().map(|(name, value)| {
            let path = CString::new(format!("/proc/sys/{}", name.replace('.', "/")));
            Ok((path.context("bad sysctl name")?, value.clone()))
        });
        let sysctl_paths = sysctl_paths.collect::<Result<_>>()?;
        let plan = Plan { argv, argv_ptrs, resolv, sysctls: sysctl_paths };
        let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNET;
        if plan.resolv.is_some() {
            flags |= libc::CLONE_NEWNS;
        }
        let (report_r, report_w) = super::pipe()?;
        let (go_r, go_w) = super::pipe()?;
        log::debug!("forking the namespace process");
        // SAFETY: netnice has one thread here, and the child uses only async-signal-safe calls.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error()).context("cannot fork");
        }
        if pid == 0 {
            let close = [report_r.as_raw_fd(), go_w.as_raw_fd()];
            child_main(&plan, flags, report_w.as_raw_fd(), go_r.as_raw_fd(), close);
        }
        drop((report_w, go_r));
        let mut ns = NsProcess {
            pid,
            report: File::from(report_r),
            go: Some(File::from(go_w)),
            program: command[0].clone(),
            sysctls: sysctls.iter().map(|(name, _)| name.to_string()).collect(),
            reaped: false,
        };
        loop {
            match ns.read_report()? {
                Some((READY, _)) => return Ok(ns),
                Some((stage, errno)) if stage >= SYSCTL => ns.sysctl_failed(stage - SYSCTL, errno),
                Some((stage, errno)) => return Err(ns.stage_error(stage, errno)),
                None => return Err(Error::new("the namespace process stopped during setup")),
            }
        }
    }

    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Map the uid and gid of the user to the same ids in the namespace.
    pub fn map_ids(&self) -> Result<()> {
        // SAFETY: geteuid(2) and getegid(2) cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let dir = format!("/proc/{}", self.pid);
        // An unprivileged process must deny setgroups(2) before it writes gid_map.
        match std::fs::write(format!("{dir}/setgroups"), "deny") {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(e).context("cannot write setgroups of the namespace process");
            }
            _ => {}
        }
        std::fs::write(format!("{dir}/uid_map"), format!("{uid} {uid} 1\n"))
            .context("cannot write uid_map of the namespace process")?;
        std::fs::write(format!("{dir}/gid_map"), format!("{gid} {gid} 1\n"))
            .context("cannot write gid_map of the namespace process")?;
        log::debug!("mapped uid {uid} and gid {gid} into the namespace");
        Ok(())
    }

    pub fn files(&self) -> Result<NsFiles> {
        let open = |kind: &str| {
            let path = format!("/proc/{}/ns/{kind}", self.pid);
            File::open(&path).with_context(|| format!("cannot open {path}"))
        };
        Ok(NsFiles { user: open("user")?, net: open("net")? })
    }

    /// Let the child execute COMMAND, forward signals to it and wait for it.
    pub fn exec_and_wait(mut self) -> Result<ExitStatus> {
        if let Some(mut go) = self.go.take() {
            go.write_all(&[1]).context("cannot start the command in the namespace")?;
        }
        // The report pipe closes on execve(2). A message means that the child failed.
        if let Some((stage, errno)) = self.read_report()? {
            return Err(self.stage_error(stage, errno));
        }
        exec::forward_signals_to(self.pid)?;
        let status = exec::wait_pid(self.pid);
        self.reaped = true;
        // Now a signal stops netnice, also while it waits for queued data.
        for sig in exec::FORWARDED_SIGNALS {
            // SAFETY: SIG_DFL is a valid disposition.
            unsafe { libc::signal(sig, libc::SIG_DFL) };
        }
        status
    }

    fn read_report(&mut self) -> Result<Option<(i32, i32)>> {
        let mut buf = [0u8; 8];
        let mut len = 0;
        while len < buf.len() {
            match self.report.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e).context("cannot read from the namespace process"),
            }
        }
        if len < buf.len() {
            return Ok(None);
        }
        let word = |i: usize| i32::from_ne_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        Ok(Some((word(0), word(4))))
    }

    fn sysctl_failed(&self, index: i32, errno: i32) {
        let name = usize::try_from(index).ok().and_then(|i| self.sysctls.get(i));
        let err = io::Error::from_raw_os_error(errno);
        log::info!("cannot set {} in the namespace ({err}); the queues can get longer", name.map_or("?", |n| n));
    }

    fn stage_error(&self, stage: i32, errno: i32) -> Error {
        let err = io::Error::from_raw_os_error(errno);
        match stage {
            UNSHARE => Error::new(super::unshare_failure(errno)).hint(super::userns_hint()),
            LOOPBACK => Error::new("cannot bring up lo in the namespace").with_source(err),
            RESOLV => Error::new("cannot set up /etc/resolv.conf in the namespace").with_source(err),
            EXEC => exec::spawn_error(&self.program, err),
            _ => Error::new(format!("unknown message {stage} from the namespace process")),
        }
    }
}

impl Drop for NsProcess {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: the pid is a child that we did not reap, so the kernel did not reuse it.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            let _ = exec::wait_pid(self.pid);
        }
    }
}

/// Code of the child after fork(2). Use only async-signal-safe calls and do not allocate.
fn child_main(plan: &Plan, flags: libc::c_int, report: RawFd, go: RawFd, close: [RawFd; 2]) -> ! {
    // SAFETY: plain syscalls. All pointers point to data that the parent prepared before fork.
    unsafe {
        for fd in close {
            libc::close(fd);
        }
        if libc::unshare(flags) != 0 {
            fail(report, UNSHARE);
        }
        if !loopback_up() {
            fail(report, LOOPBACK);
        }
        for (i, (path, value)) in plan.sysctls.iter().enumerate() {
            if !write_file(path, value.as_bytes()) {
                send(report, SYSCTL + i as i32, errno());
            }
        }
        send(report, READY, 0);
        // Wait until the parent wrote the id maps and connected the network.
        let mut byte = 0u8;
        loop {
            let n = libc::read(go, (&raw mut byte).cast(), 1);
            if n == 1 {
                break;
            }
            if n < 0 && errno() == libc::EINTR {
                continue;
            }
            // The parent failed, and it reports the error.
            libc::_exit(EXIT_FAILURE);
        }
        libc::close(go);
        if plan.resolv.as_deref().is_some_and(|c| !mount_resolv_conf(c)) {
            fail(report, RESOLV);
        }
        // Rust ignores SIGPIPE, and COMMAND must not inherit that.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::execvp(plan.argv[0].as_ptr(), plan.argv_ptrs.as_ptr());
        fail(report, EXEC)
    }
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn send(fd: RawFd, stage: i32, errno: i32) {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&stage.to_ne_bytes());
    buf[4..].copy_from_slice(&errno.to_ne_bytes());
    // SAFETY: `buf` is valid for 8 bytes. A pipe write of 8 bytes is atomic.
    unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
}

fn fail(report: RawFd, stage: i32) -> ! {
    send(report, stage, errno());
    // SAFETY: _exit(2) is async-signal-safe.
    unsafe { libc::_exit(EXIT_FAILURE) }
}

/// Set IFF_UP on lo. Return false and keep errno on failure.
fn loopback_up() -> bool {
    // SAFETY: the ioctls get a valid ifreq that names "lo".
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        let mut ok = libc::ioctl(fd, libc::SIOCGIFFLAGS as libc::Ioctl, &mut ifr) == 0;
        if ok {
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
            ok = libc::ioctl(fd, libc::SIOCSIFFLAGS as libc::Ioctl, &ifr) == 0;
        }
        let e = errno();
        libc::close(fd);
        *libc::__errno_location() = e;
        ok
    }
}

/// Write `content` to an existing file. Return false and keep errno on failure.
fn write_file(path: &CString, content: &[u8]) -> bool {
    // SAFETY: `path` ends with NUL, and `content` is valid for its length.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let ok = libc::write(fd, content.as_ptr().cast(), content.len()) == content.len() as isize;
        let e = errno();
        libc::close(fd);
        *libc::__errno_location() = e;
        ok
    }
}

/// Put `content` on /etc/resolv.conf in the new mount namespace.
/// The file is on a tmpfs that has no other mount, so nothing stays on disk.
fn mount_resolv_conf(content: &[u8]) -> bool {
    const FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let (tmp, file, target) = (c"/tmp", c"/tmp/resolv.conf", c"/etc/resolv.conf");
    let null = std::ptr::null();
    // SAFETY: all strings end with NUL, and `content` is valid for its length.
    unsafe {
        if libc::mount(null, c"/".as_ptr(), null, libc::MS_REC | libc::MS_PRIVATE, null.cast()) != 0
            || libc::mount(c"tmpfs".as_ptr(), tmp.as_ptr(), c"tmpfs".as_ptr(), FLAGS, null.cast()) != 0
        {
            return false;
        }
        let fd = libc::open(file.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC, 0o644);
        if fd < 0 {
            return false;
        }
        let written = libc::write(fd, content.as_ptr().cast(), content.len());
        libc::close(fd);
        written == content.len() as isize
            && libc::mount(file.as_ptr(), target.as_ptr(), null, libc::MS_BIND, null.cast()) == 0
            && libc::mount(
                null,
                target.as_ptr(),
                null,
                libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | FLAGS,
                null.cast(),
            ) == 0
            && libc::umount2(tmp.as_ptr(), libc::MNT_DETACH) == 0
    }
}

/// Open descriptors of the user and network namespaces of the namespace process.
pub struct NsFiles {
    user: File,
    net: File,
}

/// Run `program` in the namespaces with CAP_NET_ADMIN, and return its output.
pub fn run_net_admin(ns: &NsFiles, program: &Path, args: &[&str]) -> Result<Output> {
    let (user, net) = (ns.user.as_raw_fd(), ns.net.as_raw_fd());
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null());
    // SAFETY: the closure makes only async-signal-safe syscalls and does not allocate.
    unsafe { cmd.pre_exec(move || join_with_net_admin(user, net)) };
    log::debug!("running {cmd:?} in the namespace");
    cmd.output().map_err(|e| exec::spawn_error(program.as_os_str(), e))
}

const CAP_NET_ADMIN: u32 = 12;
const CAP_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Join the namespaces and make CAP_NET_ADMIN ambient.
/// The uid in the namespace is not 0, so execve(2) keeps only ambient capabilities.
fn join_with_net_admin(user: RawFd, net: RawFd) -> io::Result<()> {
    let check = |rc: libc::c_long| if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    let mut header = CapHeader { version: CAP_VERSION_3, pid: 0 };
    let mut data = [CapData::default(); 2];
    // SAFETY: setns(2) gets open namespace descriptors, and capget(2) and capset(2) get
    // a version 3 header with two data elements.
    unsafe {
        // This process has one thread and gets all capabilities in the joined user namespace.
        check(libc::setns(user, libc::CLONE_NEWUSER).into())?;
        check(libc::setns(net, libc::CLONE_NEWNET).into())?;
        check(libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()))?;
        data[0].inheritable |= 1 << CAP_NET_ADMIN;
        check(libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()))?;
        let raise = libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0);
        check(raise.into())
    }
}
