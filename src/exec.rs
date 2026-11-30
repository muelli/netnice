// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared process handling: spawn errors, signal forwarding, waiting and exit status.

use std::ffi::OsStr;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::error::{Context, EXIT_CANNOT_RUN, EXIT_NOT_FOUND, Error, Result};

/// netnice forwards these signals to the child.
pub const FORWARDED_SIGNALS: [libc::c_int; 6] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGUSR1,
    libc::SIGUSR2,
];

static TARGET: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // The terminal sends SIGINT and SIGQUIT to the whole process group, so the child has it.
    // SAFETY: the kernel gives a valid siginfo_t to an SA_SIGINFO handler.
    let from_tty = unsafe { (*info).si_code } == libc::SI_KERNEL;
    let pid = TARGET.load(Ordering::Relaxed);
    if pid > 0 && !from_tty {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe { libc::kill(pid, sig) };
    }
}

/// Forward FORWARDED_SIGNALS to `pid` from now on. Call it again to change the target.
pub fn forward_signals_to(pid: libc::pid_t) -> Result<()> {
    TARGET.store(pid, Ordering::Relaxed);
    for sig in FORWARDED_SIGNALS {
        // SAFETY: a zeroed sigaction is valid, and `forward` is async-signal-safe.
        let rc = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut())
        };
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("cannot install signal handler");
        }
    }
    Ok(())
}

/// Wait for `pid` and return its status. Retry on EINTR.
pub fn wait_pid(pid: libc::pid_t) -> Result<ExitStatus> {
    let mut status = 0;
    loop {
        // SAFETY: `status` is a valid pointer.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            return Ok(ExitStatus::from_raw(status));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err).context("waitpid failed");
        }
    }
}

/// Convert a spawn error of `program` to an error with the exit status of env(1).
pub fn spawn_error(program: &OsStr, err: io::Error) -> Error {
    let name = program.to_string_lossy();
    match err.kind() {
        io::ErrorKind::NotFound => Error::new(format!("command not found: {name}"))
            .code(EXIT_NOT_FOUND)
            .hint("Check the spelling and your PATH"),
        io::ErrorKind::PermissionDenied => Error::new(format!("cannot run {name}"))
            .with_source(err)
            .code(EXIT_CANNOT_RUN),
        _ => Error::new(format!("cannot start {name}"))
            .with_source(err)
            .code(EXIT_CANNOT_RUN),
    }
}

/// Spawn `cmd`, forward signals to it and wait for it.
pub fn run(cmd: &mut Command) -> Result<ExitStatus> {
    log::debug!("running {cmd:?}");
    let child = cmd.spawn().map_err(|e| spawn_error(cmd.get_program(), e))?;
    let pid = child.id() as libc::pid_t;
    forward_signals_to(pid)?;
    let status = wait_pid(pid);
    TARGET.store(0, Ordering::Relaxed);
    status
}

/// Exit like the child did: with its exit code, or by the same signal.
pub fn exit_like(status: ExitStatus) -> ! {
    if let Some(code) = status.code() {
        std::process::exit(code);
    }
    let sig = status.signal().unwrap_or(libc::SIGKILL);
    // SAFETY: restore the default action and raise the signal on this process.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
    }
    // Some signals, for example SIGCHLD, do not stop the process. Use the shell convention.
    std::process::exit(128 + sig);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_command_is_127() {
        let err = run(&mut Command::new("/nonexistent/netnice-test")).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_NOT_FOUND);
    }

    #[test]
    fn returns_child_status() {
        let status = run(Command::new("sh").args(["-c", "exit 7"])).unwrap();
        assert_eq!(status.code(), Some(7));
        let status = run(Command::new("sh").args(["-c", "kill -TERM $$"])).unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }
}
