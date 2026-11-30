// SPDX-License-Identifier: AGPL-3.0-or-later
//! The classic BPF program for seccomp, and its installation.

use std::io;
use std::mem::offset_of;
use std::os::fd::RawFd;

use libc::{c_int, c_long, seccomp_data, sock_filter};

/// AUDIT_ARCH value of the native system call ABI, from <linux/audit.h>.
#[cfg(target_arch = "x86_64")]
pub const NATIVE_ARCH: Option<u32> = Some(0xc000_003e);
#[cfg(target_arch = "aarch64")]
pub const NATIVE_ARCH: Option<u32> = Some(0xc000_00b7);
#[cfg(target_arch = "riscv64")]
pub const NATIVE_ARCH: Option<u32> = Some(0xc000_00f3);
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
)))]
pub const NATIVE_ARCH: Option<u32> = None;

/// x32 system calls use the x86_64 arch value. Their numbers have this bit.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const LD_ABS: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const JEQ_K: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
const RET_K: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

const NR: u32 = offset_of!(seccomp_data, nr) as u32;
const ARCH: u32 = offset_of!(seccomp_data, arch) as u32;
/// Offset of the low 32 bits of args[0]. The kernel uses only these bits for an int.
#[cfg(target_endian = "little")]
const ARG0: u32 = offset_of!(seccomp_data, args) as u32;
#[cfg(target_endian = "big")]
const ARG0: u32 = offset_of!(seccomp_data, args) as u32 + 4;

#[derive(Clone, Copy)]
enum To {
    Next,
    Domain,
    Notify,
    Enosys,
    Allow,
}

enum Op {
    Load(u32),
    Jeq(u32, To, To),
    Ret(u32),
}

/// Build the filter: notify for socket(AF_INET or AF_INET6), else allow.
/// With `block_io_uring`, io_uring_setup fails with ENOSYS.
pub fn program(arch: u32, block_io_uring: bool) -> Vec<sock_filter> {
    let mut ops = vec![
        Op::Load(ARCH),
        Op::Jeq(arch, To::Next, To::Allow),
        Op::Load(NR),
    ];
    ops.extend(numbers(libc::SYS_socket).map(|nr| Op::Jeq(nr, To::Domain, To::Next)));
    if block_io_uring {
        ops.extend(numbers(libc::SYS_io_uring_setup).map(|nr| Op::Jeq(nr, To::Enosys, To::Next)));
    }
    ops.push(Op::Ret(libc::SECCOMP_RET_ALLOW));
    let domain = ops.len();
    ops.push(Op::Load(ARG0));
    ops.push(Op::Jeq(libc::AF_INET as u32, To::Notify, To::Next));
    ops.push(Op::Jeq(libc::AF_INET6 as u32, To::Notify, To::Allow));
    let notify = ops.len();
    ops.push(Op::Ret(libc::SECCOMP_RET_USER_NOTIF));
    let enosys = ops.len();
    ops.push(Op::Ret(libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    let allow = ops.len();
    ops.push(Op::Ret(libc::SECCOMP_RET_ALLOW));

    let jump = |at: usize, to: To| {
        let dest = match to {
            To::Next => at + 1,
            To::Domain => domain,
            To::Notify => notify,
            To::Enosys => enosys,
            To::Allow => allow,
        };
        u8::try_from(dest - at - 1).expect("the filter is short")
    };
    let stmt = |code, k| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    ops.iter()
        .enumerate()
        .map(|(at, op)| match *op {
            Op::Load(k) => stmt(LD_ABS, k),
            Op::Jeq(k, t, f) => sock_filter {
                code: JEQ_K,
                jt: jump(at, t),
                jf: jump(at, f),
                k,
            },
            Op::Ret(k) => stmt(RET_K, k),
        })
        .collect()
}

/// System call numbers that match `nr`, for all ABIs with the native arch value.
fn numbers(nr: c_long) -> impl Iterator<Item = u32> {
    #[cfg(target_arch = "x86_64")]
    {
        let base = nr as u32 & !X32_SYSCALL_BIT;
        [base, base | X32_SYSCALL_BIT].into_iter()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        [nr as u32].into_iter()
    }
}

/// Step that failed in `install`.
pub const STEP_NO_NEW_PRIVS: c_int = 1;
pub const STEP_SECCOMP: c_int = 2;

/// Install the filter on the calling thread and return the listener fd.
/// The child calls this between fork and exec, so do not allocate or log.
pub fn install(prog: &[sock_filter]) -> Result<RawFd, (c_int, c_int)> {
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err((STEP_NO_NEW_PRIVS, errno()));
    }
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr().cast_mut(),
    };
    // SAFETY: `fprog` points to a valid program, and the kernel copies it.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const libc::sock_fprog,
        )
    };
    if fd < 0 {
        return Err((STEP_SECCOMP, errno()));
    }
    Ok(fd as RawFd)
}

pub fn errno() -> c_int {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCH_VALUE: u32 = 0xc000_003e;

    /// Run the program on one system call, like the kernel does.
    fn eval(prog: &[sock_filter], arch: u32, nr: u32, arg0: u64) -> u32 {
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let ins = prog[pc];
            pc += 1;
            match ins.code {
                LD_ABS if ins.k == ARCH => acc = arch,
                LD_ABS if ins.k == NR => acc = nr,
                LD_ABS if ins.k == ARG0 => acc = arg0 as u32,
                JEQ_K => pc += usize::from(if acc == ins.k { ins.jt } else { ins.jf }),
                RET_K => return ins.k,
                _ => panic!("unexpected instruction {pc}"),
            }
        }
    }

    fn nr(n: c_long) -> u32 {
        numbers(n).next().unwrap()
    }

    #[test]
    fn socket_domains() {
        let p = program(ARCH_VALUE, false);
        let socket = nr(libc::SYS_socket);
        let inet = libc::AF_INET as u64;
        assert_eq!(
            eval(&p, ARCH_VALUE, socket, inet),
            libc::SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            eval(&p, ARCH_VALUE, socket, libc::AF_INET6 as u64),
            libc::SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            eval(&p, ARCH_VALUE, socket, (7 << 32) | inet),
            libc::SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            eval(&p, ARCH_VALUE, socket, libc::AF_UNIX as u64),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(&p, ARCH_VALUE, socket, libc::AF_NETLINK as u64),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(eval(&p, 0x4000_0003, socket, inet), libc::SECCOMP_RET_ALLOW);
        assert_eq!(
            eval(&p, ARCH_VALUE, nr(libc::SYS_getpid), inet),
            libc::SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn io_uring() {
        let uring = nr(libc::SYS_io_uring_setup);
        let open = program(ARCH_VALUE, false);
        assert_eq!(eval(&open, ARCH_VALUE, uring, 1), libc::SECCOMP_RET_ALLOW);
        let blocked = program(ARCH_VALUE, true);
        let enosys = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        assert_eq!(eval(&blocked, ARCH_VALUE, uring, 1), enosys);
        for n in numbers(libc::SYS_io_uring_setup) {
            assert_eq!(eval(&blocked, ARCH_VALUE, n, 1), enosys);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_socket_is_notified() {
        let p = program(ARCH_VALUE, false);
        let x32 = 41 | X32_SYSCALL_BIT;
        assert_eq!(
            eval(&p, ARCH_VALUE, x32, libc::AF_INET as u64),
            libc::SECCOMP_RET_USER_NOTIF
        );
    }
}
