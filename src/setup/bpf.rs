// SPDX-License-Identifier: AGPL-3.0-or-later
//! Load the eBPF programs, attach them to a cgroup with bpf links and pin the links.
//! aya 0.13 cannot pin cgroup links, so this file calls BPF_LINK_CREATE and BPF_OBJ_PIN itself.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aya::programs::{CgroupSock, CgroupSockAddr, ProgramError};
use aya::{Ebpf, EbpfLoader};

use crate::error::{Context, Error, Result};
use crate::tcpcc;

/// The object that build.rs compiles from ebpf/netnice.bpf.c.
static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/netnice.bpf.o"));

const BPF_FS_MAGIC: libc::c_long = 0xcafe_4a11;
const BPF_OBJ_PIN: libc::c_int = 6;
const BPF_LINK_CREATE: libc::c_int = 28;
const BTF_VMLINUX: &str = "/sys/kernel/btf/vmlinux";

/// One hook: the pin name, which is also the program name after "netnice_",
/// and the value of enum bpf_attach_type.
pub struct Hook {
    pub name: &'static str,
    attach_type: u32,
}

impl Hook {
    const fn new(name: &'static str, attach_type: u32) -> Hook {
        Hook { name, attach_type }
    }
}

/// sock_create sets SO_PRIORITY. The others also set DSCP. Only sock_create is required.
pub const HOOKS: [Hook; 7] = [
    Hook::new("sock_create", 2),
    Hook::new("connect4", 10),
    Hook::new("connect6", 11),
    Hook::new("bind4", 8),
    Hook::new("bind6", 9),
    Hook::new("sendmsg4", 14),
    Hook::new("sendmsg6", 15),
];
const REQUIRED: &str = "sock_create";

/// Leading fields of union bpf_attr for BPF_LINK_CREATE. The kernel needs the tail to be zero.
#[repr(C)]
#[derive(Default)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
    tail: [u64; 6],
}

/// Leading fields of union bpf_attr for BPF_OBJ_PIN.
#[repr(C)]
#[derive(Default)]
struct ObjPinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    tail: [u64; 6],
}

fn sys_bpf<T>(cmd: libc::c_int, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a valid repr(C) prefix of union bpf_attr, with zeros after the used fields.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, std::mem::size_of::<T>()) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
}

fn link_create(prog: BorrowedFd<'_>, cgroup: BorrowedFd<'_>, attach_type: u32) -> io::Result<OwnedFd> {
    // Flags must be zero. A cgroup link always permits other programs on the same hook.
    let mut attr = LinkCreateAttr {
        prog_fd: prog.as_raw_fd() as u32,
        target_fd: cgroup.as_raw_fd() as u32,
        attach_type,
        ..Default::default()
    };
    let fd = sys_bpf(BPF_LINK_CREATE, &mut attr)?;
    // SAFETY: BPF_LINK_CREATE returns a new file descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn obj_pin(fd: BorrowedFd<'_>, path: &Path) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let mut attr = ObjPinAttr { pathname: c.as_ptr() as u64, bpf_fd: fd.as_raw_fd() as u32, ..Default::default() };
    sys_bpf(BPF_OBJ_PIN, &mut attr).map(drop)
}

fn statfs_type(path: &Path) -> io::Result<libc::c_long> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: a zeroed statfs is valid, and `c` is a NUL-terminated path.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the duration of the call.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st.f_type as libc::c_long)
}

/// Make sure that the parent of `dir` is on bpffs. Mount bpffs on /sys/fs/bpf if necessary.
fn ensure_bpffs(dir: &Path) -> Result<()> {
    let parent = dir.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("/"));
    let on_bpffs = |p: &Path| statfs_type(p).is_ok_and(|t| t == BPF_FS_MAGIC);
    if on_bpffs(parent) {
        return Ok(());
    }
    if parent != Path::new("/sys/fs/bpf") {
        return Err(Error::new(format!("{} is not on a bpf file system", parent.display()))
            .hint("Set NETNICE_BPF_DIR to a directory below /sys/fs/bpf"));
    }
    log::debug!("mounting bpffs on /sys/fs/bpf");
    // SAFETY: all arguments are NUL-terminated string literals.
    let rc = unsafe {
        libc::mount(c"bpf".as_ptr(), c"/sys/fs/bpf".as_ptr(), c"bpf".as_ptr(), 0, c"mode=0700".as_ptr().cast())
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .context("cannot mount the bpf file system on /sys/fs/bpf")
            .map_err(|e| e.hint("Run `mount -t bpf bpf /sys/fs/bpf`, then try again"));
    }
    Ok(())
}

/// Load one program and return a copy of its file descriptor.
fn load(ebpf: &mut Ebpf, hook: &Hook) -> Result<OwnedFd> {
    let name = format!("netnice_{}", hook.name);
    let prog = ebpf.program_mut(&name).ok_or_else(|| Error::new(format!("the eBPF object has no program {name}")))?;
    let fd = if hook.name == REQUIRED {
        let p: &mut CgroupSock = prog.try_into().context("wrong program type")?;
        p.load().map_err(|e| load_error(&name, e))?;
        p.fd().context("program has no fd")?.as_fd().try_clone_to_owned()
    } else {
        let p: &mut CgroupSockAddr = prog.try_into().context("wrong program type")?;
        p.load().map_err(|e| load_error(&name, e))?;
        p.fd().context("program has no fd")?.as_fd().try_clone_to_owned()
    };
    fd.context("cannot duplicate the program fd")
}

fn load_error(name: &str, e: ProgramError) -> Error {
    log::debug!("loading {name} failed: {e}");
    match e {
        ProgramError::LoadError { io_error, .. } => {
            Error::new(format!("the kernel rejected the program {name}")).with_source(io_error)
        }
        e => Error::new(format!("cannot load the program {name}")).with_source(e),
    }
}

/// Remove our pins in `dir`. Removing the last reference to a link detaches it.
pub fn remove_pins(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for hook in &HOOKS {
        let pin = dir.join(hook.name);
        match std::fs::remove_file(&pin) {
            Ok(()) => {
                log::debug!("removed {}", pin.display());
                removed.push(pin);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("cannot remove {}", pin.display())),
        }
    }
    Ok(removed)
}

/// The global in the eBPF object that holds the name of the TCP congestion control.
const TCP_CC_GLOBAL: &str = "tcp_cc";

/// The value of TCP_CC_GLOBAL: the name, padded with NUL bytes. An empty name disables it.
fn tcp_cc_global(name: &str) -> [u8; tcpcc::NAME_MAX + 1] {
    let mut buf = [0u8; tcpcc::NAME_MAX + 1];
    let len = name.len().min(tcpcc::NAME_MAX);
    buf[..len].copy_from_slice(&name.as_bytes()[..len]);
    buf
}

/// Attach all hooks to `cgroup_root`, then replace the pins in `bpf_dir`.
/// The programs set the TCP congestion control `tcp_cc` ("" keeps it).
/// Return the names of the attached hooks.
pub fn install(cgroup_root: &Path, bpf_dir: &Path, tcp_cc: &str) -> Result<Vec<&'static str>> {
    if !Path::new(BTF_VMLINUX).exists() {
        return Err(Error::new(format!("the kernel has no BTF ({BTF_VMLINUX} is missing)"))
            .hint("Use a kernel built with CONFIG_DEBUG_INFO_BTF=y, or use --backend seccomp"));
    }
    let cgroup =
        File::open(cgroup_root).with_context(|| format!("cannot open the cgroup {}", cgroup_root.display()))?;
    ensure_bpffs(bpf_dir)?;
    log::debug!("loading the eBPF object ({} bytes)", OBJECT.len());
    let cc = tcp_cc_global(tcp_cc);
    let mut ebpf =
        EbpfLoader::new().set_global(TCP_CC_GLOBAL, &cc, true).load(OBJECT).context("cannot load the eBPF object")?;

    // Attach the new links before removing the old ones, so that no socket goes unmarked.
    let mut links = Vec::new();
    for hook in &HOOKS {
        let attached = load(&mut ebpf, hook).and_then(|prog| {
            log::debug!("attaching {} to {}", hook.name, cgroup_root.display());
            link_create(prog.as_fd(), cgroup.as_fd(), hook.attach_type)
                .with_context(|| format!("cannot attach {}", hook.name))
        });
        match attached {
            Ok(link) => links.push((hook.name, link)),
            Err(e) if hook.name == REQUIRED => {
                return Err(e.hint("Use Linux 5.8 or later, or use --backend seccomp"));
            }
            Err(e) => log::warn!("skipping the {} hook, the kernel does not support it: {e}", hook.name),
        }
    }

    std::fs::create_dir_all(bpf_dir).with_context(|| format!("cannot create {}", bpf_dir.display()))?;
    std::fs::set_permissions(bpf_dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot set the mode of {}", bpf_dir.display()))?;
    let old = remove_pins(bpf_dir)?;
    if !old.is_empty() {
        log::info!("replaced {} pins from an earlier setup", old.len());
    }
    for (name, link) in &links {
        let path = bpf_dir.join(name);
        log::debug!("pinning {}", path.display());
        obj_pin(link.as_fd(), &path).with_context(|| format!("cannot pin {}", path.display()))?;
    }
    Ok(links.iter().map(|(name, _)| *name).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_the_congestion_control_name() {
        assert_eq!(&tcp_cc_global("lp")[..3], b"lp\0");
        assert_eq!(tcp_cc_global(""), [0; 16]);
        assert_eq!(tcp_cc_global("a_very_long_name_x")[15], 0);
    }
}
