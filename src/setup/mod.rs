// SPDX-License-Identifier: AGPL-3.0-or-later
//! `netnice setup` and `netnice teardown`, and the qdisc check of `netnice check`.

#[cfg(feature = "ebpf")]
mod bpf;
#[cfg(feature = "ebpf")]
mod cc;
#[cfg(feature = "ebpf")]
mod install;
mod qdisc;
#[cfg(feature = "ebpf")]
mod unit;

#[cfg(not(feature = "ebpf"))]
use crate::cli::{SetupArgs, TeardownArgs};
#[cfg(not(feature = "ebpf"))]
use crate::error::{Error, Result};

pub use qdisc::check_interface;

#[cfg(feature = "ebpf")]
pub use install::{setup, teardown};

#[cfg(not(feature = "ebpf"))]
pub fn setup(_args: &SetupArgs) -> Result<()> {
    Err(no_ebpf("setup"))
}

#[cfg(not(feature = "ebpf"))]
pub fn teardown(_args: &TeardownArgs) -> Result<()> {
    Err(no_ebpf("teardown"))
}

#[cfg(not(feature = "ebpf"))]
fn no_ebpf(what: &str) -> Error {
    Error::new(format!("this netnice build has no eBPF support, so `netnice {what}` does not work"))
        .hint("Install a netnice build with the \"ebpf\" feature (the default), or use --backend seccomp or netns")
}
