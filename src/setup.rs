// SPDX-License-Identifier: AGPL-3.0-or-later
//! `netnice setup` and `netnice teardown`. Stub: a sub-agent replaces this file.

use crate::backend::Finding;
use crate::cli::{SetupArgs, TeardownArgs};
use crate::error::{Error, Result};

pub fn setup(_args: &SetupArgs) -> Result<()> {
    Err(Error::new("setup is not implemented"))
}

pub fn teardown(_args: &TeardownArgs) -> Result<()> {
    Err(Error::new("teardown is not implemented"))
}

/// Check if the root qdisc of `iface` honors DSCP CS1 or SO_PRIORITY.
pub fn check_interface(_iface: &str) -> Vec<Finding> {
    Vec::new()
}
