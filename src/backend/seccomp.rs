// SPDX-License-Identifier: AGPL-3.0-or-later
//! The seccomp backend. Stub: a sub-agent replaces this file.

use std::process::ExitStatus;

use super::{Finding, Probe};
use crate::cli::{BackendKind, RunArgs};
use crate::error::{Error, Result};

pub fn probe() -> Probe {
    Probe {
        kind: BackendKind::Seccomp,
        findings: vec![Finding::fail(
            "not implemented",
            "Wait for the implementation",
        )],
        limits: false,
    }
}

pub fn run(_args: &RunArgs) -> Result<ExitStatus> {
    Err(Error::new("the seccomp backend is not implemented"))
}
