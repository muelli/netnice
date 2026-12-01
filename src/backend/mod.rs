// SPDX-License-Identifier: AGPL-3.0-or-later
//! Backends. Each backend has `probe()`, which tells if it works on this host,
//! and `run()`, which runs the command and returns its exit status.

use std::process::ExitStatus;

use crate::cli::{BackendKind, RunArgs};
use crate::error::Result;

pub mod ebpf;
pub mod netns;
pub mod seccomp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// The backend works, but with a limitation.
    Warn,
    /// The backend does not work.
    Fail,
}

/// One result of a host check, for example "pasta found".
#[derive(Debug, Clone)]
pub struct Finding {
    pub status: Status,
    pub text: String,
    /// What the user can do. Write it as an instruction.
    pub hint: Option<String>,
}

impl Finding {
    pub fn ok(text: impl Into<String>) -> Self {
        Finding { status: Status::Ok, text: text.into(), hint: None }
    }

    pub fn warn(text: impl Into<String>, hint: impl Into<String>) -> Self {
        Finding { status: Status::Warn, text: text.into(), hint: Some(hint.into()) }
    }

    pub fn fail(text: impl Into<String>, hint: impl Into<String>) -> Self {
        Finding { status: Status::Fail, text: text.into(), hint: Some(hint.into()) }
    }

    /// Add a hint, for example to an ok finding.
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// Result of `probe()` for one backend.
#[derive(Debug, Clone)]
pub struct Probe {
    pub kind: BackendKind,
    pub findings: Vec<Finding>,
    /// True if the backend can apply --down-limit and --up-limit now.
    pub limits: bool,
    /// ebpf only: the TCP congestion control that the hook sets, from the state file. None if it sets none.
    pub tcp_cc: Option<String>,
}

impl Probe {
    pub fn ready(&self) -> bool {
        self.findings.iter().all(|f| f.status != Status::Fail)
    }
}

pub fn probe(kind: BackendKind) -> Probe {
    match kind {
        BackendKind::Ebpf => ebpf::probe(),
        BackendKind::Seccomp => seccomp::probe(),
        BackendKind::Netns => netns::probe(),
        BackendKind::Auto => unreachable!("auto is not a backend"),
    }
}

pub fn run(kind: BackendKind, args: &RunArgs) -> Result<ExitStatus> {
    log::info!("using the {} backend", kind.name());
    match kind {
        BackendKind::Ebpf => ebpf::run(args),
        BackendKind::Seccomp => seccomp::run(args),
        BackendKind::Netns => netns::run(args),
        BackendKind::Auto => unreachable!("auto is not a backend"),
    }
}
