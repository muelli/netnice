// SPDX-License-Identifier: AGPL-3.0-or-later
//! `netnice check`: show which backends work on this host.

use std::io::{IsTerminal, Write};

use crate::backend::{self, Probe, Status};
use crate::cli::{BackendKind, CheckArgs};
use crate::error::Result;

const BACKENDS: [BackendKind; 3] = [BackendKind::Ebpf, BackendKind::Seccomp, BackendKind::Netns];

/// Print the report. Return exit status 0 if a backend works, else 1.
pub fn run(args: &CheckArgs) -> Result<i32> {
    let probes: Vec<Probe> = BACKENDS.into_iter().map(backend::probe).collect();
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let mut out = std::io::stdout().lock();
    for p in &probes {
        let state = if p.ready() {
            paint(color, "32", "ready")
        } else {
            paint(color, "31", "not ready")
        };
        writeln!(out, "{:<8} {state}", p.kind.name())?;
        print_findings(&mut out, color, &p.findings)?;
    }
    if let Some(iface) = &args.interface {
        writeln!(out, "interface {iface}")?;
        print_findings(&mut out, color, &crate::setup::check_interface(iface))?;
    }
    let first = probes.iter().find(|p| p.ready()).map(|p| p.kind.name());
    let limits = probes
        .iter()
        .find(|p| p.ready() && p.limits)
        .map(|p| p.kind.name());
    writeln!(out)?;
    writeln!(out, "auto selects: {}", first.unwrap_or("nothing"))?;
    writeln!(
        out,
        "with --down-limit or --up-limit: {}",
        limits.unwrap_or("nothing")
    )?;
    Ok(if first.is_some() { 0 } else { 1 })
}

fn print_findings(out: &mut impl Write, color: bool, findings: &[backend::Finding]) -> Result<()> {
    for f in findings {
        let mark = match f.status {
            Status::Ok => paint(color, "32", "✓"),
            Status::Warn => paint(color, "33", "!"),
            Status::Fail => paint(color, "31", "✗"),
        };
        writeln!(out, "  {mark} {}", f.text)?;
        if let Some(h) = &f.hint {
            writeln!(out, "      {h}")?;
        }
    }
    Ok(())
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}
