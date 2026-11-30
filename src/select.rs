// SPDX-License-Identifier: AGPL-3.0-or-later
//! Backend selection for `--backend auto`, and checks for an explicit backend.

use crate::backend::Probe;
use crate::cli::{BackendKind, RunArgs};
use crate::error::{Error, Result};

/// Select a backend. `probe` is called only for the backends that the rules need.
///
/// Rules, in this order:
/// 1. With --down-limit or --up-limit, use netns. Only netns can cap bandwidth.
/// 2. Use ebpf if `netnice setup` installed the hook and systemd --user runs.
/// 3. Use seccomp if the kernel permits seccomp user notification.
/// 4. Use netns if pasta or slirp4netns is installed.
pub fn select(args: &RunArgs, mut probe: impl FnMut(BackendKind) -> Probe) -> Result<BackendKind> {
    if args.backend != BackendKind::Auto {
        return check_explicit(args, probe(args.backend));
    }
    if args.wants_limits() {
        let netns = probe(BackendKind::Netns);
        if netns.ready() && netns.limits {
            return Ok(BackendKind::Netns);
        }
        return Err(unavailable(
            "bandwidth limits need the netns backend, which does not work here",
            &[netns],
        ));
    }
    let mut probes = Vec::new();
    for kind in [BackendKind::Ebpf, BackendKind::Seccomp, BackendKind::Netns] {
        let p = probe(kind);
        if p.ready() {
            if kind == BackendKind::Netns {
                log::warn!(
                    "only the netns backend works here; without --down-limit or --up-limit it does not lower the priority"
                );
            }
            return Ok(kind);
        }
        log::debug!("{} backend is not ready", kind.name());
        probes.push(p);
    }
    Err(unavailable("no backend works on this host", &probes))
}

fn check_explicit(args: &RunArgs, probe: Probe) -> Result<BackendKind> {
    let kind = probe.kind;
    if args.wants_limits() && kind != BackendKind::Netns {
        return Err(
            Error::new(format!("the {} backend cannot cap bandwidth", kind.name()))
                .hint("Use --backend netns, or remove --down-limit and --up-limit"),
        );
    }
    if args.block_io_uring && kind != BackendKind::Seccomp {
        return Err(Error::new(format!(
            "--block-io-uring has no effect with the {} backend",
            kind.name()
        ))
        .hint("Use --backend seccomp, or remove --block-io-uring"));
    }
    if args.wants_limits() && probe.ready() && !probe.limits {
        return Err(unavailable(
            "the netns backend cannot cap bandwidth here",
            &[probe],
        ));
    }
    if !probe.ready() {
        return Err(unavailable(
            &format!("the {} backend does not work here", kind.name()),
            &[probe],
        ));
    }
    Ok(kind)
}

/// Make an error that lists why each backend does not work.
fn unavailable(msg: &str, probes: &[Probe]) -> Error {
    let mut text = msg.to_string();
    let mut err_hints = Vec::new();
    for p in probes {
        for f in p
            .findings
            .iter()
            .filter(|f| f.status != crate::backend::Status::Ok)
        {
            text.push_str(&format!("\n  {}: {}", p.kind.name(), f.text));
            if let Some(h) = &f.hint {
                err_hints.push(format!("{}: {h}", p.kind.name()));
            }
        }
    }
    let mut err = Error::new(text);
    for h in err_hints {
        err = err.hint(h);
    }
    err.hint("Run `netnice check` for details")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Finding;
    use clap::Parser;

    fn args(extra: &[&str]) -> RunArgs {
        let mut v = vec!["netnice"];
        v.extend_from_slice(extra);
        v.push("true");
        crate::cli::Cli::try_parse_from(v).unwrap().run
    }

    fn host(ready: &'static [BackendKind], limits: bool) -> impl FnMut(BackendKind) -> Probe {
        move |kind| Probe {
            kind,
            findings: if ready.contains(&kind) {
                vec![Finding::ok("fine")]
            } else {
                vec![Finding::fail(format!("{} broken", kind.name()), "fix it")]
            },
            limits: limits && kind == BackendKind::Netns,
        }
    }

    use BackendKind::*;

    #[test]
    fn auto_prefers_ebpf_then_seccomp_then_netns() {
        assert_eq!(
            select(&args(&[]), host(&[Ebpf, Seccomp, Netns], true)).unwrap(),
            Ebpf
        );
        assert_eq!(
            select(&args(&[]), host(&[Seccomp, Netns], true)).unwrap(),
            Seccomp
        );
        assert_eq!(select(&args(&[]), host(&[Netns], true)).unwrap(), Netns);
    }

    #[test]
    fn limits_select_netns() {
        let a = args(&["--up-limit", "1mbit"]);
        assert_eq!(
            select(&a, host(&[Ebpf, Seccomp, Netns], true)).unwrap(),
            Netns
        );
        assert!(select(&a, host(&[Ebpf, Seccomp, Netns], false)).is_err());
    }

    #[test]
    fn error_explains_each_backend() {
        let err = select(&args(&[]), host(&[], false)).unwrap_err();
        let text = err.to_string();
        for name in ["ebpf broken", "seccomp broken", "netns broken"] {
            assert!(text.contains(name), "{text}");
        }
        assert!(err.hints().iter().any(|h| h.contains("netnice check")));
    }

    #[test]
    fn explicit_backend_validates_options() {
        let all = &[Ebpf, Seccomp, Netns];
        assert!(
            select(
                &args(&["-b", "ebpf", "--down-limit", "1mbit"]),
                host(all, true)
            )
            .is_err()
        );
        assert!(select(&args(&["-b", "netns", "--block-io-uring"]), host(all, true)).is_err());
        assert!(select(&args(&["-b", "seccomp"]), host(&[Ebpf], true)).is_err());
        assert_eq!(
            select(
                &args(&["-b", "seccomp", "--block-io-uring"]),
                host(all, true)
            )
            .unwrap(),
            Seccomp
        );
    }
}
