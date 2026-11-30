// SPDX-License-Identifier: AGPL-3.0-or-later
//! Root qdisc of an interface: check if it honors the marks, install one, remove it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::backend::Finding;
use crate::backend::ebpf::which;
use crate::error::{Context, Error, Result};

const SYS_NET: &str = "/sys/class/net";

/// tc is often in sbin, which is not in the PATH of all users.
pub fn tc_path() -> Option<PathBuf> {
    which("tc", &["/usr/sbin", "/sbin"])
}

pub fn tc(args: &[&str]) -> Result<Output> {
    let tc = tc_path()
        .ok_or_else(|| Error::new("tc not found").hint("Install iproute2 (the package that has `ip` and `tc`)"))?;
    log::debug!("running {} {}", tc.display(), args.join(" "));
    let out = Command::new(&tc).args(args).output().context("cannot run tc")?;
    log::trace!("tc: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr).trim());
    Ok(out)
}

pub fn interfaces() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(SYS_NET)
        .map(|d| d.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

pub fn exists(iface: &str) -> bool {
    !iface.is_empty()
        && !iface.contains('/')
        && iface != "."
        && iface != ".."
        && Path::new(SYS_NET).join(iface).exists()
}

pub fn missing_interface(iface: &str) -> (String, String) {
    (format!("interface {iface} does not exist"), format!("Use one of: {}", interfaces().join(", ")))
}

fn is_wireless(iface: &str) -> bool {
    let dir = Path::new(SYS_NET).join(iface);
    dir.join("wireless").exists() || dir.join("phy80211").exists()
}

/// The hint for a wired interface: install cake that shapes the upload.
fn shape_hint(iface: &str) -> String {
    format!("Run `sudo netnice setup --interface {iface} --bandwidth <about 90% of your upload rate>`")
}

/// Classify one line of `tc qdisc show dev IFACE root`.
/// On a wired link, only a shaping qdisc keeps the queue on this host.
pub fn classify(line: &str, iface: &str, wireless: bool) -> Vec<Finding> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let kind = words.get(1).copied().unwrap_or("unknown");
    let router = "the queue forms in the router, not here";
    let (ok, desc) = match kind {
        "cake" => {
            let mode = words
                .iter()
                .find(|w| matches!(**w, "diffserv3" | "diffserv4" | "diffserv8" | "besteffort" | "precedence"))
                .copied()
                .unwrap_or("diffserv3");
            let bulk = "CS1 traffic goes to the bulk tin";
            match (mode.starts_with("diffserv"), cake_bandwidth(&words)) {
                (false, _) => (false, format!("root qdisc is cake {mode}: it ignores CS1")),
                (true, Some(rate)) => (true, format!("root qdisc is cake {mode} with bandwidth {rate}: {bulk}")),
                (true, None) if wireless => (true, format!("root qdisc is cake {mode}: {bulk}")),
                (true, None) => (false, format!("root qdisc is cake {mode} without a bandwidth limit: {router}")),
            }
        }
        "prio" | "pfifo_fast" => match priomap_bands(&words) {
            Some((bulk, normal)) if bulk > normal && wireless => {
                (true, format!("root qdisc is {kind}: priority 2 goes to band {bulk}, after band {normal}"))
            }
            Some((bulk, normal)) if bulk > normal => (
                false,
                format!("root qdisc is {kind}: priority 2 goes to band {bulk}, but {kind} cannot shape: {router}"),
            ),
            _ => (false, format!("root qdisc is {kind}, but its priomap does not put priority 2 last")),
        },
        "noqueue" => (false, "root qdisc is noqueue: nothing sorts the traffic".to_string()),
        _ => (false, format!("root qdisc is {kind}: it ignores CS1 and SO_PRIORITY")),
    };
    if wireless {
        // mac80211 maps DSCP CS1 to the WMM background access category.
        let wifi = format!("{iface} is Wi-Fi: the driver sends CS1 traffic in the WMM background queue");
        vec![Finding::ok(wifi), Finding::ok(desc)]
    } else if ok {
        vec![Finding::ok(desc)]
    } else {
        vec![Finding::warn(desc, shape_hint(iface))]
    }
}

/// The rate after "bandwidth", or None for "bandwidth unlimited".
fn cake_bandwidth<'a>(words: &[&'a str]) -> Option<&'a str> {
    let i = words.iter().position(|w| *w == "bandwidth")?;
    words.get(i + 1).copied().filter(|r| *r != "unlimited")
}

/// Bands of priority 2 (bulk) and priority 0 (best effort), from "priomap a b c ...".
fn priomap_bands(words: &[&str]) -> Option<(u32, u32)> {
    let i = words.iter().position(|w| *w == "priomap")?;
    let map: Vec<u32> = words[i + 1..].iter().map_while(|w| w.parse().ok()).collect();
    Some((*map.get(2)?, *map.first()?))
}

/// Check if the root qdisc of `iface` honors DSCP CS1 or SO_PRIORITY, and if the queue forms here.
pub fn check_interface(iface: &str) -> Vec<Finding> {
    if !exists(iface) {
        let (text, hint) = missing_interface(iface);
        return vec![Finding::fail(text, hint)];
    }
    let out = match tc(&["qdisc", "show", "dev", iface, "root"]) {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            return vec![Finding::warn(format!("cannot read the qdisc of {iface}: {err}"), "Check the interface name")];
        }
        Err(e) => {
            let hint = e.hints().first().cloned().unwrap_or_default();
            return vec![Finding::warn(format!("cannot read the qdisc of {iface}: {e}"), hint)];
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    log::debug!("{iface}: {line}");
    classify(line, iface, is_wireless(iface))
}

#[cfg(feature = "ebpf")]
pub use install::{install, remove, require, shaping_warning};

#[cfg(feature = "ebpf")]
mod install {
    use super::*;
    use crate::cli::Qdisc;
    use crate::rate::Rate;

    /// Fail if `iface` does not exist or tc is missing.
    pub fn require(iface: &str) -> Result<()> {
        if !exists(iface) {
            let (text, hint) = missing_interface(iface);
            return Err(Error::new(text).hint(hint));
        }
        if tc_path().is_none() {
            return Err(Error::new("tc not found").hint("Install iproute2, or use --qdisc none"));
        }
        Ok(())
    }

    /// The words after "root" in `tc qdisc replace`, and a description. None for --qdisc none.
    pub fn qdisc_args(qdisc: Qdisc, bandwidth: Option<Rate>) -> Option<(Vec<String>, String)> {
        let (args, desc) = match (qdisc, bandwidth) {
            (Qdisc::None, _) => return None,
            (Qdisc::Prio, _) => (vec!["prio".to_string()], "prio".to_string()),
            // No ack-filter: diffserv4 already sends the ACKs of the video before the bulk tin.
            // No nat or overhead keyword: one host sends, and the margin below the uplink rate covers the framing.
            (Qdisc::Cake, Some(rate)) => (
                ["cake", "bandwidth", &rate.to_tc(), "diffserv4"].map(String::from).to_vec(),
                format!("cake bandwidth {rate} diffserv4"),
            ),
            (Qdisc::Cake, None) => (vec!["cake".into(), "diffserv4".into()], "cake diffserv4".to_string()),
        };
        Some((args, desc))
    }

    /// Install the root qdisc. Return a description, or None for --qdisc none.
    pub fn install(iface: &str, qdisc: Qdisc, bandwidth: Option<Rate>) -> Result<Option<String>> {
        let Some((args, desc)) = qdisc_args(qdisc, bandwidth) else {
            return Ok(None);
        };
        let kind = args[0].clone();
        require(iface)?;
        let mut cmd = vec!["qdisc", "replace", "dev", iface, "root"];
        cmd.extend(args.iter().map(String::as_str));
        let out = tc(&cmd)?;
        if out.status.success() {
            return Ok(Some(desc));
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let mut e = Error::new(format!("cannot install the {kind} qdisc on {iface}: {err}"));
        if err.contains("unknown") || err.contains("Unknown") {
            let other = match qdisc {
                Qdisc::Cake if bandwidth.is_some() => "prio without --bandwidth",
                Qdisc::Cake => "prio",
                _ => "cake",
            };
            e = e
                .hint(format!("The kernel has no sch_{kind} module. Run `modprobe sch_{kind}` and try again"))
                .hint(format!("Or use --qdisc {other}, or --qdisc none"));
        }
        Err(e)
    }

    /// A warning if the qdisc on `iface` probably sorts nothing, because the queue forms in the router.
    pub fn shaping_warning(iface: &str, qdisc: Qdisc, bandwidth: Option<Rate>) -> Option<String> {
        warning_text(iface, qdisc, bandwidth, is_wireless(iface))
    }

    pub fn warning_text(iface: &str, qdisc: Qdisc, bandwidth: Option<Rate>, wireless: bool) -> Option<String> {
        let how = "Measure your upload rate and add --bandwidth with 90 to 95 percent of it, \
                   for example `--bandwidth 37mbit` for 40 Mbit/s";
        match (qdisc, bandwidth) {
            _ if wireless => None,
            (Qdisc::Cake, None) => Some(format!(
                "without --bandwidth, cake sends as fast as {iface} can, so the queue forms in your router \
                 or modem, and the marks probably have no effect. {how}"
            )),
            (Qdisc::Prio, _) => Some(format!(
                "prio cannot shape, so the queue forms in your router or modem, and the marks on {iface} \
                 probably have no effect. Use cake (the default) instead. {how}"
            )),
            _ => None,
        }
    }

    /// Remove the root qdisc. The kernel then uses its default qdisc.
    /// Return false if there was no qdisc to remove.
    pub fn remove(iface: &str) -> Result<bool> {
        require(iface)?;
        let out = tc(&["qdisc", "del", "dev", iface, "root"])?;
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.success() {
            Ok(true)
        } else if err.contains("handle of zero") || err.contains("No such file") || err.contains("Invalid handle") {
            log::debug!("no root qdisc on {iface}: {}", err.trim());
            Ok(false)
        } else {
            Err(Error::new(format!("cannot remove the root qdisc of {iface}: {}", err.trim())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Status;

    const CAKE_UNLIMITED: &str = "qdisc cake 8001: root refcnt 2 bandwidth unlimited diffserv4 triple-isolate nonat \
                                  nowash no-ack-filter split-gso rtt 100ms raw overhead 0";
    const CAKE_40: &str = "qdisc cake 8001: root refcnt 2 bandwidth 40Mbit diffserv4 triple-isolate nonat nowash \
                           no-ack-filter split-gso rtt 100ms raw overhead 0";
    const PRIO: &str = "qdisc prio 8001: root refcnt 2 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1";
    const PFIFO_FAST: &str = "qdisc pfifo_fast 0: root refcnt 2 bands 3 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1";

    /// The only finding for a wired interface.
    fn wired(line: &str) -> Finding {
        let mut f = classify(line, "eth0", false);
        assert_eq!(f.len(), 1, "{line}");
        f.pop().unwrap()
    }

    #[test]
    fn wired_cake_needs_bandwidth() {
        let f = wired(CAKE_40);
        assert_eq!(f.status, Status::Ok);
        assert!(f.text.contains("with bandwidth 40Mbit"), "{}", f.text);
        assert!(f.hint.is_none());

        let f = wired(CAKE_UNLIMITED);
        assert_eq!(f.status, Status::Warn);
        assert!(f.text.contains("the queue forms in the router, not here"), "{}", f.text);
        let hint = f.hint.unwrap();
        assert_eq!(hint, "Run `sudo netnice setup --interface eth0 --bandwidth <about 90% of your upload rate>`");

        // Old tc versions do not show the bandwidth.
        assert_eq!(wired("qdisc cake 8001: root refcnt 2 diffserv4").status, Status::Warn);
        assert_eq!(wired("qdisc cake 8001: root refcnt 2 bandwidth 40Mbit besteffort").status, Status::Warn);
        assert_eq!(wired("qdisc cake 8001: root refcnt 2 bandwidth 40Mbit precedence").status, Status::Warn);
        assert_eq!(wired("qdisc cake 8001: root refcnt 2 bandwidth 40Mbit diffserv8").status, Status::Ok);
    }

    #[test]
    fn wired_prio_cannot_shape() {
        for line in [PRIO, PFIFO_FAST] {
            let f = wired(line);
            assert_eq!(f.status, Status::Warn, "{line}");
            assert!(f.text.contains("cannot shape: the queue forms in the router"), "{}", f.text);
            assert!(f.hint.unwrap().contains("--bandwidth"));
        }
        let f = wired("qdisc prio 8001: root refcnt 2 bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1");
        assert!(f.text.contains("does not put priority 2 last"), "{}", f.text);
    }

    #[test]
    fn wired_other_qdiscs_warn() {
        for line in [
            "qdisc noqueue 0: root refcnt 2",
            "qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024",
            "qdisc fq 8001: root refcnt 2 limit 10000p",
            "qdisc mq 0: root",
            "",
        ] {
            let f = wired(line);
            assert_eq!(f.status, Status::Warn, "{line}");
            assert!(f.hint.unwrap().contains("--bandwidth"), "{line}");
        }
    }

    #[test]
    fn wireless_needs_no_shaping() {
        for line in [CAKE_UNLIMITED, CAKE_40, PRIO, "qdisc noqueue 0: root refcnt 2"] {
            let f = classify(line, "wlan0", true);
            assert_eq!(f.len(), 2, "{line}");
            assert!(f.iter().all(|f| f.status == Status::Ok), "{line}");
            assert!(f[0].text.contains("WMM background queue"));
        }
        assert!(!classify(CAKE_UNLIMITED, "wlan0", true)[1].text.contains("router"));
    }

    #[test]
    fn rejects_bad_interface_names() {
        assert!(!exists(""));
        assert!(!exists(".."));
        assert!(!exists("../net/lo"));
        assert!(!exists("netnice-no-such-if"));
        let f = check_interface("netnice-no-such-if");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Fail);
    }

    #[cfg(feature = "ebpf")]
    mod install {
        use super::super::install::*;
        use crate::cli::Qdisc;
        use crate::rate::Rate;

        fn rate(s: &str) -> Option<Rate> {
            Some(s.parse().unwrap())
        }

        #[test]
        fn builds_tc_args() {
            let (args, desc) = qdisc_args(Qdisc::Cake, rate("37mbit")).unwrap();
            assert_eq!(args, ["cake", "bandwidth", "37000000bit", "diffserv4"]);
            assert_eq!(desc, "cake bandwidth 37mbit diffserv4");
            let (args, desc) = qdisc_args(Qdisc::Cake, rate("2MB/s")).unwrap();
            assert_eq!(args, ["cake", "bandwidth", "16000000bit", "diffserv4"]);
            assert_eq!(desc, "cake bandwidth 16mbit diffserv4");
            let (args, desc) = qdisc_args(Qdisc::Cake, None).unwrap();
            assert_eq!(args, ["cake", "diffserv4"]);
            assert_eq!(desc, "cake diffserv4");
            assert_eq!(qdisc_args(Qdisc::Prio, None).unwrap().0, ["prio"]);
            assert!(qdisc_args(Qdisc::None, None).is_none());
        }

        #[test]
        fn warns_if_the_queue_forms_in_the_router() {
            let w = warning_text("eth0", Qdisc::Cake, None, false).unwrap();
            assert!(w.contains("without --bandwidth"), "{w}");
            assert!(w.contains("90 to 95 percent"), "{w}");
            assert!(w.contains("`--bandwidth 37mbit` for 40 Mbit/s"), "{w}");
            let w = warning_text("eth0", Qdisc::Prio, None, false).unwrap();
            assert!(w.starts_with("prio cannot shape"), "{w}");
            assert!(warning_text("eth0", Qdisc::Cake, rate("37mbit"), false).is_none());
            assert!(warning_text("eth0", Qdisc::None, None, false).is_none());
            assert!(warning_text("wlan0", Qdisc::Cake, None, true).is_none());
            assert!(warning_text("wlan0", Qdisc::Prio, None, true).is_none());
        }
    }
}
