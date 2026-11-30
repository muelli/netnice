// SPDX-License-Identifier: AGPL-3.0-or-later
//! The systemd unit of `netnice setup --persist`. It runs `netnice setup` at each boot.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::backend::ebpf::which;
use crate::error::{Context, Result};

pub const UNIT_FILE: &str = "/etc/systemd/system/netnice.service";
const UNIT_NAME: &str = "netnice.service";
/// The unit sets this, so that its ExecStop does not remove the unit itself.
pub const FROM_UNIT_ENV: &str = "NETNICE_FROM_UNIT";

/// Quote a word for ExecStart= of a systemd unit.
pub fn systemd_quote(word: &str) -> String {
    // systemd expands "%" specifiers and "$" variables, also in quotes.
    let escaped = word.replace('%', "%%").replace('$', "$$");
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./=:@+,".contains(c);
    if !escaped.is_empty() && escaped.chars().all(|c| plain(c) || c == '%' || c == '$') {
        escaped
    } else {
        format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// Escape an interface name for a device unit name, like systemd-escape(1) does.
pub fn unit_escape(name: &str) -> String {
    let mut out = String::new();
    for (i, b) in name.bytes().enumerate() {
        if b.is_ascii_alphanumeric() || b == b'_' || (b == b'.' && i > 0) {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

pub fn unit_text(exe: &Path, setup: &[String], teardown: &[String], iface: Option<&str>) -> String {
    let line = |args: &[String]| {
        std::iter::once(exe.to_string_lossy().into_owned())
            .chain(args.iter().cloned())
            .map(|w| systemd_quote(&w))
            .collect::<Vec<_>>()
            .join(" ")
    };
    // Wait for the interface, but start anyway if it does not come.
    let order = match iface {
        Some(i) => {
            let dev = format!("sys-subsystem-net-devices-{}.device", unit_escape(i));
            format!("Wants={dev}\nAfter={dev}\n")
        }
        None => String::new(),
    };
    format!(
        "# Installed by `netnice setup --persist`. Remove it with `netnice teardown`.\n\
         [Unit]\n\
         Description=netnice eBPF hook for low-priority network traffic\n\
         Documentation=man:netnice(1)\n\
         {order}\n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         Environment={FROM_UNIT_ENV}=1\n\
         ExecStart={}\n\
         ExecStop={}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        line(setup),
        line(teardown)
    )
}

fn systemctl(args: &[&str]) -> bool {
    let Some(systemctl) = which("systemctl", &[]) else {
        return false;
    };
    log::debug!("running systemctl {}", args.join(" "));
    // Show no systemctl errors. The caller prints what to do.
    match Command::new(systemctl).args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            log::debug!(
                "systemctl {} failed with {}: {}",
                args.join(" "),
                o.status,
                err.trim()
            );
            false
        }
        Err(e) => {
            log::debug!("cannot run systemctl: {e}");
            false
        }
    }
}

/// Write the unit and enable it. Return a line for the summary.
pub fn install(setup: &[String], teardown: &[String], iface: Option<&str>) -> Result<String> {
    let exe = std::env::current_exe().context("cannot find the path of netnice")?;
    if ["/home/", "/tmp/", "/root/"]
        .iter()
        .any(|p| exe.starts_with(p))
    {
        log::warn!(
            "the boot unit runs {}, which may be missing at boot. Install netnice to /usr/local/bin",
            exe.display()
        );
    }
    let text = unit_text(&exe, setup, teardown, iface);
    log::debug!("writing {UNIT_FILE}");
    std::fs::write(UNIT_FILE, text).with_context(|| format!("cannot write {UNIT_FILE}"))?;
    std::fs::set_permissions(UNIT_FILE, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("cannot set the mode of {UNIT_FILE}"))?;
    if which("systemctl", &[]).is_none() {
        return Ok(format!(
            "Boot unit: wrote {UNIT_FILE}, but systemctl is missing. Run `netnice setup` at boot in another way"
        ));
    }
    systemctl(&["daemon-reload"]);
    if systemctl(&["enable", "--quiet", UNIT_NAME]) {
        Ok(format!("Boot unit: {UNIT_FILE} (enabled)"))
    } else {
        Ok(format!(
            "Boot unit: wrote {UNIT_FILE}, but cannot enable it. Run `systemctl enable {UNIT_NAME}`"
        ))
    }
}

/// Disable and remove the unit. Return false if it was not installed.
pub fn remove() -> Result<bool> {
    if !Path::new(UNIT_FILE).exists() {
        return Ok(false);
    }
    systemctl(&["disable", "--quiet", UNIT_NAME]);
    std::fs::remove_file(UNIT_FILE).with_context(|| format!("cannot remove {UNIT_FILE}"))?;
    systemctl(&["daemon-reload"]);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_for_systemd() {
        assert_eq!(systemd_quote("/usr/bin/netnice"), "/usr/bin/netnice");
        assert_eq!(
            systemd_quote("/opt/my apps/netnice"),
            "\"/opt/my apps/netnice\""
        );
        assert_eq!(systemd_quote("50%"), "50%%");
        assert_eq!(systemd_quote("a\"b"), "\"a\\\"b\"");
        assert_eq!(systemd_quote("$HOME"), "$$HOME");
    }

    #[test]
    fn escapes_device_names() {
        assert_eq!(unit_escape("eth0"), "eth0");
        assert_eq!(unit_escape("br-lan"), "br\\x2dlan");
        assert_eq!(unit_escape("wlp2s0.1"), "wlp2s0.1");
    }

    #[test]
    fn unit_runs_setup_and_teardown() {
        let s = |v: &[&str]| v.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let text = unit_text(
            Path::new("/usr/local/bin/netnice"),
            &s(&["setup", "--interface", "eth0", "--qdisc", "cake"]),
            &s(&["teardown", "--interface", "eth0"]),
            Some("eth0"),
        );
        for want in [
            "Type=oneshot\n",
            "RemainAfterExit=yes\n",
            "Environment=NETNICE_FROM_UNIT=1\n",
            "ExecStart=/usr/local/bin/netnice setup --interface eth0 --qdisc cake\n",
            "ExecStop=/usr/local/bin/netnice teardown --interface eth0\n",
            "After=sys-subsystem-net-devices-eth0.device\n",
            "WantedBy=multi-user.target\n",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
        let text = unit_text(
            Path::new("/usr/bin/netnice"),
            &s(&["setup"]),
            &s(&["teardown"]),
            None,
        );
        assert!(!text.contains("After="));
        assert!(text.contains("ExecStart=/usr/bin/netnice setup\n"));
    }
}
