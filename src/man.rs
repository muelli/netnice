// SPDX-License-Identifier: AGPL-3.0-or-later
//! Man page generation. clap_mangen renders the generated sections; this file adds the rest.

use std::io::Write;

use clap::CommandFactory;

use crate::cli::Cli;
use crate::error::Result;

const SECTIONS: &[(&str, &str)] = &[
    (
        "EXIT STATUS",
        "netnice exits with the exit status of COMMAND. \
         If a signal stops COMMAND, netnice stops itself with the same signal.\n\
         125\tnetnice failed, for example because no backend works.\n\
         126\tCOMMAND exists but cannot run.\n\
         127\tCOMMAND does not exist.\n\
         netnice check exits with 0 if a backend works, else with 1.",
    ),
    (
        "ENVIRONMENT",
        "NETNICE_BACKEND\tDefault value of \\-\\-backend.\n\
         NETNICE_LOG\tLog level: error, warn, info, debug or trace. It overrides \\-v and \\-q.\n\
         NO_COLOR\tDisable colors in the output of netnice check.",
    ),
    (
        "FILES",
        "/sys/fs/bpf/netnice/\tPinned eBPF links that netnice setup installs.\n\
         /run/netnice/\tState of netnice setup. Unprivileged users read it.\n\
         /etc/systemd/system/netnice.service\tUnit that netnice setup \\-\\-persist installs.",
    ),
    (
        "NOTES",
        "Use netnice to protect your own interactive traffic, such as a video stream or a call, \
         from your own bulk traffic, such as a backup. The marks only have an effect where packets \
         wait in a queue that honors them: cake with diffserv4 (CS1 goes to the bulk tin), prio \
         (priority 2 goes to the lowest band), and Wi\\-Fi (WMM background queue). Most routers \
         ignore DSCP from clients.\n\
         A wired interface is usually faster than the internet uplink. Then the queue forms in \
         the router or modem, not on this host, and cake on this host has nothing to sort. The \
         backup fills the buffer of the router, and the requests and ACKs of the video stream \
         wait behind it. To move the queue to this host, measure your upload rate and shape the \
         interface to 90 to 95 percent of it. For example, if you measured 40 Mbit/s:\n\
         \tsudo netnice setup \\-\\-interface eth0 \\-\\-bandwidth 37mbit\n\
         Then cake on eth0 sends the packets of the video stream before the bulk traffic. \
         netnice check \\-\\-interface eth0 shows if eth0 has a qdisc that shapes. Wi\\-Fi \
         needs no shaping if it is the slowest link, because the driver queues each WMM access \
         category separately.\n\
         netnice does not shape the download direction. Incoming packets carry the DSCP of the \
         remote sender, not CS1. To slow down a download, use \\-\\-down\\-limit.\n\
         netnice also sets the TCP congestion control of COMMAND to TCP\\-LP (lp, kernel module \
         tcp_lp). A TCP\\-LP sender watches the delay of its packets. When a queue fills, the delay \
         grows, and TCP\\-LP sends less. In an end\\-to\\-end experiment (docs/proof.md), TCP\\-LP had \
         no measurable effect when the queue was in the router. Do not rely on it alone; shape \
         the upload with netnice setup \\-\\-bandwidth. TCP\\-LP has an effect only on TCP connections, and only in the upload \
         direction. It has no effect on downloads, UDP or QUIC. The netns backend cannot set it, \
         because pasta or slirp4netns makes the TCP connections on the host. Use \\-\\-tcp\\-cc keep \
         to keep the default congestion control.\n\
         netnice setup loads tcp_lp and adds lp to net.ipv4.tcp_allowed_congestion_control. \
         The seccomp backend makes the sockets as the user that runs netnice, so without root it \
         needs this list. The ebpf backend does not: in BPF, the kernel does not check the list. \
         netnice teardown removes lp from the list again. netnice check shows if tcp_lp is \
         available and allowed.\n\
         The seccomp backend sets no_new_privs, so set\\-user\\-ID programs such as sudo \
         do not get privileges below netnice. Sockets that io_uring makes are not marked, \
         unless you use \\-\\-block\\-io\\-uring.\n\
         The ebpf backend marks the sockets of all processes in a cgroup whose name starts \
         with \"netnice\\-\" or \"netnice.\". This only lowers priority, so it is safe.",
    ),
    ("SEE ALSO", "nice(1), ionice(1), systemd\\-run(1), tc(8), tc\\-cake(8), pasta(1), slirp4netns(1)"),
];

/// Write the man page in roff to `out`.
pub fn render(out: &mut impl Write) -> Result<()> {
    let mut cmd = Cli::command();
    cmd.build();
    let mut man = clap_mangen::Man::new(cmd.clone()).manual("User Commands");
    if let Some(date) = option_env!("SOURCE_DATE_EPOCH").and_then(|s| s.parse().ok()).map(iso_date) {
        man = man.date(date);
    }
    man.render_title(out)?;
    man.render_name_section(out)?;
    man.render_synopsis_section(out)?;
    man.render_description_section(out)?;
    man.render_options_section(out)?;
    writeln!(out, ".SH BACKENDS")?;
    for (name, desc) in crate::cli::BACKENDS {
        writeln!(out, ".TP\n\\fB{name}\\fR\n{}", escape(desc))?;
    }
    render_subcommands(out, &cmd)?;
    writeln!(out, ".SH EXAMPLES")?;
    for (i, (desc, line)) in crate::cli::EXAMPLES.iter().enumerate() {
        let para = if i == 0 { "" } else { ".PP\n" };
        writeln!(out, "{para}{}:\n.IP\n\\fB{}\\fR", escape(desc), escape(line))?;
    }
    for (title, body) in SECTIONS {
        render_section(out, title, body)?;
    }
    man.render_version_section(out)?;
    Ok(())
}

fn render_subcommands(out: &mut impl Write, cmd: &clap::Command) -> Result<()> {
    writeln!(out, ".SH COMMANDS")?;
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
        writeln!(out, ".TP\n\\fBnetnice {}\\fR\n{}", sub.get_name(), escape(&about))?;
        for arg in sub.get_arguments().filter(|a| !a.is_hide_set() && !is_global(a)) {
            let help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
            writeln!(out, ".RS\n.TP\n{}\n{}\n.RE", arg_label(arg), escape(&help))?;
        }
    }
    Ok(())
}

fn is_global(arg: &clap::Arg) -> bool {
    matches!(arg.get_id().as_str(), "verbose" | "quiet" | "help")
}

fn arg_label(arg: &clap::Arg) -> String {
    let takes_value = arg.get_action().takes_values();
    let value = arg.get_value_names().and_then(|v| v.first()).filter(|_| takes_value);
    let value = value.map(|v| format!(" \\fI{v}\\fR"));
    let possible: Vec<String> = arg.get_possible_values().iter().map(|p| p.get_name().to_string()).collect();
    let choices =
        if possible.is_empty() || !takes_value { String::new() } else { format!(" [{}]", possible.join("|")) };
    let mut names = Vec::new();
    if let Some(s) = arg.get_short() {
        names.push(format!("\\fB\\-{s}\\fR"));
    }
    if let Some(l) = arg.get_long() {
        names.push(format!("\\fB\\-\\-{}\\fR", escape(l)));
    }
    if names.is_empty() {
        return format!("\\fI{}\\fR{choices}", arg.get_id().as_str().to_uppercase());
    }
    format!("{}{}{}", names.join(", "), value.unwrap_or_default(), choices)
}

/// Write a section. A line with a tab becomes a tagged paragraph; a line that starts with a tab is code.
fn render_section(out: &mut impl Write, title: &str, body: &str) -> Result<()> {
    writeln!(out, ".SH \"{title}\"")?;
    for (i, line) in body.lines().enumerate() {
        if let Some(code) = line.strip_prefix('\t') {
            writeln!(out, ".IP\n\\fB{code}\\fR")?;
        } else if let Some((tag, text)) = line.split_once('\t') {
            writeln!(out, ".TP\n\\fB{tag}\\fR\n{text}")?;
        } else if i == 0 {
            writeln!(out, "{line}")?;
        } else {
            writeln!(out, ".PP\n{line}")?;
        }
    }
    Ok(())
}

/// Convert seconds since 1970 to YYYY-MM-DD. Algorithm: Howard Hinnant, "days_from_civil".
fn iso_date(secs: i64) -> String {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn escape(s: &str) -> String {
    let s = s.replace('\\', "\\\\").replace('-', "\\-");
    if s.starts_with('.') || s.starts_with('\'') { format!("\\&{s}") } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_sections() {
        let mut buf = Vec::new();
        render(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        for s in ["NAME", "SYNOPSIS", "OPTIONS", "COMMANDS", "EXIT STATUS", "SEE ALSO"] {
            assert!(text.contains(&format!(".SH {s}")) || text.contains(&format!(".SH \"{s}\"")), "{s}");
        }
        assert!(text.contains("netnice setup"));
        assert!(!text.contains("manpage"), "hidden subcommand must not appear");
    }

    #[test]
    fn dates() {
        assert_eq!(iso_date(0), "1970-01-01");
        assert_eq!(iso_date(951_782_400), "2000-02-29");
        assert_eq!(iso_date(1_798_675_200), "2026-12-31");
    }
}
