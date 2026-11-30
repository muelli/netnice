// SPDX-License-Identifier: AGPL-3.0-or-later
//! Command line definition. The man page and the shell completions come from this file.

use std::ffi::OsString;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::rate::Rate;
use crate::tcpcc::TcpCc;

const LONG_ABOUT: &str = "\
Run a command with lower network priority, like nice(1) does for CPU time and \
ionice(1) does for disk I/O.

netnice marks the sockets of COMMAND and of all its child processes as bulk traffic: \
SO_PRIORITY 2 (TC_PRIO_BULK) and DSCP CS1. Queueing disciplines such as cake and prio, \
and Wi-Fi (WMM background queue), then send this traffic after other traffic. \
Thus your backup does not stall your video stream.

netnice also sets the TCP congestion control of COMMAND to TCP-LP (lp). Then the TCP uploads \
of COMMAND give way to other traffic by themselves, wherever the queue forms, also in the router. \
TCP-LP needs no rate. It works for TCP uploads only: not for downloads, not for UDP or QUIC, \
and not with the netns backend.

On a wired link, the queue usually forms in the router, which ignores the marks. \
`netnice setup --interface IFACE --bandwidth RATE` moves the queue to this host. \
With --down-limit or --up-limit, netnice also caps the bandwidth of COMMAND.";

/// Backend descriptions for --help and the man page.
pub const BACKENDS: &[(&str, &str)] = &[
    ("ebpf", "Needs `sudo netnice setup` once. Then runs without privileges."),
    ("seccomp", "Needs no setup. Intercepts socket(2) with seccomp user notification."),
    ("netns", "Needs no setup. Uses a network namespace. Only netns can cap bandwidth."),
    ("auto", "Selects the first backend that works. `netnice check` shows which."),
];

/// Examples for --help and the man page: (description, command).
pub const EXAMPLES: &[(&str, &str)] = &[
    ("Upload a backup as bulk traffic", "netnice -- rsync -a ~/photos backup:photos"),
    ("Download with at most 5 Mbit/s", "netnice --down-limit 5mbit -- curl -O URL"),
    ("Select the backend", "netnice --backend seccomp -- git fetch"),
    ("Show which backends work here", "netnice check --interface eth0"),
    (
        "Install the eBPF hook, and cake that shapes eth0 to 37 Mbit/s (upload measured 40 Mbit/s)",
        "sudo netnice setup --interface eth0 --bandwidth 37mbit --persist",
    ),
];

fn after_long_help() -> String {
    let mut text = String::from("Backends:\n");
    for (name, desc) in BACKENDS {
        text.push_str(&format!("  {name:<8} {desc}\n"));
    }
    text.push_str("\nExamples:\n");
    for (desc, cmd) in EXAMPLES {
        text.push_str(&format!("  {desc}:\n      {cmd}\n"));
    }
    text
}

#[derive(Debug, Parser)]
#[command(
    name = "netnice",
    version,
    about = "Run a command with lower network priority",
    long_about = LONG_ABOUT,
    after_long_help = after_long_help(),
    after_help = "Use --help for backends and examples.",
    override_usage = "netnice [OPTIONS] [--] <COMMAND> [ARGS]...\n       netnice <SUBCOMMAND> [OPTIONS]",
    subcommand_value_name = "SUBCOMMAND",
    subcommand_negates_reqs = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub subcommand: Option<Sub>,

    #[command(flatten)]
    pub run: RunArgs,

    /// Show more log output (-v info, -vv debug, -vvv trace). NETNICE_LOG=<level> overrides this
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Show errors only
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,
}

impl Cli {
    /// Parse the command line. Exit with a usage error, as clap does.
    pub fn parse_checked() -> Cli {
        Cli::parse().check().unwrap_or_else(|e| e.exit())
    }

    /// Reject combinations that the clap attributes cannot express.
    pub fn check(self) -> Result<Cli, clap::Error> {
        if let Some(Sub::Setup(a)) = &self.subcommand {
            if a.bandwidth.is_some() && a.qdisc != Qdisc::Cake {
                let name = a.qdisc.to_possible_value().map(|v| v.get_name().to_string()).unwrap_or_default();
                let mut cmd = Cli::command();
                cmd.build();
                let setup = cmd.find_subcommand_mut("setup").expect("setup subcommand");
                return Err(setup.error(
                    clap::error::ErrorKind::ArgumentConflict,
                    format!(
                        "--bandwidth works only with --qdisc cake, not with --qdisc {name}\n\n  \
                         tip: remove --qdisc {name}. cake is the default, and only cake can shape"
                    ),
                ));
            }
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Mechanism that lowers the priority
    #[arg(short, long, value_enum, default_value_t = BackendKind::Auto, env = "NETNICE_BACKEND")]
    pub backend: BackendKind,

    /// Cap the download bandwidth of COMMAND, for example 10mbit or 2MB/s (netns backend)
    #[arg(long, value_name = "RATE")]
    pub down_limit: Option<Rate>,

    /// Cap the upload bandwidth of COMMAND, for example 1mbit or 512KiB/s (netns backend)
    #[arg(long, value_name = "RATE")]
    pub up_limit: Option<Rate>,

    /// Make io_uring_setup(2) fail with ENOSYS, so that COMMAND uses socket(2) (seccomp backend)
    #[arg(long)]
    pub block_io_uring: bool,

    /// TCP congestion control of COMMAND. lp (TCP-LP) makes its TCP uploads give way to other traffic, also
    /// when the queue is in the router. keep changes nothing. The seccomp backend can set other names [default: lp]
    #[arg(long, value_name = "NAME")]
    pub tcp_cc: Option<TcpCc>,

    /// Command to run, with its arguments
    #[arg(
        value_name = "COMMAND",
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_hint = clap::ValueHint::CommandWithArguments
    )]
    pub command: Vec<OsString>,
}

impl RunArgs {
    pub fn wants_limits(&self) -> bool {
        self.down_limit.is_some() || self.up_limit.is_some()
    }

    /// The value of --tcp-cc, or the default (lp).
    pub fn tcp_cc(&self) -> TcpCc {
        self.tcp_cc.clone().unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BackendKind {
    /// Select the first backend that works on this host
    Auto,
    /// eBPF cgroup hook. Needs `sudo netnice setup` once
    Ebpf,
    /// seccomp user notification. Needs Linux 5.9 or later
    Seccomp,
    /// Network namespace with pasta or slirp4netns. Supports bandwidth limits
    Netns,
}

impl BackendKind {
    pub fn name(self) -> &'static str {
        match self {
            BackendKind::Auto => "auto",
            BackendKind::Ebpf => "ebpf",
            BackendKind::Seccomp => "seccomp",
            BackendKind::Netns => "netns",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Sub {
    /// Show which backends work on this host, and why the others do not
    Check(CheckArgs),
    /// Install the eBPF hook so that the ebpf backend works without root (needs root)
    Setup(SetupArgs),
    /// Remove the eBPF hook and the qdisc that `netnice setup` installed (needs root)
    Teardown(TeardownArgs),
    /// Print a shell completion script to stdout
    #[command(after_help = "Example: netnice completions bash > ~/.local/share/bash-completion/completions/netnice")]
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Print the man page (roff) to stdout
    #[command(hide = true)]
    Manpage,
}

#[derive(Debug, Clone, Args)]
pub struct CheckArgs {
    /// Also check the qdisc of this network interface
    #[arg(short, long, value_name = "IFACE")]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Qdisc {
    /// cake with diffserv4. CS1 goes to the bulk tin. Can shape with --bandwidth
    Cake,
    /// prio. SO_PRIORITY 2 goes to the lowest band. Cannot shape
    Prio,
    /// Do not change the qdisc
    None,
}

#[derive(Debug, Clone, Args)]
pub struct SetupArgs {
    /// Network interface on which to install a qdisc that honors the marks
    #[arg(short, long, value_name = "IFACE")]
    pub interface: Option<String>,

    /// Qdisc to install on --interface
    #[arg(long, value_enum, default_value_t = Qdisc::Cake, requires = "interface")]
    pub qdisc: Qdisc,

    /// Shape the upload of --interface to RATE, so that the queue forms here and not in the router.
    /// Use 90 to 95 percent of your measured upload rate, for example 37mbit for 40 Mbit/s (cake only)
    #[arg(long, value_name = "RATE", requires = "interface")]
    pub bandwidth: Option<Rate>,

    /// TCP congestion control that the eBPF hook sets for netnice commands. lp is TCP-LP: their uploads give
    /// way to other traffic. setup loads its module and allows it for all users. keep changes nothing
    #[arg(long, value_name = "NAME", default_value_t = TcpCc::default())]
    pub tcp_cc: TcpCc,

    /// Also install a systemd unit that runs `netnice setup` at boot
    #[arg(long)]
    pub persist: bool,
}

#[derive(Debug, Clone, Args)]
pub struct TeardownArgs {
    /// Network interface from which to remove the root qdisc
    #[arg(short, long, value_name = "IFACE")]
    pub interface: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).unwrap()
    }

    #[test]
    fn definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn command_takes_trailing_flags() {
        let cli = parse(&["netnice", "-b", "seccomp", "curl", "-O", "x"]);
        assert!(cli.subcommand.is_none());
        assert_eq!(cli.run.backend, BackendKind::Seccomp);
        assert_eq!(cli.run.command, ["curl", "-O", "x"]);
    }

    #[test]
    fn double_dash_runs_command_named_like_subcommand() {
        let cli = parse(&["netnice", "--", "check"]);
        assert!(cli.subcommand.is_none());
        assert_eq!(cli.run.command, ["check"]);
    }

    #[test]
    fn subcommand_is_recognized() {
        let cli = parse(&["netnice", "check", "-i", "eth0"]);
        assert!(matches!(cli.subcommand, Some(Sub::Check(CheckArgs { interface: Some(_) }))));
    }

    #[test]
    fn global_flags_before_subcommand() {
        let cli = parse(&["netnice", "-vv", "setup"]);
        assert!(matches!(cli.subcommand, Some(Sub::Setup(_))));
        assert_eq!(cli.verbose, 2);
    }

    #[test]
    fn command_is_required() {
        assert!(Cli::try_parse_from(["netnice"]).is_err());
        assert!(Cli::try_parse_from(["netnice", "--down-limit", "1mbit"]).is_err());
    }

    fn setup(args: &[&str]) -> Result<SetupArgs, clap::Error> {
        match Cli::try_parse_from(args)?.check()?.subcommand {
            Some(Sub::Setup(a)) => Ok(a),
            other => panic!("not setup: {other:?}"),
        }
    }

    #[test]
    fn setup_takes_bandwidth_with_cake() {
        let a = setup(&["netnice", "setup", "-i", "eth0", "--bandwidth", "37mbit"]).unwrap();
        assert_eq!(a.qdisc, Qdisc::Cake);
        assert_eq!(a.bandwidth, Some("37mbit".parse().unwrap()));
        let a = setup(&["netnice", "setup", "-i", "eth0", "--qdisc", "cake", "--bandwidth", "2MB/s"]).unwrap();
        assert_eq!(a.bandwidth.unwrap().bits_per_sec, 16_000_000);
        assert_eq!(setup(&["netnice", "setup", "-i", "eth0"]).unwrap().bandwidth, None);
    }

    #[test]
    fn setup_rejects_bad_bandwidth() {
        for qdisc in ["prio", "none"] {
            let e = setup(&["netnice", "setup", "-i", "eth0", "--qdisc", qdisc, "--bandwidth", "37mbit"]).unwrap_err();
            assert_eq!(e.kind(), clap::error::ErrorKind::ArgumentConflict);
            let text = e.to_string();
            assert!(text.contains(&format!("not with --qdisc {qdisc}")), "{text}");
            assert!(text.contains("tip: remove --qdisc"), "{text}");
        }
        let e = setup(&["netnice", "setup", "--bandwidth", "37mbit"]).unwrap_err();
        assert_eq!(e.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        assert!(setup(&["netnice", "setup", "-i", "eth0", "--bandwidth", "fast"]).is_err());
    }

    #[test]
    fn tcp_cc_defaults_to_lp() {
        let cli = parse(&["netnice", "true"]);
        assert_eq!(cli.run.tcp_cc, None);
        assert_eq!(cli.run.tcp_cc(), TcpCc::Name("lp".into()));
        let cli = parse(&["netnice", "--tcp-cc", "keep", "true"]);
        assert_eq!(cli.run.tcp_cc(), TcpCc::Keep);
        let cli = parse(&["netnice", "--tcp-cc", "cubic", "--", "true"]);
        assert_eq!(cli.run.tcp_cc(), TcpCc::Name("cubic".into()));
        assert!(Cli::try_parse_from(["netnice", "--tcp-cc", "no such", "true"]).is_err());
        assert_eq!(setup(&["netnice", "setup"]).unwrap().tcp_cc, TcpCc::Name("lp".into()));
        assert_eq!(setup(&["netnice", "setup", "--tcp-cc", "keep"]).unwrap().tcp_cc, TcpCc::Keep);
    }

    #[test]
    fn rejects_bad_rate() {
        assert!(Cli::try_parse_from(["netnice", "--down-limit", "fast", "x"]).is_err());
    }
}
