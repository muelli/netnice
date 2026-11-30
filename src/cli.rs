// SPDX-License-Identifier: AGPL-3.0-or-later
//! Command line definition. The man page and the shell completions come from this file.

use std::ffi::OsString;

use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::rate::Rate;

const LONG_ABOUT: &str = "\
Run a command with lower network priority, like nice(1) does for CPU time and \
ionice(1) does for disk I/O.

netnice marks the sockets of COMMAND and of all its child processes as bulk traffic: \
SO_PRIORITY 2 (TC_PRIO_BULK) and DSCP CS1. Queueing disciplines such as cake and prio, \
and Wi-Fi (WMM background queue), then send this traffic after other traffic. \
With --down-limit or --up-limit, netnice also caps the bandwidth of COMMAND.";

/// Backend descriptions for --help and the man page.
pub const BACKENDS: &[(&str, &str)] = &[
    (
        "ebpf",
        "Needs `sudo netnice setup` once. Then runs without privileges.",
    ),
    (
        "seccomp",
        "Needs no setup. Intercepts socket(2) with seccomp user notification.",
    ),
    (
        "netns",
        "Needs no setup. Uses a network namespace. Only netns can cap bandwidth.",
    ),
    (
        "auto",
        "Selects the first backend that works. `netnice check` shows which.",
    ),
];

/// Examples for --help and the man page: (description, command).
pub const EXAMPLES: &[(&str, &str)] = &[
    (
        "Upload a backup as bulk traffic",
        "netnice -- rsync -a ~/photos backup:photos",
    ),
    (
        "Download with at most 5 Mbit/s",
        "netnice --down-limit 5mbit -- curl -O URL",
    ),
    (
        "Select the backend",
        "netnice --backend seccomp -- git fetch",
    ),
    (
        "Show which backends work here",
        "netnice check --interface eth0",
    ),
    (
        "Install the eBPF hook and a cake qdisc",
        "sudo netnice setup --interface eth0 --persist",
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
    #[command(
        after_help = "Example: netnice completions bash > ~/.local/share/bash-completion/completions/netnice"
    )]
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
    /// cake with diffserv4. CS1 goes to the bulk tin
    Cake,
    /// prio. SO_PRIORITY 2 goes to the lowest band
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
    use clap::CommandFactory;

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
        assert!(matches!(
            cli.subcommand,
            Some(Sub::Check(CheckArgs { interface: Some(_) }))
        ));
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

    #[test]
    fn rejects_bad_rate() {
        assert!(Cli::try_parse_from(["netnice", "--down-limit", "fast", "x"]).is_err());
    }
}
