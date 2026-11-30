// SPDX-License-Identifier: AGPL-3.0-or-later
//! netnice: run a command with lower network priority.

mod backend;
mod check;
mod cli;
mod error;
mod exec;
mod logging;
mod man;
mod rate;
mod select;
mod setup;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, RunArgs, Sub};
use crate::error::{EXIT_NOT_FOUND, Error, Result};

fn main() {
    let cli = Cli::parse();
    logging::init(cli.verbose, cli.quiet);
    let result = match cli.subcommand {
        Some(Sub::Check(a)) => check::run(&a),
        Some(Sub::Setup(a)) => setup::setup(&a).map(|()| 0),
        Some(Sub::Teardown(a)) => setup::teardown(&a).map(|()| 0),
        Some(Sub::Completions { shell }) => {
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "netnice",
                &mut std::io::stdout(),
            );
            Ok(0)
        }
        Some(Sub::Manpage) => man::render(&mut std::io::stdout()).map(|()| 0),
        None => run_command(&cli.run),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            let err = suggest_subcommand(err, &cli.run);
            err.report();
            std::process::exit(err.exit_code());
        }
    }
}

fn run_command(args: &RunArgs) -> Result<i32> {
    let kind = select::select(args, backend::probe)?;
    let status = backend::run(kind, args)?;
    exec::exit_like(status)
}

/// If COMMAND does not exist and looks like a misspelled subcommand, say so.
fn suggest_subcommand(err: Error, args: &RunArgs) -> Error {
    let Some(word) = args.command.first().and_then(|c| c.to_str()) else {
        return err;
    };
    if err.exit_code() != EXIT_NOT_FOUND || word.contains('/') {
        return err;
    }
    let cmd = Cli::command();
    let close = cmd
        .get_subcommands()
        .map(|s| s.get_name())
        .find(|name| edit_distance(word, name) <= 2);
    match close {
        Some(name) => err.hint(format!("To run the subcommand, use `netnice {name}`")),
        None => err,
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != *cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance() {
        assert_eq!(edit_distance("chekc", "check"), 2);
        assert_eq!(edit_distance("setup", "setup"), 0);
        assert_eq!(edit_distance("curl", "check"), 4);
    }
}
