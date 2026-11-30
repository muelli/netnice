// SPDX-License-Identifier: AGPL-3.0-or-later
//! Man page generation. Stub until the lead writes it.

use crate::error::Result;

pub fn render(out: &mut impl std::io::Write) -> Result<()> {
    let cmd = <crate::cli::Cli as clap::CommandFactory>::command();
    clap_mangen::Man::new(cmd).render(out)?;
    Ok(())
}
