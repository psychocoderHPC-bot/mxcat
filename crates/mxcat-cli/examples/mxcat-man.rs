// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Generate the `mxcat(1)` man page from the shared CLI command model.
//!
//! Usage: `mxcat-man [OUTPUT_PATH]`
//!
//! The output comes from `mxcat_cli::output::man_page()`, the same function
//! exercised by the CLI tests; packaging must not duplicate or hand-write the
//! clap command model.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let Some(first) = args.next() else {
        return match write_stdout() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("mxcat-man: cannot write man page: {error}");
                ExitCode::FAILURE
            }
        };
    };
    if args.next().is_some() {
        eprintln!("usage: mxcat-man [OUTPUT_PATH]");
        return ExitCode::from(2);
    }
    let path = first;
    match mxcat_cli::man_page().and_then(|page| fs::write(&path, page).map_err(io::Error::from)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mxcat-man: cannot write man page: {error}");
            ExitCode::FAILURE
        }
    }
}

fn write_stdout() -> io::Result<()> {
    let page = mxcat_cli::man_page()?;
    io::stdout().write_all(&page)
}
