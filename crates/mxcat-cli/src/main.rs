// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Entry point for the `mxcat` binary.

#![forbid(unsafe_code)]

fn main() {
    std::process::exit(mxcat_cli::run::entry_from_env());
}
