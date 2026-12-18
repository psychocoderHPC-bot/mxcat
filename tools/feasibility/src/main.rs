// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Standalone binary for the backend compile and link feasibility probe.

#![forbid(unsafe_code)]

#[cfg(not(feature = "backends"))]
fn main() {
    println!("mxcat-feasibility: backends feature disabled");
}

#[cfg(feature = "backends")]
fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("build Tokio runtime");
    let report = runtime
        .block_on(mxcat_feasibility::probe::run())
        .expect("backend feasibility probe");
    println!("{}", report.summary());
}
