// SPDX-License-Identifier: Apache-2.0
use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    process::exit(acdcr_cli::run_cli(&args));
}
