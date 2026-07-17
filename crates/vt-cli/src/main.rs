//! Command-Line scanner interface.
//!
//! Provides the entry point for executing scans directly on local folders and files
//! from the console.

mod commands;
use crate::commands::cli::Cli;
use crate::commands::progress::run_analysis;

use clap::Parser;
use indicatif::MultiProgress;

fn main() {
    let cli = Cli::parse().validate_or_exit();
    let files = cli.get_files();

    let multi = MultiProgress::new();
    let reports = run_analysis(&files, &multi);

    for report in &reports {
        println!("--------------------");
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        println!("--------------------");
    }
}
