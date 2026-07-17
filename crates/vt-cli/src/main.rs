//! Command-Line scanner interface.
//!
//! Provides the entry point for executing scans directly on local folders and files
//! from the console.

mod commands;
use std::fs;

use crate::commands::cli::Cli;
use crate::commands::cli::Commands;
use crate::commands::cli::OutputFormat;
use crate::commands::output_format::print_human_report;
use crate::commands::progress::run_analysis;

use clap::Parser;
use indicatif::MultiProgress;
use vt_core::yara_scan::YaraScanner;

fn main() {
    let cli = Cli::parse().validate_or_exit();
    let args = match &cli.command {
        Some(Commands::Analyse(args)) => args,
        None => {
            eprintln!("No subcommand given. Use `analyse --help` for usage.");
            std::process::exit(1);
        }
    };
    let files = cli.get_files();
    let rule_source: String = match &args.yara_file {
        Some(path) => fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("Error reading YARA rule file '{}': {}", path.display(), e);
            std::process::exit(1);
        }),
        None => {
            eprintln!("No --yara-file given, falling back to built-in EICAR test rule");
            "".to_string()
        }
    };
    let scanner = YaraScanner::from_source(rule_source).unwrap();

    let multi = MultiProgress::new();
    let reports = run_analysis(&files, &scanner, &multi);

    for report in &reports {
        match args.output {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(report).unwrap());
            }
            OutputFormat::Human => {
                print_human_report(report);
            }
        }
    }
}
