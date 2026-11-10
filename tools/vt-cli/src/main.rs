//! Command-Line scanner interface.
//!
//! Provides the entry point for executing scans directly on local folders and files
//! from the console.

mod commands;
use clap::Parser;
use std::fs;

use vt_core::yara_scan::YaraScanner;

use crate::commands::analysis::run_analysis;
use crate::commands::cli::Cli;
use crate::commands::cli::Commands;
use crate::commands::cli::OutputFormat;
use crate::commands::output_format::print_human_report;

fn main() {
    let cli = Cli::parse().validate_or_exit();
    let Some(Commands::Analyse(args)) = &cli.command else {
        unreachable!("validate_or_exit guarantees Commands::Analyse is present");
    };
    let files = cli.get_files();
    let rule_source: String = match &args.yara_file {
        Some(path) => fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("Error reading YARA rule file '{}': {}", path.display(), e);
            std::process::exit(1);
        }),
        None => {
            eprintln!("No --yara-file given");
            "".to_string()
        }
    };
    let scanner = YaraScanner::from_source(rule_source).unwrap();
    let reports = run_analysis(&files, &scanner);
    match args.output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&reports).unwrap());
        }
        OutputFormat::Human => {
            for report in &reports {
                print_human_report(report);
            }
        }
    }
}
