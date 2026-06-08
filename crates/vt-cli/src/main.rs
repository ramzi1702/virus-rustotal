mod commands;
use crate::commands::cli::Cli;

use clap::Parser;
fn main() {
    let cli = Cli::parse().validate_or_exit();
    let files = cli.get_files();

    for file in files {
        println!("Analysing file : {}", file.display());
    }
}
