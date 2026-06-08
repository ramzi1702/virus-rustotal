mod commands;
use crate::commands::scan::Cli;

use clap::Parser;
fn main() {
    let _cli = Cli::parse().validate_or_exit();
}
