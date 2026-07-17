use clap::{Args, Parser, Subcommand, ValueEnum};

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    Human,
    Json,
}

#[derive(Parser)]
#[command(name = "MyCli", about = "Manages files containing malware")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Analyses files containing malware
    Analyse(AnalyseArgs),
}

#[derive(Args)]
pub struct AnalyseArgs {
    /// Give one or multiple files to analyse
    #[arg(short, long, num_args = 1, action = clap::ArgAction::Append, group = "input")]
    pub file: Option<Vec<PathBuf>>,

    /// Give one directory that contains files to analyse
    #[arg(short, long, num_args = 1, group = "input")]
    pub dir: Option<PathBuf>,

    /// Give the yara rule file
    #[arg(short, long, num_args = 1)]
    pub yara_file: Option<PathBuf>,

    /// Output format for scan results
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Human)]
    pub output: OutputFormat,
}
