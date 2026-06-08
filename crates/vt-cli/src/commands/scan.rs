use clap::{Args, CommandFactory, Parser, Subcommand};
use std::path::PathBuf;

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
#[group(multiple = false)]
pub struct AnalyseArgs {
    #[arg(short, long, num_args = 1, action = clap::ArgAction::Append, help = "Give one or multiple files to analyse")]
    pub file: Option<Vec<PathBuf>>,

    #[arg(
        short,
        long,
        num_args = 1,
        help = "Give one directory that contains files to analyse",
        conflicts_with = "file"
    )]
    pub dir: Option<PathBuf>,
}

impl Cli {
    pub fn validate_or_exit(self) -> Self {
        match &self.command {
            Some(Commands::Analyse(args)) => {
                if args.file.is_none() && args.dir.is_none() {
                    println!("You must provide at least one --file(s) or a --directory\n");
                    // Re-parse just to get the subcommand handle and print its help
                    Cli::command()
                        .find_subcommand_mut("analyse")
                        .unwrap()
                        .print_help()
                        .unwrap();
                    println!();
                    std::process::exit(0);
                }
            }
            None => {
                let _ = Cli::command().print_help();
            }
        }

        self
    }
}
