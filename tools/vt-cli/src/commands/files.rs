use clap::CommandFactory;
use std::path::PathBuf;

use crate::commands::cli::{Cli, Commands};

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
                std::process::exit(1);
            }
        }
        self
    }
}

impl Cli {
    pub fn get_files(&self) -> Vec<PathBuf> {
        match &self.command {
            Some(Commands::Analyse(args)) => {
                if let Some(files) = &args.file {
                    // Validate that each path is actually a file
                    for f in files {
                        if !f.exists() {
                            eprintln!("Error: File '{}' does not exist", f.display());
                            std::process::exit(1);
                        }
                        if !f.is_file() {
                            eprintln!(
                                "Error: '{}' is not a file (did you mean --dir?)",
                                f.display()
                            );
                            std::process::exit(1);
                        }
                    }
                    files.clone()
                } else if let Some(dir) = &args.dir {
                    // Validate that the path is actually a directory
                    if !dir.exists() {
                        eprintln!("Error: Folder '{}' does not exist", dir.display());
                        std::process::exit(1);
                    }
                    if !dir.is_dir() {
                        eprintln!(
                            "Error: '{}' is not a directory (did you mean --file?)",
                            dir.display()
                        );
                        std::process::exit(1);
                    }
                    // Collect all files inside the directory (non-recursive)
                    std::fs::read_dir(dir)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|path| path.is_file())
                        .collect()
                } else {
                    vec![]
                }
            }
            None => vec![],
        }
    }
}
