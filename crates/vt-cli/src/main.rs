//! Command-Line scanner interface.
//!
//! Provides the entry point for executing scans directly on local folders and files
//! from the console.

mod commands;

fn main() {
    println!("CLI linked with {}", vt_core::core_name());
    println!("{}", commands::scan::placeholder());
}
