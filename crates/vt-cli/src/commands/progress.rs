use vt_core::analysis::analyse_file;
use vt_core::models::ScanReport;

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::path::PathBuf;
use std::time::Duration;
use vt_core::yara_scan::YaraScanner;

pub fn run_analysis(
    files: &[PathBuf],
    yara_scanner: &YaraScanner,
    multi: &MultiProgress,
) -> Vec<ScanReport> {
    let overall = multi.add(ProgressBar::new(files.len() as u64));
    overall.set_style(
        ProgressStyle::with_template(
            "[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} files {msg}",
        )
        .unwrap()
        .progress_chars("█▓░"),
    );

    let spinner = multi.add(ProgressBar::new_spinner());
    spinner.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg}")
            .unwrap()
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
    );

    let reports = files
        .iter()
        .map(|path| {
            let file_name = path.file_name().unwrap_or_default().to_string_lossy();
            spinner.set_message(format!("Analysing {}", file_name));
            spinner.enable_steady_tick(Duration::from_millis(80));

            let report = analyse_file(path, yara_scanner);

            spinner.set_message(format!("✓ Done {}", file_name));
            overall.set_message(format!("last: {}", file_name));
            overall.inc(1);

            report
        })
        .collect();

    spinner.finish_and_clear();
    overall.finish_with_message("All files analysed");

    reports
}
