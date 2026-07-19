use std::path::PathBuf;

use vt_core::analysis::analyse_file;
use vt_core::models::ScanReport;
use vt_core::yara_scan::YaraScanner;

pub fn run_analysis(files: &[PathBuf], yara_scanner: &YaraScanner) -> Vec<ScanReport> {
    let reports = files
        .iter()
        .map(|path| {
            let report = analyse_file(path, yara_scanner);
            report
        })
        .collect();
    println!("All files analysed");
    reports
}
