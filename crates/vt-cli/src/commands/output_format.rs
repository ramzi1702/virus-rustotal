use vt_core::models::ScanReport;

pub fn print_human_report(report: &ScanReport) {
    println!("File:    {}", report.file_name);
    println!("Size:    {} bytes", report.file_size);
    println!("Status:  {:?}", report.status);
    println!("MIME:    {}", report.metadata.mime_type);
    
    if let Some(sev) = &report.severity {
        println!();
        println!("Severity: [{:?}] Score: {}/100", sev.level, sev.score);
        for detail in &sev.details {
            println!("  - {}", detail);
        }
    }

    println!();
    println!("Hashes:");
    println!("  MD5:    {}", report.hashes.md5);
    println!("  SHA1:   {}", report.hashes.sha1);
    println!("  SHA256: {}", report.hashes.sha256);
    println!("  BLAKE3: {}", report.hashes.blake3);

    if report.yara_matches.is_empty() {
        println!();
        println!("YARA:    no matches");
    } else {
        println!();
        println!("YARA matches ({}):", report.yara_matches.len());
        for m in &report.yara_matches {
            let severity = m
                .metadata
                .get("severity")
                .and_then(|v| v.as_str())
                .unwrap_or("-");

            println!("  [{}] {}", severity, m.rule_name);
            let description = m.metadata.get("description").and_then(|v| v.as_str());

            if let Some(desc) = description {
                println!("        {}", desc);
            }
        }
    }
    if let Some(err) = &report.error_message {
        println!();
        println!("Error:   {}", err);
    }
    println!("{}", "-".repeat(40));
}
