# vt-core (Core Scanning Engine)

`vt-core` is the central analysis and malware detection library of the project. It provides all of the static analysis features, cryptographic and locality-sensitive (fuzzy) hashing algorithms, executable parsing, and YARA rule match engines.

It is designed to be a standalone, thread-safe, and highly parallelized library that can be integrated into CLI applications, API web servers, or GUI desktops.

---

## 📂 Module Structure

The library is split into separate modules focusing on specific analysis jobs:

- **`analysis`**: The main entry point orchestrator. It ties all scanning modules together to return a unified `ScanReport` for a target file.
- **`hashing`**: Calculates cryptographic hashes of files, supporting:
  - MD5 (`md-5` crate)
  - SHA-1 (`sha1` crate)
  - SHA-256 (`sha2` crate)
  - BLAKE3 (`blake3` crate)
- **`fuzzy`**: Hashing and similarity matches using Locality Sensitive Hashing (LSH) via Trend Micro Locality Sensitive Hash (TLSH) via the `tlsh-rs` crate. Used to identify variants of known malware.
- **`metadata`**: Parses file formats to extract structural information and metadata:
  - Portable Executables (PE), Executable and Linkable Format (ELF), and Mach-O files via `goblin` and `object`.
  - PDF document structure (using `lopdf`).
  - ZIP archives (using `zip`).
  - Image files (using `image` and `infer` for MIME detection).
- **`yara_scan`**: Integrates the next-generation `yara-x` signature scanner to match static rules against buffer content.
- **`models`**: Declares shared database models and scan result structures.
- **`error`**: Defines error types for the engine using `thiserror`.

---

## 🛠️ Key Dependencies

`vt-core` uses a robust set of dependencies for performance and reliability:
- **`yara-x`**: Modern, fast rewrite of YARA in Rust for signature matches.
- **`goblin` & `object`**: Binary format parsers to analyze headers, sections, imports, and exports.
- **`rayon`**: Data-parallelism library for performing multi-threaded signature scanning and folder walking.
- **`tlsh-rs`**: LSH fuzzy hashing implementation.

---

## 💻 Sample Programmatic Usage

Here is a conceptual example of how to use the core scanning API:

```rust
use std::path::Path;
use vt_core::analysis::FileAnalyzer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let file_path = Path::new("tests/sample-files/test1.bin");
    
    // Initialize analyzer with optional configuration (e.g. YARA rules directory)
    let analyzer = FileAnalyzer::new()
        .with_yara_rules("yara-rules/")?;

    // Perform static analysis
    let report = analyzer.analyze_file(file_path)?;

    println!("File Name: {}", report.file_name);
    println!("SHA-256  : {}", report.hashes.sha256);
    println!("TLSH     : {}", report.hashes.tlsh);
    println!("YARA Hits: {:?}", report.yara_matches);

    Ok(())
}
```
