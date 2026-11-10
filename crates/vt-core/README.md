# vt-core — analysis engine

`vt-core` is the static analysis library used by `vt-api`. It never executes the files it analyses.

## Modules

| Module | Role |
|---|---|
| `analysis` | Entry point. `analyse_file` runs every check and returns a `ScanReport`. `calculate_severity` computes the 0–100 score. |
| `hashing` | MD5, SHA-1, SHA-256 and BLAKE3, computed in a single streaming pass. |
| `yara_scan` | `YaraScanner` built on [yara-x](https://crates.io/crates/yara-x): compile rules from a string or a directory (`*.yar`/`*.yara`, recursive), then scan buffers or files. |
| `metadata` | MIME detection (`infer`, then `mime_guess`) and format parsing: PE/ELF/Mach-O (`goblin`, section entropy, imports/exports), PDF (`lopdf`), ZIP (`zip`, member list), images (`image`, header only). |
| `strings` | Extracts printable strings and flags URLs, IPv4 addresses, e-mails, registry keys, file paths and known malware API/tool names. |
| `correlation` | Similarity score (0–100) between two reports, and `find_similar` over a set of reports. |
| `cdr` | PDF Content Disarm & Reconstruction proof of concept: writes a copy without JavaScript, auto-run actions, launches, embedded files or rich media. |
| `models` | Serializable report types (`ScanReport`, `FileHashes`, `FileMetadata`, `ScanSeverity`…). |
| `error` | Library error type (`thiserror`). |

The `tlsh` field of `FileHashes` is reserved for a future TLSH fuzzy hash and is always `None` for now.

## Severity scoring

Each rule adds points; the total is capped at 100.

| Signal | Points |
|---|---|
| YARA match, by the rule's `severity` meta (`critical`/`high`/`medium`/`low`/other) | 80 / 60 / 40 / 20 / 50 |
| Executable section with entropy > 7.2 (packed/encrypted) | 25 per section |
| Executable or script (`.exe`, `.bat`, `.vbs`, `.ps1`, `.scr`) inside a ZIP | 20 per file |
| 3 or more suspicious API/tool names | 20 |
| At least one URL or IP address | 10 |
| Encrypted PDF | 10 |

Levels: `0` clean · `1–30` low · `31–60` medium · `61–85` high · `86–100` critical.

## Usage

```rust
use std::path::PathBuf;
use vt_core::{analysis::analyse_file, yara_scan::YaraScanner};

fn main() -> Result<(), vt_core::error::Error> {
    let scanner = YaraScanner::from_directory("yara-rules")?;
    let report = analyse_file(&PathBuf::from("tests/sample-files/eicar.com"), &scanner);

    println!("SHA-256: {}", report.hashes.sha256);
    println!("Severity: {:?}", report.severity);
    Ok(())
}
```

## Tests

```bash
cargo nextest run -p vt-core
```

Unit tests sit next to the code. `tests/sample_files.rs` runs the full pipeline on the files in `tests/sample-files/` at the repository root.
