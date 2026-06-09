# vt-cli (Command-Line Scanner Interface)

`vt-cli` is a terminal client designed for scanning local files and directories. It directly integrates the `vt-core` library to perform rapid, local analysis without requiring a running API server, making it perfect for developers, sysadmins, and automated cron scanners.

---

## 🛠️ Key Features

1. **Clap Subcommands**: Leverages `clap` with derive macros to parse commands, environment variables, and arguments.
2. **Directory & Recursive Scanning**: Iterates through directory trees to find and analyze matching target files.
3. **Interactive Progress Bars**: Uses `indicatif` to display progress indicators and file count estimates while running deep scans.
4. **Structured Terminal Output**: Can print human-readable formats or structured JSON reports suitable for piping to tools like `jq`.

---

## 🚀 Commands & Usage Examples

Run the CLI using cargo from the workspace root:

### Display Help Menu
```bash
cargo run -p vt-cli -- --help
```

### Scan a Specific File
```bash
cargo run -p vt-cli -- scan tests/sample-files/test1.bin
```

### Scan a Folder Recursively
```bash
cargo run -p vt-cli -- scan yara-rules/
```

### Scan with JSON Output
```bash
cargo run -p vt-cli -- scan --format json tests/sample-files/test1.bin
```
