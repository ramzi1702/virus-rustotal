# vt-cli — legacy command-line scanner

> **Legacy tool.** It was used early in the project to run `vt-core` on local files, before
> `vt-api` could be tested with Postman. Since 4.0.0 it is a standalone package: it is not
> part of the Cargo workspace and is not built, linted or tested by `make ci-fast` / `make ci-full`.

It calls `vt-core` directly, so it needs no server or database.

## Usage

Run these from this directory (`tools/vt-cli`):

```bash
cargo run -- analyse --help

# One or more files
cargo run -- analyse -f ../../tests/sample-files/eicar.com -y ../../yara-rules/eicar.yar

# Every file in a directory, JSON output
cargo run -- analyse -d ../../tests/sample-files -y ../../yara-rules/eicar.yar -o json
```

| Option | Description |
|---|---|
| `-f, --file <PATH>` | File to analyse (can be repeated) |
| `-d, --dir <PATH>` | Directory whose files are analysed |
| `-y, --yara-file <PATH>` | One YARA rule file. Without it, no signature matching is done |
| `-o, --output <human\|json>` | Output format (default `human`) |
