# VirusTotal-like Rust Project

This repository contains a Rust-based VirusTotal-like platform.

## Workspace structure

- `crates/vt-core`: shared scanner library
- `crates/vt-api`: Axum backend API
- `crates/vt-cli`: command-line interface
- `apps/vt-desktop`: egui/eframe desktop application
- `apps/vt-web`: Leptos web application

## Current stack

- Backend: Axum
- Core scanner: Rust library with YARA-X, hashing, metadata analysis and fuzzy hashing
- Database: SQLx + SQLite
- Desktop: egui/eframe
- Web: Leptos
- CLI: clap

## Development checks

```bash
cargo fmt --all
cargo check --workspace
cargo run -p vt-api
cargo run -p vt-cli
cargo run -p vt-desktop
```
## Development tools

This project uses a few Cargo-based tools to improve code quality, dependency security, and test execution.

These tools are installed globally on the developer machine. They are not regular project dependencies and should not be added to `Cargo.toml`.

### Installation

```bash
cargo install --locked cargo-deny
cargo install --locked cargo-audit
cargo install --locked cargo-nextest
```

## Local CI workflow

This project includes local CI scripts to reproduce the same checks that would normally run in a remote CI pipeline.

Bitbucket Pipelines is not currently used because the available build minutes are limited. Instead, the same validation steps can be executed locally before committing or pushing code.

### Available commands

The project provides a `Makefile` with two main CI commands:

```bash
make ci-fast 
make ci-full
```

ci-fast => After each software development commit
ci-full => After each pull request

