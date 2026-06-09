# VirusTotal-like Rust Project

A high-performance, modular, Rust-based malware analysis and file scanning platform. This repository implements a fully featured, workspace-organized clone of VirusTotal-like services, featuring multi-engine analysis, cryptographic and fuzzy hashing, PE/ELF executable parsing, and both desktop (egui) and web (Leptos) frontends.

---

## 🏛️ Workspace Architecture

The project is structured as a Cargo workspace, separating the core scanning logic, the backend services, the command-line client, and the graphical interfaces:

```mermaid
graph TD
    subgraph Clients ["Client Layer"]
        Desktop["Desktop App (apps/vt-desktop)"]
        Web["Web App (apps/vt-web)"]
        CLI["Command-Line Interface (crates/vt-cli)"]
    end

    subgraph Backend ["Services Layer"]
        API["Axum API Server (crates/vt-api)"]
        DB[(SQLite Database)]
    end

    subgraph Core ["Engine Layer"]
        Engine["Core Scanner Engine (crates/vt-core)"]
    end

    %% Communications
    Desktop -->|HTTP / JSON| API
    Web -->|HTTP / JSON| API
    API <-->|SQLx / Migrations| DB
    API -->|API Calls| Engine
    CLI -->|Library Calls| Engine
```

### Component Details

- **`crates/vt-core`**: The scanning engine. It handles cryptographic hashing, fuzzy hashing (TLSH), YARA signature scanning, PE/ELF binary analysis via Goblin/Object, PDF parsing, archive extraction, and image metadata parsing.
- **`crates/vt-api`**: An asynchronous Axum-based HTTP REST API server. Features SQLite database integration using SQLx, user registration/login, JWT authentication, and OpenAPI documentation with Swagger UI via Utoipa.
- **`crates/vt-cli`**: A CLI client powered by `clap` to scan local files and folders. It provides real-time progress indicators using `indicatif` and prints structured JSON scan results.
- **`apps/vt-desktop`**: A native desktop application written using `egui` and `eframe`. Communicates asynchronously with the backend API using `reqwest` and `poll-promise`.
- **`apps/vt-web`**: A responsive Leptos-based web application compiled to WebAssembly (CSR), utilizing `gloo-net` for fetch operations.

---

## 🚀 Core Scanner Capabilities

The engine (`vt-core`) integrates multiple scanning and static analysis capabilities:

1. **Cryptographic Hashing**: Computes MD5, SHA-1, SHA-256, and BLAKE3 hashes.
2. **Fuzzy Hashing**: Uses Trend Micro Locality Sensitive Hash (TLSH) to detect similar files.
3. **Executable Parsing**: Analyzes PE (Windows), ELF (Linux), and Mach-O (macOS) binaries using `goblin` and `object` to extract headers, sections, and symbols.
4. **Signature Scanning**: Runs signature rules on files using the modern `yara-x` engine.
5. **Document & Archive Analysis**: Parses PDF structure (`lopdf`), extracts metadata from ZIP archives (`zip`), and extracts info from image files (`image`).

---

## ⚙️ Prerequisites & Setup

Ensure you have the following system dependencies installed before building the project:

### System Requirements (Windows/Linux/macOS)
- **Rust**: Version 1.75+ or newer (supports Rust 2024 edition).
- **SQLite**: Runtime library required by SQLx.
- **Build Tools**: `cmake`, `clang`, `pkg-config`, `openssl`, and `protobuf-compiler` are needed to compile dependencies like YARA-X.

### Installing Global Developer Tools
We utilize Cargo-based code quality tools. Install them globally:
```bash
# Security & license checks
cargo install --locked cargo-deny
# Vulnerability auditing
cargo install --locked cargo-audit
# Parallel test runner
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

