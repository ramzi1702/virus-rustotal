#!/usr/bin/env bash
set -euo pipefail

echo "==> Rust versions"
rustc --version
cargo --version

echo "==> Installing required Rust components"
rustup component add rustfmt clippy

echo "==> Installing Cargo tools if missing"

if ! command -v cargo-nextest >/dev/null 2>&1; then
    cargo install --locked cargo-nextest
fi

if ! command -v cargo-audit >/dev/null 2>&1; then
    cargo install --locked cargo-audit
fi

if ! command -v cargo-deny >/dev/null 2>&1; then
    cargo install --locked cargo-deny
fi

echo "==> Format check"
cargo fmt --all -- --check

echo "==> Workspace check"
cargo check --workspace --all-targets

echo "==> Clippy"
cargo clippy --workspace --all-targets

echo "==> Tests with nextest"
cargo nextest run --workspace

echo "==> Security audit"
cargo audit

echo "==> Dependency policy"
cargo deny check

echo "==> Full local CI passed"
