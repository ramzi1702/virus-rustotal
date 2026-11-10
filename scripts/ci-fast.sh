#!/usr/bin/env bash
# Fast local CI: formatting, compilation, lints (warnings are errors) and tests.
# Run after local commits. Covers the Cargo workspace only (tools/vt-cli is excluded).
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> Rust versions"
rustc --version
cargo --version

echo "==> Installing required Rust components"
rustup component add rustfmt clippy

if ! command -v cargo-nextest >/dev/null 2>&1; then
    cargo install --locked cargo-nextest
fi

echo "==> Format"
cargo fmt --all -- --check

echo "==> Workspace check"
cargo check --workspace --all-targets

echo "==> Clippy (warnings denied)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> Tests with nextest"
cargo nextest run --workspace

echo "==> Fast local CI passed"
