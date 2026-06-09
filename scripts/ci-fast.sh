#!/usr/bin/env bash
set -euo pipefail

echo "==> Rust versions"
rustc --version
cargo --version

echo "==> Installing required Rust components"
rustup component add rustfmt clippy

echo "==> Format check"
cargo fmt --all -- --check

echo "==> Workspace check"
cargo check --workspace --all-targets

echo "==> Clippy"
cargo clippy --workspace --all-targets

echo "==> Tests with nextest"
if ! command -v cargo-nextest >/dev/null 2>&1; then
    cargo install --locked cargo-nextest
fi

cargo nextest run --workspace

echo "==> Fast local CI passed"
