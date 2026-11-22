#!/usr/bin/env bash
# Fast local CI: formatting, compilation, lints (warnings are errors) and tests,
# for the Cargo workspace (tools/vt-cli is excluded) and the web app (apps/web).
# Run after local commits.
set -euo pipefail
cd "$(dirname "$0")/.."
# Bun's installer only updates ~/.bashrc: make it reachable from shells opened before setup.
export PATH="$HOME/.bun/bin:$PATH"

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
cargo check --workspace --all-targets --locked

echo "==> Clippy (warnings denied)"
cargo clippy --workspace --all-targets --locked -- -D warnings

echo "==> Tests with nextest"
cargo nextest run --workspace --locked

echo "==> Web app: format, type-check, lint (warnings denied), tests"
(
    cd apps/web
    bun install --frozen-lockfile
    bun run format:check
    bun run typecheck
    bun run lint --deny-warnings
    bun run test
)

echo "==> Fast local CI passed"
