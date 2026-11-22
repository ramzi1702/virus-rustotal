#!/usr/bin/env bash
# Full local CI: everything in ci-fast (Rust + web checks), plus security/licence checks
# and the web app production build.
# Run before opening a pull request. tools/vt-cli is excluded from the workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
# Bun's installer only updates ~/.bashrc: make it reachable from shells opened before setup.
export PATH="$HOME/.bun/bin:$PATH"

"$(dirname "$0")/ci-fast.sh"

echo "==> Installing Cargo tools if missing"
if ! command -v cargo-audit >/dev/null 2>&1; then
    cargo install --locked cargo-audit
fi
if ! command -v cargo-deny >/dev/null 2>&1; then
    cargo install --locked cargo-deny
fi

echo "==> Security audit (cargo audit)"
cargo audit

echo "==> Advisories, licences, bans, sources (cargo deny)"
cargo deny check

echo "==> Web app: production build (format, lint and tests already ran in ci-fast)"
(
    cd apps/web
    bun run build
)

echo "==> Full local CI passed"
