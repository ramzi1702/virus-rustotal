#!/usr/bin/env bash
# Install everything needed to build, run and check the project locally
# (make vt-api / vt-web / vt-desktop, make ci-fast / ci-full).
# Safe to re-run: anything already installed is skipped.
# System packages are installed with apt (Debian/Ubuntu); other distros get a list to install by hand.
set -euo pipefail
cd "$(dirname "$0")/.."

# YARA-X build deps + Tauri prerequisites (https://v2.tauri.app/start/prerequisites/#linux)
APT_PACKAGES=(
    build-essential curl wget file unzip p7zip-full jq pkg-config cmake clang protobuf-compiler libssl-dev
    libwebkit2gtk-4.1-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev
)
CARGO_TOOLS=(cargo-nextest cargo-audit cargo-deny cargo-watch)

if [ "$(id -u)" -eq 0 ]; then
    echo "Do not run this as root (sudo make setup): Rust, Bun and node_modules would be installed"
    echo "for root instead of you. Run 'make setup' as your user; it calls sudo itself for apt."
    exit 1
fi

echo "==> System packages"
if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y "${APT_PACKAGES[@]}"
else
    echo "apt-get not found: install these packages (or your distro's equivalents) manually:"
    printf '  %s\n' "${APT_PACKAGES[@]}"
fi

echo "==> Rust toolchain"
if ! command -v rustup >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
# shellcheck source=/dev/null
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
rustup toolchain install stable --profile minimal
rustup component add rustfmt clippy

echo "==> Cargo tools"
for tool in "${CARGO_TOOLS[@]}"; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "$tool already installed"
    else
        cargo install --locked "$tool"
    fi
done

echo "==> Bun"
export PATH="$HOME/.bun/bin:$PATH"
if ! command -v bun >/dev/null 2>&1; then
    curl -fsSL https://bun.sh/install | bash
fi
bun --version

echo "==> JavaScript dependencies"
(cd apps/web && bun install --frozen-lockfile)
(cd apps/desktop && bun install --frozen-lockfile)

echo "==> Docker (needed for PostgreSQL)"
if command -v docker >/dev/null 2>&1; then
    docker --version
else
    echo "WARNING: docker not found. Install Docker Engine (https://docs.docker.com/engine/install/)"
    echo "         to run the database (docker compose up -d --wait db) and make test-db."
fi

echo "==> Setup done"
echo "Open a new shell (or run: source ~/.cargo/env && export PATH=\"\$HOME/.bun/bin:\$PATH\")"
echo "so that cargo and bun are on your PATH, then run: make ci-fast"
