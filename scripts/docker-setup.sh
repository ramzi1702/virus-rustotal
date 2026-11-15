#!/usr/bin/env bash
# Install Docker Engine + the Compose v2 plugin from Docker's official apt repository
# (Debian/Ubuntu), so that `docker compose up -d --wait db` and `make test-db` work.
# Safe to re-run: if `docker compose` already works, nothing is installed.
# Steps from https://docs.docker.com/engine/install/debian/ (and /ubuntu/).
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "Do not run this as root (sudo make docker-setup): you would not be added to the"
    echo "docker group. Run 'make docker-setup' as your user; it calls sudo itself."
    exit 1
fi

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    echo "==> Docker already installed"
    docker --version
    docker compose version
    exit 0
fi

# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
    debian | ubuntu) DISTRO="$ID" ;;
    *)
        echo "Unsupported distribution '${ID:-unknown}'. Install Docker Engine with the Compose plugin"
        echo "by hand: https://docs.docker.com/engine/install/"
        exit 1
        ;;
esac
CODENAME="${VERSION_CODENAME:?VERSION_CODENAME missing from /etc/os-release}"

echo "==> Docker apt repository ($DISTRO $CODENAME)"
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL "https://download.docker.com/linux/$DISTRO/gpg" -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$DISTRO $CODENAME stable" |
    sudo tee /etc/apt/sources.list.d/docker.list >/dev/null

echo "==> Docker Engine + Compose plugin"
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker

echo "==> docker group"
if id -nG "$USER" | grep -qw docker; then
    echo "$USER is already in the docker group"
else
    sudo usermod -aG docker "$USER"
    echo "Added $USER to the docker group."
fi

echo "==> Docker setup done"
docker --version
echo "Log out and back in (or run: newgrp docker) so docker works without sudo,"
echo "then start the database: docker compose up -d --wait db"
