.PHONY: setup docker-setup db vt-desktop vt-desktop-build vt-web vt-api ci-fast ci-full fmt check clippy test test-db audit deny malware-corpus malware-test
# Bun's installer only updates ~/.bashrc: make bun reachable from shells opened before setup
# (and from tools that do not read ~/.bashrc).
export PATH := $(HOME)/.bun/bin:$(PATH)

# Install system packages, Rust toolchain + cargo tools, Bun and JS dependencies.
setup:
	./scripts/setup.sh

# Install Docker Engine + Compose plugin (Debian/Ubuntu), needed for PostgreSQL.
docker-setup:
	./scripts/docker-setup.sh

# PostgreSQL for local development, on 127.0.0.1:9002. Its credentials come from
# .env.development, the file `make vt-api` and `make test-db` connect with, so the two always
# match (the Docker quick start uses .env instead).
db:
	docker compose --env-file .env.development up -d --wait db

vt-desktop:
	bun run --cwd apps/desktop tauri dev
# Packaged desktop app (.deb + AppImage) in target/release/bundle/. The API URL is baked in
# at build time: VITE_API_URL=https://... make vt-desktop-build
vt-desktop-build:
	bun run --cwd apps/desktop tauri build
vt-web:
	bun run --cwd apps/web dev
vt-api:
	cargo watch -x "run -p vt-api"

ci-fast:
	./scripts/ci-fast.sh

ci-full:
	./scripts/ci-full.sh

fmt:
	cargo fmt --all

check:
	cargo check --workspace --all-targets

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo nextest run --workspace

# vt-api tests that need Postgres: starts the compose `db` service, then runs the
# ignored tests. #[sqlx::test] creates (and drops) a throwaway database per test.
test-db: db
	DATABASE_URL="$$(grep '^DATABASE_URL=' .env.development | cut -d= -f2-)" \
		cargo nextest run -p vt-api --run-ignored all

audit:
	cargo audit

deny:
	cargo deny check

# Real malware corpus (VR-117): LIVE samples, gitignored, never executed, never shipped.
# malware-test needs the API running (make vt-api) and writes docs/malware-corpus-report.md.
malware-corpus:
	./scripts/malware-corpus.sh

malware-test:
	./scripts/malware-test.sh
