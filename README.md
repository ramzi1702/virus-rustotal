# Virus RusTotal

[![CI](https://github.com/ramzi1702/virus-rustotal/actions/workflows/ci.yml/badge.svg)](https://github.com/ramzi1702/virus-rustotal/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/ramzi1702/virus-rustotal?label=release)](https://github.com/ramzi1702/virus-rustotal/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-1.100-orange?logo=rust)
![React](https://img.shields.io/badge/React-19-61dafb?logo=react)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-336791?logo=postgresql)

A self-hosted malware analysis platform inspired by VirusTotal, written in Rust.
Upload a file and get a static analysis report: hashes, YARA signature matches, binary/document
metadata, suspicious strings, a 0–100 threat score, and correlations with previously scanned files.

ESGI annual project (2025–2026) · Group 13 · Version **5.1.0**

<p align="center">
  <img src="docs/screenshots/scan-detail-eicar.png" alt="Scan report of the EICAR test file" width="49%">
  <img src="docs/screenshots/scans.png" alt="List of scans" width="49%">
</p>

**Highlights**

- Rust workspace: an analysis engine (`vt-core`: YARA-X, goblin, lopdf) and an Axum + SQLx REST API with OpenAPI/Swagger docs.
- React 19 web app, also shipped as a Tauri 2 desktop app from the same code.
- Accounts with Argon2 password hashing, session tokens, login rate limiting and an admin role.
- URL checker that fetches a page without running it, with SSRF protections.
- Docker Compose deployment with health checks; frozen toolchain and dependencies; CI on every push.
- Tested against a real malware corpus ([results](docs/malware-corpus-report.md)).

**Specification:** the final *cahier des charges* (46 pages, in French) covers the scope (planned
versus delivered), architecture, data model, security, tests and project organisation:
[docs/cahier-des-charges.pdf](docs/cahier-des-charges.pdf).

## Team

Built by ESGI Group 13:

- **Ramzi Zerhouni**
- **Youssef El Boukaili**
- **Jacques Bokmam**

Development ran on Bitbucket with Jira: the `VR-xxx` references in commit messages and branch names
are Jira tickets. This repository is a mirror of the full history, published after the final 5.1.0 release.

---

## Architecture

```mermaid
graph TD
    subgraph Clients
        Web["Web app (apps/web)<br/>React 19 · Vite · nginx"]
        Desktop["Desktop app (apps/desktop)<br/>Tauri 2 shell around the web app"]
    end

    subgraph Backend
        API["REST API (crates/vt-api)<br/>Axum · SQLx · Swagger UI"]
        DB[("PostgreSQL 18<br/>users · sessions · scans")]
    end

    Core["Analysis engine (crates/vt-core)<br/>yara-x · goblin · lopdf · zip · image"]
    Rules[/"YARA rules (yara-rules/)"/]
    Sites(["Websites (URL check)"])

    Web -->|HTTP / JSON · Bearer token| API
    Desktop -->|HTTP / JSON · Bearer token| API
    API -->|SQLx + migrations| DB
    API -->|library calls| Core
    Rules -->|compiled at startup| Core
    API -->|fetches the page, never runs it| Sites
```

The web app and the desktop app share the same React code: the desktop app is a Tauri window
around the web app's production build (hash routing, API URL baked in at build time).

More diagrams (deployment, request path, scan pipeline, accounts, database model, URL check):
[docs/architecture.md](docs/architecture.md).

| Component | Description |
|---|---|
| [`crates/vt-core`](crates/vt-core) | Analysis library: hashing, YARA-X scanning, PE/ELF/Mach-O/PDF/ZIP/image metadata, suspicious strings, severity scoring, correlation, PDF CDR. |
| [`crates/vt-api`](crates/vt-api) | Axum REST API. Stores reports in PostgreSQL, applies migrations at startup. |
| [`apps/web`](apps/web) | React + TypeScript single-page app (Bun, Vite), served by nginx in Docker. |
| [`apps/desktop`](apps/desktop) | Tauri 2 desktop app that loads the web app in a native window. |
| [`tools/postman`](tools/postman) | Postman collection (all vt-api routes, with tests) and local environment. |
| [`tools/vt-cli`](tools/vt-cli) | *Legacy.* Command-line scanner used before the API existed. Standalone, outside the workspace and CI. |
| `migrations/` | SQL migrations (embedded in vt-api, applied on startup). |
| `yara-rules/` | YARA rules compiled by the API at startup (`*.yar` / `*.yara`, subfolders included). |
| `tests/sample-files/` | Test samples (EICAR test file, PE, ELF, PDF, ZIP, PNG). |
| `scripts/` | Setup, local CI and malware-corpus scripts called by the `Makefile`. |
| `docs/` | [Final specification](docs/cahier-des-charges.pdf) (French), architecture notes, generated reports ([malware corpus results](docs/malware-corpus-report.md)). |

## What a scan reports

- **Hashes:** MD5, SHA-1, SHA-256, BLAKE3.
- **Signatures:** matches from the [YARA-X](https://virustotal.github.io/yara-x/) engine, with each rule's metadata.
- **Format metadata:**
  - PE/ELF/Mach-O: architecture, entry point, compile time, sections with entropy, imports and exports.
  - PDF: version, page count, title, author, encryption.
  - ZIP: member list and sizes.
  - Images: dimensions and colour type, read from the header without decoding pixels.
- **Suspicious strings:** URLs, IPv4 addresses, e-mails, registry keys, file paths, well-known malware API/tool names.
- **Severity:** a 0–100 score and a level (`clean`, `low`, `medium`, `high`, `critical`), with the reasons behind it. The score combines YARA hits, high-entropy sections, encrypted PDFs, executables inside archives and suspicious strings.
- **Correlations:** similarity (0–100) with other scans, based on identical hashes, shared YARA rules, shared strings, format and size.

`vt-core` also contains a PDF **CDR** (Content Disarm & Reconstruction) proof of concept. It removes JavaScript, auto-run actions, program launches, embedded files and rich media. The API does not expose it yet.

---

## Quick start (Docker)

Requirements: Docker with Compose v2.

```bash
cp .env.example .env                        # Postgres credentials (change the password)
cp .env.production.example .env.production  # API settings
docker compose up -d --build --wait
```

| Service | URL | Container |
|---|---|---|
| Web app | http://localhost:8080 | `vt-web` |
| API | http://localhost:9001 (`/health`) | `vt-api` |
| PostgreSQL | `127.0.0.1:9002` (local only) | `virustotal_db` |

All three containers have health checks. The web container starts only once the API is healthy.
Try it with the harmless EICAR test file:

```bash
curl -F file=@tests/sample-files/eicar.com http://localhost:9001/scans/upload
```

> `VITE_API_URL` (default `http://localhost:9001`) is baked into the web app **at build time**.
> If the API is reachable at another address, set it in `.env` and rebuild (`docker compose build web`).

---

## Local development

### Requirements

On Debian/Ubuntu, `make setup` installs everything below except Docker (system packages via `sudo apt`, Rust, cargo tools, Bun, JS dependencies). `make docker-setup` installs Docker Engine and the Compose plugin.

- **Rust 1.100.0** (edition 2024), pinned in `rust-toolchain.toml`: rustup installs it on the first build. Plus `cmake`, `clang`, `pkg-config` and `protobuf-compiler` to build YARA-X.
- **Bun** (1.4.4, the version used in CI and in the web image) for the web and desktop apps.
- **Docker** for PostgreSQL (`make docker-setup` on Debian/Ubuntu).
- Desktop app only: the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). On Debian/Ubuntu:

  ```bash
  sudo apt install libwebkit2gtk-4.1-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev \
      build-essential curl wget file libssl-dev
  ```

- Malware corpus only: `p7zip-full` and `jq`.
- Dev tools: `cargo install --locked cargo-nextest cargo-audit cargo-deny cargo-watch`

### Run

```bash
make db                          # PostgreSQL on 127.0.0.1:9002 (credentials from .env.development)
make vt-api                      # API on http://127.0.0.1:9001 (auto-reload, reads .env.development)
make vt-web                      # Web app on http://localhost:5173
make vt-desktop                  # Desktop app (starts the web dev server itself)
```

Local development needs no `.env`: `make db`, `make vt-api` and `make test-db` all use `.env.development`.
The Docker quick start (`.env`) and local development use the same database volume. Postgres sets its user and
password only when the volume is first created, so to switch from one to the other, remove the volume first:
`docker compose down -v` (this deletes the stored scans and accounts).

Packaged desktop app (`.deb` and AppImage on Linux, in `target/release/bundle/`):

```bash
make vt-desktop-build                                    # API at http://localhost:9001
VITE_API_URL=https://api.example.org make vt-desktop-build   # another API address
```

### Configuration

The API reads `.env.<APP_ENV>` (default `APP_ENV=development`, so `.env.development`), falling back to `.env`.
In Docker, compose provides the variables.

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | — (required) | PostgreSQL connection string |
| `RUST_APP_PORT` | — (required) | API port |
| `RUST_APP_HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,tauri://localhost,http://tauri.localhost` | Comma-separated allowed origins |
| `MAX_UPLOAD_BYTES` | `33554432` (32 MiB) | Maximum uploaded file size, in bytes. Must be a positive integer; an invalid value stops the API at startup |
| `YARA_RULES_PATH` | `./yara-rules` | Directory of YARA rules |
| `ADMIN_EMAIL` | — (optional) | Email of the admin account, created at startup. Needs `ADMIN_PASSWORD` too |
| `ADMIN_PASSWORD` | — (optional) | Password of the admin account (8 to 128 characters). Needs `ADMIN_EMAIL` too |
| `RUST_LOG` | `vt_api=debug` | Log filter ([syntax](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html)) |
| `VITE_API_URL` | `http://localhost:9001` | API URL used by the web app (build time) |

### Admin account

The admin can delete all anonymous scans (the ones uploaded without an account). There is no way to become admin
from the website or the API: the account is created when the API starts, from two settings.

1. Add them to `.env.production` (Docker) or to `.env.development` (local run):

   ```
   ADMIN_EMAIL=admin@example.com
   ADMIN_PASSWORD=a-long-passphrase
   ```

2. Restart the API (`docker compose up -d --build`). The log shows `admin account ready`.
3. Log in on the website with that email and password. The Scans page now shows a
   **Delete all anonymous scans** button (it asks for confirmation first).

Good to know:

- If an account with that email already exists, it becomes admin and keeps its own password.
- Changing `ADMIN_PASSWORD` later does not change the password of an existing account.
- A missing or too short value stops the API at startup with a clear message.
- Scans that belong to an account are never deleted by this button.

---

## REST API

| Method | Route | Description | Responses |
|---|---|---|---|
| `GET` | `/health` | Liveness check | `200` |
| `GET` | `/swagger-ui/` | Interactive API documentation (OpenAPI spec at `/api-docs/openapi.json`) | `200` |
| `POST` | `/scans/upload` | Scan a file (multipart, field `file`) | `201` report, `400` missing/empty file, `413` too large |
| `GET` | `/scans?limit=&offset=&sort=&order=&status=&severity=&q=&mine=` | List scans: paginated, sortable and filterable, newest first by default (`limit` default 100, max 500). Total in the `X-Total-Count` header. `mine=true` lists only the signed-in user's scans (token required) | `200` array, `204` if none, `400` invalid value |
| `GET` | `/scans/{id}` | Get one report | `200`, `404` |
| `DELETE` | `/scans/{id}` | Delete a report | `204`, `404` |
| `GET` | `/scans/{id}/correlations?min_score=` | Similar scans (default `min_score` 30) | `200` array, `404` |
| `POST` | `/auth/register` | Create an account (body `{"name","email","password"}`) | `201`, `400` invalid, `409` email used |
| `POST` | `/auth/login` | Log in, returns a session token (`Authorization: Bearer <token>`) | `200`, `401` wrong credentials, `429` too many failures |
| `POST` | `/auth/logout` | End the current session | `204`, `401` |
| `GET` | `/auth/me` | The signed-in account | `200`, `401` |
| `DELETE` | `/scans/anonymous` | Delete every scan that has no owner (admin only, `Authorization: Bearer <token>`) | `200` `{"deleted"}`, `401`, `403` not admin |
| `POST` | `/urls/check` | Inspect a website without running it (body `{"url"}`) | `200` report, `400` bad/blocked URL, `502` unreachable |
| `GET` | `/leaderboard/users?metric=scans\|malware&period=week\|month\|all` | Top 20 users, plus the signed-in user's own rank (optional token). `malware` counts scans of severity medium or above, or with a YARA match | `200`, `400` bad parameter |
| `GET` | `/leaderboard/files?period=week\|month\|all` | Top 20 most dangerous scans (score above 0) with the uploader's display name | `200`, `400` bad parameter |

The uploaded file name is reduced to a safe base name: any path in it is discarded.

---

## Quality checks

```bash
make ci-fast   # Rust: rustfmt check, cargo check, clippy (warnings = errors), tests
               # Web:  Prettier check, tsc, oxlint (warnings = errors), Vitest
make ci-full   # ci-fast + cargo audit + cargo deny + web production build
make test-db   # vt-api tests that need PostgreSQL (starts the compose db service)
```

Run `make ci-fast` after committing and `make ci-full` before opening a pull request.
Other targets: `fmt` (formats code), `check`, `clippy`, `test`, `audit`, `deny`.

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push and pull request:
rustfmt, cargo-deny, clippy and the Rust tests, plus the web format check, lint, tests and build.
The PostgreSQL-backed tests (`make test-db`) run locally.

### Real malware corpus

```bash
make malware-corpus   # clone fabrimagic72/malware-samples (pinned) into tests/malware-corpus/
make malware-test     # needs `make vt-api`; writes docs/malware-corpus-report.md
```

> **Live malware.** `tests/malware-corpus/` is gitignored and must never be committed or shipped.
> Archives (password `infected`) are extracted to a temp dir, uploaded to the API and deleted; nothing is executed.
> Needs `7z` and `jq` (installed by `make setup`). Not run in CI.

Latest results: [docs/malware-corpus-report.md](docs/malware-corpus-report.md).

### Demo data and screenshots

```bash
make demo-seed          # needs `make vt-api`: 3 demo accounts, 12 scans of the harmless sample files
make demo-screenshots   # needs `make vt-web` too: re-takes docs/screenshots/*.png (Playwright)
```

Accounts, what each scan shows, and the screenshots: [docs/demo-data.md](docs/demo-data.md).
Step-by-step desktop demo for the presentation: [docs/demo.md](docs/demo.md).
The demo password is public: seed only a demo or development database.

### Frozen dependencies

Versions are frozen for the final delivery:

| What | Where |
|---|---|
| Rust toolchain | `rust-toolchain.toml` (1.100.0) |
| Rust crates | `Cargo.lock`; `make ci-fast`, the API image and CI build with `--locked`, so a changed lockfile fails |
| JS packages | exact versions (no `^` / `~`) in `apps/*/package.json`, plus `bun.lock`; installs use `--frozen-lockfile` |
| Docker images | exact tags: `rust:1.100.0-trixie`, `oven/bun:1.4.4`, `nginx-unprivileged:1.31.7-alpine`, `postgres:18.7` |

To upgrade something, change its version on purpose, refresh the lockfile (`cargo update -p <crate>`,
`bun add <pkg>@<version>`) and run `make ci-full`.

Accepted advisories are documented in [`.cargo/audit.toml`](.cargo/audit.toml) and [`deny.toml`](deny.toml).

---

## Roadmap

- TLSH fuzzy hashing (the `tlsh` field is reserved and always `null` for now).
- Exposing PDF CDR through the API.
- More YARA coverage: Satan, trickbot and other packed samples are still only flagged `low`
  (see the [malware corpus report](docs/malware-corpus-report.md)).
- Desktop bundles for Windows and macOS (only the Linux `.deb` / AppImage are validated).

See [CHANGELOG.md](CHANGELOG.md) for the release history.

## License

[MIT](LICENSE) © 2026 Ramzi Zerhouni, Youssef El Boukaili, Jacques Bokmam
