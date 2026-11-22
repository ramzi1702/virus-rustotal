# Changelog

## 5.1.0 — 2026-11

### Security
- **URL check: DNS rebinding blocked** (VR-113). The HTTP client resolves names through a resolver that only
  hands out public addresses, so a name that passes the check cannot point to `127.0.0.1` or a private
  address on the real connection or on a redirect.
- **Costly routes capped** (VR-113): at most 8 URL checks and 8 sign-ups/logins (Argon2 password hashing) run
  at once; the others get `503` with `Retry-After` instead of queueing.

### Added
- **Demo data and screenshots** (VR-67). `make demo-seed` creates three demo accounts and twelve scans of the
  harmless sample files through the API; `make demo-screenshots` re-takes the web app screenshots in
  `docs/screenshots/` with Playwright (its own `tools/screenshots/` package, not an app dependency).
  See `docs/demo-data.md`.
- **Desktop demo scenario** (VR-78): `docs/demo.md`, a 13-step walkthrough of the desktop app with a pre-demo
  checklist and fallbacks, checked on the packaged AppImage.

### Changed
- The desktop window opens at 1280 × 800 (was 800 × 600, which showed the compact layout), minimum 800 × 600.
- "Delete all anonymous scans" asks for confirmation in the app's own dialog instead of `window.confirm`,
  which the desktop app showed as a native box titled "JavaScript - tauri://localhost".

## 5.0.1 — 2026-11

### Fixed
- Local development could not connect to its database on a fresh copy of the project. The README started
  Postgres with `docker compose up -d --wait db`, which takes its user and password from `.env`
  (`vt_user` after `cp .env.example .env`, nothing at all without a `.env`), while `make vt-api` and
  `make test-db` connect with the credentials in `.env.development`. The new `make db` target starts Postgres
  from `.env.development`, `make test-db` uses it, and the READMEs point to it.

## 5.0.0 — 2026-11

### Breaking
- **User accounts.** `POST /auth/register`, `/auth/login`, `/auth/logout` and `GET /auth/me`, with session
  tokens (`Authorization: Bearer <token>`). Scans uploaded while logged in belong to that account.
- **Only a scan's owner can delete it** (`DELETE /scans/{id}` now needs the owner's token). Anonymous scans can
  only be removed in bulk by the admin.
- The API loads every `.yar` / `.yara` rule under `YARA_RULES_PATH`, subfolders included (it used to read only
  top-level `.yar` files), and stops at startup naming the broken file.

### Added
- **Website URL checker** (`POST /urls/check`, web page "Check a URL"): inspects a site without running it
  (redirects, security headers, suspicious indicators, score). Refuses private, loopback and cloud-metadata
  addresses and non-http(s) schemes (SSRF protection).
- **Leaderboard** (`GET /leaderboard/users`, `/leaderboard/files`, web page with three tabs and a time range):
  top users by scans or by malware found, with the user's own rank, and the most dangerous files.
- **Admin account** created at startup from `ADMIN_EMAIL` / `ADMIN_PASSWORD`, able to delete every anonymous scan.
- **Scan history**: search, status and severity filters, sorting, pagination (`X-Total-Count`) and "My scans",
  on the API (`GET /scans`) and the web page (state kept in the URL).
- Web app: simple / advanced report view, every scan status handled, related scans on the detail page,
  delete button for the owner, login and sign-up pages, responsive layout.
- **Desktop production build**: `make vt-desktop-build` makes a `.deb` and an AppImage; the desktop build uses
  hash routing so a reload works.
- **YARA rules** for real malware families (WannaCry, ransom notes, SMB worms, mass mailers, PayPal phishing,
  MPRESS / FSG / UPX packers, packed PE layouts), written from a real corpus.
- **Real malware corpus test**: `make malware-corpus` and `make malware-test` scan
  fabrimagic72/malware-samples through the API and write `docs/malware-corpus-report.md`
  (detection 13 -> 82 of 105 samples; the corpus is gitignored and never executed).
- Swagger UI at `/swagger-ui/` (OpenAPI spec at `/api-docs/openapi.json`).
- Postman collection covering every route (47 requests, 93 tests).

### Security
- Security headers and a Content-Security-Policy on the API and the web app; stricter upload validation and
  size limit (`MAX_UPLOAD_BYTES`); security tests.
- `cargo audit` advisories cleared again (including RUSTSEC-2026-0592 in `url`).

### Fixed
- The EICAR rule matched any file containing the word "EICAR"; it now matches only the real test file.
- Docker: the API image had no CA certificates, so every URL check failed with 500.

### Changed
- Web app checks: Prettier, Vitest unit tests, type-check and oxlint run in `make ci-fast` and in CI.
- **Frozen versions**: Rust 1.100.0 (`rust-toolchain.toml`), exact JS versions, `--locked` builds, pinned
  Docker images (`rust:1.100.0-trixie`, `oven/bun:1.4.4`, `nginx-unprivileged:1.31.7-alpine`, `postgres:18.7`).
- README brought up to date (architecture, Tauri packages, desktop build, frozen versions, roadmap).

### Removed
- Unused dependencies: axum `macros` feature, `@types/node`, and the desktop app's `bun init` leftovers.

## 4.0.0 — 2026-11

### Breaking
- The web app is now **React 19 + TypeScript (Vite, Bun)**, replacing Leptos.
- The desktop app is now a **Tauri 2** shell around the web app, replacing egui.
- The database is **PostgreSQL 18** (SQLx migrations), replacing SQLite.
- `vt-cli` moved to `tools/vt-cli`. It is a standalone legacy tool, outside the Cargo workspace and CI.

### Added
- Web app: scan list, upload page, report details, shared loading/error/empty states, new visual identity.
- Docker stack (`compose.yml`): PostgreSQL, API and web (nginx), with health checks.
  Includes `.env.example` and `.env.production.example`.
- API: `limit` / `offset` pagination on `GET /scans`.
- API: graceful shutdown (Ctrl+C / SIGTERM) and a `RUST_LOG` log filter.
- API: HTTP tests (`cargo nextest run -p vt-api`) and PostgreSQL tests (`make test-db`).
- Lightweight Bitbucket pipeline for pull requests.

### Security
- Fixed a path traversal: the uploaded file name could make the API write files outside its temp directory.
- Images are analysed from their header only, so a decompression bomb can no longer exhaust memory.
- `cargo audit` went from 28 vulnerabilities to 0, by upgrading yara-x, zip, lopdf and others and removing unused crates.
- nginx: security headers, `server_tokens off`.

### Changed
- Local CI is stricter: rustfmt check, clippy warnings denied, cargo deny, web lint and build.
- Docker images use Debian trixie. The API image is smaller (no OpenSSL).

### Removed
- Unused dependencies, including authentication crates (argon2, jsonwebtoken, …), utoipa/Swagger UI and tlsh-rs.
  Authentication, OpenAPI docs and TLSH are on the roadmap.
- Empty placeholder modules (`fuzzy`, `users`).
