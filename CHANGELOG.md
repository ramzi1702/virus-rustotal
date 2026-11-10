# Changelog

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
