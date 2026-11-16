# vt-api — REST API

Axum HTTP server. It receives uploads, runs the `vt-core` analysis and stores reports in PostgreSQL through SQLx.
The SQL migrations in `../../migrations` are embedded in the binary and applied at startup.

## Run

```bash
# From the repository root
docker compose up -d --wait db   # PostgreSQL on 127.0.0.1:9002
make vt-api                      # cargo watch; listens on http://127.0.0.1:9001
```

The configuration comes from `.env.development`, or `.env.<APP_ENV>`, falling back to `.env`.
The main README lists all the environment variables.

## Endpoints

| Method | Route | Description |
|---|---|---|
| `GET` | `/health` | Returns `200 Server UP` |
| `POST` | `/scans/upload` | Multipart upload, field `file`. Returns `201` with the report. The file is streamed to disk, not held in memory. Errors (JSON `{"error"}`): `400` missing/empty file or malformed multipart, `413` file above `MAX_UPLOAD_BYTES` |
| `GET` | `/scans?limit=&offset=` | Newest first. `limit` defaults to 100 and is clamped to 1–500. `204` if there are no scans |
| `GET` | `/scans/{id}` | One report, `404` if unknown |
| `DELETE` | `/scans/{id}` | `204`, or `404` if unknown |
| `GET` | `/scans/{id}/correlations?min_score=` | Similar completed scans (default `min_score` 30) |

Uploaded file names are reduced to a safe base name: path components, `..` and control characters are removed, and the name is capped at 200 characters.

## Code layout

| File | Role |
|---|---|
| `main.rs` | Loads env, logging (`RUST_LOG`), compiles the YARA rules, starts the server with graceful shutdown |
| `app.rs` | Router |
| `routes/` | `health.rs`, `scans.rs` (handlers) |
| `api_types/scans.rs` | `ScanRow` (database row) ↔ `ScanReport` conversions |
| `config.rs` | `MAX_UPLOAD_BYTES`, `YARA_RULES_PATH` |
| `cors.rs` | CORS layer from `CORS_ALLOWED_ORIGINS` (panics on an invalid origin at startup) |
| `db.rs` | Connection pool and migrations |
| `error.rs` | `ApiError` → HTTP status mapping |
| `state.rs` | Shared state: config, YARA scanner, pool |
| `tests.rs` | HTTP tests through the real router |

## Tests

```bash
cargo nextest run -p vt-api   # tests without a database
make test-db                  # also the PostgreSQL tests (#[sqlx::test], one throwaway DB per test)
```
