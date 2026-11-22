# vt-api — REST API

Axum HTTP server. It receives uploads, runs the `vt-core` analysis and stores reports in PostgreSQL through SQLx.
The SQL migrations in `../../migrations` are embedded in the binary and applied at startup.

## Run

```bash
# From the repository root
make db                          # PostgreSQL on 127.0.0.1:9002 (from the repository root)
make vt-api                      # cargo watch; listens on http://127.0.0.1:9001
```

The configuration comes from `.env.development`, or `.env.<APP_ENV>`, falling back to `.env`.
The main README lists all the environment variables.

## Endpoints

| Method | Route | Description |
|---|---|---|
| `GET` | `/health` | Returns `200 Server UP` |
| `POST` | `/scans/upload` | Multipart upload, field `file`. Returns `201` with the report. With `Authorization: Bearer <token>` the scan belongs to that user (see `mine`); without a token it is anonymous; a token that is present but invalid gets `401`. The file is streamed to disk, not held in memory. Errors (JSON `{"error"}`): `400` missing/empty file or malformed multipart, `413` file above `MAX_UPLOAD_BYTES` |
| `GET` | `/scans?limit=&offset=&sort=&order=&status=&severity=&q=&mine=` | Newest first by default. `limit` defaults to 100 and is clamped to 1–500. `sort` is `scanned_at` (default), `file_name`, `file_size` or `severity_score`, and `order` is `asc` or `desc` (default). `status`, `severity` and `q` (text found in the file name) filter the list. `mine=true` keeps only the signed-in user's scans (token required, `401` without one). The `X-Total-Count` header gives the number of scans that match the filters, all pages included. `204` if none match, `400` (JSON `{"error"}`) for an invalid value |
| `GET` | `/scans/{id}` | One report, `404` if unknown |
| `DELETE` | `/scans/{id}` | `204`, or `404` if unknown |
| `GET` | `/scans/{id}/correlations?min_score=` | Similar completed scans (default `min_score` 30) |
| `POST` | `/auth/register` | Create an account. Body `{"name","email","password"}`; the password (8 to 128 characters) is stored as an Argon2id hash. `201`, `400` invalid input, `409` email already used |
| `POST` | `/auth/login` | Body `{"email","password"}`. Returns `{"token","expires_at","user"}`: send the token as `Authorization: Bearer <token>`. `401` wrong email or password (the same message for both), `429` after 5 failed attempts for an email |
| `POST` | `/auth/logout` | Ends the session of the token. `204`, `401` without a token |
| `GET` | `/auth/me` | The signed-in account. `401` if the token is missing, unknown or expired |
| `DELETE` | `/scans/anonymous` | Admin only. Deletes every scan that has no owner (anonymous uploads); scans of accounts are kept. Returns `{"deleted": n}`. `401` without a token, `403` for a normal account. The admin is created at startup from `ADMIN_EMAIL` and `ADMIN_PASSWORD` |
| `POST` | `/urls/check` | Inspect a website without running it. Body `{"url"}`. Returns a report (score, security headers, redirect chain, indicators). `400` bad URL or an internal address refused (SSRF guard), `502` site unreachable |
| `GET` | `/leaderboard/users` | Public. Query `metric=scans` or `malware` (required), `period=week`, `month` or `all` (default `all`; week and month are the last 7 and 30 days). Returns `{"entries","me"}`: the top 20 users (equal counts share a rank) and, with `Authorization: Bearer <token>`, the signed-in user's own row even outside the top. A missing or stale token is ignored. `malware` counts completed scans with a severity of medium or above, or a YARA match. Only display names are shown, never emails. `400` bad parameter |
| `GET` | `/leaderboard/files` | Public. Query `period` as above. The top 20 completed scans with a score above 0, with the uploader's display name (`null` for an anonymous scan) |

Uploaded file names are reduced to a safe base name: path components, `..` and control characters are removed, and the name is capped at 200 characters.

## Admin account

Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` (both) in the environment and restart the API. At startup it
creates an account with that email and the `is_admin` flag, or sets the flag on the existing account
(its password is not changed). The flag cannot be set through the API. An invalid value stops the
startup. Only an admin can call `DELETE /scans/anonymous`.

## Code layout

| File | Role |
|---|---|
| `main.rs` | Loads env, logging (`RUST_LOG`), compiles the YARA rules, starts the server with graceful shutdown |
| `app.rs` | Router |
| `routes/` | `health.rs`, `scans.rs` (handlers) |
| `api_types/scans.rs` | `ScanRow` (database row) ↔ `ScanReport` conversions |
| `config.rs` | `MAX_UPLOAD_BYTES`, `YARA_RULES_PATH` |
| `auth/admin.rs` | Creates the admin account at startup (`ADMIN_EMAIL`, `ADMIN_PASSWORD`) |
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
