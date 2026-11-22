# Web app

React 19 + TypeScript single-page app, built with Vite and Bun. It talks to `vt-api` over HTTP.

## Pages

| Route | Page |
|---|---|
| `/` | Redirects to `/scans` |
| `/scans` | List of scans |
| `/scans/upload` | Upload a file and scan it |
| `/scans/:id` | Report details |

## Development

```bash
bun install
bun run dev      # http://localhost:5173 (or `make vt-web` from the repository root)
bun run lint          # oxlint
bun run format        # Prettier: rewrite files (format:check only checks)
bun run typecheck     # tsc, no output
bun run test          # Vitest unit tests (src/**/*.test.ts); test:watch reruns on save
bun run build         # type-check (tsc) + production build in dist/
```

Prettier formats the TypeScript, JSON and HTML files; the hand-aligned stylesheet and the
Markdown files are left alone (`.prettierignore`). Vitest runs in the Node environment with
`fetch` and `localStorage` stubbed by the tests, and uses worker threads because the project
runs it with Bun. `make ci-fast` runs all of these checks.

The API URL comes from `VITE_API_URL` (see `.env.development`, default `http://localhost:9001`).
Vite bakes it into the bundle at **build time**.

## Layout

| Path | Content |
|---|---|
| `src/router.tsx` | Routes |
| `src/pages/` | One component per page |
| `src/components/layout/` | App shell (sidebar, header) |
| `src/components/ui/` | Shared loading, error and empty states |
| `src/lib/api.ts` | API client (`fetch`) |
| `src/types/` | Types matching the API JSON |

## Docker

`Dockerfile` builds the app with Bun and serves `dist/` with unprivileged nginx on port 8080 (`nginx/default.conf.template`). At startup nginx fills `${VT_API_ORIGIN}` (the API URL, from `VITE_API_URL`) into the Content-Security-Policy of `nginx/security-headers.conf.template`.
nginx handles SPA fallback, caching of hashed assets and security headers.
Build it through the root `compose.yml`.
