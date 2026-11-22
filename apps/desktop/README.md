# Desktop app

A [Tauri 2](https://v2.tauri.app/) application that runs the **web app** (`apps/web`) in a native window.
It has no UI code of its own: in development it loads the Vite dev server, and in release builds it bundles `apps/web/dist`.
Like the browser version, it calls `vt-api` over HTTP, so the API must be running.
The API's default `CORS_ALLOWED_ORIGINS` already allows the Tauri origins.

## Requirements

The [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS (WebKitGTK on Linux), plus Bun.

## Run

```bash
bun install
bun run tauri dev     # or `make vt-desktop` from the repository root; starts the web dev server too
bun run tauri build   # native bundles in target/release/bundle/ at the repository root (or `make vt-desktop-build`)
```

The Rust side (`src-tauri/`) is a member of the root Cargo workspace.
