# Desktop demo scenario

A scripted walkthrough of the desktop app (VR-78), about 7 minutes, built on the demo data
([docs/demo-data.md](demo-data.md)). Each step says what to do, what appears, and what to say.

## Before the demo (10 minutes ahead)

1. Start a clean database and the API:
   ```bash
   docker compose down -v          # only if the demo database already holds other data
   make db
   make vt-api                     # keep this terminal open
   ```
2. Load the demo data, in another terminal: `make demo-seed`.
3. Build and start the desktop app (the API address is baked in at build time):
   ```bash
   make vt-desktop-build
   ./target/release/bundle/appimage/vt-desktop_5.0.1_amd64.AppImage
   ```
   Or install the `.deb` from `target/release/bundle/deb/`.
4. The window opens at 1280 × 800; maximize it on a projector. Below 1024 pixels wide the app switches to its
   compact layout, where the search filters sit behind a **Filters** button.
5. Check: the scan list shows 12 scans; `curl http://localhost:9001/health` answers `Server UP`.
6. For the URL step, check the machine has internet access (`curl -sI https://example.com`).

Accounts: `alice@demo.example` (password `demo-passphrase-2026`) and the admin account from
`ADMIN_EMAIL` / `ADMIN_PASSWORD` in `.env.development`.

## Scenario

| # | Do | You see | Say |
|---|---|---|---|
| 1 | Start on **Scans**, signed out. | 12 scans with format, severity, size, date. | "A native desktop app (Tauri). It is the same React code as the website, talking to our Rust API." |
| 2 | **Severity** → *High*, **Search**. | 4 files: `eicar.com`, `Legit-Program.com`, `free-game.com`, `eicar-test.com`. | "Four names, one file: the EICAR antivirus test file. Renaming does not fool the scanner." |
| 3 | Open **Legit-Program.com**. | Verdict *High*, score 80, YARA rule `TestEicarRule`. *Related scans*: three scans with the same SHA-256. | "The verdict comes from our YARA rules. Scans of the same file are linked by hash." |
| 4 | **Upload** → **Choose File**: the system file dialog opens. Pick `tests/sample-files/eicar.com`, then **Upload and scan**. | The report opens: *High*. | "Anyone can scan a file without an account: the upload is anonymous." |
| 5 | **Log in** as Alice. | Her name in the sidebar. **Delete** buttons appear next to her own scans only. | "With an account, scans belong to you, and only you can delete them." |
| 6 | **Show** → *My scans*. Open **setup-tool.exe**, tab **Advanced**. | PE details: machine, entry point, 7 sections with entropy, 99 imports, hashes. | "The *Simple* tab is for anyone, *Advanced* is for analysts." |
| 7 | Back, open **meeting-notes.txt**, tab **Advanced**. | Suspicious strings: a URL and an IP address. Verdict *Low*. | "Text content is searched for network indicators." |
| 8 | **Upload** `tests/sample-files/sample.elf` as Alice, then **Leaderboard**. | Alice is alone in first place with 5 scans (she was tied with Bob at 4). | "The leaderboard counts scans and malware found, by week, month or all time." |
| 9 | **Check a URL** → `https://example.com`. | Verdict *Low*: missing security headers; final URL, HTTP status, server. | "A website is inspected without running its code." |
| 10 | **Check a URL** → `http://169.254.169.254/latest/meta-data/`. | *this address is not allowed*. | "Private and cloud-metadata addresses are refused: the server cannot be used to reach internal services (SSRF)." |
| 11 | On her `sample.elf` scan, **Delete** and confirm. | Back on the list, with a notice that the scan was deleted. | |
| 12 | **Log out**, log in as the admin. **Scans** → **Delete all anonymous scans** → **Delete them all**. | A message gives the number removed (3: two seeded, one from step 4). | "Anonymous scans cannot be deleted one by one, only by the admin, in bulk." |
| 13 | Close the app and start it again. Then **Log out**. | Still signed in as the admin after the restart. | "The session survives closing the app, until it expires or you log out." |

## If something goes wrong

| Problem | What to do |
|---|---|
| The app shows a network error | The API is not running or not on the address baked into the build: check `make vt-api` and `curl http://localhost:9001/health`. |
| Login refused for Alice | The demo data was not loaded on this database: `make demo-seed`. |
| No internet for step 10 | Skip it and show step 11: the refused address is checked before any network access. |
| The data has changed since a rehearsal | `docker compose down -v`, `make db`, restart `make vt-api`, `make demo-seed`. |
| The desktop app does not start | Run the same scenario in the browser: `make vt-web`, then <http://localhost:5173>. |

## What was checked on the packaged app

The scenario was run on the 5.0.1 AppImage (Linux, KDE) against a fresh database with the demo data:
the upload through the system file dialog, login, the session kept after a restart, deleting a scan,
and the admin bulk delete. Not checked: reloading the page with **Ctrl+R**. The Linux desktop app has no
reload shortcut, so the scenario does not rely on it.

![Desktop app: scan details](screenshots/desktop-scan-detail.png)

![Desktop app: admin confirmation before deleting all anonymous scans](screenshots/desktop-delete-anonymous.png)

![Desktop app: anonymous scans deleted](screenshots/desktop-admin-deleted.png)
