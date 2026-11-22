# Demo data and screenshots

A small, repeatable dataset for demos and for the screenshots below (VR-67).
It uses only the harmless files in `tests/sample-files/` and a generated text file. No live malware.

## Load the demo data

```bash
make db        # PostgreSQL (or use the Docker quick start)
make vt-api    # in another terminal
make demo-seed
```

`make demo-seed` registers three accounts and uploads twelve scans through the API (`VT_API_URL`, default
`http://localhost:9001`). Running it again does nothing once the demo accounts have scans.

| Account | Password | Scans |
|---|---|---|
| Alice Martin — `alice@demo.example` | `demo-passphrase-2026` | 4 |
| Bob Durand — `bob@demo.example` | `demo-passphrase-2026` | 4 |
| Chloé Bernard — `chloe@demo.example` | `demo-passphrase-2026` | 2 |
| anonymous | | 2 |

Set `DEMO_PASSWORD` to use another password. The default one is public: load the demo data only into a demo
or development database, never into production.

What the scans show:

| Uploaded as | Source file | Result | Shows |
|---|---|---|---|
| `eicar.com` (Alice), `free-game.com` (Chloé), `eicar-test.com` (anonymous) | `eicar.com` | High | YARA match, and related scans with the same SHA-256 |
| `Legit-Program.com` (Bob) | `Legit-Program.com` (EICAR under a harmless name) | High | Detection does not depend on the file name |
| `setup-tool.exe` (Alice), `sample.exe` (Bob) | `sample.exe` | Clean | PE analysis (Advanced tab), same file under two names |
| `backup-agent` (Bob) | `sample.elf` | Clean | ELF analysis, file type found without an extension |
| `invoices-2026.zip` (Alice) | `sample.zip` | Clean | Archive listing |
| `logo.png` (Bob), `screenshot.png` (anonymous) | `sample.png` | Clean | Image metadata |
| `meeting-notes.txt` (Alice), `notes-copy.txt` (Chloé) | generated | Low | Suspicious strings (a URL and an IP address) |

The leaderboard then ranks Alice and Bob (4 scans each) ahead of Chloé (2).

To start over, delete the demo database volume (`docker compose down -v`) or use a separate database
(`DATABASE_URL` pointing to another database name on the same server).

## Screenshots

Taken from the web app (1280 × 920) with the demo data loaded, signed in as Alice. To take them again after a
UI change:

```bash
make vt-web             # in another terminal, with the API and the demo data running
make demo-screenshots   # writes docs/screenshots/*.png
```

`make demo-screenshots` uses Playwright and a headless Chromium (about 100 MB, downloaded on first run) from
`tools/screenshots/`. That folder has its own `package.json`, so the app's dependencies stay unchanged.
The URL-check screenshot inspects `https://example.com`, so the API needs internet access.
Set `WEB_URL` and `VT_API_URL` if the web app or the API run elsewhere.

| Page | Light | Dark |
|---|---|---|
| Scans, signed in (own scans can be deleted) | [scans.png](screenshots/scans.png) | [scans-dark.png](screenshots/scans-dark.png) |
| Scans, signed out | [scans-signed-out.png](screenshots/scans-signed-out.png) | |
| Scan details: EICAR, YARA match, related scans | [scan-detail-eicar.png](screenshots/scan-detail-eicar.png) | [scan-detail-eicar-dark.png](screenshots/scan-detail-eicar-dark.png) |
| Scan details: PE executable (Advanced tab) | [scan-detail-pe.png](screenshots/scan-detail-pe.png) | |
| Scan details: suspicious strings (Advanced tab) | [scan-detail-strings.png](screenshots/scan-detail-strings.png) | |
| Upload | [upload.png](screenshots/upload.png) | |
| Check a URL: a real website | [url-check.png](screenshots/url-check.png) | |
| Check a URL: cloud metadata address refused | [url-check-refused.png](screenshots/url-check-refused.png) | |
| Leaderboard | [leaderboard.png](screenshots/leaderboard.png) | [leaderboard-dark.png](screenshots/leaderboard-dark.png) |
| Log in | [login.png](screenshots/login.png) | |

![Scans list](screenshots/scans.png)

![Scan details for the EICAR test file](screenshots/scan-detail-eicar.png)

![Leaderboard](screenshots/leaderboard.png)
