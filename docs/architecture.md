# Architecture

How Virus RusTotal is put together, from the containers down to a single request. The
component overview is in the [README](../README.md#architecture); this page goes one level deeper.

Each diagram is shown as a PNG (also in [`docs/diagrams/`](diagrams), for the report and the
slides), followed by its Mermaid source. After changing a diagram, export it again with
`npx -y @mermaid-js/mermaid-cli -i file.mmd -o file.png -b white -s 2`, or with <https://mermaid.live>.

1. [Deployment](#1-deployment)
2. [Path of a request through the API](#2-path-of-a-request-through-the-api)
3. [File scan pipeline](#3-file-scan-pipeline)
4. [Accounts and sessions](#4-accounts-and-sessions)
5. [Database model](#5-database-model)
6. [URL check](#6-url-check)

---

## 1. Deployment

`docker compose up` starts three containers. The browser downloads the web app from `vt-web`,
then the app's JavaScript talks to `vt-api` directly. Only the API reaches the database and
the internet.

![Deployment](diagrams/deployment.png)

```mermaid
flowchart LR
    subgraph Host["User's machine"]
        Browser["Browser"]
        Desktop["Desktop app<br/>(Tauri window)"]
    end

    subgraph Compose["docker compose"]
        Web["vt-web<br/>nginx (non-root)<br/>React build<br/>port 8080"]
        API["vt-api<br/>Axum, runs as user vt<br/>YARA rules in the image<br/>port 9001"]
        DB[("virustotal_db<br/>PostgreSQL 18<br/>port 5432")]
        Vol[/"pg_data volume"/]
    end

    Sites(["Websites<br/>(URL check only)"])

    Browser -->|"1. GET page and JS<br/>:8080"| Web
    Browser -->|"2. HTTP/JSON + Bearer token<br/>:9001 (CORS)"| API
    Desktop -->|"HTTP/JSON + Bearer token<br/>:9001"| API
    API -->|"SQL, internal network<br/>(127.0.0.1:9002 on the host, for local dev)"| DB
    DB --- Vol
    API -->|"HTTPS GET, public<br/>addresses only"| Sites
```

| Container | Image | Starts when | Notes |
|---|---|---|---|
| `virustotal_db` | `postgres:18` | first | Data in the `pg_data` volume. Host port bound to `127.0.0.1` only. |
| `vt-api` | built from `Dockerfile` | the database is healthy | At startup: compiles the YARA rules, applies the SQL migrations, then creates the admin account if `ADMIN_EMAIL` and `ADMIN_PASSWORD` are set. |
| `vt-web` | built from `apps/web/Dockerfile` | the API is healthy | The API address is baked in at build time (`VITE_API_URL`), and allowed by the page's Content-Security-Policy. |

---

## 2. Path of a request through the API

Every request goes through the same layers before reaching its handler. Errors from any layer
come back as JSON `{"error": "..."}` with the right status code.

![Request path](diagrams/request-path.png)

```mermaid
flowchart TD
    Req["HTTP request"] --> CORS["CORS<br/>only the allowed origins<br/>(CORS_ALLOWED_ORIGINS)"]
    CORS --> Headers["Security headers<br/>CSP, X-Frame-Options DENY,<br/>X-Content-Type-Options nosniff"]
    Headers --> Router{"Router"}

    Router -->|"POST /scans/upload"| Up["Body size limit (413)<br/>max 4 at once (503)"]
    Router -->|"POST /auth/register<br/>POST /auth/login"| Pw["max 8 at once (503)"]
    Router -->|"POST /urls/check"| Url["max 8 at once (503)"]
    Router -->|"other routes"| Plain["no extra limit"]

    Up --> Auth
    Pw --> Auth
    Url --> Auth
    Plain --> Auth

    Auth["Who is asking?<br/>AuthUser: token required (401)<br/>OptionalAuth: anonymous allowed"] --> Handler["Handler<br/>routes/*.rs"]
    Handler --> Out["JSON response<br/>or ApiError as JSON"]
```

The limits exist because those routes are expensive: an upload is analysed on the CPU, a
password is hashed with Argon2 (slow on purpose), and a URL check fetches an outside site. Over
the limit, the API answers `503` with `Retry-After` at once instead of queueing.

---

## 3. File scan pipeline

What happens between choosing a file and seeing its report. The analysis itself lives in
`vt-core` and never runs the file: it only reads its bytes.

![File scan pipeline](diagrams/scan-pipeline.png)

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Web as Web app
    participant API as vt-api
    participant Core as vt-core
    participant DB as PostgreSQL

    User->>Web: choose a file, click Upload
    Web->>API: POST /scans/upload (multipart, optional Bearer token)
    Note over API: upload slot free? else 503<br/>token present but invalid? 401
    API->>API: stream the file to a temp folder,<br/>under a safe name (413 if too big)
    API->>Core: analyse_file(temp file) on a dedicated thread<br/>(reads the bytes, never runs the file)
    Core->>Core: hashes: MD5, SHA-1, SHA-256, BLAKE3<br/>(TLSH field reserved, always empty for now)
    Core->>Core: format: PE, ELF, Mach-O, PDF, ZIP, image...
    Core->>Core: YARA-X rules
    Core->>Core: suspicious strings (URLs, IPs, emails,<br/>registry keys, file paths, risky APIs)
    Core->>Core: severity score 0-100 and level
    Note over Core: temp folder deleted,<br/>still on that thread
    Core-->>API: ScanReport
    API->>DB: INSERT INTO scans (user_id = owner, or NULL if anonymous)
    API-->>Web: 201 Created + report
    Web->>API: GET /scans/{id}
    Web->>API: GET /scans/{id}/correlations (separate block)
    API->>DB: compare with the other completed scans
    API-->>Web: related scans, best match first
    Web-->>User: verdict, details, related scans
```

---

## 4. Accounts and sessions

Passwords are stored as Argon2id hashes. A session is a random token held by the client; the
server only stores its SHA-256 hash, so a copy of the database cannot be used to log in.

![Accounts and sessions](diagrams/accounts.png)

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Web as Web app
    participant API as vt-api
    participant DB as PostgreSQL

    rect rgba(46, 125, 107, 0.08)
    Note over User,DB: Sign up
    User->>Web: name, email, password
    Web->>API: POST /auth/register
    API->>API: check input (password 8 to 128 characters)
    API->>API: Argon2id hash (blocking thread)
    API->>DB: INSERT INTO users
    API-->>Web: 201 (409 if the email is taken)
    end

    rect rgba(46, 125, 107, 0.08)
    Note over User,DB: Log in
    Web->>API: POST /auth/login
    API->>API: 5 failures for this email? 429 for 15 min
    API->>DB: SELECT user by email
    API->>API: verify the Argon2 hash<br/>(a dummy check if the email is unknown,<br/>so the answer time gives nothing away)
    alt wrong email or password
        API-->>Web: 401 "invalid email or password"
    else correct
        API->>API: new random token (256 bits)
        API->>DB: INSERT INTO sessions (SHA-256 of token, expires in 24 h)
        API-->>Web: token + user
        Web->>Web: keep the token in localStorage
    end
    end

    rect rgba(46, 125, 107, 0.08)
    Note over User,DB: Any request that needs an account
    Web->>API: Authorization: Bearer token
    API->>DB: find SHA-256(token) in sessions,<br/>not expired, joined with users
    alt found
        API-->>Web: the answer
    else missing, unknown or expired
        API-->>Web: 401
    end
    end
```

Logging out deletes the session row. The admin account is a normal account with
`is_admin = true`: it can only be created at startup from `ADMIN_EMAIL` and `ADMIN_PASSWORD`,
never through the API.

---

## 5. Database model

Three tables, created by the SQL files in [`migrations/`](../migrations) (applied by the API at
startup, in order).

![Database model](diagrams/database.png)

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "is logged in with"
    USERS |o--o{ SCANS : "uploaded"

    USERS {
        uuid id PK
        varchar name "display name, max 50"
        varchar email UK "stored in lower case"
        text password "Argon2id hash, never the password"
        boolean is_admin "default false"
        timestamptz created_at
    }

    SESSIONS {
        text token_hash PK "SHA-256 of the token"
        uuid user_id FK "deleted with the user"
        timestamptz created_at
        timestamptz expires_at "24 h after login"
    }

    SCANS {
        uuid id PK
        varchar file_name
        bigint file_size
        varchar status "pending, processing, completed, failed"
        varchar md5
        varchar sha1
        varchar sha256
        varchar blake3
        varchar tlsh "reserved, always NULL for now"
        jsonb metadata "format details"
        jsonb yara_matches
        jsonb suspicious_strings
        integer severity_score "0 to 100"
        varchar severity_level "clean, low, medium, high, critical"
        text_array severity_details
        timestamptz scanned_at
        text error_message
        timestamptz created_at
        uuid user_id FK "NULL = anonymous upload"
    }
```

- A scan uploaded without an account has `user_id = NULL`. If an account is deleted, its scans
  stay and lose their owner (`ON DELETE SET NULL`); its sessions are deleted (`ON DELETE CASCADE`).
- The report's variable parts (format details, YARA matches, strings) are JSONB columns, so a new
  file format does not need a new table.

---

## 6. URL check

The server fetches the page and reads it as text. It never runs the page's scripts. The main
risk is that someone uses this feature to make the server call an internal address (SSRF), so
every address is checked, on every redirect and again when connecting.

![URL check](diagrams/url-check.png)

```mermaid
flowchart TD
    A["POST /urls/check {url}"] --> B{"Free slot?<br/>(max 8 at once)"}
    B -- no --> E503["503 + Retry-After"]
    B -- yes --> C{"http or https,<br/>with a host?"}
    C -- no --> E400a["400 invalid URL"]
    C -- yes --> D{"Every address of the host<br/>is public?<br/>(no 127.x, 10.x, 192.168.x,<br/>169.254.x, ::1 ...)"}
    D -- no --> E400b["400 address not allowed"]
    D -- yes --> F["GET the page<br/>own DNS resolver: public addresses only<br/>no proxy, 10 s timeout,<br/>redirects not followed automatically"]
    F -- "no answer" --> E502["502 site unreachable"]
    F --> G{"Redirect?"}
    G -- "yes (max 5)" --> H["Record the hop<br/>flag an https to http downgrade"]
    H --> D
    G -- "more than 5" --> E502
    G -- no --> I["Read at most 512 KiB of the page"]
    I --> J["Look for signs:<br/>no HTTPS, downgrade, cross-domain redirect,<br/>missing security headers,<br/>password form sent to another site,<br/>obfuscated JavaScript, meta refresh,<br/>phishing words next to a password field"]
    J --> K["Score 0-100 and level<br/>clean, low, medium, high, critical"]
    K --> L["200 report"]
```
