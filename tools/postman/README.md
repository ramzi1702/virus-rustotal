# Postman collection for vt-api

This folder is linked to a Postman workspace (Postman's git sync, configured in `/.postman/resources.yaml`).
Postman stores the collection in its v3 YAML format: one file per request, so changes show up as readable diffs.

| Path | Contents |
|---|---|
| `Virus RusTotal API (vt-api)/` | The collection: one `*.request.yaml` per request (URL, body, auth, tests), one folder per group |
| `vt-api local.environment.yaml` | Environment: `baseUrl = http://localhost:9001` |
| `fixtures/sample.txt` | Harmless file uploaded by the tests (contains a URL, so it is reported as a suspicious string) |
| `fixtures/empty.txt` | Empty file, for the "empty upload" error case |

## Use it in the Postman app

1. Start the database and the API:
   ```bash
   docker compose up -d --wait db
   make vt-api
   ```
2. Open this repository in Postman (the workspace linked in `.postman/resources.yaml`).
3. Select the **vt-api local** environment (top right).
4. **Settings > General > Working directory**: set it to this `tools/postman` folder, so the upload requests find `fixtures/…`.
   Without it, open **Upload file** > Body and pick the file by hand.
5. Run the whole collection (**Run collection**), in order. The folders depend on each other (see below).

## What it contains

Every route of the API (47 requests, about 95 tests). Run in order:

| Folder | What it checks |
|---|---|
| **Health** | `GET /health`; the OpenAPI spec documents all 13 routes. |
| **Accounts** | Registers a **new account on every run** (random e-mail), checks the validation errors (409 e-mail used, 400 short password / invalid e-mail, 422 missing fields, 401 wrong password), logs in and saves the token in `authToken`. |
| **Scan lifecycle** | As that user: uploads `sample.txt`, finds it in the list, the paginated list, the search/filter/sort list and `mine=true`, reads it and its correlations, checks that deleting without a token is refused (401), deletes it (204), then gets 404. Leaves the database as it was. |
| **Admin** | `DELETE /scans/anonymous` without a token (401) and as a regular user (403). The admin requests are **opt-in**, see below. |
| **URL check** | A real website (needs internet access from the API), then the refused cases: private address, cloud metadata address, `file://`, invalid URL, missing field. |
| **Leaderboard** | Top users by scans and by malware (with the user's own rank), most dangerous files, and the 400 errors for bad parameters. |
| **Errors** | Error cases of the scan routes: missing or empty upload, unknown or invalid id, invalid sort, `mine=true` and `/auth/me` without a token. |
| **Log out** | Ends the session; the token is then refused (401). |

Collection variables set during the run: `userEmail`, `userPassword`, `authToken`, `scanId`, `adminToken`.
Each run leaves one test account (`postman-<timestamp>@example.com`) in the database: the API has no route to delete accounts.

### Admin requests (opt-in)

**Admin log in** and **Delete all anonymous scans** run only when the environment has `adminEmail` and `adminPassword`
(the API's `ADMIN_EMAIL` / `ADMIN_PASSWORD`); otherwise they are skipped. The second one **deletes every anonymous scan**,
so only set them against a test database.

Do not write the admin password into `vt-api local.environment.yaml` (it is committed). Add the two variables in
Postman as **current values** only, or in a separate environment that is not synced to git.

## Keeping it up to date

When a route changes, update the matching `*.request.yaml` (in Postman or by hand) in the same commit.
Swagger UI (`http://localhost:9001/swagger-ui/`) shows the current spec.

The files follow the [Postman Collection v3.0.0 schema](https://schema.postman.com/): `headers` and `queryParams`
are lists of `{key, value}`, a JSON body is `{type: json, content: "<text>"}`, and bearer auth is
`{type: bearer, credentials: [{key: token, value: "{{authToken}}"}]}`.
