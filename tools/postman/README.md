# Postman collection for vt-api

This folder is linked to a Postman workspace (Postman's git sync, configured in `/.postman/resources.yaml`).
Postman stores the collection as one YAML file per request, so changes show up as readable diffs.

| Path | Contents |
|---|---|
| `Virus RusTotal API (vt-api)/` | The collection: one `*.request.yaml` per request (URL, body, tests), one folder per group |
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
5. Run the whole collection (**Run collection**), or send requests one by one.

## What it contains

- **Health**: `GET /health`, and `GET /api-docs/openapi.json` (checks every route is documented).
- **Scan lifecycle**, to run in order: upload `sample.txt`, list, list with `limit=1`, get, correlations, delete,
  then get again (404). The upload stores the new id in the `scanId` collection variable; the other requests use it.
  The lifecycle deletes the scan it created, so running it leaves the database as it was.
- **Errors**: upload without a `file` field, empty upload, unknown id, invalid id, deleting an unknown id.

## Keeping it up to date

When a route changes, update the matching `*.request.yaml` (in Postman or by hand) in the same commit.
Swagger UI (`http://localhost:9001/swagger-ui/`) shows the current spec.
