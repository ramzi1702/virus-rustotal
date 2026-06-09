# vt-api (Axum API Server Backend)

`vt-api` is the asynchronous HTTP backend server for the project, built using the `axum` web framework. It handles client connections, stores scanner results in a SQLite database, validates users, and provides Swagger UI/OpenAPI documentation.

---

## 🛠️ Key Features

1. **REST API endpoints**: Provides JSON endpoints for file uploads, scan scheduling, and fetching reports.
2. **Database Integration**: Powered by `sqlx` and `sqlite` for efficient database management. Includes SQL database migrations.
3. **Authentication**: Implements JSON Web Tokens (JWT) for secure user sessions, with passwords hashed using `argon2`.
4. **OpenAPI / Swagger UI**: Automatically generates API reference schemas and hosts an interactive Swagger playground at `/swagger-ui/` using `utoipa`.
5. **Middleware**: Built with `tower` and `tower-http` to support CORS, structured log tracing, load limits, timeouts, and compression.

---

## 📂 Code Layout

- **`config.rs`**: System configurations, loading settings from environment variables and `.env` files via `config` and `dotenvy`.
- **`db.rs`**: Database pool setup, SQLite connection management, and SQLx migration trigger.
- **`error.rs`**: Centralized HTTP error response generator using `thiserror` to map library/database errors to custom status codes.
- **`state.rs`**: Axum shared application state, wrapping database connection pools and scanner resources.
- **`routes/`**: Route definitions divided by module:
  - `health.rs`: Lightweight `/health` check.
  - `scans.rs`: Uploading target files, running analysis, saving to DB, and retrieving results.
  - `users.rs`: User signup and session authorization.

---

## 🚀 Running the Server

To start the API server locally:

```bash
# Set environment configuration
copy .env.example .env   # On Windows (cmd)
cp .env.example .env     # On Linux/macOS

# Start the server (default listens on 127.0.0.1:3000)
cargo run -p vt-api
```

Once running, you can access:
- **API Status**: `http://127.0.0.1:3000/health`
- **Interactive Swagger UI**: `http://127.0.0.1:3000/swagger-ui/`
