# virus-rustotal-web (Leptos Web Application)

`virus-rustotal-web` is a modern, responsive web user interface built on the `Leptos` framework. It compiles directly to WebAssembly (Wasm) and runs as a client-side rendered (CSR) Single Page Application (SPA) inside the browser.

---

## 🛠️ Key Features

1. **Leptos CSR Framework**: Fast, fine-grained reactive UI built using Rust's compilation to WebAssembly.
2. **Gloo Net Integration**: Performs HTTP requests using browser `fetch` APIs via `gloo-net` asynchronously.
3. **Browser File Handling**: Uses `gloo-file` and web-sys hooks (`web-sys::File`, `FileList`, `FormData`) to read files directly in the browser and upload them as multipart form data.
4. **Clean Navigation**: Uses `leptos_router` to manage route transitions without full page reloads.

---

## 📂 Project Structure

- **`main.rs`**: System initialization, setting up console panic logging (`console_error_panic_hook`).
- **`app.rs`**: Base layout containing the router routing declarations and layout frame.
- **`api.rs`**: HTTP service client wrapping fetch commands for uploading files and retrieving reports.
- **`pages/`**: View layouts for routing routes:
  - `home.rs`: Welcome dashboard and recent activities.
  - `upload.rs`: Interactive drag-and-drop form.
  - `report.rs`: Detailed results displaying scanned analysis fields.
- **`components/`**: Resusable UI widgets:
  - `upload_form.rs`: File selector logic.
  - `report_card.rs`: Formatting code showing status, malware indicators, and structural metadata.

---

## 🚀 Building & Running

To build and serve the Leptos application, you need **Trunk**, a WASM web builder tool for Rust.

### Install Trunk
```bash
cargo install --locked trunk
```

### Build & Run Dev Server
Run this command from inside the `apps/vt-web` directory:
```bash
# Move to the web application directory
cd apps/vt-web

# Start the Trunk dev server (runs on http://127.0.0.1:8080)
trunk serve
```
Make sure the `vt-api` backend is running, and configure CORS settings to allow origins from the web client.
