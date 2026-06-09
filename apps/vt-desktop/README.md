# virus-rustotal-desktop (Egui Desktop Application)

`virus-rustotal-desktop` is a cross-platform desktop frontend built with the `egui` immediate-mode GUI library and executed using the `eframe` framework. It provides an intuitive drag-and-drop or file-dialog-based scanner interface that sends scan targets to `vt-api` asynchronously.

---

## 🛠️ Key Features

1. **Immediate Mode UI**: Designed for responsiveness, running rendering checks at high frame rates.
2. **Asynchronous Network Logic**: Uses `poll-promise` and `reqwest` to process file uploads and request status reports in background worker threads. This prevents the user interface from freezing or lagging during large uploads.
3. **Native File Selection Dialog**: Integrates the `rfd` (Rust File Dialogs) crate to open platform-native OS folders and pick files.
4. **Visual Scanning Report Card**: Displays cryptographic checksums (MD5, SHA-256), Locality Sensitive Hash similarity metrics, section analysis graphs, and YARA match rules.

---

## 📂 UI Components

- **`app.rs`**: Main window shell, keeping state of current visible panels and tracking background upload promises.
- **`api_client.rs`**: Client wrapper to execute multipart file postings and fetch JSON reports from the Axum API server.
- **`components/`**: Layout modules:
  - `upload_panel.rs`: Prompt for dragging/dropping files or browsing, initiating scans.
  - `report_panel.rs`: Render details for finished scans, detailing malware warnings or indicators.

---

## 🚀 Running the Desktop App

Before launching the desktop application, make sure the backend `vt-api` server is running (usually on port 3000).

To start the desktop app:
```bash
cargo run -p vt-desktop
```
