// src/pages/UploadPage.tsx
import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, uploadScan } from "../lib/api";
import { useAuth } from "../lib/authContext";
import { formatBytes } from "../lib/format";
import { ErrorMessage } from "../components/ui/States";

export default function UploadPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    setFile(event.target.files?.[0] ?? null);
    setError(null);
  }

  async function onSubmit(event: FormEvent) {
    event.preventDefault(); // stay on the page, we handle the upload ourselves
    if (!file || uploading) {
      return;
    }

    setUploading(true);
    setError(null);
    try {
      const report = await uploadScan(file);
      // Go to the detail page whatever the status: it shows completed and failed scans,
      // and keeps refreshing one that is still pending or processing.
      navigate(`/scans/${report.id}`);
    } catch (err) {
      // The server refused the token (it expired). The API client has already signed the
      // user out of the page, so a new upload is anonymous unless they log in again.
      setError(
        err instanceof ApiError && err.status === 401
          ? "Your session has expired. Log in again, or upload again to scan without an account."
          : (err as Error).message,
      );
      setUploading(false);
    }
  }

  return (
    <form className="upload" onSubmit={onSubmit}>
      <p className="muted">Pick a file to scan. It is sent to the server and analyzed.</p>

      <p className="muted">
        {user ? (
          <>
            Signed in as <strong>{user.name}</strong>: this scan will be saved in My scans.
          </>
        ) : (
          <>
            Not signed in: this scan will not be kept in a personal history.{" "}
            <Link to="/login">Log in</Link>
          </>
        )}
      </p>

      <input type="file" onChange={onFileChange} disabled={uploading} />

      {file && (
        <p className="muted">
          Selected: <strong>{file.name}</strong> ({formatBytes(file.size)})
        </p>
      )}

      {error && <ErrorMessage message={error} />}

      <button type="submit" className="button" disabled={!file || uploading}>
        {uploading ? "Scanning..." : "Upload and scan"}
      </button>
    </form>
  );
}
