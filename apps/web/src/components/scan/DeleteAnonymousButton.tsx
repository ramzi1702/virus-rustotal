// src/components/scan/DeleteAnonymousButton.tsx
// Admin only: "Delete all anonymous scans", with the app's own confirmation dialog.
// window.confirm is avoided: in the desktop app it opens a native box titled
// "JavaScript - tauri://localhost" (VR-78).
import { useState } from "react";
import { ApiError, deleteAnonymousScans } from "../../lib/api";
import ConfirmDialog from "../ui/ConfirmDialog";

type Props = {
  /** Called with the number of scans removed. */
  onDeleted: (count: number) => void;
};

function describe(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 0:
        return err.message; // "Cannot reach the server. Is the API running?"
      case 401:
        return "Your session has ended. Log in again.";
      case 403:
        return "Only the admin can delete anonymous scans.";
      default:
        return `The scans could not be deleted: ${err.message}`;
    }
  }
  return "The scans could not be deleted.";
}

export default function DeleteAnonymousButton({ onDeleted }: Props) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      const count = await deleteAnonymousScans();
      setOpen(false);
      onDeleted(count);
    } catch (err) {
      setError(describe(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        className="button button--danger"
        onClick={() => {
          setError(null);
          setOpen(true);
        }}
      >
        Delete all anonymous scans
      </button>
      <ConfirmDialog
        open={open}
        title="Delete all anonymous scans?"
        confirmLabel="Delete them all"
        busyLabel="Deleting..."
        busy={busy}
        error={error}
        onConfirm={confirm}
        onCancel={() => setOpen(false)}
      >
        <p>
          Every scan uploaded without an account will be removed for good, for all users. This
          cannot be undone.
        </p>
      </ConfirmDialog>
    </>
  );
}
