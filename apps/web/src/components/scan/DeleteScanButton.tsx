// src/components/scan/DeleteScanButton.tsx
// "Delete" for one scan, with a confirmation dialog (VR-104). Used on the detail page and
// in the history list. Only render it for the user's own scans (`report.is_mine`): the API
// refuses everyone else anyway.
import { useState } from "react";
import { ApiError, deleteScan } from "../../lib/api";
import ConfirmDialog from "../ui/ConfirmDialog";

type Props = {
  scanId: string;
  fileName: string;
  /** Called once the scan is gone (deleted now, or already deleted elsewhere). */
  onDeleted: () => void;
  /** Smaller button, for a table row or a card. */
  compact?: boolean;
};

/** Turns an API error into a sentence for the user. */
function describe(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 0:
        return err.message; // "Cannot reach the server. Is the API running?"
      case 401:
        return "Your session has ended. Log in again to delete this scan.";
      case 403:
        return "You can only delete your own scans.";
      case 404:
        return "This scan no longer exists. It may already have been deleted.";
      default:
        return `The scan could not be deleted: ${err.message}`;
    }
  }
  return "The scan could not be deleted.";
}

export default function DeleteScanButton({ scanId, fileName, onDeleted, compact = false }: Props) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // After a 404 the scan is gone anyway: closing the dialog moves on as if deleted.
  const [gone, setGone] = useState(false);

  function openDialog() {
    setError(null);
    setGone(false);
    setOpen(true);
  }

  function close() {
    setOpen(false);
    if (gone) onDeleted();
  }

  async function confirm() {
    setBusy(true);
    setError(null);
    try {
      await deleteScan(scanId);
      setOpen(false);
      onDeleted();
    } catch (err) {
      setError(describe(err));
      if (err instanceof ApiError && err.status === 404) setGone(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        className={`button button--danger-ghost ${compact ? "button--small" : ""}`}
        onClick={openDialog}
        aria-label={compact ? `Delete ${fileName}` : undefined}
      >
        Delete
      </button>
      <ConfirmDialog
        open={open}
        title="Delete this scan?"
        confirmLabel="Delete scan"
        busyLabel="Deleting..."
        busy={busy}
        error={error}
        onConfirm={confirm}
        onCancel={close}
      >
        <p>
          <strong className="dialog__subject">{fileName}</strong> and its report will be removed for
          good. This cannot be undone.
        </p>
      </ConfirmDialog>
    </>
  );
}
