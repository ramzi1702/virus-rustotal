// src/components/ui/ConfirmDialog.tsx
// A modal "are you sure?" built on the native <dialog> element: the browser handles the
// backdrop, keeps the focus inside, and closes it on Escape.
import { useEffect, useRef } from "react";
import type { ReactNode } from "react";

type Props = {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmLabel: string;
  /** Label of the confirm button while `busy`, e.g. "Deleting...". */
  busyLabel?: string;
  /** While true the buttons are disabled and Escape does nothing: the action is running. */
  busy?: boolean;
  /** Shown inside the dialog, so the user sees why the action did not work. */
  error?: string | null;
  onConfirm: () => void;
  onCancel: () => void;
};

export default function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel,
  busyLabel = "Working...",
  busy = false,
  error = null,
  onConfirm,
  onCancel,
}: Props) {
  const ref = useRef<HTMLDialogElement>(null);

  // The <dialog> element has its own open state: keep it in step with the prop.
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby="confirm-dialog-title"
      // Escape fires "cancel". Ignore it while the action runs, otherwise close through
      // onCancel so the parent's state stays the single source of truth.
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onCancel();
      }}
      // A click on the backdrop lands on the <dialog> itself, not on its content.
      onClick={(event) => {
        if (event.target === event.currentTarget && !busy) onCancel();
      }}
    >
      <div className="dialog__body">
        <h2 id="confirm-dialog-title" className="dialog__title">
          {title}
        </h2>
        {children}
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <div className="dialog__actions">
          {/* autoFocus on Cancel: Enter right after opening must not delete anything. */}
          <button
            type="button"
            className="button button--ghost"
            onClick={onCancel}
            disabled={busy}
            autoFocus
          >
            Cancel
          </button>
          <button
            type="button"
            className="button button--danger"
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? busyLabel : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
