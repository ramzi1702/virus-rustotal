// src/components/ui/States.tsx
// Shared UI states reused across pages, so loading, error and empty screens
// look the same everywhere and the styling lives in one place.
import type { ReactNode } from "react";

/** Shown while data is being fetched. */
export function Loading({ label = "Loading..." }: { label?: string }) {
  return <p className="muted">{label}</p>;
}

/** Shown when a request failed, with the message coming from the API. */
export function ErrorMessage({ message }: { message: string }) {
  return <p className="error">{message}</p>;
}

/** Shown when a request succeeded but there is nothing to display. */
export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}
