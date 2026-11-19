// src/lib/scan.ts
// Helpers about a scan's lifecycle, shared by the badges and the detail page.
import type { ScanStatus } from "../types";

/** A scan in a terminal state will not change any more: no need to poll it. */
export function isTerminalStatus(status: ScanStatus): boolean {
  return status === "completed" || status === "failed";
}

/** Human label for each status, e.g. "processing" -> "Processing". */
export const STATUS_LABELS: Record<ScanStatus, string> = {
  pending: "Pending",
  processing: "Processing",
  completed: "Completed",
  failed: "Failed",
};
