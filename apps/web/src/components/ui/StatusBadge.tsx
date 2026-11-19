// src/components/ui/StatusBadge.tsx
// Scan status, shown the same way on the list and the detail page.
// Pending and processing scans get a spinner instead of the static dot (see global.css).
import { STATUS_LABELS, isTerminalStatus } from "../../lib/scan";
import type { ScanStatus } from "../../types";

export function StatusBadge({ status }: { status: ScanStatus }) {
  // Unknown values (a newer backend) still render instead of crashing.
  const label = STATUS_LABELS[status] ?? status;
  return (
    <span
      className={`badge badge--status-${status}`}
      aria-busy={isTerminalStatus(status) ? undefined : true}
    >
      {label}
    </span>
  );
}
