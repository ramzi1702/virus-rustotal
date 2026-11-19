// src/components/ui/SeverityBadge.tsx
// Severity verdict. It is only meaningful for a completed scan, so the status decides
// what to show when there is no severity.
import type { ScanSeverity, ScanStatus } from "../../types";

interface SeverityBadgeProps {
  status: ScanStatus;
  severity?: ScanSeverity;
}

export function SeverityBadge({ status, severity }: SeverityBadgeProps) {
  if (severity) {
    return <span className={`badge badge--severity-${severity.level}`}>{severity.level}</span>;
  }
  if (status === "completed") {
    // Completed but nothing computed (legacy row): say so instead of guessing.
    return <span className="muted">Severity unavailable</span>;
  }
  if (status === "failed") {
    return <span className="muted">-</span>;
  }
  // Pending or processing: the verdict is not known yet.
  return <span className="muted">…</span>;
}
