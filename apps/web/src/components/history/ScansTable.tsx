// src/components/history/ScansTable.tsx
// The table of scans: one row per scan, the file name links to its detail page.
import { Link } from "react-router-dom";
import { formatBytes, formatDate } from "../../lib/format";
import { SeverityBadge } from "../ui/SeverityBadge";
import { StatusBadge } from "../ui/StatusBadge";
import type { ScanReport } from "../../types";

export default function ScansTable({ scans }: { scans: ScanReport[] }) {
  return (
    <div className="table-wrapper">
      <table className="table">
        <thead>
          <tr>
            <th>File</th>
            <th>Format</th>
            <th>Status</th>
            <th>Severity</th>
            <th>Size</th>
            <th>Scanned</th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td>
                <Link to={`/scans/${scan.id}`}>{scan.file_name}</Link>
              </td>
              <td>{scan.metadata.format.type}</td>
              <td>
                <StatusBadge status={scan.status} />
              </td>
              <td>
                <SeverityBadge status={scan.status} severity={scan.severity} />
              </td>
              <td>{formatBytes(scan.file_size)}</td>
              <td>{formatDate(scan.scanned_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
