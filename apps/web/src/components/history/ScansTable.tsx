// src/components/history/ScansTable.tsx
// The table of scans: one row per scan, the whole row opens its detail page.
// Below ~700px of available width the same markup is shown as cards (see global.css).
import { Link } from "react-router-dom";
import { formatBytes, formatDate } from "../../lib/format";
import { SeverityBadge } from "../ui/SeverityBadge";
import { StatusBadge } from "../ui/StatusBadge";
import DeleteScanButton from "../scan/DeleteScanButton";
import type { ScanReport } from "../../types";

type Props = {
  scans: ScanReport[];
  /** A scan was deleted from this list: reload it. */
  onDeleted: (fileName: string) => void;
};

export default function ScansTable({ scans, onDeleted }: Props) {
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
            <th>
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td className="scan-cell--file">
                <Link to={`/scans/${scan.id}`}>{scan.file_name}</Link>
              </td>
              <td className="scan-cell--format">{scan.metadata.format.type}</td>
              <td className="scan-cell--status">
                <StatusBadge status={scan.status} />
              </td>
              <td className="scan-cell--severity">
                <SeverityBadge status={scan.status} severity={scan.severity} />
              </td>
              <td className="scan-cell--size">{formatBytes(scan.file_size)}</td>
              <td className="scan-cell--date">{formatDate(scan.scanned_at)}</td>
              <td className="scan-cell--actions">
                {/* Only the uploader may delete a scan (the API checks it too). */}
                {scan.is_mine && (
                  <DeleteScanButton
                    compact
                    scanId={scan.id}
                    fileName={scan.file_name}
                    onDeleted={() => onDeleted(scan.file_name)}
                  />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
