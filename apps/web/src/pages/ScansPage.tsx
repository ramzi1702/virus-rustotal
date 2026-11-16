// src/pages/ScansPage.tsx
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { listScans } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { EmptyState, ErrorMessage, Loading } from "../components/ui/States";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { StatusBadge } from "../components/ui/StatusBadge";
import type { ScanReport } from "../types";

export default function ScansPage() {
  const [scans, setScans] = useState<ScanReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Load the scan list once, when the page is first shown.
  useEffect(() => {
    let active = true; // ignore the result if the page is left before it arrives

    listScans()
      .then((reports) => {
        if (active) {
          setScans(reports);
          setError(null);
        }
      })
      .catch((err: Error) => {
        if (active) {
          setError(err.message);
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return <Loading label="Loading scans..." />;
  }

  if (error) {
    return <ErrorMessage message={error} />;
  }

  if (scans.length === 0) {
    return (
      <EmptyState>
        <p>No scans yet.</p>
        <Link to="/scans/upload">Upload a file to get started</Link>
      </EmptyState>
    );
  }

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
