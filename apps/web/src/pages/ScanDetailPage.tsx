// src/pages/ScanDetailPage.tsx
// One scan report. It handles every ScanStatus instead of assuming "completed":
// - pending / processing: progress state, re-fetched until the scan is done;
// - failed: the backend's error_message;
// - completed: the verdict, or "Severity unavailable" when none was computed.
//
// Today POST /scans/upload is synchronous (it returns completed or failed), so polling
// only kicks in for rows written by something else, or a future async backend.
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, getScan } from "../lib/api";
import { formatBytes, formatDate } from "../lib/format";
import { isTerminalStatus } from "../lib/scan";
import { ErrorMessage, Loading } from "../components/ui/States";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { StatusBadge } from "../components/ui/StatusBadge";
import DeleteScanButton from "../components/scan/DeleteScanButton";
import FormatDetails from "../components/scan/FormatDetails";
import RelatedScans from "../components/scan/RelatedScans";
import ViewToggle from "../components/scan/ViewToggle";
import YaraMetadata from "../components/scan/YaraMetadata";
import type { ScanReport } from "../types";

/** Delay between two refreshes of a scan that is still running. */
const POLL_INTERVAL_MS = 2000;
/** Stop polling after this many refreshes (about one minute) and let the user retry. */
const MAX_POLLS = 30;

export default function ScanDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const [report, setReport] = useState<ScanReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [stalled, setStalled] = useState(false);
  // Bumped by the "Check again" button to restart polling.
  const [reloadKey, setReloadKey] = useState(0);
  // Simple view by default: header, status and verdict. Advanced adds the other cards.
  const [advanced, setAdvanced] = useState(false);

  useEffect(() => {
    let active = true; // ignore answers that arrive after the page was left
    let timer: ReturnType<typeof setTimeout> | undefined;
    let polls = 0;

    async function load() {
      try {
        const next = await getScan(id);
        if (!active) return;
        setReport(next);
        setError(null);
        if (!isTerminalStatus(next.status)) {
          polls += 1;
          if (polls >= MAX_POLLS) {
            setStalled(true);
          } else {
            timer = setTimeout(load, POLL_INTERVAL_MS);
          }
        }
      } catch (err) {
        if (!active) return;
        setError(
          err instanceof ApiError && err.status === 404
            ? "Scan not found. It may have been deleted."
            : (err as Error).message,
        );
      } finally {
        if (active) setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [id, reloadKey]);

  const back = <Link to="/scans">← Back to scans</Link>;

  if (loading) {
    return <Loading label="Loading scan..." />;
  }

  if (!report) {
    return (
      <div className="detail">
        <ErrorMessage message={error ?? "Scan not found."} />
        {back}
      </div>
    );
  }

  return (
    <div className="detail">
      <section className="card detail__header">
        <h2 className="detail__title">{report.file_name}</h2>
        <StatusBadge status={report.status} />
        {report.is_mine && (
          <div className="detail__actions">
            <DeleteScanButton
              scanId={report.id}
              fileName={report.file_name}
              // The scan is gone: back to the history, which says what was deleted.
              onDeleted={() =>
                navigate("/scans", { replace: true, state: { deleted: report.file_name } })
              }
            />
          </div>
        )}
        <p className="muted detail__meta">
          {formatBytes(report.file_size)} · {report.metadata?.mime_type ?? "unknown type"} · scanned{" "}
          {formatDate(report.scanned_at)}
        </p>
      </section>

      {/* A refresh failed but we still have the last known report: keep it, flag the error. */}
      {error && <ErrorMessage message={error} />}

      <StatusSection
        report={report}
        stalled={stalled}
        onRetry={() => {
          setStalled(false);
          setReloadKey((k) => k + 1);
        }}
      />

      {report.status === "completed" && (
        <>
          <ViewToggle advanced={advanced} onChange={setAdvanced} />
          {advanced && <CompletedDetails report={report} />}
          <RelatedScans scanId={report.id} />
        </>
      )}

      {back}
    </div>
  );
}

/** The part of the page that depends on where the scan is in its lifecycle. */
function StatusSection({
  report,
  stalled,
  onRetry,
}: {
  report: ScanReport;
  stalled: boolean;
  onRetry: () => void;
}) {
  switch (report.status) {
    case "pending":
    case "processing":
      return (
        <section className="card progress-state" aria-live="polite">
          <span className="spinner" aria-hidden="true" />
          {stalled ? (
            <div>
              <p>This scan is taking longer than expected.</p>
              <button type="button" className="button" onClick={onRetry}>
                Check again
              </button>
            </div>
          ) : (
            <p>
              {report.status === "pending" ? "Waiting to be analyzed…" : "Analysis in progress…"}
              <span className="muted"> This page updates automatically.</span>
            </p>
          )}
        </section>
      );

    case "failed":
      return (
        <section className="alert alert--error" role="alert">
          <h3>Analysis failed</h3>
          <p>{report.error_message || "The server did not give a reason."}</p>
        </section>
      );

    case "completed":
      return (
        <section className="card">
          <h3>Verdict</h3>
          <div className="verdict">
            <SeverityBadge status={report.status} severity={report.severity} />
            {report.severity && (
              <span className="verdict__score">
                Score <strong>{report.severity.score}</strong>/100
              </span>
            )}
          </div>
          {report.severity && report.severity.details.length > 0 && (
            <ul className="verdict__details">
              {report.severity.details.map((detail) => (
                <li key={detail}>{detail}</li>
              ))}
            </ul>
          )}
        </section>
      );

    default:
      // A status this UI does not know yet: show it rather than crash.
      return (
        <section className="card">
          <p className="muted">Unknown scan status.</p>
        </section>
      );
  }
}

/** Hashes, YARA matches and suspicious strings: only meaningful once the scan completed. */
function CompletedDetails({ report }: { report: ScanReport }) {
  const hashes = report.hashes;
  const yara = report.yara_matches ?? [];
  const strings = report.suspicious_strings ?? [];

  return (
    <>
      {report.metadata?.format && <FormatDetails format={report.metadata.format} />}

      {/* Legacy rows come back with empty hash strings: skip the card rather than show blanks. */}
      {hashes?.sha256 && (
        <section className="card">
          <h3>Hashes</h3>
          <dl className="kv">
            <dt>MD5</dt>
            <dd>{hashes.md5}</dd>
            <dt>SHA-1</dt>
            <dd>{hashes.sha1}</dd>
            <dt>SHA-256</dt>
            <dd>{hashes.sha256}</dd>
            <dt>BLAKE3</dt>
            <dd>{hashes.blake3}</dd>
            <dt>TLSH</dt>
            <dd>{hashes.tlsh ?? <span className="muted">n/a (file too small)</span>}</dd>
          </dl>
        </section>
      )}

      <section className="card">
        <h3>YARA matches ({yara.length})</h3>
        {yara.length === 0 ? (
          <p className="muted">No rule matched.</p>
        ) : (
          <ul className="plain-list">
            {yara.map((match) => (
              <li key={`${match.namespace ?? ""}:${match.rule_name}`}>
                <code>{match.rule_name}</code>
                {match.namespace && <span className="muted"> {match.namespace}</span>}
                {match.tags.length > 0 && <span className="muted"> {match.tags.join(", ")}</span>}
                <YaraMetadata data={match.metadata} />
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h3>Suspicious strings ({strings.length})</h3>
        {strings.length === 0 ? (
          <p className="muted">None found.</p>
        ) : (
          <ul className="plain-list">
            {strings.map((s, i) => (
              <li key={i}>
                <span className="muted">{s.category.replace("_", " ")}</span> <code>{s.value}</code>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
