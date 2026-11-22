// src/pages/UrlCheckPage.tsx
// Check a URL: the user enters a web address, the backend inspects it without running
// the page, and we show a verdict in the same shape as a file scan.
import { useState } from "react";
import type { FormEvent } from "react";
import { checkUrl } from "../lib/api";
import { ErrorMessage, Loading } from "../components/ui/States";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import type { UrlReport } from "../types";

export default function UrlCheckPage() {
  const [url, setUrl] = useState("");
  const [report, setReport] = useState<UrlReport | null>(null);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    const value = url.trim();
    if (!value || checking) {
      return;
    }
    setChecking(true);
    setError(null);
    setReport(null);
    try {
      setReport(await checkUrl(value));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setChecking(false);
    }
  }

  return (
    <div className="urlcheck">
      <form className="toolbar" onSubmit={onSubmit}>
        <label className="field field--grow">
          <span>Website address</span>
          <input
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            disabled={checking}
          />
        </label>
        <button type="submit" className="button" disabled={!url.trim() || checking}>
          {checking ? "Checking..." : "Check"}
        </button>
      </form>

      <p className="muted">
        The page is inspected, never run. Only http and https addresses are accepted.
      </p>

      {checking && <Loading label="Inspecting the website..." />}
      {error && <ErrorMessage message={error} />}
      {report && !checking && <UrlResult report={report} />}
    </div>
  );
}

function UrlResult({ report }: { report: UrlReport }) {
  const { severity } = report;

  return (
    <div className="detail">
      <section className="card">
        <h3>Verdict</h3>
        <div className="verdict">
          <SeverityBadge status="completed" severity={severity} />
          <span className="verdict__score">
            Score <strong>{severity.score}</strong>/100
          </span>
        </div>
        {severity.details.length > 0 ? (
          <ul className="verdict__details">
            {severity.details.map((detail) => (
              <li key={detail}>{detail}</li>
            ))}
          </ul>
        ) : (
          <p className="muted">Nothing suspicious found.</p>
        )}
      </section>

      <section className="card">
        <h3>Request</h3>
        <dl className="kv">
          <dt>Final URL</dt>
          <dd>{report.final_url}</dd>
          <dt>HTTP status</dt>
          <dd>{report.http_status}</dd>
          <dt>HTTPS</dt>
          <dd>{report.https ? "yes" : "no"}</dd>
          <dt>Server</dt>
          <dd>{report.server ?? "not reported"}</dd>
        </dl>
        {report.redirects.length > 0 && (
          <>
            <h4>Redirects ({report.redirects.length})</h4>
            <ol className="plain-list">
              {report.redirects.map((hop, i) => (
                <li key={i}>
                  <code>{hop}</code>
                </li>
              ))}
            </ol>
          </>
        )}
      </section>

      <section className="card">
        <h3>Security headers</h3>
        <dl className="kv">
          <dt>Present</dt>
          <dd>{report.security_headers.present.join(", ") || "none"}</dd>
          <dt>Missing</dt>
          <dd>{report.security_headers.missing.join(", ") || "none"}</dd>
        </dl>
      </section>

      {(report.indicators.urls.length > 0 ||
        report.indicators.domains.length > 0 ||
        report.indicators.ips.length > 0) && (
        <section className="card">
          <h3>Indicators found in the page</h3>
          <IndicatorList title="Domains" items={report.indicators.domains} />
          <IndicatorList title="IP addresses" items={report.indicators.ips} />
          <IndicatorList title="Links" items={report.indicators.urls} />
        </section>
      )}
    </div>
  );
}

function IndicatorList({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) {
    return null;
  }
  return (
    <details className="fold" open={items.length <= 10}>
      <summary>
        {title} ({items.length})
      </summary>
      <ul className="plain-list scroll-list">
        {items.map((item, i) => (
          <li key={i}>
            <code>{item}</code>
          </li>
        ))}
      </ul>
    </details>
  );
}
