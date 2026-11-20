// src/components/scan/RelatedScans.tsx
// "Related scans" block of the detail page. It loads on its own, so if this request fails
// the rest of the page still works.
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getScanCorrelations } from "../../lib/api";
import { EmptyState, ErrorMessage, Loading } from "../ui/States";
import type { ScanCorrelation } from "../../types";

type Loaded = { id: string; related: ScanCorrelation[] } | { id: string; error: string };

export default function RelatedScans({ scanId }: { scanId: string }) {
  const [loaded, setLoaded] = useState<Loaded | null>(null);

  useEffect(() => {
    let active = true; // ignore the answer if the user moved to another scan
    getScanCorrelations(scanId)
      .then((related) => {
        if (active) setLoaded({ id: scanId, related });
      })
      .catch((err: Error) => {
        if (active) setLoaded({ id: scanId, error: err.message });
      });
    return () => {
      active = false;
    };
  }, [scanId]);

  // An answer that belongs to a previous scan counts as "still loading".
  const ready = loaded && loaded.id === scanId ? loaded : null;

  let content;
  if (ready === null) {
    content = <Loading label="Looking for related scans..." />;
  } else if ("error" in ready) {
    content = <ErrorMessage message={ready.error} />;
  } else if (ready.related.length === 0) {
    content = (
      <EmptyState>
        <p>No related scans found.</p>
      </EmptyState>
    );
  } else {
    content = (
      <ul className="plain-list">
        {ready.related.map((item) => (
          <li key={item.other_id}>
            <Link to={`/scans/${item.other_id}`}>
              <code>{item.other_id}</code>
            </Link>{" "}
            <strong>{item.score}/100</strong>
            <span className="muted"> {item.reasons.join(", ")}</span>
          </li>
        ))}
      </ul>
    );
  }

  return (
    <section className="card">
      <h3>Related scans</h3>
      {content}
    </section>
  );
}
