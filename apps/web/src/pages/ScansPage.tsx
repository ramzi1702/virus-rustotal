// src/pages/ScansPage.tsx
// Scan history: every scan ever made, with search, filters, sort and paging.
// What the page shows is decided by the URL (see lib/history.ts), and the list
// is loaded again each time the URL changes.
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { listScans } from "../lib/api";
import { hasActiveFilters, pageCountFor, readFilters, toApiQuery, writeFilters } from "../lib/history";
import type { HistoryFilters } from "../lib/history";
import { EmptyState, ErrorMessage, Loading } from "../components/ui/States";
import Pagination from "../components/history/Pagination";
import ScansTable from "../components/history/ScansTable";
import ScansToolbar from "../components/history/ScansToolbar";
import type { ScanPage } from "../types/api";

/** The answer for one URL: a page of scans, or an error message. */
type Loaded = { key: string; page?: ScanPage; error?: string };

export default function ScansPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const key = searchParams.toString();
  const filters = readFilters(searchParams);
  const [loaded, setLoaded] = useState<Loaded | null>(null);

  // Load the list each time the URL changes (search, filter, sort or page).
  useEffect(() => {
    let active = true; // ignore the answer if the URL changed before it arrived
    const current = readFilters(new URLSearchParams(key));

    listScans(toApiQuery(current))
      .then((page) => {
        if (!active) return;

        const lastPage = pageCountFor(page.total);
        if (page.scans.length === 0 && page.total > 0 && current.page > lastPage) {
          // This page does not exist (any more): go to the last one.
          setSearchParams(writeFilters({ ...current, page: lastPage }), { replace: true });
          return;
        }
        setLoaded({ key, page });
      })
      .catch((err: Error) => {
        if (active) setLoaded({ key, error: err.message });
      });

    return () => {
      active = false;
    };
  }, [key, setSearchParams]);

  /** Changing the search, a filter or the sort goes back to the first page. */
  function update(changes: Partial<HistoryFilters>) {
    setSearchParams(writeFilters({ ...filters, page: 1, ...changes }));
  }

  function clearFilters() {
    update({ q: "", status: "", severity: "" });
  }

  // The answer only counts if it is for the URL we are on now.
  const ready = loaded !== null && loaded.key === key ? loaded : null;

  let content;
  if (ready === null) {
    content = <Loading label="Loading scans..." />;
  } else if (ready.error) {
    content = <ErrorMessage message={ready.error} />;
  } else if (!ready.page || ready.page.scans.length === 0) {
    content = hasActiveFilters(filters) ? (
      <EmptyState>
        <p>No scan matches these filters.</p>
      </EmptyState>
    ) : (
      <EmptyState>
        <p>No scans yet.</p>
        <Link to="/scans/upload">Upload a file to get started</Link>
      </EmptyState>
    );
  } else {
    content = (
      <>
        <ScansTable scans={ready.page.scans} />
        <Pagination
          page={filters.page}
          total={ready.page.total}
          shown={ready.page.scans.length}
          onPage={(page) => update({ page })}
        />
      </>
    );
  }

  return (
    <div className="history">
      <ScansToolbar
        filters={filters}
        canClear={hasActiveFilters(filters)}
        onChange={update}
        onClear={clearFilters}
      />
      {content}
    </div>
  );
}
