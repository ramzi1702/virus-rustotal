// src/pages/ScansPage.tsx
// Scan history: every scan ever made, or just the signed-in user's own, with search,
// filters, sort and paging.
// What the page shows is decided by the URL (see lib/history.ts), and the list
// is loaded again each time the URL changes.
import { useEffect, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { deleteAnonymousScans, listScans } from "../lib/api";
import { useAuth } from "../lib/authContext";
import {
  hasActiveFilters,
  pageCountFor,
  readFilters,
  toApiQuery,
  writeFilters,
} from "../lib/history";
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
  const { user, loading: authLoading } = useAuth();
  const userId = user?.id ?? null;
  const urlKey = searchParams.toString();
  // The list depends on the URL and on who is signed in.
  const key = `${urlKey}|${userId ?? ""}`;
  const filters = readFilters(searchParams);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  // Bumped after a deletion to load the same view again.
  const [reloadCount, setReloadCount] = useState(0);
  // "x was deleted": from this list, or from the detail page that sent us here.
  const location = useLocation();
  const [deletedName, setDeletedName] = useState<string | null>(null);
  const deletedFromDetail = (location.state as { deleted?: string } | null)?.deleted ?? null;
  const notice = deletedName ?? deletedFromDetail;
  // Result of "Delete all anonymous scans" (admin only).
  const [adminMessage, setAdminMessage] = useState<string | null>(null);

  // Load the list each time the URL changes (search, filter, sort or page), or the user does.
  useEffect(() => {
    let active = true; // ignore the answer if the view changed before it arrived
    const current = readFilters(new URLSearchParams(urlKey));
    const viewKey = `${urlKey}|${userId ?? ""}`;

    // "My scans" needs an account. The page tells the user to log in instead.
    if (current.mine && userId === null) {
      return;
    }

    listScans(toApiQuery(current))
      .then((page) => {
        if (!active) return;

        const lastPage = pageCountFor(page.total);
        if (page.scans.length === 0 && page.total > 0 && current.page > lastPage) {
          // This page does not exist (any more): go to the last one.
          setSearchParams(writeFilters({ ...current, page: lastPage }), { replace: true });
          return;
        }
        setLoaded({ key: viewKey, page });
      })
      .catch((err: Error) => {
        if (active) setLoaded({ key: viewKey, error: err.message });
      });

    return () => {
      active = false;
    };
  }, [urlKey, userId, setSearchParams, reloadCount]);

  /** Changing the search, a filter or the sort goes back to the first page. */
  function update(changes: Partial<HistoryFilters>) {
    setSearchParams(writeFilters({ ...filters, page: 1, ...changes }));
  }

  /** Admin only: deletes every scan that has no owner, after a confirmation. */
  async function removeAnonymous() {
    if (!window.confirm("Delete ALL anonymous scans? This cannot be undone.")) return;
    try {
      const deleted = await deleteAnonymousScans();
      setAdminMessage(`${deleted} anonymous scan(s) deleted.`);
      setReloadCount((n) => n + 1);
    } catch (err) {
      setAdminMessage((err as Error).message);
    }
  }

  function clearFilters() {
    update({ q: "", status: "", severity: "" });
  }

  // The answer only counts if it is for the URL we are on now.
  const ready = loaded !== null && loaded.key === key ? loaded : null;

  let content;
  if (filters.mine && user === null) {
    // Also covers a user who logs out while looking at their own scans: nothing stale stays.
    content = authLoading ? (
      <Loading label="Checking your session..." />
    ) : (
      <EmptyState>
        <p>Log in to see your scans.</p>
        <Link to="/login">Log in</Link>
      </EmptyState>
    );
  } else if (ready === null) {
    content = <Loading label="Loading scans..." />;
  } else if (ready.error) {
    content = <ErrorMessage message={ready.error} />;
  } else if (!ready.page || ready.page.scans.length === 0) {
    content = hasActiveFilters(filters) ? (
      <EmptyState>
        <p>No scan matches these filters.</p>
      </EmptyState>
    ) : filters.mine ? (
      <EmptyState>
        <p>You have not scanned anything yet.</p>
        <Link to="/scans/upload">Upload a file to start your history</Link>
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
        <ScansTable
          scans={ready.page.scans}
          onDeleted={(fileName) => {
            setDeletedName(fileName);
            setReloadCount((count) => count + 1);
          }}
        />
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
        canFilterMine={user !== null}
        canClear={hasActiveFilters(filters)}
        onChange={update}
        onClear={clearFilters}
      />
      {notice && (
        <p className="notice" role="status">
          “{notice}” was deleted.
        </p>
      )}
      {user?.is_admin && (
        <div className="admin-bar">
          <button type="button" className="button button--danger" onClick={removeAnonymous}>
            Delete all anonymous scans
          </button>
          {adminMessage && <span className="muted">{adminMessage}</span>}
        </div>
      )}
      {content}
    </div>
  );
}
