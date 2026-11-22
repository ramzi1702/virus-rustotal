// src/components/history/Pagination.tsx
// "Showing 21 to 40 of 57" and the Previous / Next buttons.
import { PAGE_SIZE, pageCountFor } from "../../lib/history";

type Props = {
  /** Current page, starting at 1. */
  page: number;
  /** Number of scans that match the filters, all pages included. */
  total: number;
  /** Number of scans shown on this page. */
  shown: number;
  onPage: (page: number) => void;
};

export default function Pagination({ page, total, shown, onPage }: Props) {
  const pageCount = pageCountFor(total);
  const first = (page - 1) * PAGE_SIZE + 1;
  const last = (page - 1) * PAGE_SIZE + shown;

  return (
    <nav className="pagination" aria-label="Pagination">
      <p className="muted">
        Showing {first} to {last} of {total}
      </p>
      {pageCount > 1 && (
        <div className="pagination__buttons">
          <button
            type="button"
            className="button button--ghost"
            disabled={page <= 1}
            onClick={() => onPage(page - 1)}
          >
            Previous
          </button>
          <span className="muted">
            Page {page} of {pageCount}
          </span>
          <button
            type="button"
            className="button button--ghost"
            disabled={page >= pageCount}
            onClick={() => onPage(page + 1)}
          >
            Next
          </button>
        </div>
      )}
    </nav>
  );
}
