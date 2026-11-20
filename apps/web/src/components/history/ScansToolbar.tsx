// src/components/history/ScansToolbar.tsx
// Search box, filters and sort menu of the scan history page.
import { useState } from "react";
import type { FormEvent } from "react";
import { STATUS_LABELS } from "../../lib/scan";
import { SORT_CHOICES, activeFilterCount, sortChoiceValue } from "../../lib/history";
import type { HistoryFilters } from "../../lib/history";
import { SCAN_STATUSES, SEVERITY_LEVELS } from "../../types/scan";

type Props = {
  filters: HistoryFilters;
  /** Offer the choice between all scans and the user's own. Only for a signed-in user. */
  canFilterMine: boolean;
  /** Show the Clear button: something narrows the list. */
  canClear: boolean;
  onChange: (changes: Partial<HistoryFilters>) => void;
  onClear: () => void;
};

/** "critical" becomes "Critical". */
function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

<<<<<<< HEAD
export default function ScansToolbar({
  filters,
  canFilterMine,
  canClear,
  onChange,
  onClear,
}: Props) {
=======
export default function ScansToolbar({ filters, canClear, onChange, onClear }: Props) {
  // On narrow screens Status, Severity and Sort fold into a "Filters" panel (CSS hides
  // the toggle on wider ones). It starts open when one of them is already set, so a
  // filtered list never hides why it is filtered.
  const activeCount = activeFilterCount(filters);
  const [filtersOpen, setFiltersOpen] = useState(activeCount > 0);

>>>>>>> vt-web
  // The search text is applied when the form is sent (Enter or the button),
  // not on every key press, so the list does not reload while typing.
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    onChange({ q: String(data.get("q") ?? "").trim() });
  }

  return (
    <form className="toolbar" onSubmit={onSubmit} role="search">
      <label className="field field--grow">
        <span>Search</span>
        {/* The key makes the input start again from the URL when the search is cleared. */}
        <input
          key={filters.q}
          type="search"
          name="q"
          defaultValue={filters.q}
          placeholder="File name"
        />
      </label>

<<<<<<< HEAD
      {canFilterMine && (
        <label className="field">
          <span>Show</span>
          <select
            value={filters.mine ? "mine" : "all"}
            onChange={(event) => onChange({ mine: event.target.value === "mine" })}
          >
            <option value="all">All scans</option>
            <option value="mine">My scans</option>
          </select>
        </label>
      )}

      <label className="field">
        <span>Status</span>
        <select
          value={filters.status}
          onChange={(event) => onChange({ status: event.target.value as HistoryFilters["status"] })}
        >
          <option value="">All</option>
          {SCAN_STATUSES.map((status) => (
            <option key={status} value={status}>
              {STATUS_LABELS[status]}
            </option>
          ))}
        </select>
      </label>
=======
      <button
        type="button"
        className="button button--ghost toolbar__toggle"
        aria-expanded={filtersOpen}
        aria-controls="scan-filters"
        onClick={() => setFiltersOpen((open) => !open)}
      >
        Filters{activeCount > 0 ? ` (${activeCount})` : ""}
      </button>
>>>>>>> vt-web

      <div
        id="scan-filters"
        className={`toolbar__filters ${filtersOpen ? "toolbar__filters--open" : ""}`}
      >
        <label className="field">
          <span>Status</span>
          <select
            value={filters.status}
            onChange={(event) => onChange({ status: event.target.value as HistoryFilters["status"] })}
          >
            <option value="">All</option>
            {SCAN_STATUSES.map((status) => (
              <option key={status} value={status}>
                {STATUS_LABELS[status]}
              </option>
            ))}
          </select>
        </label>

        <label className="field">
          <span>Severity</span>
          <select
            value={filters.severity}
            onChange={(event) =>
              onChange({ severity: event.target.value as HistoryFilters["severity"] })
            }
          >
            <option value="">All</option>
            {SEVERITY_LEVELS.map((level) => (
              <option key={level} value={level}>
                {capitalize(level)}
              </option>
            ))}
          </select>
        </label>

        <label className="field">
          <span>Sort by</span>
          <select
            value={sortChoiceValue(filters.sort, filters.order)}
            onChange={(event) => {
              const choice = SORT_CHOICES.find(
                (item) => sortChoiceValue(item.sort, item.order) === event.target.value,
              );
              if (choice) {
                onChange({ sort: choice.sort, order: choice.order });
              }
            }}
          >
            {SORT_CHOICES.map((choice) => (
              <option key={choice.label} value={sortChoiceValue(choice.sort, choice.order)}>
                {choice.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      <button type="submit" className="button toolbar__submit">
        Search
      </button>
      {canClear && (
        <button type="button" className="button button--ghost toolbar__clear" onClick={onClear}>
          Clear
        </button>
      )}
    </form>
  );
}
