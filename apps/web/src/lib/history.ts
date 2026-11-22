// src/lib/history.ts
// State of the scan history page: search, filters, sort and page.
// It lives in the URL (?q=...&status=...), so a refresh, the back button
// or a copied link always shows the same view.
import { SORT_FIELDS, SORT_ORDERS } from "../types/api";
import type { ListScansQuery, SortField, SortOrder } from "../types/api";
import { SCAN_STATUSES, SEVERITY_LEVELS } from "../types/scan";
import type { ScanStatus, SeverityLevel } from "../types/scan";

/** Number of scans shown on one page. */
export const PAGE_SIZE = 20;

const DEFAULT_SORT: SortField = "scanned_at";
const DEFAULT_ORDER: SortOrder = "desc";

export interface HistoryFilters {
  /** Text searched in the file name. */
  q: string;
  /** Empty string means "all statuses". */
  status: ScanStatus | "";
  /** Empty string means "all severities". */
  severity: SeverityLevel | "";
  sort: SortField;
  order: SortOrder;
  /** Show only the signed-in user's scans. */
  mine: boolean;
  /** Starts at 1. */
  page: number;
}

/** The choices of the "Sort by" menu: a column and a direction. */
export const SORT_CHOICES: { label: string; sort: SortField; order: SortOrder }[] = [
  { label: "Newest first", sort: "scanned_at", order: "desc" },
  { label: "Oldest first", sort: "scanned_at", order: "asc" },
  { label: "Name A to Z", sort: "file_name", order: "asc" },
  { label: "Name Z to A", sort: "file_name", order: "desc" },
  { label: "Largest first", sort: "file_size", order: "desc" },
  { label: "Smallest first", sort: "file_size", order: "asc" },
  { label: "Most severe first", sort: "severity_score", order: "desc" },
  { label: "Least severe first", sort: "severity_score", order: "asc" },
];

/** Value used by the "Sort by" menu for one choice, e.g. "file_name:asc". */
export function sortChoiceValue(sort: SortField, order: SortOrder): string {
  return `${sort}:${order}`;
}

/** Returns the allowed value equal to `value`, or undefined if there is none. */
function pick<T extends string>(value: string | null, allowed: readonly T[]): T | undefined {
  return allowed.find((item) => item === value);
}

/** Reads the filters from the URL. A value that is not allowed is ignored. */
export function readFilters(params: URLSearchParams): HistoryFilters {
  const page = Number(params.get("page"));

  return {
    q: params.get("q") ?? "",
    status: pick(params.get("status"), SCAN_STATUSES) ?? "",
    severity: pick(params.get("severity"), SEVERITY_LEVELS) ?? "",
    sort: pick(params.get("sort"), SORT_FIELDS) ?? DEFAULT_SORT,
    order: pick(params.get("order"), SORT_ORDERS) ?? DEFAULT_ORDER,
    mine: params.get("mine") === "1",
    page: Number.isInteger(page) && page > 1 ? page : 1,
  };
}

/** Writes the filters to URL parameters, leaving out what is the default. */
export function writeFilters(filters: HistoryFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.q) params.set("q", filters.q);
  if (filters.status) params.set("status", filters.status);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.mine) params.set("mine", "1");
  if (filters.sort !== DEFAULT_SORT) params.set("sort", filters.sort);
  if (filters.order !== DEFAULT_ORDER) params.set("order", filters.order);
  if (filters.page > 1) params.set("page", String(filters.page));
  return params;
}

/** Turns the filters into the options of GET /scans. */
export function toApiQuery(filters: HistoryFilters): ListScansQuery {
  return {
    limit: PAGE_SIZE,
    offset: (filters.page - 1) * PAGE_SIZE,
    sort: filters.sort,
    order: filters.order,
    status: filters.status || undefined,
    severity: filters.severity || undefined,
    q: filters.q,
    mine: filters.mine || undefined,
  };
}

/**
 * True when the search or one of the filters narrows the list. "My scans" is not counted:
 * it chooses which list to look at, it does not narrow a search, so Clear leaves it alone.
 */
export function hasActiveFilters(filters: HistoryFilters): boolean {
  return filters.q.trim() !== "" || filters.status !== "" || filters.severity !== "";
}

/**
 * Number of settings in the "Filters" panel that differ from the default:
 * "My scans", status, severity and sort order. The search text is not counted,
 * it stays visible. (Unlike hasActiveFilters, "My scans" counts here: it is a
 * setting in the panel, and the panel must open to show it.)
 */
export function activeFilterCount(filters: HistoryFilters): number {
  let count = 0;
  if (filters.mine) count += 1;
  if (filters.status !== "") count += 1;
  if (filters.severity !== "") count += 1;
  if (filters.sort !== DEFAULT_SORT || filters.order !== DEFAULT_ORDER) count += 1;
  return count;
}

/** Number of pages needed for `total` scans. There is always at least one. */
export function pageCountFor(total: number): number {
  return Math.max(1, Math.ceil(total / PAGE_SIZE));
}
