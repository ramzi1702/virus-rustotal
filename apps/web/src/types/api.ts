// src/types/api.ts
// One alias per endpoint, so a backend change (e.g. paginating GET /scans in ticket 10)
// only touches this file.
import type { ScanCorrelation } from "./correlation";
import type { ScanReport, ScanStatus, SeverityLevel } from "./scan";

export type ListScansResponse = ScanReport[];
export type GetScanResponse = ScanReport;
export type UploadScanResponse = ScanReport;
export type ScanCorrelationsResponse = ScanCorrelation[];

// ---- Options of GET /scans ------------------------------------------------
// Mirrors ListParams in crates/vt-api/src/routes/scans.rs. Keep both in sync.

export const SORT_FIELDS = ["scanned_at", "file_name", "file_size", "severity_score"] as const;
export type SortField = (typeof SORT_FIELDS)[number];

export const SORT_ORDERS = ["asc", "desc"] as const;
export type SortOrder = (typeof SORT_ORDERS)[number];

export interface ListScansQuery {
  /** Number of scans to return (1 to 500, the API default is 100). */
  limit?: number;
  /** Number of scans to skip. */
  offset?: number;
  sort?: SortField;
  order?: SortOrder;
  status?: ScanStatus;
  severity?: SeverityLevel;
  /** Text to look for in the file name, ignoring upper/lower case. */
  q?: string;
  /** Only the scans of the signed-in user. The API needs a token for this. */
  mine?: boolean;
}

/** One page of the scan list, with the number of scans that match the filters. */
export interface ScanPage {
  scans: ListScansResponse;
  /** All matching scans, not only the ones on this page. Read from the X-Total-Count header. */
  total: number;
}
