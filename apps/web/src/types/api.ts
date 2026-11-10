// src/types/api.ts
// One alias per endpoint, so a backend change (e.g. paginating GET /scans in ticket 10)
// only touches this file.
import type { ScanCorrelation } from "./correlation";
import type { ScanReport } from "./scan";

export type ListScansResponse = ScanReport[];
export type GetScanResponse = ScanReport;
export type UploadScanResponse = ScanReport;
export type ScanCorrelationsResponse = ScanCorrelation[];
