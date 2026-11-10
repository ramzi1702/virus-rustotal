// src/types/correlation.ts
import type { ScanId } from "./scan";

/** One related scan returned by GET /scans/{id}/correlations. */
export interface ScanCorrelation {
  other_id: ScanId;
  /** 0 to 100, higher means more similar. */
  score: number;
  /** Human-readable reasons, e.g. "Identical SHA-256 hash". */
  reasons: string[];
}
