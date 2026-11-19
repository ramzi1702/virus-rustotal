// src/types/url.ts
// Mirrors UrlReport in crates/vt-api/src/url_check/mod.rs. Keep both in sync.
import type { ScanSeverity } from "./scan";

export interface SecurityHeaders {
  present: string[];
  missing: string[];
}

export interface UrlIndicators {
  urls: string[];
  ips: string[];
  domains: string[];
}

export interface UrlReport {
  /** The URL as submitted. */
  url: string;
  /** Where the redirects ended up. */
  final_url: string;
  /** Each redirect destination that was followed, in order. */
  redirects: string[];
  http_status: number;
  https: boolean;
  server: string | null;
  security_headers: SecurityHeaders;
  indicators: UrlIndicators;
  severity: ScanSeverity;
  /** ISO 8601 timestamp. */
  checked_at: string;
}
