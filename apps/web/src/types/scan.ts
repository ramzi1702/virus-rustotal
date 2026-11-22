// src/types/scan.ts
// Mirrors crates/vt-core/src/models.rs. Keep both in sync.

/** UUID serialized as a string. */
export type ScanId = string;

/** ISO 8601 / RFC 3339 timestamp, e.g. "2026-10-19T14:41:41.212914620Z". */
export type IsoDateTime = string;

// Runtime lists are exported too, so UI code (filters, badges, ordering) can reuse them.
export const SCAN_STATUSES = ["pending", "processing", "completed", "failed"] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

/** Ordered from least to most severe. */
export const SEVERITY_LEVELS = ["clean", "low", "medium", "high", "critical"] as const;
export type SeverityLevel = (typeof SEVERITY_LEVELS)[number];

export const STRING_CATEGORIES = [
  "url",
  "ip_address",
  "email",
  "registry_key",
  "file_path",
  "suspicious_api",
] as const;
export type StringCategory = (typeof STRING_CATEGORIES)[number];

export interface FileHashes {
  md5: string;
  sha1: string;
  sha256: string;
  blake3: string;
  tlsh: string | null;
}

export interface YaraMatch {
  rule_name: string;
  namespace: string | null;
  tags: string[];
  /** Free-form JSON object attached to the rule. */
  metadata: Record<string, unknown>;
}

export interface SuspiciousString {
  category: StringCategory;
  value: string;
}

export interface ScanSeverity {
  /** 0 (clean) to 100 (critical). */
  score: number;
  level: SeverityLevel;
  details: string[];
}

// ---- Format-specific metadata ---------------------------------------------

export interface BinarySection {
  name: string;
  virtual_size: number;
  raw_size: number;
  /** Usually 0.0 to 8.0. */
  entropy: number;
}

export interface BinaryMetadata {
  /** "PE", "ELF", "Mach-O"... */
  format: string;
  entry_point: number | null;
  machine: string | null;
  compile_time: IsoDateTime | null;
  imports: string[];
  exports: string[];
  sections: BinarySection[];
}

export interface PdfMetadata {
  version: string;
  page_count: number | null;
  title: string | null;
  author: string | null;
  is_encrypted: boolean;
}

export interface ZipMemberInfo {
  path: string;
  size: number;
  is_directory: boolean;
}

export interface ZipMetadata {
  file_count: number;
  total_uncompressed_size: number;
  files: ZipMemberInfo[];
}

export interface ImageMetadata {
  width: number;
  height: number;
  color_type: string;
}

/** Discriminated union on `type` (serde internally-tagged enum, fields flattened). */
export type FormatMetadata =
  | ({ type: "executable" } & BinaryMetadata)
  | ({ type: "pdf" } & PdfMetadata)
  | ({ type: "zip" } & ZipMetadata)
  | ({ type: "image" } & ImageMetadata)
  | { type: "generic" };

export type FormatType = FormatMetadata["type"];

export interface FileMetadata {
  mime_type: string;
  format: FormatMetadata;
}

// ---- Type guards -----------------------------------------------------------

export const isExecutable = (
  f: FormatMetadata,
): f is Extract<FormatMetadata, { type: "executable" }> => f.type === "executable";
export const isPdf = (f: FormatMetadata): f is Extract<FormatMetadata, { type: "pdf" }> =>
  f.type === "pdf";
export const isZip = (f: FormatMetadata): f is Extract<FormatMetadata, { type: "zip" }> =>
  f.type === "zip";
export const isImage = (f: FormatMetadata): f is Extract<FormatMetadata, { type: "image" }> =>
  f.type === "image";
export const isGeneric = (f: FormatMetadata): f is Extract<FormatMetadata, { type: "generic" }> =>
  f.type === "generic";

// ---- Main model --------------------------------------------------------------

export interface ScanReport {
  id: ScanId;
  file_name: string;
  file_size: number;
  status: ScanStatus;
  hashes: FileHashes;
  metadata: FileMetadata;
  yara_matches: YaraMatch[];
  suspicious_strings: SuspiciousString[];
  /** Absent (not null) when no severity was computed, e.g. failed or legacy scans. */
  severity?: ScanSeverity;
  scanned_at: IsoDateTime;
  error_message: string | null;
  /**
   * Set by GET /scans and GET /scans/{id} (VR-104): true when the signed-in user uploaded
   * this scan, so they may delete it. Absent on other responses, e.g. the upload's.
   */
  is_mine?: boolean;
}
