// src/types/fixtures.ts
import type { ScanCorrelation, ScanReport } from "./index";

export const uploadedElfReport = {
  id: "983d64fe-3861-40e5-8d76-5920ec3b85f1",
  file_name: "sample.elf",
  file_size: 120,
  status: "completed",
  hashes: {
    md5: "db6d00834ca44c176c6a0fc641ff0898",
    sha1: "3d1ceba5a902d4e8e94843db3860edc5686f9cce",
    sha256: "5f85ec44fae21a3b9af14143a05f04efc962d68fb41b50396f08b7045057f80f",
    blake3: "72508eed42b0a8a9475b6d6161eb70a8839b7c3efe2d7673769f1f657ffebf38",
    tlsh: null,
  },
  metadata: {
    mime_type: "application/x-executable",
    format: {
      type: "executable",
      format: "ELF",
      entry_point: 4194424,
      machine: "Advanced Micro Devices X86-64",
      compile_time: null,
      imports: [],
      exports: [],
      sections: [],
    },
  },
  yara_matches: [],
  suspicious_strings: [],
  severity: { score: 0, level: "clean", details: [] },
  scanned_at: "2026-10-19T14:41:41.212914620Z",
  error_message: null,
} satisfies ScanReport;

// A seeded row: no `severity` key at all.
export const failedReport = {
  id: "00000000-0000-0000-0000-00000000000f",
  file_name: "broken.exe",
  file_size: 1000,
  status: "failed",
  hashes: { md5: "", sha1: "", sha256: "", blake3: "", tlsh: null },
  metadata: { mime_type: "unknown", format: { type: "generic" } },
  yara_matches: [],
  suspicious_strings: [],
  scanned_at: "2026-09-28T18:28:37.170580Z",
  error_message: "hashing failed: test row",
} satisfies ScanReport;

export const correlations = [
  {
    other_id: "00000000-0000-0000-0000-00000000000b",
    score: 100,
    reasons: ["Identical SHA-256 hash"],
  },
  {
    other_id: "00000000-0000-0000-0000-00000000000c",
    score: 67,
    reasons: ["1 shared YARA rule(s) (+20)", "Same format family: Generic (+10)"],
  },
] satisfies ScanCorrelation[];
