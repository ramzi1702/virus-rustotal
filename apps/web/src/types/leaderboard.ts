// src/types/leaderboard.ts
// Mirrors the structs of crates/vt-api/src/routes/leaderboard.rs. Keep both in sync.

/** Time range of a leaderboard: the last 7 days, the last 30 days, or everything. */
export const PERIODS = ["week", "month", "all"] as const;
export type Period = (typeof PERIODS)[number];

/** What the users are ranked on. */
export type Metric = "scans" | "malware";

/** The three leaderboards of the page. */
export const BOARDS = ["scans", "malware", "files"] as const;
export type Board = (typeof BOARDS)[number];

/** One user in a ranking. */
export interface UserEntry {
  /** Starts at 1. Users with the same count share a rank. */
  rank: number;
  name: string;
  count: number;
  /** True for the signed-in user. */
  is_me: boolean;
}

export interface UserLeaderboard {
  entries: UserEntry[];
  /** The signed-in user's row, even outside the top. Null if not signed in or not ranked. */
  me: UserEntry | null;
}

/** One scan in the "most dangerous files" ranking. */
export interface FileEntry {
  rank: number;
  scan_id: string;
  file_name: string;
  /** 0 to 100. */
  score: number;
  level: string | null;
  /** Display name of the uploader, null for an anonymous scan. */
  owner: string | null;
}

export interface FileLeaderboard {
  entries: FileEntry[];
}
