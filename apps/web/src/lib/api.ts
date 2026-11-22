// src/lib/api.ts
// Small wrapper around fetch for talking to the vt-api backend.
// Every call goes through request(), so error handling lives in one place.
import type {
  GetScanResponse,
  ListScansQuery,
  ListScansResponse,
  ScanCorrelationsResponse,
  ScanPage,
  UploadScanResponse,
} from "../types/api";
import type { LoginResponse, User } from "../types/auth";
import type { FileLeaderboard, Metric, Period, UserLeaderboard } from "../types/leaderboard";
import type { UrlReport } from "../types/url";
import { getToken, notifyUnauthorized } from "./auth";

// Set at build time by Vite from VITE_API_URL. Falls back to the local API port.
const BASE_URL = import.meta.env.VITE_API_URL ?? "http://localhost:9001";

/** Thrown when the API answers with a non-2xx status. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/**
 * Sends a request to the API and returns the response, or throws an ApiError
 * when the server cannot be reached or answers with an error status.
 */
async function send(path: string, init?: RequestInit): Promise<Response> {
  // A signed-in user's token goes with every request, so the API knows who is asking.
  // The Content-Type is left alone: for an upload the browser sets it, with its boundary.
  const headers = new Headers(init?.headers);
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(`${BASE_URL}${path}`, { ...init, headers });
  } catch {
    // fetch only rejects on a network-level failure (server down, CORS, ...).
    throw new ApiError(0, "Cannot reach the server. Is the API running?");
  }

  if (!response.ok) {
    // The server no longer accepts our token: it expired, or the session was ended.
    if (response.status === 401 && token) {
      notifyUnauthorized();
    }

    // The API reports errors as { "error": "message" }.
    const body = await response.json().catch(() => null);
    const message = body?.error ?? `Request failed (${response.status})`;
    throw new ApiError(response.status, message);
  }

  return response;
}

/**
 * Sends a request to the API and returns the parsed JSON body.
 *
 * A 204 (No Content) answer returns `undefined`: the backend uses it for
 * "nothing to send", for example when the scan list is empty.
 */
async function request<T>(path: string, init?: RequestInit): Promise<T | undefined> {
  const response = await send(path, init);

  if (response.status === 204) {
    return undefined;
  }

  return (await response.json()) as T;
}

/** Builds the query string of GET /scans, leaving out the options that are not set. */
function listQueryString(query: ListScansQuery): string {
  const params = new URLSearchParams();
  if (query.limit !== undefined) params.set("limit", String(query.limit));
  if (query.offset !== undefined) params.set("offset", String(query.offset));
  if (query.sort) params.set("sort", query.sort);
  if (query.order) params.set("order", query.order);
  if (query.status) params.set("status", query.status);
  if (query.severity) params.set("severity", query.severity);
  if (query.mine) params.set("mine", "true");

  const text = query.q?.trim();
  if (text) params.set("q", text);

  const queryString = params.toString();
  return queryString ? `?${queryString}` : "";
}

/**
 * GET /scans - one page of scan reports, with the total number of matching scans.
 * Without options the API returns the newest scans first.
 */
export async function listScans(query: ListScansQuery = {}): Promise<ScanPage> {
  const response = await send(`/scans${listQueryString(query)}`);
  const scans = response.status === 204 ? [] : ((await response.json()) as ListScansResponse);

  // The API puts the number of matching scans, all pages included, in X-Total-Count.
  // Without it (an older API), the best we know is what we just received.
  const header = response.headers.get("X-Total-Count");
  const total = header === null ? scans.length : Number(header);

  return { scans, total };
}

/** GET /scans/{id} - one scan report. Throws an ApiError with status 404 if it does not exist. */
export async function getScan(id: string): Promise<GetScanResponse> {
  const report = await request<GetScanResponse>(`/scans/${encodeURIComponent(id)}`);
  return report as GetScanResponse;
}

/** GET /scans/{id}/correlations - the scans that look like this one, best match first. */
export async function getScanCorrelations(id: string): Promise<ScanCorrelationsResponse> {
  const related = await request<ScanCorrelationsResponse>(
    `/scans/${encodeURIComponent(id)}/correlations`,
  );
  return related as ScanCorrelationsResponse;
}

/**
 * DELETE /scans/{id} - deletes one of the signed-in user's scans.
 * Throws an ApiError: 401 without a valid session, 403 for someone else's scan,
 * 404 when it does not exist (any more).
 */
export async function deleteScan(id: string): Promise<void> {
  await send(`/scans/${encodeURIComponent(id)}`, { method: "DELETE" });
}

/**
 * POST /scans/upload - sends one file to be scanned and returns its report.
 *
 * The file is sent as multipart form data under the field name "file". We do not
 * set the Content-Type header on purpose: the browser adds it with the boundary
 * that multipart needs.
 */
export async function uploadScan(file: File): Promise<UploadScanResponse> {
  const form = new FormData();
  form.append("file", file);

  const report = await request<UploadScanResponse>("/scans/upload", {
    method: "POST",
    body: form,
  });

  // A successful upload always returns the created report (HTTP 201 with a body).
  return report as UploadScanResponse;
}

/** POST /auth/register - creates an account. The caller then logs in with it. */
export async function registerAccount(
  name: string,
  email: string,
  password: string,
): Promise<User> {
  const user = await request<User>("/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, email, password }),
  });
  return user as User;
}

/** POST /auth/login - checks the credentials and returns a session token and the user. */
export async function loginAccount(email: string, password: string): Promise<LoginResponse> {
  const session = await request<LoginResponse>("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  return session as LoginResponse;
}

/** POST /auth/logout - ends the session of the stored token on the server. */
export async function logoutAccount(): Promise<void> {
  await send("/auth/logout", { method: "POST" });
}

/** GET /auth/me - the signed-in user. Throws an ApiError with status 401 if not signed in. */
export async function getMe(): Promise<User> {
  const user = await request<User>("/auth/me");
  return user as User;
}

/** GET /leaderboard/users - the top users, and the signed-in user's own rank. */
export async function getUserLeaderboard(metric: Metric, period: Period): Promise<UserLeaderboard> {
  const board = await request<UserLeaderboard>(
    `/leaderboard/users?metric=${metric}&period=${period}`,
  );
  return board as UserLeaderboard;
}

/** GET /leaderboard/files - the most dangerous files. */
export async function getFileLeaderboard(period: Period): Promise<FileLeaderboard> {
  const board = await request<FileLeaderboard>(`/leaderboard/files?period=${period}`);
  return board as FileLeaderboard;
}

/** DELETE /scans/anonymous - admin only. Removes every scan that has no owner. */
export async function deleteAnonymousScans(): Promise<number> {
  const answer = await request<{ deleted: number }>("/scans/anonymous", { method: "DELETE" });
  return (answer as { deleted: number }).deleted;
}

/**
 * POST /urls/check - inspects a website without running it and returns its report.
 * The backend fetches the page; the browser only sends the address.
 */
export async function checkUrl(url: string): Promise<UrlReport> {
  const report = await request<UrlReport>("/urls/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  return report as UrlReport;
}
