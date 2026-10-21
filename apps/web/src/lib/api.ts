// src/lib/api.ts
// Small wrapper around fetch for talking to the vt-api backend.
// Every call goes through request(), so error handling lives in one place.
import type { ListScansResponse } from "../types/api";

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
 * Sends a request to the API and returns the parsed JSON body.
 *
 * A 204 (No Content) answer returns `undefined`: the backend uses it for
 * "nothing to send", for example when the scan list is empty.
 */
async function request<T>(path: string): Promise<T | undefined> {
  let response: Response;
  try {
    response = await fetch(`${BASE_URL}${path}`);
  } catch {
    // fetch only rejects on a network-level failure (server down, CORS, ...).
    throw new ApiError(0, "Cannot reach the server. Is the API running?");
  }

  if (response.status === 204) {
    return undefined;
  }

  if (!response.ok) {
    // The API reports errors as { "error": "message" }.
    const body = await response.json().catch(() => null);
    const message = body?.error ?? `Request failed (${response.status})`;
    throw new ApiError(response.status, message);
  }

  return (await response.json()) as T;
}

/** GET /scans - all scan reports, newest first. Empty list when there are none. */
export async function listScans(): Promise<ListScansResponse> {
  const reports = await request<ListScansResponse>("/scans");
  return reports ?? [];
}
