// Tests of the fetch wrapper. fetch and localStorage are replaced by stubs,
// so no server or browser is needed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, deleteAnonymousScans, getScan, listScans } from "./api";
import { setUnauthorizedHandler } from "./auth";

const fetchMock = vi.fn<typeof fetch>();

function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear: () => data.clear(),
    getItem: (key) => data.get(key) ?? null,
    key: (index) => [...data.keys()][index] ?? null,
    removeItem: (key) => void data.delete(key),
    setItem: (key, value) => void data.set(key, String(value)),
  };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("localStorage", memoryStorage());
});

afterEach(() => {
  fetchMock.mockReset();
  vi.unstubAllGlobals();
  setUnauthorizedHandler(null);
});

describe("listScans", () => {
  it("builds the query string and reads X-Total-Count", async () => {
    fetchMock.mockResolvedValue(json([{ id: "a" }], 200, { "X-Total-Count": "42" }));

    const page = await listScans({ limit: 20, offset: 40, q: "  eicar ", mine: true });

    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/scans");
    expect(url.searchParams.get("limit")).toBe("20");
    expect(url.searchParams.get("offset")).toBe("40");
    expect(url.searchParams.get("q")).toBe("eicar");
    expect(url.searchParams.get("mine")).toBe("true");
    expect(page).toEqual({ scans: [{ id: "a" }], total: 42 });
  });

  it("treats 204 No Content as an empty list", async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    expect(await listScans()).toEqual({ scans: [], total: 0 });
  });

  it("sends no query string without options", async () => {
    fetchMock.mockResolvedValue(json([]));
    await listScans();
    expect(new URL(String(fetchMock.mock.calls[0][0])).search).toBe("");
  });
});

describe("errors", () => {
  it("uses the API's error message", async () => {
    fetchMock.mockResolvedValue(json({ error: "scan not found" }, 404));

    const error = await getScan("missing").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 404, message: "scan not found" });
  });

  it("falls back to a generic message when the body is not JSON", async () => {
    fetchMock.mockResolvedValue(new Response("oops", { status: 500 }));
    await expect(getScan("x")).rejects.toMatchObject({
      status: 500,
      message: "Request failed (500)",
    });
  });

  it("reports a network failure as status 0", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(getScan("x")).rejects.toMatchObject({ status: 0 });
  });
});

describe("session token", () => {
  it("sends the stored token as a Bearer header", async () => {
    localStorage.setItem("vt_token", "abc123");
    fetchMock.mockResolvedValue(json({ deleted: 3 }));

    expect(await deleteAnonymousScans()).toBe(3);
    const headers = new Headers(fetchMock.mock.calls[0][1]?.headers);
    expect(headers.get("Authorization")).toBe("Bearer abc123");
  });

  it("forgets a rejected token and tells the app", async () => {
    localStorage.setItem("vt_token", "expired");
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    fetchMock.mockResolvedValue(json({ error: "invalid token" }, 401));

    await expect(getScan("x")).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledOnce();
    expect(localStorage.getItem("vt_token")).toBeNull();
  });

  it("does not report 401 when no token was sent", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    fetchMock.mockResolvedValue(json({ error: "login required" }, 401));

    await expect(getScan("x")).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});
