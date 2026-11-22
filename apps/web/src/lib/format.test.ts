import { describe, expect, it } from "vitest";
import { formatBytes, formatDate } from "./format";

describe("formatBytes", () => {
  it("keeps small sizes in bytes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
  });

  it("switches to KB, MB and GB with one decimal", () => {
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(45056)).toBe("44.0 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(formatBytes(3.5 * 1024 ** 3)).toBe("3.5 GB");
  });

  it("stays in GB for very large sizes", () => {
    expect(formatBytes(2048 * 1024 ** 3)).toBe("2048.0 GB");
  });
});

describe("formatDate", () => {
  it("returns the input unchanged when it is not a date", () => {
    expect(formatDate("not a date")).toBe("not a date");
  });

  it("formats a valid ISO timestamp", () => {
    const iso = "2026-11-22T13:40:16Z";
    expect(formatDate(iso)).toBe(new Date(iso).toLocaleString());
  });
});
