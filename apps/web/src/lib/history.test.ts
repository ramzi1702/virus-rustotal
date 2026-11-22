import { describe, expect, it } from "vitest";
import {
  activeFilterCount,
  hasActiveFilters,
  PAGE_SIZE,
  pageCountFor,
  readFilters,
  toApiQuery,
  writeFilters,
  type HistoryFilters,
} from "./history";

const DEFAULTS: HistoryFilters = {
  q: "",
  status: "",
  severity: "",
  sort: "scanned_at",
  order: "desc",
  mine: false,
  page: 1,
};

describe("readFilters", () => {
  it("returns the defaults for an empty URL", () => {
    expect(readFilters(new URLSearchParams())).toEqual(DEFAULTS);
  });

  it("reads every allowed value", () => {
    const params = new URLSearchParams(
      "q=eicar&status=completed&severity=high&sort=file_size&order=asc&mine=1&page=3",
    );
    expect(readFilters(params)).toEqual({
      q: "eicar",
      status: "completed",
      severity: "high",
      sort: "file_size",
      order: "asc",
      mine: true,
      page: 3,
    });
  });

  it("ignores values that are not allowed", () => {
    const params = new URLSearchParams(
      "status=bogus&severity=extreme&sort=hash&order=up&mine=yes&page=-2",
    );
    expect(readFilters(params)).toEqual(DEFAULTS);
  });

  it("falls back to page 1 for a non-integer page", () => {
    expect(readFilters(new URLSearchParams("page=2.5")).page).toBe(1);
    expect(readFilters(new URLSearchParams("page=abc")).page).toBe(1);
  });
});

describe("writeFilters", () => {
  it("leaves out the defaults", () => {
    expect(writeFilters(DEFAULTS).toString()).toBe("");
  });

  it("round-trips through readFilters", () => {
    const filters: HistoryFilters = {
      q: "sample",
      status: "failed",
      severity: "low",
      sort: "file_name",
      order: "asc",
      mine: true,
      page: 4,
    };
    expect(readFilters(writeFilters(filters))).toEqual(filters);
  });
});

describe("toApiQuery", () => {
  it("turns the page into limit and offset", () => {
    expect(toApiQuery({ ...DEFAULTS, page: 3 })).toMatchObject({
      limit: PAGE_SIZE,
      offset: 2 * PAGE_SIZE,
    });
  });

  it("sends no empty filters", () => {
    const query = toApiQuery(DEFAULTS);
    expect(query.status).toBeUndefined();
    expect(query.severity).toBeUndefined();
    expect(query.mine).toBeUndefined();
  });
});

describe("active filters", () => {
  it("hasActiveFilters ignores 'My scans' and blank search text", () => {
    expect(hasActiveFilters({ ...DEFAULTS, mine: true, q: "   " })).toBe(false);
    expect(hasActiveFilters({ ...DEFAULTS, severity: "critical" })).toBe(true);
  });

  it("activeFilterCount counts panel settings, not the search text", () => {
    expect(activeFilterCount(DEFAULTS)).toBe(0);
    expect(activeFilterCount({ ...DEFAULTS, q: "x" })).toBe(0);
    expect(activeFilterCount({ ...DEFAULTS, mine: true, status: "completed", order: "asc" })).toBe(
      3,
    );
  });
});

describe("pageCountFor", () => {
  it("always returns at least one page", () => {
    expect(pageCountFor(0)).toBe(1);
    expect(pageCountFor(PAGE_SIZE)).toBe(1);
    expect(pageCountFor(PAGE_SIZE + 1)).toBe(2);
  });
});
