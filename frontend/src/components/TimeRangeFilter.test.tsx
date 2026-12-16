import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { TimeRangeFilter, withinTimeRange } from "./TimeRangeFilter";

const NOW = Date.parse("2026-12-16T12:00:00Z");

describe("withinTimeRange", () => {
  it("keeps everything under 'all', including undated rows", () => {
    expect(withinTimeRange(undefined, "all", NOW)).toBe(true);
    expect(withinTimeRange("not-a-date", "all", NOW)).toBe(true);
    expect(withinTimeRange("2000-01-01T00:00:00Z", "all", NOW)).toBe(true);
  });

  it("honours bounded windows", () => {
    expect(withinTimeRange(new Date(NOW - 30 * 60_000).toISOString(), "1h", NOW)).toBe(true);
    expect(withinTimeRange(new Date(NOW - 90 * 60_000).toISOString(), "1h", NOW)).toBe(false);
    expect(withinTimeRange(new Date(NOW - 9 * 3_600_000).toISOString(), "8h", NOW)).toBe(false);
    expect(withinTimeRange(new Date(NOW - 7 * 24 * 3_600_000 + 1000).toISOString(), "7d", NOW)).toBe(true);
  });

  it("drops rows with missing or unparseable timestamps under bounded windows", () => {
    expect(withinTimeRange(null, "24h", NOW)).toBe(false);
    expect(withinTimeRange("yesterday", "24h", NOW)).toBe(false);
  });

  it("tolerates small clock drift into the future", () => {
    expect(withinTimeRange(new Date(NOW + 30_000).toISOString(), "1h", NOW)).toBe(true);
    expect(withinTimeRange(new Date(NOW + 3_600_000).toISOString(), "1h", NOW)).toBe(false);
  });
});

describe("TimeRangeFilter", () => {
  it("renders all options and marks the active one", () => {
    render(<TimeRangeFilter value="8h" onChange={() => {}} idPrefix="t" />);
    expect(screen.getByRole("group", { name: "Time range" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "8h" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "1h" }).getAttribute("aria-pressed")).toBe("false");
  });

  it("reports the clicked range", () => {
    const onChange = vi.fn();
    render(<TimeRangeFilter value="all" onChange={onChange} idPrefix="t" />);
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    expect(onChange).toHaveBeenCalledWith("24h");
  });
});
