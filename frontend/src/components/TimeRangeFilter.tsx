"use client";

import { useEffect, useState } from "react";

/**
 * A coarse "now" for time-window filters: state refreshed on an interval, never read during
 * render, so a bounded window follows the clock without re-rendering every second.
 */
export function useNowTick(intervalMs = 60_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(t);
  }, [intervalMs]);
  return now;
}

/** Time-window options shared by the Scans and Agent History lists. */
export type TimeRangeId = "1h" | "8h" | "24h" | "7d" | "30d" | "all";

export const TIME_RANGES: ReadonlyArray<{ id: TimeRangeId; label: string; hours: number | null }> = [
  { id: "1h", label: "1h", hours: 1 },
  // 8h matches the Dashboard run-timeline window, so "the strip" and "the list" mean the same 8h.
  { id: "8h", label: "8h", hours: 8 },
  { id: "24h", label: "24h", hours: 24 },
  { id: "7d", label: "7d", hours: 24 * 7 },
  { id: "30d", label: "30d", hours: 24 * 30 },
  { id: "all", label: "All", hours: null },
];

/**
 * True when an ISO timestamp falls inside the selected window. A row with an unparseable or
 * missing timestamp is KEPT under "All" and dropped by every bounded window: we cannot prove
 * it belongs inside, and bounded lists must not leak undated rows.
 */
export function withinTimeRange(iso: string | undefined | null, range: TimeRangeId, nowMs: number): boolean {
  const def = TIME_RANGES.find((r) => r.id === range);
  if (!def || def.hours === null) return true;
  if (!iso) return false;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return false;
  return t >= nowMs - def.hours * 3_600_000 && t <= nowMs + 60_000;
}

interface TimeRangeFilterProps {
  value: TimeRangeId;
  onChange: (v: TimeRangeId) => void;
  /** Element id prefix so two filters on one page stay addressable. */
  idPrefix: string;
}

/** Segmented control: last 1h / 8h / 24h / 7d / 30d / all. */
export function TimeRangeFilter({ value, onChange, idPrefix }: TimeRangeFilterProps) {
  return (
    <div role="group" aria-label="Time range" className="flex items-center gap-1">
      <span className="text-xs text-rh-muted" id={`${idPrefix}-label`}>
        Time
      </span>
      {TIME_RANGES.map((r) => (
        <button
          key={r.id}
          id={`${idPrefix}-filter-${r.id}`}
          type="button"
          aria-pressed={value === r.id}
          onClick={() => onChange(r.id)}
          className={`tnum px-2 py-1 rounded-[6px] text-xs cursor-pointer transition-colors focus-visible:outline-2 focus-visible:outline-rh-primary ${
            value === r.id
              ? "bg-rh-raised text-rh-text font-semibold"
              : "text-rh-muted hover:bg-rh-raised hover:text-rh-text"
          }`}
        >
          {r.label}
        </button>
      ))}
    </div>
  );
}
