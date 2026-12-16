"use client";

/**
 * The run-timeline strip (FINALIST spec, blend from comp 07): the last 8 hours as a 64px band, one
 * bar per run, width = duration, colour = verdict, now-hairline at the right edge.
 *
 * It is presentational only. All date math lives in {@link buildTimelineLayout}, a pure function of
 * (runs, now, windowHours), so the geometry is testable without a clock and the render never reads
 * `Date.now()`.
 *
 * Honest-drawing rules, in priority order:
 *   1. A run whose start time cannot be parsed, or whose start is outside the window, is NOT drawn.
 *      It is counted in words instead of squeezed into the strip.
 *   2. A run whose duration was not reported gets a minimum-width bar and the words
 *      "duration not reported" — never an invented length.
 *   3. Verdict colour is always paired with the verdict word (tooltip plus accessible name), so the
 *      strip reads the same without colour.
 *   4. With nothing in the window it says so. No baseline, no filler bars.
 */

export type TimelineVerdict = "pass" | "warn" | "fail" | "unknown";

export interface TimelineRun {
  id: string;
  verdict: TimelineVerdict;
  /** ISO string as reported by the backend; unparsable values exclude the run from the strip. */
  startedAt: string;
  /** Seconds the run took (or has taken so far). Non-finite or negative means "not reported". */
  durationSec: number;
  /** The section/target the run belongs to, shown in the tooltip. */
  section: string;
}

/** One run placed inside the window. Percentages are of the strip's width; `lane` stacks overlaps. */
export interface TimelineBar extends TimelineRun {
  startMs: number;
  endMs: number;
  leftPct: number;
  widthPct: number;
  lane: number;
  /** Bars this far right anchor their tooltip to the right so it stays on screen. */
  alignEnd: boolean;
  /** True when the backend did not report a usable duration. */
  durationUnknown: boolean;
}

export interface TimelineLayout {
  windowStartMs: number;
  windowEndMs: number;
  /** Position of the now-hairline; 100 because the window ends at `now`. */
  nowPct: number;
  bars: TimelineBar[];
  ticks: { pct: number; label: string }[];
  /** Runs that exist but are not drawn (unusable or out-of-window start), reported in words. */
  hidden: number;
  /** Lanes actually used, capped at {@link LANE_CAPACITY}. */
  laneCount: number;
  /** Overlaps that had to share the last lane because the strip is only 64px tall. */
  stacked: number;
}

export const TIMELINE_WINDOW_HOURS = 8;
export const LANE_CAPACITY = 4;
export const LANE_HEIGHT_PX = 12;
export const BAR_HEIGHT_PX = 10;
/** Bars start below this fraction of the strip width? Tooltips open to the left instead. */
const ALIGN_END_PCT = 66;

const VERDICT_WORD: Record<TimelineVerdict, string> = {
  pass: "pass",
  warn: "warn",
  fail: "fail",
  unknown: "no verdict",
};

/** Seconds -> "42 s", "4 m 30 s", "1 h 05 m". No zero for an unreported value. */
export function formatDuration(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) return "duration not reported";
  const total = Math.round(sec);
  if (total < 60) return `${total} s`;
  const m = Math.floor(total / 60);
  if (m < 60) return `${m} m ${String(total % 60).padStart(2, "0")} s`;
  const h = Math.floor(m / 60);
  return `${h} h ${String(m % 60).padStart(2, "0")} m`;
}

/** Local HH:MM. Built by hand so the strip does not depend on the host's ICU locale data. */
export function formatClock(ms: number): string {
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return "--:--";
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

/** Tooltip / accessible name: id, verdict word, section, duration. Colour never carries it alone. */
export function timelineBarLabel(bar: TimelineRun & { durationUnknown?: boolean }): string {
  const dur = bar.durationUnknown ? "duration not reported" : `${formatDuration(bar.durationSec)} long`;
  return `${bar.id}\n${VERDICT_WORD[bar.verdict] ?? "no verdict"} · ${bar.section || "no section"} · ${dur}`;
}

const round3 = (n: number): number => Math.round(n * 1000) / 1000;

/**
 * Pure geometry for the strip. `now` is required here (the component defaults it) so a test can pin
 * every percentage. Runs are returned newest-lane-first in chronological order.
 */
export function buildTimelineLayout(
  runs: readonly TimelineRun[],
  now: Date,
  windowHours: number = TIMELINE_WINDOW_HOURS
): TimelineLayout {
  const windowEndMs = now instanceof Date && Number.isFinite(now.getTime()) ? now.getTime() : NaN;
  const hours = Number.isFinite(windowHours) && windowHours > 0 ? windowHours : TIMELINE_WINDOW_HOURS;
  if (!Number.isFinite(windowEndMs)) {
    return {
      windowStartMs: NaN,
      windowEndMs: NaN,
      nowPct: 100,
      bars: [],
      ticks: [],
      hidden: runs.length,
      laneCount: 0,
      stacked: 0,
    };
  }
  const windowStartMs = windowEndMs - hours * 3_600_000;
  const span = windowEndMs - windowStartMs;

  const usable = runs
    .map((run) => ({ run, startMs: Date.parse(run.startedAt ?? "") }))
    .filter((r) => Number.isFinite(r.startMs) && r.startMs >= windowStartMs && r.startMs <= windowEndMs)
    .sort((a, b) => a.startMs - b.startMs || String(a.run.id).localeCompare(String(b.run.id)));
  const hidden = runs.length - usable.length;

  const laneFreeAt: number[] = [];
  const bars: TimelineBar[] = usable.map(({ run, startMs }) => {
    const reported = Number.isFinite(run.durationSec) && run.durationSec > 0;
    const durationUnknown = !reported;
    const rawEnd = reported ? startMs + run.durationSec * 1000 : startMs;
    // A run still going when the window ends is drawn up to `now`, never past it.
    const endMs = Math.min(Math.max(rawEnd, startMs), windowEndMs);

    let lane = laneFreeAt.findIndex((freeAt) => freeAt <= startMs);
    if (lane === -1) {
      if (laneFreeAt.length < LANE_CAPACITY) lane = laneFreeAt.length;
      else {
        lane = LANE_CAPACITY - 1;
      }
    }
    laneFreeAt[lane] = endMs;

    const leftPct = round3(((startMs - windowStartMs) / span) * 100);
    const widthPct = round3(Math.min(((endMs - startMs) / span) * 100, 100 - leftPct));
    return {
      ...run,
      startMs,
      endMs,
      leftPct,
      widthPct,
      lane,
      alignEnd: leftPct > ALIGN_END_PCT,
      durationUnknown,
    };
  });

  const usedLanes = new Set(bars.map((b) => Math.min(b.lane, LANE_CAPACITY - 1)));
  const laneCount = usedLanes.size;
  // Runs the 64px strip could not give their own lane: they share the last one.
  const stacked = Math.max(0, usable.length - laneFreeAt.length);

  const ticks: { pct: number; label: string }[] = [];
  const step = hours <= 4 ? 1 : 2;
  for (let hoursAgo = hours; hoursAgo >= 0; hoursAgo -= step) {
    const ms = windowEndMs - hoursAgo * 3_600_000;
    ticks.push({ pct: round3(((ms - windowStartMs) / span) * 100), label: formatClock(ms) });
  }

  return {
    windowStartMs,
    windowEndMs,
    nowPct: 100,
    bars,
    ticks,
    hidden,
    stacked,
    laneCount,
  };
}

interface RunTimelineProps {
  runs: readonly TimelineRun[];
  /** Clock to lay the strip out against. Defaults to the current time when omitted. */
  now?: Date | number;
  /** Opens a run. Without it the bars stay informational: no dead tab stops. */
  onSelect?: (id: string) => void;
}

/**
 * 64px strip of the last 8 hours. Bars are real buttons when the host can open a run, so Enter and
 * Space activate them for free; without `onSelect` they render as labeled, non-focusable marks.
 */
export function RunTimeline({ runs, now, onSelect }: RunTimelineProps) {
  const clock = now instanceof Date ? now : typeof now === "number" ? new Date(now) : new Date();
  const layout = buildTimelineLayout(runs, clock, TIMELINE_WINDOW_HOURS);

  if (layout.bars.length === 0) {
    return (
      <div className="rh-timeline" role="group" aria-label="Runs in the last 8 hours">
        <p className="rh-timeline-empty">No runs in the last {TIMELINE_WINDOW_HOURS} hours</p>
        {layout.hidden > 0 ? (
          <p className="rh-timeline-note">
            {layout.hidden} run{layout.hidden === 1 ? "" : "s"} reported no start time inside the window and{" "}
            {layout.hidden === 1 ? "is" : "are"} not drawn.
          </p>
        ) : null}
      </div>
    );
  }

  return (
    <div className="rh-timeline" role="group" aria-label="Runs in the last 8 hours">
      <div className="rh-timeline-strip">
        <div className="rh-timeline-plot">
          {layout.bars.map((bar) => {
          const label = timelineBarLabel(bar);
          const style = {
            left: `${bar.leftPct}%`,
            width: `${bar.widthPct}%`,
            top: `${Math.min(bar.lane, LANE_CAPACITY - 1) * LANE_HEIGHT_PX}px`,
            height: `${BAR_HEIGHT_PX}px`,
          };
          const className = `rh-timeline-bar rh-timeline-bar--${bar.verdict}`;
          return onSelect ? (
            <button
              key={bar.id}
              type="button"
              className={className}
              style={style}
              data-tip={label}
              data-tip-align={bar.alignEnd ? "end" : undefined}
              aria-label={label}
              onClick={() => onSelect(bar.id)}
              /*
               * Enter opens the run. The bars sit in a strip whose layout could otherwise scroll the
               * page, and pinning the handler (with preventDefault, which suppresses the button's own
               * click on Enter) means one activation per keypress. Space is left to the native click.
               */
              onKeyDown={(e) => {
                if (e.key !== "Enter") return;
                e.preventDefault();
                onSelect(bar.id);
              }}
            />
          ) : (
            <span
              key={bar.id}
              className={className}
              style={style}
              data-inert="1"
              data-tip={label}
              data-tip-align={bar.alignEnd ? "end" : undefined}
              role="img"
              aria-label={label}
            />
          );
          })}
          <span className="rh-timeline-now" style={{ left: `${layout.nowPct}%` }} aria-hidden="true" />
        </div>
      </div>

      <div className="rh-timeline-ticks" aria-hidden="true">
        {layout.ticks.map((t) => (
          <span key={t.pct}>{t.label}</span>
        ))}
      </div>

      <p className="rh-timeline-note">
        {layout.bars.length} run{layout.bars.length === 1 ? "" : "s"} in the window
        {layout.laneCount > 1 ? `, ${layout.laneCount} rows for overlapping runs` : ""}
        {layout.stacked > 0 ? `, ${layout.stacked} sharing the last row` : ""}
        {layout.hidden > 0 ? `. ${layout.hidden} outside the window, not drawn` : ""}
      </p>
    </div>
  );
}

export default RunTimeline;
