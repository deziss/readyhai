import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  RunTimeline,
  buildTimelineLayout,
  formatDuration,
  timelineBarLabel,
  type TimelineRun,
} from "./RunTimeline";

/** Pinned clock: 2026-12-16T12:00:00Z. The window is then 04:00–12:00 (8 h = 28 800 000 ms). */
const NOW = new Date("2026-12-16T12:00:00.000Z");
const HOUR = 3_600_000;

function run(over: Partial<TimelineRun> & { id: string }): TimelineRun {
  return {
    verdict: "pass",
    startedAt: "2026-12-16T11:00:00.000Z",
    durationSec: 300,
    section: "api.example.com",
    ...over,
  };
}

describe("buildTimelineLayout", () => {
  it("maps a run's start and duration onto deterministic percentages", () => {
    const layout = buildTimelineLayout([run({ id: "r1", startedAt: "2026-12-16T10:00:00.000Z", durationSec: 7200 / 2 })], NOW);
    expect(layout.windowStartMs).toBe(NOW.getTime() - 8 * HOUR);
    expect(layout.nowPct).toBe(100);
    expect(layout.bars).toHaveLength(1);
    const bar = layout.bars[0];
    // Started 6 h into an 8 h window -> 75%. Duration 1 h of 8 h -> 12.5%.
    expect(bar.leftPct).toBe(75);
    expect(bar.widthPct).toBe(12.5);
    expect(bar.startMs).toBe(Date.parse("2026-12-16T10:00:00.000Z"));
    expect(bar.endMs).toBe(bar.startMs + 3_600_000);
    expect(bar.lane).toBe(0);
  });

  it("is pure: the same runs and clock give byte-identical geometry", () => {
    const runs = [
      run({ id: "a", startedAt: "2026-12-16T05:00:00.000Z", durationSec: 90 }),
      run({ id: "b", startedAt: "2026-12-16T11:30:00.000Z", durationSec: 600 }),
    ];
    expect(buildTimelineLayout(runs, NOW)).toEqual(buildTimelineLayout(runs, NOW));
  });

  it("drops runs outside the window and counts them instead of drawing them", () => {
    const layout = buildTimelineLayout(
      [
        run({ id: "old", startedAt: "2026-12-16T03:59:59.000Z" }),
        run({ id: "future", startedAt: "2026-12-16T13:00:00.000Z" }),
        run({ id: "junk", startedAt: "not a date" }),
        run({ id: "in", startedAt: "2026-12-16T06:00:00.000Z" }),
      ],
      NOW
    );
    expect(layout.bars.map((b) => b.id)).toEqual(["in"]);
    expect(layout.hidden).toBe(3);
  });

  it("never draws past the now-hairline and reports an unreported duration", () => {
    const layout = buildTimelineLayout(
      [run({ id: "still-running", startedAt: "2026-12-16T11:00:00.000Z", durationSec: 99_999 }), run({ id: "no-dur", durationSec: -1 })],
      NOW
    );
    const running = layout.bars.find((b) => b.id === "still-running")!;
    expect(running.endMs).toBe(NOW.getTime());
    expect(running.leftPct + running.widthPct).toBeLessThanOrEqual(100);
    const noDur = layout.bars.find((b) => b.id === "no-dur")!;
    expect(noDur.durationUnknown).toBe(true);
    expect(noDur.widthPct).toBe(0);
  });

  it("stacks overlapping runs into lanes and caps the stack at the strip height", () => {
    const overlapping = [1, 2, 3].map((n) => run({ id: `r${n}`, startedAt: "2026-12-16T10:00:00.000Z", durationSec: 600 }));
    expect(buildTimelineLayout(overlapping, NOW).bars.map((b) => b.lane)).toEqual([0, 1, 2]);
    const six = [1, 2, 3, 4, 5, 6].map((n) => run({ id: `r${n}`, startedAt: "2026-12-16T10:00:00.000Z", durationSec: 600 }));
    const capped = buildTimelineLayout(six, NOW);
    expect(capped.bars.map((b) => b.lane)).toEqual([0, 1, 2, 3, 3, 3]);
    expect(capped.stacked).toBe(2);
  });

  it("anchors tooltips of the last bars to the right edge", () => {
    const layout = buildTimelineLayout([run({ id: "late", startedAt: "2026-12-16T11:45:00.000Z" })], NOW);
    expect(layout.bars[0].alignEnd).toBe(true);
    expect(buildTimelineLayout([run({ id: "early", startedAt: "2026-12-16T05:00:00.000Z" })], NOW).bars[0].alignEnd).toBe(false);
  });

  it("labels every tick with a clock time across the window", () => {
    const layout = buildTimelineLayout([], NOW);
    expect(layout.ticks.length).toBeGreaterThanOrEqual(4);
    expect(layout.ticks[0].pct).toBe(0);
    expect(layout.ticks[layout.ticks.length - 1].pct).toBe(100);
    expect(layout.ticks.every((t) => /^\d{2}:\d{2}$/.test(t.label))).toBe(true);
  });

  it("returns nothing drawable for an unusable clock rather than guessing a window", () => {
    const layout = buildTimelineLayout([run({ id: "r1" })], new Date("nonsense"));
    expect(layout.bars).toEqual([]);
    expect(layout.hidden).toBe(1);
  });
});

describe("RunTimeline", () => {
  it("says there are no runs in the window instead of drawing a baseline", () => {
    render(<RunTimeline runs={[]} now={NOW} />);
    expect(screen.getByText("No runs in the last 8 hours")).toBeTruthy();
    expect(document.querySelectorAll(".rh-timeline-bar")).toHaveLength(0);
  });

  it("counts runs it could not plot instead of showing a bare empty strip", () => {
    render(<RunTimeline runs={[run({ id: "gone", startedAt: "2026-12-14T01:00:00.000Z" })]} now={NOW} />);
    expect(screen.getByText("No runs in the last 8 hours")).toBeTruthy();
    expect(screen.getByText(/1 run reported no start time inside the window and is not drawn/)).toBeTruthy();
  });

  it("renders one labelled bar per in-window run plus the now-hairline", () => {
    render(<RunTimeline runs={[run({ id: "run-1" }), run({ id: "old", startedAt: "2026-12-15T01:00:00.000Z" })]} now={NOW} onSelect={() => {}} />);
    const bars = screen.getAllByRole("button");
    expect(bars).toHaveLength(1);
    expect(document.querySelector(".rh-timeline-now")).toBeTruthy();
    expect(screen.getByText(/1 run in the window/)).toBeTruthy();
    expect(screen.getByText(/1 outside the window, not drawn/)).toBeTruthy();
  });

  it("pairs every verdict colour with its word in the tooltip and accessible name", () => {
    const runs = [
      run({ id: "p", verdict: "pass", startedAt: "2026-12-16T06:00:00.000Z" }),
      run({ id: "w", verdict: "warn", startedAt: "2026-12-16T07:00:00.000Z" }),
      run({ id: "f", verdict: "fail", startedAt: "2026-12-16T08:00:00.000Z" }),
      run({ id: "u", verdict: "unknown", startedAt: "2026-12-16T09:00:00.000Z" }),
    ];
    render(<RunTimeline runs={runs} now={NOW} onSelect={() => {}} />);
    const groups = screen.getAllByRole("group", { name: "Runs in the last 8 hours" });
    const strip = groups[0];
    for (const [id, word] of [
      ["p", "pass"],
      ["w", "warn"],
      ["f", "fail"],
      ["u", "no verdict"],
    ] as const) {
      const bar = within(strip).getByRole("button", { name: new RegExp(`^${id}\\n`) });
      expect(bar.getAttribute("data-tip")).toContain(word);
      expect(bar.getAttribute("aria-label")).toContain(word);
      expect(bar.getAttribute("data-tip")).toContain("5 m 00 s long");
      expect(bar.className).toContain(`rh-timeline-bar--${word === "no verdict" ? "unknown" : word}`);
    }
  });

  it("fires onSelect on click and once on Enter, and offers no tab stops without a handler", () => {
    const onSelect = vi.fn();
    render(<RunTimeline runs={[run({ id: "run-k" })]} now={NOW} onSelect={onSelect} />);
    const bar = screen.getByRole("button", { name: /^run-k/ });
    fireEvent.click(bar);
    expect(onSelect).toHaveBeenCalledWith("run-k");
    onSelect.mockClear();
    fireEvent.keyDown(bar, { key: "Enter" });
    expect(onSelect).toHaveBeenCalledTimes(1);
    onSelect.mockClear();
    fireEvent.keyDown(bar, { key: "Tab" });
    expect(onSelect).not.toHaveBeenCalled();
  });

  it("keeps bars informational when the host cannot open a run", () => {
    render(<RunTimeline runs={[run({ id: "ro" })]} now={NOW} />);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByRole("img", { name: /^ro/ })).toBeTruthy();
  });

  it("shows the duration words honestly for a run whose finish was never reported", () => {
    render(<RunTimeline runs={[run({ id: "nodur", durationSec: Number.NaN })]} now={NOW} onSelect={() => {}} />);
    expect(screen.getByRole("button", { name: /^nodur/ }).getAttribute("data-tip")).toContain("duration not reported");
    expect(screen.getByRole("button", { name: /^nodur/ }).getAttribute("data-tip")).not.toContain("NaN");
  });
});

describe("formatDuration / timelineBarLabel", () => {
  it.each([
    [45, "45 s"],
    [270, "4 m 30 s"],
    [3_900, "1 h 05 m"],
  ])("formats %i s as %s", (sec, want) => expect(formatDuration(sec)).toBe(want));

  it("never claims a duration it does not have", () => {
    expect(formatDuration(-1)).toBe("duration not reported");
    expect(formatDuration(Number.NaN)).toBe("duration not reported");
  });

  it("keeps the section visible even when the backend omitted it", () => {
    expect(timelineBarLabel({ id: "r", verdict: "unknown", startedAt: "", durationSec: -1, section: "" })).toContain("no section");
  });
});
