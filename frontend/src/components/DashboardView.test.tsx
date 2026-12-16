import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import DashboardView from "./DashboardView";
import { apiRequest, setApiToken } from "@/lib/api";
import { CACHE_KEYS } from "@/lib/dashboard";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, apiRequest: vi.fn() };
});

/**
 * Timestamps are relative to the clock the view reads, so a run is always inside the 8-hour strip no
 * matter when the suite runs.
 */
function iso(minutesAgo: number): string {
  return new Date(Date.now() - minutesAgo * 60_000).toISOString();
}

const RUNS_BODY = {
  runs: [
    {
      id: "run-go",
      run_id: "run-go",
      target: "http://api.local",
      status: "completed",
      started_at: iso(60),
      finished_at: iso(55),
      gate_verdict: "GO",
      evidence_ledger: { gate_verdict: "GO", overall_readiness: 88, pillars: [] },
    },
    {
      // Still running: no finish time, so no duration. The strip must say so rather than guess a width.
      id: "run-live",
      run_id: "run-live",
      target: "http://api.local",
      status: "running",
      started_at: iso(4),
    },
    {
      // Older than the window: counted in words, never drawn.
      id: "run-old",
      run_id: "run-old",
      target: "http://api.local",
      status: "completed",
      started_at: iso(60 * 30),
      finished_at: iso(60 * 30 - 1),
      gate_verdict: "NO_GO",
    },
  ],
};

beforeEach(() => {
  window.localStorage.clear();
  setApiToken("test-token");
  vi.mocked(apiRequest).mockImplementation(((url: string) => {
    if (url === CACHE_KEYS.runs) return Promise.resolve({ ok: true, data: RUNS_BODY, status: 200 });
    if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
    if (url.startsWith(CACHE_KEYS.vulns)) {
      return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
    }
    return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
  }) as unknown as typeof apiRequest);
});

describe("DashboardView run timeline integration", () => {
  it("plots the fetched runs under the gate hero and counts the out-of-window run", async () => {
    render(<DashboardView />);
    await screen.findByText("Release gate");

    const strip = await screen.findByRole("group", { name: "Runs in the last 8 hours" });
    const bars = strip.querySelectorAll(".rh-timeline-bar");
    expect(bars.length).toBe(2);
    expect(strip.querySelector(".rh-timeline-bar--pass")).toBeTruthy();
    expect(strip.textContent).toContain("1 outside the window, not drawn");

    // The strip sits directly under the gate hero, not after the targets grid.
    const stripPanel = strip.closest("section");
    const gatePanel = screen.getByRole("heading", { name: "Release gate" }).closest("section");
    const targetsPanel = screen.getByRole("heading", { name: "Targets" }).closest("section");
    expect((stripPanel?.compareDocumentPosition(gatePanel!) ?? 0) & 2).toBeTruthy();
    expect((stripPanel?.compareDocumentPosition(targetsPanel!) ?? 0) & 4).toBeTruthy();
  });

  it("keeps the run's verdict word in the tooltip rather than only in the bar colour", async () => {
    render(<DashboardView />);
    const bar = await screen.findByRole("img", { name: /^run-go/ });
    expect(bar.getAttribute("data-tip")).toContain("pass");
    const live = screen.getByRole("img", { name: /^run-live/ });
    expect(live.getAttribute("data-tip")).toContain("no verdict");
    expect(live.getAttribute("data-tip")).toContain("duration not reported");
  });

  it("shows the key legend on the view without changing the rest of the layout", async () => {
    render(<DashboardView />);
    await screen.findByText("Release gate");
    const legend = screen.getByRole("contentinfo", { name: "Keyboard shortcuts" });
    expect(legend.parentElement?.className).toContain("xl:flex");
    expect(legend.parentElement?.className).toContain("hidden");
    expect(screen.getByText("Evidence integrity")).toBeTruthy();
  });
});

describe("DashboardView honest blanks", () => {
  /** A run the backend never stamped with a start time cannot be plotted, and must not be plotted anyway. */
  async function renderRunlessStrip() {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: { runs: [{ id: "r-plain", target: "http://api.local", status: "completed" }] },
        });
      }
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
    }) as unknown as typeof apiRequest);
    render(<DashboardView />);
    await screen.findByText("Release gate");
  }

  it("says the strip is empty when no run reports a start time", async () => {
    await renderRunlessStrip();
    expect(screen.getByText("No runs in the last 8 hours")).toBeTruthy();
    expect(document.querySelectorAll(".rh-timeline-bar")).toHaveLength(0);
  });

  it("leaves no field printing undefined or NaN", async () => {
    await renderRunlessStrip();
    expect(document.body.textContent).not.toMatch(/undefined|NaN/);
    expect(document.body.textContent).toContain("not evaluated");
  });
});
