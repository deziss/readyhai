import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import DashboardView from "./DashboardView";
import { apiRequest, setApiToken } from "@/lib/api";
import { clearCache } from "@/lib/cache";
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
  // The cache store keeps an in-memory copy as well as localStorage, so clearing storage alone lets a
  // previous test's payload be served to a later one. `clearCache` drops both.
  clearCache();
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

  it("draws an unmeasured target metric as a not-evaluated cell, never as a zero", async () => {
    await renderRunlessStrip();
    const targets = screen.getByRole("heading", { name: "Targets" }).closest("section");
    // The run carries no ledger, so the score and the defect count are unknown for this target.
    const unknowns = targets?.querySelectorAll(".rh-ne") ?? [];
    expect(unknowns.length).toBeGreaterThanOrEqual(2);
    expect(unknowns[0].querySelector(".rh-ne__value")?.textContent).toBe("—");
    expect(targets?.textContent).toContain("no score");
    // The old shorthand is gone: an unknown no longer reads as an abbreviation nobody defined.
    expect(targets?.textContent).not.toMatch(/\bn\/a\b|\bn\/r\b/);
  });

  /** A ledger with one scored pillar and one the run could not evaluate. */
  async function renderMixedLedger() {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            runs: [
              {
                id: "run-mixed",
                run_id: "run-mixed",
                target: "http://api.local",
                status: "completed",
                started_at: iso(30),
                finished_at: iso(25),
                gate_verdict: "CONDITIONAL_GO",
                evidence_ledger: {
                  gate_verdict: "CONDITIONAL_GO",
                  overall_readiness: 61,
                  confidence: 40,
                  pillars: [
                    { id: "p-visual", name: "Visual regression", score: 72, status: "pass" },
                    { id: "p-a11y", name: "Accessibility", status: "not_evaluated" },
                  ],
                },
              },
            ],
          },
        });
      }
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      if (url.startsWith(CACHE_KEYS.vulns)) {
        return Promise.resolve({ ok: false, data: null, status: 0, error: "findings down" });
      }
      return Promise.resolve({ ok: true, data: {}, status: 200 });
    }) as unknown as typeof apiRequest);
    render(<DashboardView />);
    await screen.findByText("Release gate");
  }

  it("keeps an unevaluated pillar visible as unevaluated in the evidence rows", async () => {
    await renderMixedLedger();
    const evidence = screen.getByRole("heading", { name: "Evidence integrity" }).closest("section");
    // One key/value row per pillar, and the pillar with no score is an unknown cell, not a 0.
    const rows = evidence?.querySelectorAll(".rh-kv") ?? [];
    expect(rows.length).toBe(2);
    expect(rows[0].querySelector(".rh-kv__k")?.textContent).toBe("Visual regression");
    expect(rows[0].querySelector(".rh-kv__v")?.textContent).toBe("72");
    expect(rows[1].querySelector(".rh-kv__v")).toBeNull();
    expect(evidence?.querySelectorAll(".rh-ne")).toHaveLength(1);
    expect(evidence?.textContent).toContain("not evaluated");
    // The summary of that ledger is a verdict chip per bucket, glyph square first.
    expect(evidence?.querySelector(".rh-vchip--pass .g")?.textContent).toBe("✓");
    expect(evidence?.querySelector(".rh-vchip--neutral")?.textContent).toContain("not evaluated");
  });

  it("shows the open-findings stack as unknown when the findings endpoint did not answer", async () => {
    await renderMixedLedger();
    const findings = screen.getByRole("heading", { name: "Open findings" }).closest("section");
    expect(findings?.querySelector(".rh-ne__value")?.textContent).toBe("—");
    expect(findings?.textContent).toContain("the findings endpoint did not answer");
    // Neither severity of the stack prints a zero the operator could trust. "Scans failing" is a
    // count from the scans feed, which did answer, so it stays a number.
    expect(findings?.textContent).not.toContain("Exploit demonstrated");
    expect(findings?.textContent).not.toContain("Rule match, unverified");
    expect(findings?.textContent).toContain("Scans failing");
  });
});
