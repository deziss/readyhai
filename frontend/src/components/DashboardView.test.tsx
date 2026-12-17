import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, within } from "@testing-library/react";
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

  it("keeps an unevaluated pillar visible as unevaluated in the ledger cards", async () => {
    await renderMixedLedger();
    const evidence = screen.getByRole("heading", { name: "Evidence integrity" }).closest("section");
    // One ledger card per pillar: the scored card prints its number, the unscored one an em dash.
    const cards = evidence?.querySelectorAll('[data-testid="pillar-card"]') ?? [];
    expect(cards).toHaveLength(2);
    expect(cards[0].textContent).toContain("Visual regression");
    expect(cards[0].textContent).toContain("72");
    expect(cards[0].querySelector(".rh-ne")).toBeNull();
    // The unscored pillar is the sanctioned not-evaluated cell — never a 0, never blank.
    expect(cards[1].querySelector(".rh-ne__value")?.textContent).toBe("—");
    expect(cards[1].textContent).toContain("not evaluated");
    expect(cards[1].textContent).not.toMatch(/\b0\b/);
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

  /**
   * The verdict decision block, at its worst. The comp prints the gate word, the word's meaning and
   * the process exit code; the exit code is not in this payload, so that one cell is the em dash.
   */
  it("renders a failing verdict as word, meaning and an honest exit cell", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            runs: [
              {
                id: "run-fail",
                run_id: "run-fail",
                target: "http://api.local",
                status: "completed",
                started_at: iso(40),
                finished_at: iso(30),
                gate_verdict: "NO_GO",
                defects_count: 4,
                evidence_ledger: {
                  gate_verdict: "NO_GO",
                  overall_readiness: 31,
                  confidence: 80,
                  pillars: [],
                  blockers: [
                    {
                      reason: "auth_wall",
                      // `ledgerBlockers()` derives the label from `reason`; free text belongs in `detail`.
                      detail: "6 High findings open on the target",
                      next_step: "Triage them in Vulns",
                    },
                  ],
                  verdict_basis: "Gate rule: any unremediated High on the target ⇒ NO_GO.",
                },
              },
            ],
          },
        });
      }
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
    }) as unknown as typeof apiRequest);
    render(<DashboardView />);
    await screen.findByText("Release gate");
    const gate = screen.getByRole("heading", { name: "Release gate" }).closest("section");

    const word = gate?.querySelector('[data-testid="verdict-word"]');
    // Word, glyph square and the reading are all present — colour is never the only signal.
    expect(word?.textContent).toContain("NO_GO");
    expect(word?.querySelector("svg")).toBeTruthy();
    expect(gate?.textContent).toContain("Latest verdict");
    expect(gate?.textContent).toContain("blocking release");
    // The rule that fired is quoted from the ledger, not paraphrased, and the blocker is listed.
    expect(gate?.textContent).toContain("6 High findings open");
    expect(gate?.textContent).toContain("Triage them in Vulns");
    // The exit code has no field on a run record: em dash with its reason, never a derived 0 or 2.
    const exitNe = word?.querySelector(".rh-ne");
    expect(exitNe?.querySelector(".rh-ne__value")?.textContent).toBe("—");
    expect(exitNe?.textContent).toContain("exit not reported");
    expect(word?.querySelector("code")).toBeNull();
  });

  /** A ledger that could not score must print the em dash, never 0/100 — 0 reads as "measured, awful". */
  it("draws a null readiness score as an em dash, never as zero", async () => {
    await renderRunlessStrip(); // the run carries no ledger at all, so overall_readiness is absent
    const gate = screen.getByRole("heading", { name: "Release gate" }).closest("section");
    const readiness = [...(gate?.querySelectorAll(".rh-eyebrow") ?? [])].find((el) =>
      el.textContent?.startsWith("Readiness")
    );
    const cell = readiness?.parentElement;
    expect(cell?.querySelector(".rh-ne__value")?.textContent).toBe("—");
    expect(cell?.textContent).toContain("not evaluated");
    expect(cell?.textContent).not.toMatch(/\b0\s*\/\s*100/);
    // And no meter is drawn for a value that was never measured.
    expect(cell?.querySelector(".rh-bar")).toBeNull();
  });

  /**
   * The queue chip reports what the payloads actually say: a pulsing marker only while a run executes,
   * the dashed pill only while the backend holds a queued scan, and an idle state that names the last
   * time anything answered.
   */
  /** Mock helper: one shape of the two feeds the queue chip reads. */
  async function renderQueue(runs: unknown[], scans: unknown[]) {
    clearCache();
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) return Promise.resolve({ ok: true, data: { runs }, status: 200 });
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans }, status: 200 });
      return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
    }) as unknown as typeof apiRequest);
    render(<DashboardView />);
    await screen.findByText("Release gate");
    return screen.getByRole("heading", { name: "Release gate" }).closest("section");
  }

  const QUEUED_SCAN = {
    id: "s-1",
    target: "http://api.local",
    kind: "web",
    profile: "fast",
    verdict: "UNKNOWN",
    state: "queued",
    started: iso(2),
    findings_count: 0,
    hard_fail_count: 0,
    categories: {},
    reports: {},
  };

  /**
   * The queue chip reports what the payloads actually say: a pulsing marker and an animated meter only
   * while a run executes, the dashed pill only while the backend holds a queued scan.
   */
  it("marks running work with the pulse and queued scans with the dashed pill", async () => {
    const head = await renderQueue(
      [{ id: "run-live", target: "http://api.local", status: "running", started_at: iso(4) }],
      [QUEUED_SCAN]
    );
    expect(head?.textContent).toContain("1 running");
    expect(head?.querySelector(".rh-dot--running")).toBeTruthy();
    expect(head?.querySelector(".rh-bar__fill--anim")).toBeTruthy();
    expect(head?.querySelector(".rh-queued")?.textContent).toContain("1 queued");
  });

  it("shows only the queued pill when nothing is executing", async () => {
    const head = await renderQueue(
      [{ id: "r-plain", target: "http://api.local", status: "completed" }],
      [QUEUED_SCAN]
    );
    // No run executes, so neither the pulse nor the animated meter may be drawn.
    expect(head?.querySelector(".rh-dot--running")).toBeNull();
    expect(head?.querySelector(".rh-bar__fill--anim")).toBeNull();
    expect(head?.querySelector(".rh-queued")?.textContent).toContain("1 queued");
  });

  it("says idle, with the last answer time, when neither feed has work", async () => {
    const head = await renderQueue([], []);
    expect(head?.textContent).toContain("idle");
    expect(head?.querySelector(".rh-dot--running")).toBeNull();
    expect(head?.querySelector(".rh-queued")).toBeNull();
  });
});

describe("DashboardView Queues bento panel", () => {
  it("renders all 5 operational sections with running, queued, idle states and Open navigation", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) return Promise.resolve({ ok: true, data: RUNS_BODY, status: 200 });
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      if (url.startsWith(CACHE_KEYS.vulns)) {
        return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
      }
      if (url === "/api/agent/sections/overview") {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            sections: [
              {
                section: "agent_studio",
                label: "Agent studio",
                paused: false,
                running: [
                  {
                    id: "t-1",
                    section: "agent_studio",
                    title: "api-gateway · wave 3",
                    target: "http://api.local",
                    kind: "agent",
                    actor: "agent",
                    sequence: 1,
                    status: "running",
                    created_at: iso(5),
                  },
                ],
                queue: [],
                history: [],
              },
              {
                section: "scans",
                label: "Scans",
                paused: false,
                running: [],
                queue: [
                  {
                    id: "t-2",
                    section: "scans",
                    title: "repo-billing",
                    target: "http://billing.local",
                    kind: "scan",
                    actor: "user",
                    sequence: 2,
                    status: "queued",
                    created_at: iso(3),
                  },
                  {
                    id: "t-3",
                    section: "scans",
                    title: "repo-auth",
                    target: "http://auth.local",
                    kind: "scan",
                    actor: "user",
                    sequence: 3,
                    status: "queued",
                    created_at: iso(2),
                  },
                ],
                history: [],
              },
              {
                section: "ui_ux",
                label: "UI & UX",
                paused: false,
                running: [],
                queue: [],
                history: [],
              },
              {
                section: "network_lab",
                label: "Network lab",
                paused: false,
                running: [],
                queue: [],
                history: [],
              },
              {
                section: "vulns",
                label: "Vulns",
                paused: false,
                running: [],
                queue: [],
                history: [],
              },
            ],
          },
        });
      }
      return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
    }) as unknown as typeof apiRequest);

    const onOpenView = vi.fn();
    render(<DashboardView onOpenView={onOpenView} />);
    const queuesPanel = (await screen.findByRole("heading", { name: "Queues" })).closest("section");
    expect(queuesPanel).toBeTruthy();

    // Busy count in panel header
    expect(queuesPanel?.textContent).toContain("1 busy");

    // Agent studio: running state with pulsing dot, swept progress bar, and task title
    const studioRow = queuesPanel?.querySelector('[data-testid="queue-row-agent_studio"]');
    expect(studioRow?.textContent).toContain("Agent studio");
    expect(studioRow?.textContent).toContain("1 running");
    expect(studioRow?.textContent).toContain("api-gateway · wave 3");
    expect(studioRow?.querySelector(".rh-dot--running")).toBeTruthy();
    expect(studioRow?.querySelector(".rh-progress-swept")).toBeTruthy();

    // Scans: queued state with dashed pill and next task title
    const scansRow = queuesPanel?.querySelector('[data-testid="queue-row-scans"]');
    expect(scansRow?.textContent).toContain("Scans");
    expect(scansRow?.querySelector(".rh-queued")?.textContent).toContain("2 queued");
    expect(scansRow?.textContent).toContain("repo-billing");

    // Idle sections
    const uiUxRow = queuesPanel?.querySelector('[data-testid="queue-row-ui_ux"]');
    expect(uiUxRow?.textContent).toContain("UI & UX");
    expect(uiUxRow?.textContent).toContain("idle");

    const netRow = queuesPanel?.querySelector('[data-testid="queue-row-network_lab"]');
    expect(netRow?.textContent).toContain("Network lab");
    expect(netRow?.textContent).toContain("idle");

    const vulnsRow = queuesPanel?.querySelector('[data-testid="queue-row-vulns"]');
    expect(vulnsRow?.textContent).toContain("Vulns");
    expect(vulnsRow?.textContent).toContain("idle");

    // Navigation buttons jump directly to each section
    const qScope = within(queuesPanel!);
    fireEvent.click(qScope.getByRole("button", { name: "Open Agent studio" }));
    fireEvent.click(qScope.getByRole("button", { name: "Open UI & UX" }));
    fireEvent.click(qScope.getByRole("button", { name: "Open Scans" }));
    fireEvent.click(qScope.getByRole("button", { name: "Open Network lab" }));
    fireEvent.click(qScope.getByRole("button", { name: "Open Vulns" }));

    expect(onOpenView).toHaveBeenCalledWith("studio");
    expect(onOpenView).toHaveBeenCalledWith("ui_ux");
    expect(onOpenView).toHaveBeenCalledWith("scans_history");
    expect(onOpenView).toHaveBeenCalledWith("network_lab");
    expect(onOpenView).toHaveBeenCalledWith("vulns");
  });

  it("falls back gracefully to idle rows when /api/agent/sections/overview returns 403", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) return Promise.resolve({ ok: true, data: RUNS_BODY, status: 200 });
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      if (url.startsWith(CACHE_KEYS.vulns)) {
        return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
      }
      if (url === "/api/agent/sections/overview") {
        return Promise.resolve({ ok: false, error: "Forbidden", status: 403, unauthorized: true });
      }
      return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
    }) as unknown as typeof apiRequest);

    render(<DashboardView />);
    const queuesPanel = (await screen.findByRole("heading", { name: "Queues" })).closest("section");
    expect(queuesPanel?.querySelectorAll('[data-testid^="queue-row-"]')).toHaveLength(5);
    expect(queuesPanel?.textContent).toContain("5 sections");
    expect(queuesPanel?.textContent).not.toMatch(/undefined|NaN/);
  });

  it("shows only the latest target by default and expands on View more", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === CACHE_KEYS.runs) {
        return Promise.resolve({
          ok: true,
          status: 200,
          data: {
            runs: [
              {
                id: "run-new",
                run_id: "run-new",
                target: "https://newest.example",
                status: "completed",
                started_at: iso(10),
                finished_at: iso(5),
                gate_verdict: "GO",
              },
              {
                id: "run-old",
                run_id: "run-old",
                target: "https://older.example",
                status: "completed",
                started_at: iso(60),
                finished_at: iso(55),
                gate_verdict: "NO_GO",
              },
            ],
          },
        });
      }
      if (url === CACHE_KEYS.scans) return Promise.resolve({ ok: true, data: { scans: [] }, status: 200 });
      if (url.startsWith(CACHE_KEYS.vulns)) {
        return Promise.resolve({ ok: true, data: { count: 0, vulns: [] }, status: 200 });
      }
      return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
    }) as unknown as typeof apiRequest);

    render(<DashboardView />);
    const targetsPanel = (await screen.findByRole("heading", { name: "Targets" })).closest("section");
    expect(targetsPanel).toBeTruthy();

    expect(targetsPanel?.textContent).toContain("newest.example");
    expect(targetsPanel?.textContent).not.toContain("older.example");
    expect(targetsPanel?.textContent).toContain("Showing 1 of 2 targets");

    const tScope = within(targetsPanel!);
    fireEvent.click(tScope.getByRole("button", { name: /^View more \(1\)$/i }));
    expect(targetsPanel?.textContent).toContain("older.example");
    expect(targetsPanel?.textContent).toContain("Showing 2 of 2 targets");

    fireEvent.click(tScope.getAllByRole("button", { name: /^Show latest only$/i })[0]);
    expect(targetsPanel?.textContent).not.toContain("older.example");
  });
});
