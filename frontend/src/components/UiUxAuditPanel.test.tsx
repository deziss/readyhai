import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { CrossBrowserSummary, LighthouseReport, UiUxRating } from "@/types/scans";
import type { TestCaseResult } from "@/types/agent";
import { runUiAudit } from "@/lib/runs";
import { SideCanvas } from "./SideCanvas";
import { UiUxAuditPanel } from "./UiUxAuditPanel";

// ---------------------------------------------------------------------------
// Fixtures. The wire format comes from a Rust server that may add, omit or rename fields, so every
// field is optional here: the panel renders what arrived and calls the rest "not measured" or
// "did not run". `rowValue` reads the label/value pair of one row, so the assertions stay
// independent of the markup as long as a label and its value stay siblings in that row.
// ---------------------------------------------------------------------------

const RATING: UiUxRating = {
  ui_score: 82,
  ux_score: 71,
  overall_score: 78,
  grade: "C",
  dimensions: {
    visual_hierarchy: 88,
    layout_and_spacing: 74,
    typography_and_readability: 69,
    color_and_contrast: 91,
    responsiveness_and_cross_browser: 55,
    accessibility_and_clarity: 62,
    navigation_and_flow: 80,
  },
  summary: "Readable, well ordered screens that fall apart below 768px.",
  findings: [
    {
      severity: "high",
      category: "responsiveness",
      title: "Horizontal overflow at 375px",
      observation: "The order table forces a 940px layout on the phone viewport.",
      recommendation: "Collapse the table into cards under 768px.",
    },
  ],
};

const DIMENSIONS: [string, number][] = [
  ["Visual hierarchy", 88],
  ["Layout and spacing", 74],
  ["Typography and readability", 69],
  ["Color and contrast", 91],
  ["Responsiveness and cross browser", 55],
  ["Accessibility and clarity", 62],
  ["Navigation and flow", 80],
];

const LIGHTHOUSE: LighthouseReport = {
  performance: 46,
  accessibility: 92,
  best_practices: 81,
  seo: 0,
};

const CROSS: CrossBrowserSummary = {
  pages: 4,
  engines: [
    { engine: "chromium", status: "pass", console_errors: 0, page_errors: 0 },
    { engine: "firefox", status: "regression", diff_percent: 6.4, console_errors: 2, page_errors: 0 },
    { engine: "webkit", status: "error", console_errors: 1, page_errors: 1 },
  ],
};

/** Text of the row that carries `label` (the label and its value are siblings in one row). */
function rowValue(scope: HTMLElement, label: string): string {
  const row = within(scope).getByText(label).parentElement as HTMLElement;
  return row.textContent ?? "";
}

describe("UiUxAuditPanel headline scores", () => {
  it("shows the UI score, the UX score, the overall score and the reported grade", () => {
    render(<UiUxAuditPanel uiUxRating={RATING} />);
    const rating = screen.getByRole("region", { name: "UI & UX rating" });
    expect(within(rating).getByText("Grade C")).toBeTruthy();
    expect(rowValue(rating, "UI score")).toContain("82");
    expect(rowValue(rating, "UX score")).toContain("71");
    expect(rowValue(rating, "Overall score")).toContain("78");
  });

  it("derives a grade when the backend reported a score but no grade, and says so", () => {
    render(<UiUxAuditPanel uiUxRating={{ ...RATING, grade: undefined }} />);
    expect(screen.getByText("Grade B").getAttribute("title")).toContain("derived");
  });

  it("says Not graded instead of inventing a grade when there is no overall score", () => {
    render(<UiUxAuditPanel uiUxRating={{ ui_score: 82 }} />);
    expect(screen.getByText("Not graded")).toBeTruthy();
    expect(screen.queryByText(/^Grade [A-F]$/)).toBeNull();
  });

  it("shows a score the backend omitted as not measured, never as 0", () => {
    render(<UiUxAuditPanel uiUxRating={{ overall_score: 78, grade: "C" }} />);
    const rating = screen.getByRole("region", { name: "UI & UX rating" });
    expect(rowValue(rating, "UI score")).toContain("not measured");
    expect(rowValue(rating, "UX score")).toContain("not measured");
    expect(within(rating).queryByText("0")).toBeNull();
  });
});

describe("UiUxAuditPanel rubric dimensions", () => {
  it("renders all seven dimensions as labelled bars with their scores", () => {
    render(<UiUxAuditPanel uiUxRating={RATING} />);
    const dims = screen.getByRole("list", { name: "UI/UX rubric dimensions" });
    expect(within(dims).getAllByRole("progressbar")).toHaveLength(7);
    for (const [label, score] of DIMENSIONS) {
      expect(rowValue(dims, label)).toContain(String(score));
      const bar = within(dims).getByRole("progressbar", { name: label });
      expect(bar.getAttribute("aria-valuemin")).toBe("0");
      expect(bar.getAttribute("aria-valuemax")).toBe("100");
      expect(bar.getAttribute("aria-valuenow")).toBe(String(score));
    }
  });

  it("names a dimension the rater could not judge as not measured and draws no bar for it", () => {
    render(
      <UiUxAuditPanel uiUxRating={{ ...RATING, dimensions: { visual_hierarchy: 88, color_and_contrast: 91 } }} />
    );
    const dims = screen.getByRole("list", { name: "UI/UX rubric dimensions" });
    expect(within(dims).getAllByRole("progressbar")).toHaveLength(2);
    expect(rowValue(dims, "Navigation and flow")).toContain("not measured");
    expect(within(dims).queryByRole("progressbar", { name: "Navigation and flow" })).toBeNull();
  });

  it("lists each rater finding with its observation and recommendation", () => {
    render(<UiUxAuditPanel uiUxRating={RATING} />);
    const rating = screen.getByRole("region", { name: "UI & UX rating" });
    expect(within(rating).getByText("Horizontal overflow at 375px")).toBeTruthy();
    expect(within(rating).getByText("The order table forces a 940px layout on the phone viewport.")).toBeTruthy();
    expect(within(rating).getByText("Collapse the table into cards under 768px.")).toBeTruthy();
    expect(within(rating).getByText("High")).toBeTruthy();
    expect(within(rating).getByText("responsiveness")).toBeTruthy();
    expect(within(rating).getByText("Readable, well ordered screens that fall apart below 768px.")).toBeTruthy();
  });
});

describe("UiUxAuditPanel Lighthouse gauges", () => {
  it("renders the four category gauges with the scores the backend reported", () => {
    render(<UiUxAuditPanel lighthouse={LIGHTHOUSE} />);
    const lh = screen.getByRole("region", { name: "Lighthouse" });
    expect(within(lh).getAllByRole("progressbar")).toHaveLength(4);
    for (const [label, score] of [
      ["Performance", "46"],
      ["Accessibility", "92"],
      ["Best practices", "81"],
      ["SEO", "0"],
    ]) {
      const gauge = within(lh).getByRole("progressbar", { name: `Lighthouse ${label}` });
      expect(gauge.getAttribute("aria-valuemin")).toBe("0");
      expect(gauge.getAttribute("aria-valuemax")).toBe("100");
      expect(gauge.getAttribute("aria-valuenow")).toBe(score);
      expect(rowValue(lh, label)).toContain(score);
    }
  });

  it("shows a category Lighthouse did not audit as not measured instead of 0", () => {
    render(<UiUxAuditPanel lighthouse={{ performance: 46 }} />);
    const lh = screen.getByRole("region", { name: "Lighthouse" });
    expect(within(lh).getAllByRole("progressbar")).toHaveLength(1);
    for (const label of ["Accessibility", "Best practices", "SEO"]) {
      expect(rowValue(lh, label)).toContain("not measured");
      expect(within(lh).queryByRole("progressbar", { name: `Lighthouse ${label}` })).toBeNull();
    }
    // the one score that exists is still shown
    expect(rowValue(lh, "Performance")).toContain("46");
  });

  it("shows every category as not measured when Lighthouse could not run", () => {
    render(<UiUxAuditPanel lighthouse={{ untested: true, note: "Lighthouse could not start on this host." }} />);
    const lh = screen.getByRole("region", { name: "Lighthouse" });
    expect(within(lh).queryAllByRole("progressbar")).toHaveLength(0);
    for (const label of ["Performance", "Accessibility", "Best practices", "SEO"]) {
      expect(rowValue(lh, label)).toContain("not measured");
    }
    expect(within(lh).getByText("Lighthouse could not start on this host.")).toBeTruthy();
  });

  it("lists the per-page breakdown when the backend reports one", () => {
    render(
      <UiUxAuditPanel
        lighthouse={{ ...LIGHTHOUSE, pages: [{ url: "https://app.example.com/", performance: 41 }] }}
      />
    );
    const lh = screen.getByRole("region", { name: "Lighthouse" });
    expect(within(lh).getByText("https://app.example.com/")).toBeTruthy();
  });
});

describe("UiUxAuditPanel cross-browser matrix", () => {
  it("renders a real table with one row per engine, its status and its diff", () => {
    render(<UiUxAuditPanel crossBrowser={CROSS} />);
    const table = screen.getByRole("table", { name: "Cross-browser comparison" });
    const rows = within(table).getAllByRole("row");
    // header row plus one row per engine
    expect(rows).toHaveLength(4);
    const headers = within(rows[0]).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(["Engine", "Status", "Diff vs Chromium", "Console errors", "Page errors"]);

    expect(rows[1].textContent).toContain("Chromium");
    expect(within(rows[1]).getByText("Pass")).toBeTruthy();
    expect(within(rows[1]).getByText("baseline")).toBeTruthy();

    expect(rows[2].textContent).toContain("Firefox");
    expect(within(rows[2]).getByText("6.4%")).toBeTruthy();
    expect(within(rows[2]).getByText("Regression")).toBeTruthy();

    expect(rows[3].textContent).toContain("WebKit");
    expect(within(rows[3]).getByText("Error")).toBeTruthy();
  });

  it("shows an engine that could not start as untested, never as a pass", () => {
    render(
      <UiUxAuditPanel
        crossBrowser={{ engines: [{ engine: "firefox", status: "pass" }, { engine: "webkit", untested: true }] }}
      />
    );
    const table = screen.getByRole("table", { name: "Cross-browser comparison" });
    const webkitRow = within(table).getAllByRole("row")[2];
    expect(within(webkitRow).getByText("Untested")).toBeTruthy();
    expect(within(webkitRow).queryByText("Pass")).toBeNull();
    expect(within(webkitRow).getAllByText("—")).toHaveLength(3);
    // the engine that did run is unaffected
    expect(within(within(table).getAllByRole("row")[1]).getByText("Pass")).toBeTruthy();
  });

  it("accepts the rows key some backends use instead of engines", () => {
    render(<UiUxAuditPanel crossBrowser={{ rows: [{ engine: "chromium", status: "pass" }] }} />);
    expect(screen.getByRole("table", { name: "Cross-browser comparison" })).toBeTruthy();
    expect(screen.getByText("Chromium")).toBeTruthy();
  });
});

describe("UiUxAuditPanel when a section did not run", () => {
  it("names all three sections as not run when nothing was reported", () => {
    const { container } = render(<UiUxAuditPanel />);
    expect(screen.getByRole("region", { name: "UI & UX rating" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Lighthouse" })).toBeTruthy();
    expect(screen.getByRole("region", { name: "Cross-browser comparison" })).toBeTruthy();
    expect(screen.getByText("UI & UX rating did not run")).toBeTruthy();
    expect(screen.getByText("Lighthouse did not run")).toBeTruthy();
    expect(screen.getByText("Cross-browser comparison did not run")).toBeTruthy();
    // nothing is drawn as though it had been measured
    expect(container.textContent).not.toContain("0");
    expect(screen.queryAllByRole("progressbar")).toHaveLength(0);
  });

  it.each([
    ["uiUxRating", "UI & UX rating did not run"],
    ["lighthouse", "Lighthouse did not run"],
    ["crossBrowser", "Cross-browser comparison did not run"],
  ] as const)("says only the missing part when %s is absent", (prop, note) => {
    const props =
      prop === "uiUxRating"
        ? { lighthouse: LIGHTHOUSE, crossBrowser: CROSS }
        : prop === "lighthouse"
          ? { uiUxRating: RATING, crossBrowser: CROSS }
          : { uiUxRating: RATING, lighthouse: LIGHTHOUSE };
    render(<UiUxAuditPanel {...props} />);
    expect(screen.getByText(note)).toBeTruthy();
    // the sections that do have data still render
    if (prop !== "uiUxRating") expect(screen.getByText("Grade C")).toBeTruthy();
    if (prop !== "lighthouse") expect(screen.getByRole("progressbar", { name: "Lighthouse SEO" })).toBeTruthy();
    if (prop !== "crossBrowser") expect(screen.getByRole("table", { name: "Cross-browser comparison" })).toBeTruthy();
  });

  it("treats an empty engine list as no comparison rather than clean engines", () => {
    render(<UiUxAuditPanel crossBrowser={{ engines: [] }} />);
    expect(screen.getByText("Cross-browser comparison did not run")).toBeTruthy();
    expect(screen.queryByRole("table", { name: "Cross-browser comparison" })).toBeNull();
  });
});

describe("SideCanvas UI/UX tab", () => {
  const baseProps = {
    testCases: [] as TestCaseResult[],
    discoveredRoutes: [],
    threats: [],
    evidenceLedger: null,
    isSpa: false,
    onRetestCase: async () => {},
    runsHistory: [],
    onLoadRun: () => {},
  };

  it("opens the panel from a tab next to the existing ones", () => {
    render(<SideCanvas {...baseProps} uiUxRating={RATING} lighthouse={LIGHTHOUSE} crossBrowser={CROSS} />);
    expect(screen.queryByText("Grade C")).toBeNull();
    fireEvent.click(screen.getByRole("tab", { name: /UI\/UX/ }));
    expect(screen.getByRole("region", { name: "UI & UX rating" })).toBeTruthy();
    expect(screen.getByText("Grade C")).toBeTruthy();
    expect(screen.getByRole("table", { name: "Cross-browser comparison" })).toBeTruthy();
  });

  it("still offers the tab when the scan reported no UI/UX data", () => {
    render(<SideCanvas {...baseProps} />);
    fireEvent.click(screen.getByRole("tab", { name: /UI\/UX/ }));
    expect(screen.getByText("UI & UX rating did not run")).toBeTruthy();
  });

  // The page wires the canvas to a run record with `runUiAudit(run)`; nesting lives there, so the
  // contract that matters is "a run payload whose qa object carries the sections lights the tab up".
  it("shows real scores when the run payload carries them under qa, and none when it does not", () => {
    const first = render(<SideCanvas {...baseProps} {...runUiAudit({ id: "r1", qa: { ui_ux_rating: RATING, lighthouse: LIGHTHOUSE, cross_browser: CROSS } })} />);
    fireEvent.click(screen.getByRole("tab", { name: /UI\/UX/ }));
    expect(screen.getByText("Grade C")).toBeTruthy();
    expect(screen.getByRole("progressbar", { name: "Lighthouse SEO" })).toBeTruthy();
    expect(screen.getByRole("table", { name: "Cross-browser comparison" }).textContent).toContain("6.4%");
    expect(screen.queryByText("UI & UX rating did not run")).toBeNull();
    first.unmount();

    render(<SideCanvas {...baseProps} {...runUiAudit({ id: "r2" })} />);
    fireEvent.click(screen.getByRole("tab", { name: /UI\/UX/ }));
    expect(screen.getByText("UI & UX rating did not run")).toBeTruthy();
    expect(screen.queryByText("Grade C")).toBeNull();
  });
});

describe("UiUxAuditPanel interactive features & browser reasoning agent", () => {
  it("stays honest with did not run / not measured when absent or partial", () => {
    const { container } = render(<UiUxAuditPanel />);
    const interactionsRegion = screen.getByRole("region", { name: "Interactive Features (Clicks · Scroll · Keys)" });
    const agentRegion = screen.getByRole("region", { name: "Browser Reasoning Agent" });
    expect(within(interactionsRegion).getByText("Interactive Features (Clicks · Scroll · Keys) did not run")).toBeTruthy();
    expect(within(agentRegion).getByText("Browser Reasoning Agent did not run")).toBeTruthy();
    expect(container.textContent).not.toContain("0");

    // Partial payload: only clicks_tested reported; omitted counts stay "not measured", never 0.
    const partialAudit = runUiAudit({
      id: "r-partial",
      qa: {
        interactions_summary: { clicks_tested: 7 },
        browser_agent: { model: "qwen3-vl-8b" },
      },
    });
    expect(partialAudit.interactionsSummary?.clicks_tested).toBe(7);
    expect(partialAudit.interactionsSummary?.clicks_failed).toBeNull();
    expect(partialAudit.interactionsSummary?.focus_traps).toBeNull();
    expect(partialAudit.browserAgent?.model).toBe("qwen3-vl-8b");
    expect(partialAudit.browserAgent?.steps_executed).toBeNull();

    render(<UiUxAuditPanel {...partialAudit} />);
    const interactionsPartial = screen.getAllByRole("region", {
      name: "Interactive Features (Clicks · Scroll · Keys)",
    })[1];
    expect(rowValue(interactionsPartial, "Clicks tested")).toContain("7");
    expect(rowValue(interactionsPartial, "Clicks failed")).toContain("not measured");
    expect(rowValue(interactionsPartial, "Scroll checks")).toContain("not measured");
    expect(rowValue(interactionsPartial, "Overflow detected")).toContain("not measured");
    expect(rowValue(interactionsPartial, "Key steps")).toContain("not measured");
    expect(rowValue(interactionsPartial, "Focus traps")).toContain("not measured");

    const agentPartial = screen.getAllByRole("region", { name: "Browser Reasoning Agent" })[1];
    expect(rowValue(agentPartial, "Model")).toContain("qwen3-vl-8b");
    expect(rowValue(agentPartial, "Steps executed")).toContain("not measured");
    expect(rowValue(agentPartial, "Status")).toContain("not measured");
  });

  it("renders populated interactive probes and browser reasoning agent telemetry from qa payload", () => {
    const audit = runUiAudit({
      id: "r-full",
      qa: {
        ui_ux_rating: RATING,
        lighthouse: LIGHTHOUSE,
        cross_browser: CROSS,
        interactions_summary: {
          clicks_tested: 18,
          clicks_failed: 1,
          scroll_checks: 6,
          overflow_detected: 2,
          key_steps: 11,
          focus_traps: 0,
        },
        browser_agent: {
          model: "qwen3-vl-8b",
          engine_mode: "playwright-vision",
          steps_executed: 9,
          status: "pass",
          summary: "Verified primary navigation, theme toggles, and modal Escape dismissal.",
        },
      },
    });

    render(<UiUxAuditPanel {...audit} />);

    const interactionsRegion = screen.getByRole("region", { name: "Interactive Features (Clicks · Scroll · Keys)" });
    expect(rowValue(interactionsRegion, "Clicks tested")).toContain("18");
    expect(rowValue(interactionsRegion, "Clicks failed")).toContain("1");
    expect(rowValue(interactionsRegion, "Scroll checks")).toContain("6");
    expect(rowValue(interactionsRegion, "Overflow detected")).toContain("2");
    expect(rowValue(interactionsRegion, "Key steps")).toContain("11");
    expect(rowValue(interactionsRegion, "Focus traps")).toContain("0");

    const agentRegion = screen.getByRole("region", { name: "Browser Reasoning Agent" });
    expect(within(agentRegion).getByText("Pass")).toBeTruthy();
    expect(rowValue(agentRegion, "Model")).toContain("qwen3-vl-8b");
    expect(rowValue(agentRegion, "Engine mode")).toContain("playwright-vision");
    expect(rowValue(agentRegion, "Steps executed")).toContain("9");
    expect(within(agentRegion).getByText("Verified primary navigation, theme toggles, and modal Escape dismissal.")).toBeTruthy();
  });
});
