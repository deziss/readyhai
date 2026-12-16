import { act, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { RunBudgetsStrip } from "./RunBudgetsStrip";

const base = {
  isRunning: false,
  maxSteps: 12,
  modelTier: "high",
  thinking: true,
  thinkingBudget: 8192,
  directivesBytes: 512,
  startedAt: null as number | null,
  caseCount: 0,
};

describe("RunBudgetsStrip", () => {
  it("shows composer caps as facts, not invented consumption", () => {
    render(<RunBudgetsStrip {...base} />);
    expect(screen.getByText("capped at")).toBeTruthy();
    expect(screen.getByText("no run yet")).toBeTruthy();
    expect(screen.getByText(/no live request or token counters/)).toBeTruthy();
  });

  it("meter the directives budget against the real 32,768-byte cap", () => {
    render(<RunBudgetsStrip {...base} directivesBytes={30000} />);
    const meter = screen.getByRole("meter", { name: "Directives" });
    expect(meter.getAttribute("aria-valuemax")).toBe("32768");
    expect(meter.getAttribute("aria-valuenow")).toBe("30000");
  });

  it("says thinking off instead of showing a budget", () => {
    render(<RunBudgetsStrip {...base} thinking={false} />);
    expect(screen.getByText("thinking off")).toBeTruthy();
  });

  it("counts elapsed wall clock once a run has launched", async () => {
    await act(async () => {
      render(<RunBudgetsStrip {...base} isRunning startedAt={Date.now() - 65_000} caseCount={7} />);
    });
    await waitFor(() => expect(screen.getByText(/1m 0[45]s running/)).toBeTruthy());
    expect(screen.getByText("7")).toBeTruthy();
  });
});

describe("RunBudgetsStrip budget panel (comp 02)", () => {
  it("states every cap and measure the props carry, and nothing else", () => {
    render(<RunBudgetsStrip {...base} startedAt={null} caseCount={7} directivesBytes={512} />);
    const panel = screen.getByRole("region", { name: "Run budgets" });
    expect(panel.textContent).toContain("12"); // agent steps cap
    expect(panel.textContent).toContain("8,192"); // reasoning budget
    expect(panel.textContent).toContain("512");
    expect(panel.textContent).toContain("32,768");
    expect(panel.textContent).toContain("7");
    expect(panel.textContent).toContain("high");
    // The comp's meters that have no data source are not drawn, so no bar can lie about them.
    expect(panel.querySelectorAll('[role="meter"]')).toHaveLength(1);
    expect(panel.textContent).not.toMatch(/Requests|LLM spend|approaching/i);
    // And no invented counters anywhere in the panel.
    expect(panel.textContent).not.toMatch(/\$\d|\b2000\b/);
  });

  it("colours the directives meter with the same thresholds as before, never the calm green", () => {
    const { rerender, container } = render(<RunBudgetsStrip {...base} directivesBytes={512} />);
    const fill = () => container.querySelector<HTMLElement>(".rh-bar .rh-bar__fill");
    expect(fill()?.className).not.toContain("rh-bar__fill--");
    expect(fill()?.style.width).toBe("2%");

    rerender(<RunBudgetsStrip {...base} directivesBytes={27000} />);
    expect(fill()?.className).toContain("rh-bar__fill--cond");
    expect(fill()?.style.width).toBe("82%");

    rerender(<RunBudgetsStrip {...base} directivesBytes={33000} />);
    expect(fill()?.className).toContain("rh-bar__fill--nogo");
    expect(fill()?.style.width).toBe("100%");
  });

  it("shows the live chip only while the run is in flight", async () => {
    const { rerender, container } = render(<RunBudgetsStrip {...base} />);
    expect(container.querySelectorAll(".rh-dot--running")).toHaveLength(0);

    await act(async () => {
      rerender(<RunBudgetsStrip {...base} isRunning startedAt={Date.now() - 1000} />);
    });
    expect(screen.getByText("live")).toBeTruthy();
    expect(container.querySelector(".rh-dot--running")).not.toBeNull();
    // A wall-clock chip would claim a limit nobody set.
    expect(container.textContent).not.toMatch(/approaching/i);
  });
});
