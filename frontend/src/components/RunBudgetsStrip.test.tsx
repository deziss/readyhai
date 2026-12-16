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
