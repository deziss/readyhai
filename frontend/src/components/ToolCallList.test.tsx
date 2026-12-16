import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PIPELINE_STAGES, ToolCallList, applyStageStatuses, buildStages, type StageStatus } from "./ToolCallList";

const stageButtons = () => screen.getAllByRole("button");
const detail = () => screen.getByRole("region", { name: "Stage details" });

describe("pipeline stages", () => {
  it("runs Recon, Discovery, Plan, Execute, Verify, Gate in that order", () => {
    expect(PIPELINE_STAGES.map((s) => s.label)).toEqual(["Recon", "Discovery", "Plan", "Execute", "Verify", "Gate"]);
    expect(buildStages().every((s) => s.status === "standby")).toBe(true);
    expect(buildStages((i) => (i === 0 ? "running" : "standby"))[0].status).toBe("running");
  });
});

describe("ToolCallList stepper", () => {
  it("renders every stage as a button with aria-expanded, all collapsed at first", () => {
    render(<ToolCallList stages={buildStages()} />);
    const buttons = stageButtons();
    expect(buttons).toHaveLength(6);
    for (const b of buttons) expect(b.getAttribute("aria-expanded")).toBe("false");
    expect(detail().textContent).toContain("Run the agent");
  });

  it("opens a stage on click, closes it on a second click, and moves between stages", () => {
    render(<ToolCallList stages={buildStages()} />);
    const [recon, discovery] = stageButtons();

    fireEvent.click(recon);
    expect(recon.getAttribute("aria-expanded")).toBe("true");
    expect(detail().textContent).toContain("Recon");
    expect(detail().textContent).toContain("model connection");

    fireEvent.click(discovery);
    expect(recon.getAttribute("aria-expanded")).toBe("false");
    expect(discovery.getAttribute("aria-expanded")).toBe("true");
    expect(detail().textContent).toContain("maps the endpoints");

    fireEvent.click(discovery);
    expect(discovery.getAttribute("aria-expanded")).toBe("false");
    expect(detail().textContent).toContain("Run the agent");
  });

  it("does nothing on hover: no detail opens and no state changes", () => {
    render(<ToolCallList stages={buildStages()} />);
    const before = detail().innerHTML;
    for (const b of stageButtons()) {
      fireEvent.mouseEnter(b);
      fireEvent.mouseOver(b);
      fireEvent.mouseLeave(b);
    }
    expect(detail().innerHTML).toBe(before);
    for (const b of stageButtons()) expect(b.getAttribute("aria-expanded")).toBe("false");
  });

  it("keeps one fixed-height detail area whatever is shown", () => {
    const { rerender } = render(<ToolCallList stages={buildStages()} />);
    const height = (el: HTMLElement) => el.className.split(" ").find((c) => /^h-\d+$/.test(c));
    const idle = height(detail());
    expect(idle).toBeTruthy();

    fireEvent.click(stageButtons()[2]);
    expect(height(detail())).toBe(idle);

    rerender(<ToolCallList stages={buildStages((i) => (i === 1 ? "running" : i < 1 ? "succeeded" : "standby"))} />);
    expect(height(detail())).toBe(idle);
  });

  it("gives hover only colour classes: no size, spacing or transition changes", () => {
    render(<ToolCallList stages={buildStages()} />);
    for (const el of document.querySelectorAll<HTMLElement>("button, button *")) {
      for (const cls of el.classList) {
        if (!/(^|:)(group-)?hover:/.test(cls)) continue;
        expect(cls).toMatch(/hover:(text|border|bg)-/);
      }
      expect(el.className).not.toMatch(/transition|duration|scale|translate/);
    }
  });

  it("summarises live status in the header and the detail area", () => {
    const running = buildStages((i) => (i === 0 ? "succeeded" : i === 1 ? "running" : "standby"));
    render(<ToolCallList stages={running} />);
    expect(screen.getByText("Running Discovery")).toBeTruthy();
    expect(detail().textContent).toContain("Discovery is running");
  });

  it("reports a failed stage", () => {
    const failed = buildStages((i): StageStatus => (i === 0 ? "succeeded" : i === 1 ? "failed" : "standby"));
    render(<ToolCallList stages={failed} />);
    expect(screen.getByText("Discovery failed")).toBeTruthy();
    expect(detail().textContent).toContain("The run stopped at Discovery");
  });

  it("ends with the backend verdict once the gate stage is done", () => {
    const done = buildStages(() => "succeeded");
    const { rerender } = render(<ToolCallList stages={done} verdict="NO_GO" />);
    expect(screen.getByText("All stations complete")).toBeTruthy();
    expect(screen.getByText(/^no go$/i)).toBeTruthy();
    fireEvent.click(stageButtons()[5]);
    expect(detail().textContent).toContain("Verdict: no go");

    rerender(<ToolCallList stages={done} verdict="GO" />);
    expect(screen.getByText(/^go$/i)).toBeTruthy();
    expect(detail().textContent).toContain("Verdict: go");
  });

  it("shows a not-evaluated gate as neutral, not as a failed or red verdict", () => {
    const done = buildStages(() => "succeeded");
    const { container } = render(<ToolCallList stages={done} verdict="NOT_EVALUATED" />);
    expect(screen.getAllByText("Not evaluated").length).toBeGreaterThan(0);
    expect(container.innerHTML).not.toContain("rh-nogo");
    expect(container.innerHTML).not.toMatch(/No go/i);
    fireEvent.click(stageButtons()[5]);
    expect(detail().textContent).toContain("Verdict: not evaluated");
    // nothing is selected afterwards: the summary says what it means
    fireEvent.click(stageButtons()[5]);
    expect(detail().textContent).toContain("not a failure");
  });

  it("never invents a verdict", () => {
    render(<ToolCallList stages={buildStages(() => "succeeded")} verdict={null} />);
    expect(screen.getByText("No verdict yet")).toBeTruthy();
    fireEvent.click(stageButtons()[5]);
    expect(detail().textContent).toContain("No verdict reported");
  });
});

describe("station band (comp 02 StateGraph)", () => {
  it("draws the six stations as one .rh-stations band with facts last in every cell", () => {
    render(<ToolCallList stages={buildStages()} />);
    const band = document.querySelector(".rh-stations");
    const cells = band ? Array.from(band.querySelectorAll<HTMLElement>(".rh-station")) : [];
    expect(cells).toHaveLength(6);
    expect(band?.parentElement?.tagName).toBe("SECTION");
    expect(cells.map((c) => c.querySelector(".rh-station__no")?.textContent)).toEqual(["01", "02", "03", "04", "05", "06"]);
    expect(cells.map((c) => c.querySelector(".rh-station__name")?.textContent)).toEqual([
      "Recon",
      "Discovery",
      "Plan",
      "ExecuteReAct",
      "Verify",
      "Gate",
    ]);
    // The facts line is the LAST child of a cell, so an unknown station ends with nothing to read.
    for (const cell of cells) expect(cell.lastElementChild?.className).toContain("rh-station__detail");
  });

  it("gives every cell a state chip: dashed and colourless while queued", () => {
    const { container } = render(<ToolCallList stages={buildStages()} />);
    const chips = Array.from(container.querySelectorAll(".rh-station > span:nth-child(3)"));
    expect(chips).toHaveLength(6);
    for (const chip of chips) expect(chip.className).toContain("rh-queued");
    expect(chips[0].textContent).toBe("Queued");
    // Queued cells are hatched, not coloured, and nothing carries verdict ink yet.
    expect(container.querySelectorAll(".rh-station--queued")).toHaveLength(6);
    expect(container.innerHTML).not.toMatch(/rh-go|rh-cond|rh-nogo/);
  });

  it("marks the live cell with the shared running modifier and an in-flight sweep only", () => {
    const { container } = render(<ToolCallList stages={buildStages((i) => (i === 3 ? "running" : "standby"))} />);
    const live = container.querySelector(".rh-station--running");
    expect(live?.querySelector(".rh-station__name")?.textContent).toBe("ExecuteReAct");
    expect(live?.querySelector(".rh-queued")).toBeNull();
    expect(live?.querySelector(".rh-dot--running")).not.toBeNull();
    // Indeterminate sweep: the fill is full width, because no station reports a total.
    const fill = live?.querySelector<HTMLElement>(".rh-bar .rh-bar__fill--anim");
    expect(fill).not.toBeNull();
    expect(fill?.className).toContain("w-full");
    expect(fill?.style.width).toBe("");
    // The kind suffix is a fact about the graph, and the wave number is never invented.
    expect(container.textContent).not.toMatch(/wave \d/);
  });

  it("never prints hosts, endpoints or probes the caller did not report", () => {
    render(<ToolCallList stages={buildStages(() => "succeeded")} />);
    expect(document.body.textContent).not.toMatch(/hosts|endpoints|probes|subdomains/);
  });
});

describe("station lane honesty", () => {
  it("shows caller-provided station stats in the lane footer", () => {
    const done = buildStages(() => "succeeded");
    render(<ToolCallList stages={done} stats={{ discovery: "241 routes" }} />);
    expect(screen.getByText(/241 routes/)).toBeTruthy();
  });

  it("does not invent stats for stations the caller knows nothing about", () => {
    render(<ToolCallList stages={buildStages()} />);
    const lanes = screen.getAllByRole("button");
    for (const lane of lanes) {
      const foot = lane.lastElementChild;
      expect(foot?.textContent ?? "").toBe("");
    }
  });

  it("shows lane times only from caller-supplied observation stamps", () => {
    render(<ToolCallList stages={buildStages((i) => (i === 0 ? "running" : "standby"))} />);
    expect(screen.queryByText(/console saw each station/)).toBeNull();

    const stamped = buildStages((i) => (i === 0 ? "running" : "standby")).map((st) =>
      st.id === "recon" ? { ...st, observedStartedAt: Date.parse("2026-12-16T10:00:00") } : st
    );
    render(<ToolCallList stages={stamped} />);
    expect(screen.getAllByText(/since /).length).toBeGreaterThan(0);
    expect(screen.getByText(/console saw each station/)).toBeTruthy();
  });
});

describe("applyStageStatuses", () => {
  it("stamps the caller's time only where the status actually changes", () => {
    const prev = buildStages((i) => (i === 0 ? "running" : "standby")).map((st, i) =>
      i === 0 ? { ...st, observedStartedAt: 1000 } : st
    );
    const next = applyStageStatuses(prev, { 0: "succeeded", 1: "running" }, 61_000);
    expect(next[0].status).toBe("succeeded");
    expect(next[0].observedStartedAt).toBe(1000);
    expect(next[0].observedEndedAt).toBe(61_000);
    expect(next[1].observedStartedAt).toBe(61_000);
    expect(next[2].observedStartedAt).toBeUndefined();
  });

  it("is a no-op (same element references) when nothing moved", () => {
    const prev = buildStages((i) => (i === 0 ? "succeeded" : "standby"));
    const r = applyStageStatuses(prev, { 0: "succeeded", 5: "standby" }, 9999);
    expect(r.every((s, i) => s === prev[i])).toBe(true);
  });
});
