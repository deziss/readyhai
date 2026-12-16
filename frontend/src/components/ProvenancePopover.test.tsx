import { act, render, screen, fireEvent, cleanup } from "@testing-library/react";
import { renderToString } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ProvenanceLine } from "./ProvenanceLine";
import { hasProvenanceDetail, provenanceFields } from "./ProvenancePopover";

afterEach(() => cleanup());

const CONFIRMED = { verdict: "confirmed", k: 3, completed: 3, reproduced: 3 } as const;

/**
 * jsdom has no keyboard activation for buttons, so reproduce what a browser does on Enter and
 * Space: the keydown, then the click it produces. Asserting on the keydown alone would test our own
 * handler rather than the control.
 */
function activate(el: HTMLElement, key: "Enter" | " " = "Enter") {
  fireEvent.keyDown(el, { key });
  fireEvent.click(el);
  fireEvent.keyUp(el, { key });
}

function trigger() {
  return screen.getByTestId("provenance-trigger");
}

describe("hasProvenanceDetail", () => {
  it("is false when the line already says everything", () => {
    expect(hasProvenanceDetail({ caseId: "TC-1" })).toBe(false);
    expect(hasProvenanceDetail({})).toBe(false);
    expect(hasProvenanceDetail({ caseId: "TC-1", verification: null, source: "", note: null })).toBe(false);
  });

  it("is true when a field the sentence omits exists", () => {
    expect(hasProvenanceDetail({ verification: CONFIRMED })).toBe(true);
    expect(hasProvenanceDetail({ source: "POST /api/v1/orders" })).toBe(true);
    expect(hasProvenanceDetail({ replayedAt: 1_700_000_000_000 })).toBe(true);
    expect(hasProvenanceDetail({ extra: { environment: "staging" } })).toBe(true);
    expect(hasProvenanceDetail({ extra: { environment: null } })).toBe(false);
  });
});

describe("provenanceFields", () => {
  it("reports each replay field it was given, from props only", () => {
    const rows = provenanceFields({
      caseId: "TC-012",
      verification: { verdict: "confirmed", k: 3, completed: 3, reproduced: 3, original_status: "500", final_status: "500" },
      source: "POST /api/v1/orders",
      note: "same trace id on all three replays",
      summary: "Replay 3/3: reproduced, kept as a defect.",
    });
    const byId = Object.fromEntries(rows.map((r) => [r.id, r.v]));
    expect(byId["verdict"]).toBe("confirmed");
    expect(byId["planned-k"]).toBe("3");
    expect(byId["reproduced"]).toBe("3");
    expect(byId["status"]).toBe("500 → 500");
    expect(byId["source"]).toBe("POST /api/v1/orders");
    expect(byId["probe"]).toBe("#TC-012");
    expect(byId["note"]).toBe("same trace id on all three replays");
    expect(byId["verification"]).toBe("Replay 3/3: reproduced, kept as a defect.");
  });

  it("keeps unmeasured fields unmeasured instead of inventing 0", () => {
    const rows = provenanceFields({ verification: { verdict: "unverified" } });
    const byId = Object.fromEntries(rows.map((r) => [r.id, r]));
    expect(byId["planned-k"].v).toBeNull();
    expect(byId["planned-k"].caption).toBeTruthy();
    expect(byId["reproduced"].v).toBeNull();
    expect(byId["status"].v).toBeNull();
    expect(byId["replayed-at"].v).toBeNull();
    expect(rows.some((r) => r.v === "0")).toBe(false);
  });
});

describe("ProvenanceLine disclosure", () => {
  it("is closed by default and carries the disclosure attributes", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} />);
    expect(trigger().getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("provenance-detail")).toBeNull();
    expect(document.getElementById(trigger().getAttribute("aria-controls") as string)).toBeNull();
  });

  it("keeps the collapsed sentence exactly as it read before, and names the case in it", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} />);
    expect(trigger().textContent).toContain("From probe #TC-012 · Replay 3/3: reproduced, kept as a defect.");
  });

  it("opens on click and shows the detail rows in place", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} source="POST /api/v1/orders" />);
    fireEvent.click(trigger());
    expect(trigger().getAttribute("aria-expanded")).toBe("true");
    const panel = screen.getByTestId("provenance-detail");
    expect(document.getElementById(trigger().getAttribute("aria-controls") as string)).toBe(panel);
    expect(panel.querySelectorAll(".rh-kv").length).toBeGreaterThanOrEqual(8);
    expect(panel.textContent).toContain("confirmed");
    expect(panel.textContent).toContain("POST /api/v1/orders");
    // The panel is anchored in the row, not left to overflow a 390px viewport.
    expect(panel.className).toContain("w-full");
    expect(panel.className).toContain("max-w-[min(28rem,100%)]");
  });

  it("opens on Enter and on Space from the trigger", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} />);
    activate(trigger(), "Enter");
    expect(trigger().getAttribute("aria-expanded")).toBe("true");
    activate(trigger(), " ");
    expect(trigger().getAttribute("aria-expanded")).toBe("false");
    activate(trigger(), "Enter");
    expect(trigger().getAttribute("aria-expanded")).toBe("true");
  });

  it("closes on Escape from the trigger and returns focus to it", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} />);
    fireEvent.click(trigger());
    trigger().focus();
    fireEvent.keyDown(trigger(), { key: "Escape" });
    expect(screen.queryByTestId("provenance-detail")).toBeNull();
    expect(document.activeElement).toBe(trigger());
  });

  it("closes on Escape when focus sits on no control (a pointer press opened it)", async () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} />);
    fireEvent.click(trigger());
    expect(document.activeElement).toBe(document.body);
    // The focus hand-back is deferred one microtask (see close()), so flush before asserting.
    await act(async () => {
      fireEvent.keyDown(document.body, { key: "Escape" });
    });
    expect(screen.queryByTestId("provenance-detail")).toBeNull();
    expect(document.activeElement).toBe(trigger());
  });

  it("leaves Escape to a field outside the row", () => {
    render(
      <div>
        <ProvenanceLine caseId="TC-012" verification={CONFIRMED} />
        <input aria-label="filter" defaultValue="keep" />
      </div>,
    );
    fireEvent.click(trigger());
    const field = screen.getByLabelText("filter");
    field.focus();
    fireEvent.keyDown(field, { key: "Escape" });
    expect(screen.queryByTestId("provenance-detail")).toBeTruthy();
  });

  it("closes on a pointer press outside the row and returns focus to the trigger", async () => {
    render(
      <div>
        <ProvenanceLine caseId="TC-012" verification={CONFIRMED} />
        <span>elsewhere on the page</span>
      </div>,
    );
    fireEvent.click(trigger());
    expect(screen.queryByTestId("provenance-detail")).toBeTruthy();
    // The focus restore is deferred one microtask (the browser moves focus after pointerdown
    // listeners), so await the flush before asserting where focus landed.
    await act(async () => {
      fireEvent.pointerDown(document.body);
    });
    expect(screen.queryByTestId("provenance-detail")).toBeNull();
    expect(document.activeElement).toBe(trigger());
  });

  it("leaves the focus with the control the operator pressed outside", () => {
    render(
      <div>
        <ProvenanceLine caseId="TC-012" verification={CONFIRMED} />
        <button type="button">next row</button>
      </div>,
    );
    fireEvent.click(trigger());
    const other = screen.getByRole("button", { name: "next row" });
    other.focus();
    fireEvent.pointerDown(other);
    expect(screen.queryByTestId("provenance-detail")).toBeNull();
    expect(document.activeElement).toBe(other);
  });

  it("stays open while the pointer works inside the panel", () => {
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} source="POST /api/v1/orders" />);
    fireEvent.click(trigger());
    fireEvent.pointerDown(screen.getByTestId("provenance-field-source"));
    expect(screen.queryByTestId("provenance-detail")).toBeTruthy();
    // A second click on the trigger closes it again.
    fireEvent.click(trigger());
    expect(trigger().getAttribute("aria-expanded")).toBe("false");
  });

  it("renders no affordance at all when there is nothing extra to show", () => {
    const { container } = render(<ProvenanceLine caseId={null} verification={null} />);
    expect(screen.queryByTestId("provenance-trigger")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
    expect(container.querySelector("p")).toBeTruthy();
    expect(container.textContent).toContain("No probe id recorded");
    expect(container.textContent).toContain("inconclusive until replayed");
  });

  it("shows a host detail even when nothing was replayed", () => {
    render(<ProvenanceLine caseId="TC-4" verification={null} source="GET /healthz" />);
    expect(screen.getByText(/inconclusive until replayed/)).toBeTruthy();
    fireEvent.click(trigger());
    expect(screen.getByTestId("provenance-field-verdict").textContent).toContain("no replay on record");
    expect(screen.getByTestId("provenance-field-source").textContent).toContain("GET /healthz");
  });

  it("takes the replay age from the deferred useNow state, not from render", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-16T10:00:00Z"));
    const replayedAt = Date.now() - 6 * 60_000;
    render(<ProvenanceLine caseId="TC-012" verification={CONFIRMED} replayedAt={replayedAt} />);
    fireEvent.click(trigger());
    expect(screen.getByTestId("provenance-field-replayed-at").textContent).toContain("6 min ago");
    // The age moves only when the interval ticked; 5 min later it says 11 min, proof it is derived
    // from the hook's state rather than computed once at render.
    act(() => {
      vi.advanceTimersByTime(5 * 60_000 + 1000);
    });
    expect(screen.getByTestId("provenance-field-replayed-at").textContent).toContain("11 min ago");
    expect(screen.getByTestId("provenance-field-replayed-at").getAttribute("title")).toBe(
      new Date(replayedAt).toLocaleString(),
    );
    vi.useRealTimers();
  });

  it("server render matches the first client render: text, closed, no clock in markup", () => {
    const html = renderToString(
      <ProvenanceLine caseId="TC-012" verification={CONFIRMED} replayedAt={1_700_000_000_000} />,
    );
    const text = html.replace(/<!-- -->/g, "").replace(/<[^>]+>/g, "");
    expect(text).toContain("From probe #TC-012 · Replay 3/3: reproduced, kept as a defect.");
    expect(html).toContain('aria-expanded="false"');
    expect(html).not.toContain("provenance-detail");
    // No relative age and no locale-dependent absolute time in markup: both need the client clock.
    expect(html).not.toContain("min ago");
    expect(html).not.toContain("1_700_000_000_000");
  });

  it("renders identical markup across a clock jump: no Date is read during render", () => {
    // The React #418 class of bug: markup that depends on the clock differs between the server
    // render and the client render. Advancing the clock between the two makes that visible.
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-12-16T10:00:00Z"));
    const props = {
      caseId: "TC-012",
      verification: { ...CONFIRMED, original_status: "500", final_status: "500" },
      replayedAt: Date.parse("2026-12-16T09:54:00Z"),
      source: "POST /api/v1/orders",
      extra: { environment: "staging" },
    };
    const first = renderToString(<ProvenanceLine {...props} />);
    vi.setSystemTime(new Date("2026-12-16T13:37:12Z"));
    const later = renderToString(<ProvenanceLine {...props} />);
    expect(later).toBe(first);
    expect(first).toContain('aria-expanded="false"');
    expect(first).toContain("Replay 3/3: reproduced, kept as a defect.");
    // The age and the locale-formatted time both need the client clock, so neither is in markup.
    expect(first).not.toContain("min ago");
    expect(first).not.toContain("h ago");
    // And the same markup, dropped into the document, is a closed trigger with the same sentence.
    const host = document.createElement("div");
    host.innerHTML = first;
    const button = host.querySelector('[data-testid="provenance-trigger"]') as HTMLButtonElement;
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(button.textContent).toContain("Replay 3/3");
    vi.useRealTimers();
  });
});
