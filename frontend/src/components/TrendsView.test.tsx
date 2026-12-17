import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { TrendsView } from "./TrendsView";
import { apiRequest } from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, apiRequest: vi.fn() };
});

const TARGETS_BODY = {
  targets: [
    {
      key: "http://api.local",
      label: "api.local",
      target: "http://api.local",
      last_seen: "2026-12-03T10:00:00Z",
      verdict: "NO_GO",
      verdict_basis: "agent",
      agent_verdict: "NO_GO",
      readiness_score: 41,
      defects: 5,
      approval: null,
      active: false,
      engine_verdict: "WARN",
      engine_findings: 3,
      last_scan_id: null,
      open_vulns: 2,
      verified_open: 1,
      unverified_open: 1,
    },
    {
      // An engine-only target with nothing measured: every null must render as
      // absent, never as 0 / GO.
      key: "http://new.local",
      label: "new.local",
      target: "http://new.local",
      last_seen: null,
      verdict: null,
      verdict_basis: "none",
    },
  ],
  targets_n: 2,
};

const TRENDS_BODY = {
  target_key: "http://api.local",
  label: "api.local",
  window_days: 14,
  points: [
    { ts: "2026-12-01T00:00:00Z", source: "agent", verdict: "GO", score: 88, findings: null, defects: 0 },
    { ts: "2026-12-03T00:00:00Z", source: "agent", verdict: "NO_GO", score: 41, findings: null, defects: 5 },
  ],
  points_n: 2,
  comparable_points_n: 2,
  regressed: true,
  regressed_reason: null,
};

beforeEach(() => {
  vi.mocked(apiRequest).mockImplementation(((url: string) => {
    if (url === "/api/targets") {
      return Promise.resolve({ ok: true, data: TARGETS_BODY, status: 200 });
    }
    if (url.startsWith("/api/targets/trends?")) {
      return Promise.resolve({ ok: true, data: TRENDS_BODY, status: 200 });
    }
    return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
  }) as unknown as typeof apiRequest);
});

describe("TrendsView", () => {
  it("lists every target the backend reports", async () => {
    render(<TrendsView />);
    expect(await screen.findByText("api.local")).toBeDefined();
    expect(screen.getByText("new.local")).toBeDefined();
    expect(screen.getByText("2 targets the server has runs or scans for")).toBeDefined();
  });

  it("renders absent measurements as absent, not 0", async () => {
    render(<TrendsView />);
    await screen.findByText("new.local");
    const dashes = screen.getAllByText("—");
    // score, defects and findings of the unmeasured row are all absent.
    expect(dashes.length).toBeGreaterThanOrEqual(3);
    expect(screen.queryByText("0")).toBeNull();
    expect(screen.getByText("Not evaluated")).toBeDefined();
  });

  it("expands a row into its trend with the regression answer", async () => {
    render(<TrendsView />);
    await screen.findByText("api.local");
    fireEvent.click(screen.getAllByRole("button", { name: "Trends" })[0]);

    expect(await screen.findByText(/Regressed: the newest verdict is worse/)).toBeDefined();
    expect(await screen.findByText(/2 events in 14 days/)).toBeDefined();
  });

  it("shows the backend reason instead of a fake verdict when it cannot compare", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/targets") {
        return Promise.resolve({ ok: true, data: TARGETS_BODY, status: 200 });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        data: {
          target_key: "http://api.local",
          label: "api.local",
          window_days: 14,
          points: [],
          points_n: 0,
          comparable_points_n: 0,
          regressed: null,
          regressed_reason: "only one comparable verdict in the window",
        },
      });
    }) as unknown as typeof apiRequest);

    render(<TrendsView />);
    await screen.findByText("api.local");
    fireEvent.click(screen.getAllByRole("button", { name: "Trends" })[0]);

    const line = await screen.findByText(/Can’t compare yet/);
    expect(line.textContent).toContain("only one comparable verdict in the window");
    expect(screen.queryByText(/Holding/)).toBeNull();
  });

  it("surfaces a failed fleet load as an error, not an empty fleet", async () => {
    vi.mocked(apiRequest).mockImplementationOnce((() =>
      Promise.resolve({ ok: false, error: "Loading fleet failed (HTTP 500): boom", status: 500, unauthorized: false })) as unknown as typeof apiRequest);
    render(<TrendsView />);
    expect((await screen.findByRole("alert")).textContent).toContain("HTTP 500");
    expect(screen.queryByText("No target has a run or scan yet.")).toBeNull();
  });

  // -------------------------------------------------------------------------
  // Revamp phase 5: shared subbar, .rh-ne stat cells, .rh-kv rows, meters
  // -------------------------------------------------------------------------

  it("opens with the shared ViewSubbar carrying its own count", async () => {
    const { container } = render(<TrendsView />);
    // Title lives in the shared subbar idiom, not in a hand-rolled row.
    expect(screen.getByRole("heading", { level: 2, name: "Fleet trends" })).toBeTruthy();
    // While loading there is no count; once loaded the subbar states it.
    const subbar = container.querySelector(".border-b.border-rh-line.bg-rh-surface");
    expect(subbar?.textContent ?? "").not.toContain("2 targets the server has runs");
    await screen.findByText("api.local");
    expect(subbar?.textContent ?? "").toContain("2 targets the server has runs or scans for");
    // The wide table scrolls inside its own panel.
    const table = container.querySelector("table");
    expect(table?.parentElement?.className).toContain("overflow-x-auto");
    expect(table?.className).toContain("min-w-[46rem]");
  });

  it("shows unmeasured target columns as not-evaluated cells with a reason", async () => {
    const { container } = render(<TrendsView />);
    await screen.findByText("new.local");
    const cells = Array.from(container.querySelectorAll(".rh-ne"));
    const captions = cells.map((el) => el.querySelector(".rh-ne__caption")?.textContent);
    expect(captions).toContain("no scored ledger run");
    expect(captions).toContain("no agent run");
    expect(captions).toContain("no engine scan");
    for (const el of cells) {
      expect(el.querySelector(".rh-ne__value")?.textContent).toBe("—");
    }
  });

  it("renders the expanded window as kv rows, a verdict tally and a coverage meter", async () => {
    const { container } = render(<TrendsView />);
    await screen.findByText("api.local");
    fireEvent.click(screen.getAllByRole("button", { name: "Trends" })[0]);
    await screen.findByText(/Regressed: the newest verdict is worse/);

    // Stat rows are .rh-kv; the score change is a signed value, not a bare number.
    const values = Array.from(container.querySelectorAll(".rh-kv__v")).map((el) => el.textContent);
    expect(values).toContain("2");
    expect(values).toContain("−47");
    // Verdict history is tallied with glyph chips (colour + glyph + word).
    const tally = container.querySelector(".rh-vchip--fail");
    expect(tally?.textContent).toContain("1");
    expect(tally?.querySelector(".g")?.textContent).toBeTruthy();
    // Coverage meter: comparable/total as a 4px bar with a real percentage.
    const bar = container.querySelector(".rh-bar");
    expect(bar).toBeTruthy();
    expect(bar?.getAttribute("aria-label")).toContain("comparable verdicts: 100%");
  });

  it("uses a not-evaluated cell instead of an empty chart when the window is too short", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/targets") {
        return Promise.resolve({ ok: true, data: TARGETS_BODY, status: 200 });
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        data: {
          target_key: "http://api.local",
          label: "api.local",
          window_days: 7,
          points: [],
          points_n: 0,
          comparable_points_n: 0,
          regressed: null,
          regressed_reason: "only one comparable verdict in the window",
        },
      });
    }) as unknown as typeof apiRequest);

    const { container } = render(<TrendsView />);
    await screen.findByText("api.local");
    fireEvent.click(screen.getAllByRole("button", { name: "Trends" })[0]);
    await screen.findByText(/Can’t compare yet/);

    const captions = Array.from(container.querySelectorAll(".rh-ne__caption")).map(
      (el) => el.textContent
    );
    // Insufficient history is stated, never drawn as a zero or an empty list.
    expect(captions).toContain("not enough runs yet");
    expect(captions).toContain("no scores in window");
    expect(captions).toContain("nothing in window");
    expect(captions).toContain("only one comparable verdict in the window");
    expect(container.querySelector("ol[aria-label='Verdict history, oldest first']")).toBeNull();
  });

  it("renders the empty fleet as a designed .rh-empty state, never a blank panel", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/targets") {
        return Promise.resolve({ ok: true, data: { targets: [], targets_n: 0 }, status: 200 });
      }
      return Promise.resolve({ ok: false, error: "not mocked", status: 0, unauthorized: false });
    }) as unknown as typeof apiRequest);

    const { container } = render(<TrendsView />);
    await screen.findByText("No target has a run or scan yet.");

    // The system empty primitive, titled + reasoned + actionable.
    const empty = container.querySelector(".rh-empty");
    expect(empty).toBeTruthy();
    expect(empty?.querySelector(".rh-empty__title")?.textContent).toBe("No target has a run or scan yet.");
    expect(empty?.querySelector(".rh-empty__detail")?.textContent).toContain("Run an agent scan");
    expect(empty?.querySelector(".rh-empty__actions")).toBeTruthy();
    // An empty fleet is not an error: nothing may claim failure here.
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("switches the time range through the chip group with aria-pressed state", async () => {
    const { container } = render(<TrendsView />);
    await screen.findByText("api.local");

    const group = screen.getByRole("group", { name: "Trend window" });
    const buttons = Array.from(group.querySelectorAll("button"));
    expect(buttons.map((b) => b.textContent)).toEqual(["7d", "14d", "30d", "90d"]);
    // One window is selected, and it is stated in the DOM, not only coloured.
    expect(buttons.filter((b) => b.getAttribute("aria-pressed") === "true")).toHaveLength(1);
    expect(buttons[1].getAttribute("aria-pressed")).toBe("true"); // default window is 14d
    expect(buttons[1].className).toContain("bg-rh-primary/15");

    fireEvent.click(buttons[2]);
    expect(buttons[2].getAttribute("aria-pressed")).toBe("true");
    expect(buttons[1].getAttribute("aria-pressed")).toBe("false");
    // The group's styling hook (chip track) is present.
    expect(container.querySelector("[aria-label='Trend window'] button.rounded-\\[4px\\]")).toBeTruthy();
  });

  it("keys the verdict-history chart with words, never colour alone", async () => {
    const { container } = render(<TrendsView />);
    await screen.findByText("api.local");
    fireEvent.click(screen.getAllByRole("button", { name: "Trends" })[0]);
    await screen.findByText(/Regressed: the newest verdict is worse/);

    // Chart frame follows the panel pattern and carries the mono axis label.
    const key = container.querySelector("ul[aria-label='Chart key']");
    expect(key).toBeTruthy();
    const words = key?.textContent ?? "";
    for (const w of ["go", "warn", "fail", "scan only", "measured share"]) {
      expect(words).toContain(w);
    }
    // The axis is mono + tabular and states the real span of the plotted window.
    const axis = Array.from(container.querySelectorAll("span")).find((el) =>
      el.textContent?.includes("→") && el.className.includes("font-mono")
    );
    expect(axis?.textContent).toContain("2026-12-01");
    expect(axis?.textContent).toContain("14d");
  });
});
