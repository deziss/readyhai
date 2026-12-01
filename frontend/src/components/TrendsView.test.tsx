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
});
