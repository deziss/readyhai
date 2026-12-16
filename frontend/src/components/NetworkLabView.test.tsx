import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { NetworkLabView } from "./NetworkLabView";
import { apiRequest } from "@/lib/api";

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, apiRequest: vi.fn() };
});

type Resolver = (v: { ok: false; error: string }) => void;

describe("NetworkLabView regressive lab", () => {
  let pendingRegress: Resolver | null;

  beforeEach(() => {
    pendingRegress = null;
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/network/regress") {
        return new Promise((resolve) => {
          pendingRegress = resolve as Resolver;
        });
      }
      return Promise.resolve({ ok: false, error: "not mocked" });
    }) as unknown as typeof apiRequest);
  });

  it("puts the Run regressive test button in the config panel, not the header", () => {
    const { container } = render(<NetworkLabView initialTarget="https://example.com" />);

    const buttons = screen.getAllByRole("button", { name: /Run regressive test/ });
    expect(buttons).toHaveLength(1);
    const runBtn = buttons[0];

    const aside = container.querySelector("aside");
    expect(aside).not.toBeNull();
    expect(aside?.textContent).toContain("Environment and target");
    expect(aside?.contains(runBtn)).toBe(true);

    // Header actions stay in the header; the primary action is no longer next to them.
    const exportHar = screen.getByRole("button", { name: /Export HAR/ });
    expect(aside?.contains(exportHar)).toBe(false);
    expect(exportHar.parentElement?.contains(runBtn)).toBe(false);

    // Full-width primary button.
    expect(runBtn.className).toContain("w-full");
    expect(runBtn.className).toContain("bg-rh-primary");
  });

  it("keeps the handler and the disabled/loading state", async () => {
    render(<NetworkLabView initialTarget="https://example.com" />);

    const runBtn = screen.getByRole("button", { name: /Run regressive test/ }) as HTMLButtonElement;
    expect(runBtn.disabled).toBe(false);

    fireEvent.click(runBtn);

    await waitFor(() => {
      expect(vi.mocked(apiRequest)).toHaveBeenCalledWith(
        "/api/network/regress",
        expect.objectContaining({ method: "POST" }),
      );
    });

    const busy = (await screen.findByText(/Probing \(10x\)/)).closest("button") as HTMLButtonElement;
    expect(busy.id).toBe("btn-run-regress");
    expect(busy.disabled).toBe(true);

    pendingRegress?.({ ok: false, error: "boom" });
    await waitFor(() => expect(screen.getByText("Run regressive test")).toBeDefined());
  });

  it("does not render the run button on the other lab tabs", () => {
    render(<NetworkLabView initialTarget="https://example.com" />);
    fireEvent.click(screen.getByRole("button", { name: /PR status gate/ }));
    expect(screen.queryByRole("button", { name: /Run regressive test/ })).toBeNull();
  });
});

const REGRESS_REPORT = {
  target: "https://example.com",
  total_iterations: 2,
  successful_iterations: 2,
  failed_iterations: 0,
  availability_percentage: 100,
  avg_latency_ms: 40,
  p50_latency_ms: 40,
  p90_latency_ms: 44,
  p99_latency_ms: 45,
  min_latency_ms: 38,
  max_latency_ms: 45,
  jitter_ms: 6,
  status_distribution: { "200": 2 },
  iterations: [],
  diagnosis: {
    flakiness_detected: false,
    root_cause_type: "STABLE",
    severity: "STABLE",
    title: "Endpoint is stable",
    summary: "Both iterations returned 200.",
    how_agent_found_it: [],
    technical_breakdown: [],
    reproduction_curl: "curl https://example.com",
    remediation_checklist: [],
  },
};

function queueSnapshot(queued: number) {
  return {
    section: "network_lab",
    label: "Network Lab",
    queue: Array.from({ length: queued }, (_, i) => ({
      id: `t-${i}`,
      section: "network_lab",
      title: "Regressive test",
      target: "https://example.com",
      kind: "network_regress",
      actor: "user",
      sequence: i,
      status: "queued",
      created_at: "2026-01-01T00:00:00Z",
    })),
    running: [],
    history: [],
    policy: {
      user_concurrent_sections: 1,
      agent_simultaneous_sections: false,
      active_user_section: null,
      active_user_task_id: null,
      active_agent_sections: [],
    },
  };
}

describe("Network Lab subbar (REVAMP PHASE 5)", () => {
  it("shows the view title and an honest count of what has been measured", () => {
    vi.mocked(apiRequest).mockImplementation((() =>
      Promise.resolve({ ok: false, error: "not mocked" })) as unknown as typeof apiRequest);

    const { container } = render(<NetworkLabView initialTarget="https://example.com" />);

    const heading = screen.getByRole("heading", { name: "Network Lab" });
    expect(heading.tagName).toBe("H2");
    expect(heading.textContent).toBe("Network Lab");

    // Nothing fetched yet, so the chip must say 0 of 4 rather than hide or fake a number.
    expect(screen.getByText("0 of 4 probes measured")).toBeDefined();

    // The one muted line states what the view holds; it makes no claim about results.
    expect(screen.getByText("Measured probes against one target")).toBeDefined();

    // The shared subbar, not a bespoke one: same 44px bar as every other view.
    const bar = heading.parentElement?.parentElement;
    expect(bar?.className).toContain("min-h-11");
    expect(container.querySelector(".rh-queued")).toBeNull();
  });

  it("counts a measurement once the backend returns one", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/network/regress") {
        return Promise.resolve({ ok: true, data: REGRESS_REPORT });
      }
      return Promise.resolve({ ok: false, error: "not mocked" });
    }) as unknown as typeof apiRequest);

    render(<NetworkLabView initialTarget="https://example.com" />);
    fireEvent.click(screen.getByRole("button", { name: /Run regressive test/ }));

    expect(await screen.findByText("1 of 4 probes measured")).toBeDefined();
    // The KPI card now holds measured values instead of the not-evaluated cell.
    expect(screen.getAllByText("100.0%").length).toBeGreaterThan(0);
  });

  it("marks queued lab work with the queued pill only when the queue holds a task", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/sections/network_lab/tasks") {
        return Promise.resolve({ ok: true, data: queueSnapshot(2) });
      }
      return Promise.resolve({ ok: false, error: "not mocked" });
    }) as unknown as typeof apiRequest);

    const { container } = render(<NetworkLabView initialTarget="https://example.com" />);

    const pill = await waitFor(() => {
      const el = container.querySelector(".rh-queued");
      if (!el) throw new Error("queued pill not rendered");
      return el;
    });
    expect(pill.textContent).toContain("2");
    expect(pill.querySelector(".rh-dot--running")).not.toBeNull();
  });
});
describe("Network Lab empty state", () => {
  it("states honestly that nothing has been measured, in the system empty primitive", () => {
    vi.mocked(apiRequest).mockImplementation((() =>
      Promise.resolve({ ok: false, error: "not mocked" })) as unknown as typeof apiRequest);

    const { container } = render(<NetworkLabView initialTarget="https://example.com" />);

    // .rh-empty is the system's designed empty state: dashed frame, honest why, no fake numbers.
    const empty = container.querySelector(".rh-empty");
    expect(empty).toBeTruthy();
    expect(empty?.querySelector(".rh-empty__title")?.textContent).toBe("Nothing has been measured yet.");
    // It names the target in mono (URLs are measurement-adjacent: mono + tabular) and admits
    // that all four probes are unrun, which is exactly the subbar's "0 of 4" claim.
    const detail = empty?.querySelector(".rh-empty__detail")?.textContent ?? "";
    expect(detail).toContain("https://example.com");
    expect(detail).toContain("0 of the 4 probes");
    // An empty lab is not an error: nothing may raise an alert here.
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("retires the empty statement once a measurement exists", async () => {
    vi.mocked(apiRequest).mockImplementation(((url: string) => {
      if (url === "/api/network/regress") {
        return Promise.resolve({ ok: true, data: REGRESS_REPORT });
      }
      return Promise.resolve({ ok: false, error: "not mocked" });
    }) as unknown as typeof apiRequest);

    const { container } = render(<NetworkLabView initialTarget="https://example.com" />);
    expect(container.querySelector(".rh-empty")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Run regressive test/ }));
    await screen.findByText("1 of 4 probes measured");
    // Measured data replaced the statement; nothing claims "nothing measured" any more.
    expect(container.querySelector(".rh-empty")).toBeNull();
  });
});
