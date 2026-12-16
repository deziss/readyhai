import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NOT_EVALUATED_LEDGER } from "@/lib/testFixtures";
import { AgentHistoryView } from "./AgentHistoryView";

const run = (id: string, status: string, over: Record<string, unknown> = {}) => ({
  id,
  target: `https://${id}.example/`,
  profile: "standard",
  provider: "deterministic",
  model: "none",
  status,
  started_at: "2026-01-01T00:00:00Z",
  steps: [],
  discovered_routes: [],
  planned_cases: [],
  executed_results: [],
  triaged_defects: [],
  evidence_ledger: null,
  approval_status: null,
  ...over,
});

const RUNS = [
  run("20260101-000000-aaaaaaaaaaaaaaa1", "running"),
  run("20260101-000000-aaaaaaaaaaaaaaa2", "cancelled"),
  run("20260101-000000-aaaaaaaaaaaaaaa3", "failed", { error: "target unreachable" }),
  run("20260101-000000-aaaaaaaaaaaaaaa4", "completed", {
    evidence_ledger: { gate_verdict: "GO", overall_readiness: 91 },
  }),
];

type Call = { url: string; method: string };

function stubBackend(cancelStatus = 202) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      calls.push({ url: String(input), method });
      if (method === "POST" && String(input).endsWith("/cancel")) {
        return cancelStatus === 202
          ? new Response(JSON.stringify({ status: "cancelling" }), { status: 202 })
          : new Response(JSON.stringify({ error: "run is not running (status: completed)" }), { status: cancelStatus });
      }
      return new Response(JSON.stringify({ runs: RUNS }), { status: 200 });
    })
  );
  return calls;
}

beforeEach(() => {
  vi.stubGlobal("confirm", vi.fn(() => true));
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AgentHistoryView run statuses", () => {
  it("labels running, cancelled and failed runs and leaves a completed one with its verdict", async () => {
    stubBackend();
    render(<AgentHistoryView />);
    // the first run is auto-selected, so its target is in the list row and in the detail header
    await screen.findAllByText("https://20260101-000000-aaaaaaaaaaaaaaa1.example/");
    // the list rows: one badge per non-completed state, in-progress instead of a verdict for the running one
    expect(screen.getAllByText("Running").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Cancelled").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Failed").length).toBeGreaterThan(0);
    expect(screen.getByText("in progress")).toBeTruthy();
    expect(screen.getAllByText("partial results, no gate decision")).toHaveLength(2);
    expect(screen.getAllByText("GO").length).toBeGreaterThan(0);
  });

  it("offers Cancel only on running runs and POSTs the cancel route for that run", async () => {
    const calls = stubBackend();
    render(<AgentHistoryView />);
    // the first run is auto-selected, so its target is in the list row and in the detail header
    await screen.findAllByText("https://20260101-000000-aaaaaaaaaaaaaaa1.example/");
    // exactly one running run -> one Cancel button in the list (the first run is selected: its detail shows another)
    const listCancel = screen.getAllByRole("button", { name: /^Cancel$/ });
    expect(listCancel).toHaveLength(1);
    fireEvent.click(listCancel[0]);
    await waitFor(() =>
      expect(calls).toContainEqual({
        url: "/api/agent/runs/20260101-000000-aaaaaaaaaaaaaaa1/cancel",
        method: "POST",
      })
    );
    // the run stays "running" until the backend says otherwise: the button turns into Cancelling...
    await waitFor(() => expect(screen.getAllByText("Cancelling...").length).toBeGreaterThan(0));
    // the list is reloaded afterwards
    await waitFor(() => expect(calls.filter((c) => c.method === "GET" && c.url === "/api/agent/runs").length).toBeGreaterThan(1));
  });

  it("does not claim a cancel when the backend refuses it", async () => {
    const calls = stubBackend(409);
    const notices: string[] = [];
    const onNotice = (e: Event) => notices.push((e as CustomEvent<{ message: string }>).detail.message);
    window.addEventListener("readyhai:notice", onNotice);
    render(<AgentHistoryView />);
    // the first run is auto-selected, so its target is in the list row and in the detail header
    await screen.findAllByText("https://20260101-000000-aaaaaaaaaaaaaaa1.example/");
    fireEvent.click(screen.getAllByRole("button", { name: /^Cancel$/ })[0]);
    await waitFor(() => expect(notices.length).toBe(1));
    window.removeEventListener("readyhai:notice", onNotice);
    expect(notices[0]).toContain("not running");
    expect(calls.some((c) => c.url.endsWith("/cancel"))).toBe(true);
    // still cancellable: nothing pretends it is being cancelled
    expect(screen.queryByText("Cancelling...")).toBeNull();
  });

  it("shows the designed empty state when the backend has no runs", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ runs: [] }), { status: 200 })));
    const { container } = render(<AgentHistoryView />);
    // .rh-empty is the system's empty panel (dashed frame, honest why) - not a blank list. The
    // inspector keeps its own .rh-empty on screen, so the list panel is found through its title.
    const title = await screen.findByText("No agent runs yet");
    const empty = title.closest(".rh-empty") as HTMLElement;
    expect(empty).toBeTruthy();
    expect(empty.textContent).toContain("Start a swarm in Agent Studio");
    // And it stays empty: no row, no error, no leftover spinner.
    expect(container.querySelector(".rh-lazy-row")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("reports an unreachable backend in the list instead of showing an empty list", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: "connection refused" }), { status: 503 }))
    );
    const { container } = render(<AgentHistoryView />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load agent runs");
    expect(alert.querySelector(".rh-rowmsg")).toBeTruthy();
    // Failure is never drawn as "no runs": the empty panel stays hidden while the error shows.
    expect(container.querySelector(".rh-lazy-row")).toBeNull();
    expect(alert.textContent).not.toContain("No agent runs yet");
  });

  it("carries the long-list scroll class on the row wrapper itself", async () => {
    // Performance hook only (globals.css .rh-lazy-row*): a row far off-screen skips layout/paint.
    // The class must sit on the row wrapper - moving it inside the button would make the skip clip
    // the row's own padding, and dropping it silently would undo the scroll fix.
    stubBackend();
    render(<AgentHistoryView />);
    const row = await screen.findByText("https://20260101-000000-aaaaaaaaaaaaaaa2.example/");
    const wrapper = row.closest("div");
    expect(wrapper?.className).toContain("rh-lazy-row");
    expect(wrapper?.className).toContain("rh-lazy-row--tall");
    // the row is still one keyboard-operable button, unchanged by the class
    expect(wrapper?.querySelector("button")).toBeTruthy();
  });

  it("explains a failed run and blocks approval of it", async () => {
    stubBackend();
    render(<AgentHistoryView />);
    const row = await screen.findByText("https://20260101-000000-aaaaaaaaaaaaaaa3.example/");
    fireEvent.click(row);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("target unreachable"));
    fireEvent.click(screen.getByText(/Ledger|Sign-off|Evidence/i, { selector: "button" }));
    const approve = await screen.findByText("Approve production gate");
    expect((approve.closest("button") as HTMLButtonElement).disabled).toBe(true);
    expect(within(document.body).getByText(/failed run cannot be approved/i)).toBeTruthy();
  });
});

describe("AgentHistoryView with a not-evaluated run", () => {
  const NE = run("20260101-000000-eeeeeeeeeeeeeee1", "completed", {
    evidence_ledger: NOT_EVALUATED_LEDGER,
    executed_results: [
      {
        case_id: "TC-001",
        title: "Liveness of /",
        component: "/",
        technique: "liveness",
        method: "GET",
        status: "PASS",
        status_code: 200,
        redirect_chain: [{ status: 307, location: "/login" }],
      },
      {
        case_id: "TC-002",
        title: "Cross-user read",
        component: "/api/me",
        technique: "authz",
        method: "GET",
        status: "BLOCKED",
        blocked_reason: "auth_wall",
      },
      {
        case_id: "TC-003",
        title: "Injection on the shell",
        component: "/",
        technique: "injection",
        method: "GET",
        status: "NOT_APPLICABLE",
        blocked_reason: "no_surface",
      },
    ],
  });

  function stub() {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ runs: [NE] }), { status: 200 }))
    );
  }

  it("lists the run as Not evaluated, not as No go, with no score", async () => {
    stub();
    const { container } = render(<AgentHistoryView />);
    await screen.findAllByText("https://20260101-000000-eeeeeeeeeeeeeee1.example/");
    expect(screen.getAllByText("Not evaluated").length).toBeGreaterThan(0);
    expect(container.innerHTML).not.toContain("0/100");
    expect(screen.queryByText("No go", { selector: "span" })).toBeNull();
  });

  it("shows the scenario chips for blocked and not-applicable cases and the redirect chain", async () => {
    stub();
    render(<AgentHistoryView />);
    await screen.findAllByText("https://20260101-000000-eeeeeeeeeeeeeee1.example/");
    expect(screen.getByText("Blocked: auth wall")).toBeTruthy();
    expect(screen.getByText("Not applicable", { selector: "span" })).toBeTruthy();
    fireEvent.click(screen.getByText("Liveness of /"));
    expect(screen.getByTestId("redirect-chain").textContent).toContain("/login");
  });

  it("shows what to provide next, the backend pillars and their confidence in the ledger tab", async () => {
    stub();
    render(<AgentHistoryView />);
    await screen.findAllByText("https://20260101-000000-eeeeeeeeeeeeeee1.example/");
    fireEvent.click(screen.getByRole("tab", { name: /Evidence ledger/ }));
    const card = await screen.findByRole("region", { name: "What to provide next" });
    expect(within(card).getByText(/readyhai roles init --spec/)).toBeTruthy();
    expect(screen.getByText(/1\. Functional correctness and input handling/)).toBeTruthy();
    expect(screen.getByText("confidence 40%")).toBeTruthy();
    expect(screen.getAllByText("Not evaluated: insufficient evidence").length).toBe(2);
    expect(screen.getByText(/cannot be approved/i)).toBeTruthy();
  });
});

describe("AgentHistoryView provenance detail on triaged defects", () => {
  // The defects tab must feed the disclosure real replay evidence: the reproduction command the
  // executed case carries (provenance "source") and the run timestamp (the only timestamp the
  // record has; RawCaseResult carries none of its own). A defect whose case was never replayed
  // must stay a plain sentence with no dead button.
  const runWithReplay = run("20260101-000000-rrrrrrrrrrrrrrr1", "completed", {
    started_at: new Date(Date.now() - 10 * 60_000).toISOString(),
    executed_results: [
      {
        case_id: "TC-012",
        title: "Cross-user order read",
        component: "/api/orders",
        technique: "authz",
        method: "GET",
        status: "FAIL",
        status_code: 200,
        curl: "curl -s 'https://shop.example/api/orders/99' -H 'Authorization: Bearer bob'",
        verification: { verdict: "confirmed", k: 3, completed: 3, reproduced: 3, original_status: "200", final_status: "200" },
      },
      {
        case_id: "TC-099",
        title: "Mass assignment on signup",
        component: "/api/signup",
        technique: "injection",
        method: "POST",
        status: "FAIL",
        status_code: 400,
      },
    ],
    triaged_defects: [
      { case_id: "TC-012", title: "BOLA on orders", severity: "high", owasp_category: "API1:2023", evidence_snippet: "Bob read Alice's order" },
      { case_id: "TC-099", title: "Mass assignment", severity: "medium", owasp_category: "API3:2023", evidence_snippet: "role=admin accepted" },
    ],
  });

  function stubRuns() {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ runs: [runWithReplay] }), { status: 200 })));
  }

  it("opens an evidence panel carrying the case curl and the run timestamp", async () => {
    stubRuns();
    render(<AgentHistoryView />);
    await screen.findAllByText("https://20260101-000000-rrrrrrrrrrrrrrr1.example/");
    fireEvent.click(screen.getByRole("tab", { name: /Threat triage/ }));

    // Only the replayed case gets a disclosure; the un-replayed one stays honest plain text.
    expect(screen.getAllByTestId("provenance-trigger")).toHaveLength(1);
    expect(screen.getByText(/treat as inconclusive/)).toBeTruthy();

    fireEvent.click(screen.getByTestId("provenance-trigger"));
    const panel = screen.getByTestId("provenance-detail");
    expect(within(panel).getByTestId("provenance-field-source").textContent).toContain(
      "curl -s 'https://shop.example/api/orders/99'",
    );
    // Age, not a pre-formatted string: the panel derives it from its deferred clock.
    expect(within(panel).getByTestId("provenance-field-replayed-at").textContent).toContain("10 min ago");
    expect(within(panel).getByTestId("provenance-field-reproduced").textContent).toContain("3");
  });

  it("leaves a never-replayed defect a plain line with no trigger", async () => {
    stubRuns();
    render(<AgentHistoryView />);
    await screen.findAllByText("https://20260101-000000-rrrrrrrrrrrrrrr1.example/");
    fireEvent.click(screen.getByRole("tab", { name: /Threat triage/ }));
    // Only the replayed case has a disclosure; the mass-assignment defect stays a plain sentence.
    expect(screen.getAllByTestId("provenance-trigger")).toHaveLength(1);
    // The sentence is split across spans, so match the fragment the plain line is made of.
    expect(screen.getAllByText(/treat as inconclusive until replayed\./)).toHaveLength(1);
  });
});
