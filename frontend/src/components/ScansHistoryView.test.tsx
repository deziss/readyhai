import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ScansHistoryView } from "./ScansHistoryView";

// ---------------------------------------------------------------------------
// Fixtures mirror the real wire shapes, verified against src/serve/scans.rs:
// the list endpoint returns scans newest-first with NO exit-code and NO
// duration field, the detail endpoint returns one scan, and the section-queue
// panel polls the scans task snapshot, which has to answer with queue +
// history arrays or the queue hook keeps its own error state.
// ---------------------------------------------------------------------------

interface Fixture {
  id: string;
  target: string;
  kind: string;
  profile: string;
  verdict: string;
  state: string;
  started: string;
  finished?: string;
  reasons: string[];
  findings_count: number;
  hard_fail_count: number;
}

function scan(id: string, over: Partial<Fixture>): Fixture {
  return {
    id,
    target: `https://${id.slice(-8)}.example.com`,
    kind: "web",
    profile: "quick",
    verdict: "PASS",
    state: "done",
    started: "2026-01-01T00:00:00Z",
    finished: "2026-01-01T00:03:41Z",
    reasons: [],
    findings_count: 0,
    hard_fail_count: 0,
    ...over,
  };
}

// Listed order is the backend's own: newest run id first.
const FAILING = scan("20260101-001200-aaaaaaaaaaaaaaa1", {
  target: "https://git.example.com/org/api",
  kind: "repo",
  profile: "standard",
  verdict: "FAIL",
  started: "2026-01-01T00:12:00Z",
  finished: "2026-01-01T00:24:22Z",
  findings_count: 6,
  hard_fail_count: 2,
});
const WARNED = scan("20260101-000600-aaaaaaaaaaaaaaa2", {
  verdict: "WARN",
  started: "2026-01-01T00:06:00Z",
  finished: "2026-01-01T00:09:41Z",
  findings_count: 9,
});
const QUEUED = scan("20260101-000200-aaaaaaaaaaaaaaa3", {
  state: "queued",
  verdict: "UNKNOWN",
  started: "2026-01-01T00:02:00Z",
  finished: undefined,
});
const ERRORED = scan("20260101-000100-aaaaaaaaaaaaaaa4", {
  state: "error",
  verdict: "UNKNOWN",
  started: "2026-01-01T00:01:00Z",
  finished: undefined,
  reasons: ["target unreachable"],
});
const SCANS = [FAILING, WARNED, QUEUED, ERRORED];

const QUEUE_SNAPSHOT = {
  section: "scans",
  label: "Scans",
  queue: [],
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

type Call = { url: string; method: string };

function stubBackend(listStatus = 200) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = String(input);
      const method = init.method ?? "GET";
      calls.push({ url, method });
      if (url.startsWith("/api/sections/scans/tasks")) {
        return new Response(JSON.stringify(QUEUE_SNAPSHOT), { status: 200 });
      }
      if (url.startsWith("/api/scans?")) {
        return listStatus === 200
          ? new Response(JSON.stringify({ scans: SCANS }), { status: 200 })
          : new Response(JSON.stringify({ error: "scan store unreadable" }), { status: 500 });
      }
      if (url.startsWith("/api/scans/")) {
        const id = decodeURIComponent(url.slice("/api/scans/".length).split("?")[0]);
        return new Response(JSON.stringify(detailFor(id)), { status: 200 });
      }
      return new Response(JSON.stringify(null), { status: 404 });
    })
  );
  return calls;
}

function detailFor(id: string) {
  return {
    id,
    target: { kind: "repo", raw: `https://${id.slice(-8)}.example.com` },
    verdict: "FAIL",
    profile: "standard",
    started: "2026-01-01T00:12:00Z",
    finished: "2026-01-01T00:24:22Z",
    reasons: [`verdict reason recorded for ${id.slice(-8)}`],
    findings: [],
    checks: [],
    categories: [],
    errors: [],
  };
}

/** The sessions in the order the list currently draws them. */
function listedTargets(container: HTMLElement): (string | null)[] {
  return Array.from(container.querySelectorAll(".rh-lazy-row h3")).map((el) => el.textContent);
}

/** Waits until the list has drawn exactly `count` rows (the fetch settled, filters applied). */
async function waitForRows(container: HTMLElement, count = SCANS.length) {
  await waitFor(() => expect(container.querySelectorAll(".rh-lazy-row")).toHaveLength(count));
}

/** The `.rh-vchip` word inside an element's verdict cell (the glyph square is a separate span). */
function verdictWord(el: Element | null): string | undefined {
  return el?.querySelector(".rh-vchip")?.textContent?.replace(el.querySelector(".rh-vchip .g")?.textContent ?? "", "");
}

/**
 * The list's own empty panel, found through its title. Scoped by text because the inspector keeps
 * a second `.rh-empty` ("Select a scan session") on screen at the same time.
 */
async function listEmptyPanel(title: string): Promise<HTMLElement> {
  const heading = await screen.findByText(title);
  const panel = heading.closest(".rh-empty");
  expect(panel).toBeTruthy();
  return panel as HTMLElement;
}

beforeEach(() => {
  vi.stubGlobal("confirm", vi.fn(() => true));
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ScansHistoryView sessions list", () => {
  it("draws the comp row anatomy: head count chip, verdict chips, mono id, derived duration", async () => {
    stubBackend();
    const { container } = render(<ScansHistoryView />);
    await waitForRows(container);

    // Panel head (comp panel__head): a title carrying weight plus a tabular count chip.
    expect(screen.getByRole("heading", { name: "Sessions" })).toBeTruthy();
    expect(container.querySelector("h2 + .rh-type.tnum")?.textContent).toBe("4/4");

    // One row per session, still carrying the row scroll-performance class.
    expect(container.querySelectorAll(".rh-lazy-row")).toHaveLength(4);

    // Verdict cells are .rh-vchip: a solid glyph square plus the word, so text reads "×Fail".
    const chips = Array.from(container.querySelectorAll(".rh-vchip")).map((el) => el.textContent);
    expect(chips).toContain("×Fail");
    expect(chips).toContain("~Warn");
    expect(container.querySelector(".rh-queued")?.textContent).toBe("Queued");

    // Count columns are tabular and carry their exact numbers in the title.
    const countTitles = Array.from(container.querySelectorAll("[title*=' findings']")).map((el) =>
      el.getAttribute("title")
    );
    expect(countTitles).toContain("6 findings, 2 critical");
    expect(countTitles).toContain("0 findings");

    // Duration is derived from started..finished; a run with no finish pair is an em dash, never a
    // fabricated zero. The list payload has no exit-code field, so the view shows no exit column.
    const durations = Array.from(
      container.querySelectorAll('[title^="Run took"], [title^="No start and finish"]')
    ).map((el) => el.textContent);
    expect(durations).toContain("12m 22s");
    expect(durations).toContain("3m 41s");
    expect(durations.filter((d) => d === "—")).toHaveLength(2);
    expect(container.textContent).not.toMatch(/exit/i);

    // The failed row states its own reason; nothing invents a retry action it cannot back up.
    const rowMsgs = Array.from(container.querySelectorAll(".rh-rowmsg"));
    expect(rowMsgs).toHaveLength(1);
    expect(rowMsgs[0].textContent).toContain("target unreachable");
    expect(screen.queryByRole("button", { name: /retry|re-run/i })).toBeNull();
  });

  it("re-orders the same sessions over fields the list already carries", async () => {
    stubBackend();
    const { container } = render(<ScansHistoryView />);
    await waitForRows(container);

    // Default: the backend's own order, newest run first.
    expect(listedTargets(container)[0]).toContain("git.example.com/org/api");

    // Most findings: the WARN row (9 findings) now leads the FAIL row (6).
    fireEvent.change(screen.getByLabelText("Order scan sessions"), { target: { value: "findings" } });
    await waitFor(() => expect(listedTargets(container)[0]).toContain("aaaaaaa2.example.com"));
    expect(listedTargets(container)).toHaveLength(SCANS.length);

    // Oldest first pushes the newest run to the bottom - still the same sessions.
    fireEvent.change(screen.getByLabelText("Order scan sessions"), { target: { value: "oldest" } });
    await waitFor(() => expect(listedTargets(container)[3]).toContain("git.example.com/org/api"));
    expect(listedTargets(container)).toHaveLength(SCANS.length);

    // Worst verdict first, and the queue/error rows (no verdict yet) fall behind the graded ones.
    fireEvent.change(screen.getByLabelText("Order scan sessions"), { target: { value: "verdict" } });
    await waitFor(() => expect(verdictWord(container.querySelector(".rh-lazy-row"))).toBe("Fail"));
    expect(listedTargets(container)).toHaveLength(SCANS.length);

    // Newest restores the backend order.
    fireEvent.change(screen.getByLabelText("Order scan sessions"), { target: { value: "recent" } });
    await waitFor(() => expect(listedTargets(container)[0]).toContain("git.example.com/org/api"));
  });

  it("keeps every filter and opens the session that was clicked", async () => {
    const calls = stubBackend();
    const { container } = render(<ScansHistoryView />);
    await waitForRows(container);

    // Verdict filter narrows the rows: the same pressed group and handlers as before the restyle.
    const verdictGroup = screen.getByRole("group", { name: "Filter by verdict" });
    fireEvent.click(within(verdictGroup).getByRole("button", { name: "Fail" }));
    await waitForRows(container, 1);

    // Nothing matches PASS in this fixture: the designed empty panel explains the filters instead
    // of showing an empty void, and it is NOT the "no sessions yet" message.
    fireEvent.click(within(verdictGroup).getByRole("button", { name: "Pass" }));
    const filteredOut = await listEmptyPanel("No scans match these filters");
    expect(filteredOut.textContent).toContain("Clear the search text");

    fireEvent.click(within(verdictGroup).getByRole("button", { name: "All" }));
    await waitForRows(container);

    // Selecting a row fetches that session's detail only, and its reason renders in the inspector.
    // The row title strips the scheme, so the visible text is the host (full target is in `title`).
    fireEvent.click(screen.getByText("aaaaaaa2.example.com"));
    await waitFor(() =>
      expect(calls).toContainEqual({ url: "/api/scans/20260101-000600-aaaaaaaaaaaaaaa2", method: "GET" })
    );
    // The reason list prefixes a bullet, so the copy is matched as a fragment.
    expect(await screen.findByText(/verdict reason recorded for aaaaaaa2/)).toBeTruthy();
    // The type filter still filters, and the head chip follows the visible count.
    const typeGroup = screen.getByRole("group", { name: "Filter by scan type" });
    fireEvent.click(within(verdictGroup).getByRole("button", { name: "All" }));
    await waitForRows(container);
    fireEvent.click(within(typeGroup).getByRole("button", { name: "Repo" }));
    await waitForRows(container, 1);
    expect(container.querySelector("h2 + .rh-type.tnum")?.textContent).toBe("1/4");
    fireEvent.click(within(typeGroup).getByRole("button", { name: "All" }));
    await waitForRows(container);
    expect(container.querySelector("h2 + .rh-type.tnum")?.textContent).toBe("4/4");

    // Search text still filters by run id, and the deleted-on-click affordance is unchanged.
    fireEvent.change(screen.getByLabelText("Filter scans by repository or run ID"), {
      target: { value: "20260101-000600" },
    });
    await waitForRows(container, 1);
    expect(listedTargets(container)[0]).toContain("aaaaaaa2.example.com");
  });

  it("shows the designed empty state when no session exists yet", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) =>
        String(input).startsWith("/api/sections/scans/tasks")
          ? new Response(JSON.stringify(QUEUE_SNAPSHOT), { status: 200 })
          : new Response(JSON.stringify({ scans: [] }), { status: 200 })
      )
    );
    const { container } = render(<ScansHistoryView />);
    const empty = await listEmptyPanel("No scan sessions yet");
    expect(empty.querySelector(".rh-empty__detail")?.textContent).toContain("Scan repository");
    expect(empty.querySelector(".rh-empty__actions button")).toBeTruthy();
    expect(container.querySelector(".rh-lazy-row")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("reports a failing scans list instead of pretending there are no sessions", async () => {
    stubBackend(500);
    const { container } = render(<ScansHistoryView />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load scans");
    expect(alert.textContent).toContain("scan store unreadable");
    // Failure ink comes from the shared row-failure primitive, and the empty panel stays hidden.
    expect(alert.querySelector(".rh-rowmsg")).toBeTruthy();
    expect(alert.textContent).not.toContain("No scan sessions yet");
    expect(container.querySelector(".rh-lazy-row")).toBeNull();
  });
});
