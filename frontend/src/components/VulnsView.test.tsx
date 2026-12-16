import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { isTextEntryTarget } from "@/lib/grid-focus";
import { VulnsView } from "./VulnsView";

// ---------------------------------------------------------------------------
// Fixtures. The wire format (GET /api/vulns, POST /api/vulns/{fingerprint})
// comes from a Rust server whose object key order differs from our TS
// literals, so stub payloads are re-serialized below before being returned.
// ---------------------------------------------------------------------------

interface VulnFixture {
  fingerprint: string;
  target: string;
  target_key: string;
  kind: string;
  rule: string;
  title: string;
  severity: string;
  resource: string;
  first_seen: string;
  last_seen: string;
  occurrences: number;
  status: string;
  message: string;
  verification: string;
  verified_by: string | null;
  verified_at: string | null;
}

function vuln(over: Partial<VulnFixture> & { fingerprint: string }): VulnFixture {
  return {
    target: "https://app.example.com",
    target_key: "app.example.com",
    kind: "http",
    rule: "missing-csp",
    title: "[WARN] Missing Content-Security-Policy header",
    severity: "medium",
    resource: "/api/v1/orders",
    first_seen: "2026-11-20T10:00:00Z",
    last_seen: "2026-11-22T18:30:00Z",
    occurrences: 3,
    status: "open",
    message: "No CSP header was returned on 5 sampled responses.",
    verification: "unverified",
    verified_by: null,
    verified_at: null,
    ...over,
  };
}

const PAYLOAD = {
  count: 3,
  vulns: [
    vuln({ fingerprint: "aa11aa11bb22bb22" }),
    vuln({
      fingerprint: "cc33cc33dd44dd44",
      target: "https://admin.example.com",
      target_key: "admin.example.com",
      rule: "sql-injection-reflected",
      title: "[FAIL] Reflected SQL injection in /search",
      severity: "high",
      resource: "/search",
      occurrences: 12,
    }),
    vuln({
      fingerprint: "ee55ee55ff66ff66",
      rule: "tls-1-0-enabled",
      title: "[WARN] TLS 1.0 still enabled",
      severity: "low",
      occurrences: 1,
      status: "accepted",
    }),
  ],
};

/** Serialize like the server's wire format: keys sorted alphabetically, a
 * different order from our object literals (SettingsView.test lesson). */
function serializeLikeServer(value: unknown): string {
  const sortDeep = (v: unknown, cmp: (a: string, b: string) => number): unknown =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.keys(v)
            .sort(cmp)
            .map((k) => [k, sortDeep((v as Record<string, unknown>)[k], cmp)])
        )
      : Array.isArray(v)
        ? v.map((x) => sortDeep(x, cmp))
        : v;
  return JSON.stringify(sortDeep(value, (a, b) => (a < b ? -1 : 1)));
}

/** Same payload, opposite key order ("status" before "fingerprint", etc):
 * assertions must pass with either ordering on the wire. */
function serializeReversed(value: unknown): string {
  const sortDeep = (v: unknown): unknown =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .reverse()
            .map((k) => [k, sortDeep((v as Record<string, unknown>)[k])])
        )
      : Array.isArray(v)
        ? v.map(sortDeep)
        : v;
  return JSON.stringify(sortDeep(value));
}

interface StubOptions {
  /** Response body text for GET /api/vulns. */
  list?: string;
  listStatus?: number;
  listError?: string;
  /** Behavior of POST /api/vulns/{fp}. */
  postStatus?: number;
  postError?: string;
  /** Templates returned by GET /api/exploits/templates ([] when omitted... see default). */
  templates?: unknown[];
  /** HTTP status for GET /api/exploits/templates (404 = backend without exploits). */
  templatesStatus?: number;
  /** HTTP status for POST /api/exploits/run. */
  runStatus?: number;
  /** results[] of POST /api/exploits/run when runStatus is 200. */
  runResults?: unknown[];
  /** Error text for POST /api/exploits/run non-200 (e.g. the 409 exploitation-disabled message). */
  runError?: string;
}

interface Call {
  url: string;
  method: string;
  body?: string;
}

/** A template whose keywords match the fixture row with rule "env-file-read". */
const DOTENV_TEMPLATE = {
  id: "http.dotenv-exposed",
  title: "Exposed .env file",
  family: "exposure",
  applies_keywords: ["env", "dotenv"],
  http: true,
  description: "Fetches the .env file and looks for credential assignments.",
};

function stubBackend(opts: StubOptions = {}) {
  const calls: Call[] = [];
  const list = opts.list ?? serializeLikeServer(PAYLOAD);
  const listStatus = opts.listStatus ?? 200;
  const postStatus = opts.postStatus ?? 200;
  const templatesStatus = opts.templatesStatus ?? (opts.templates ? 200 : 404);
  const runStatus = opts.runStatus ?? 200;

  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = String(input);
      const method = init.method ?? "GET";
      calls.push({ url, method, body: typeof init.body === "string" ? init.body : undefined });

      if (url === "/api/exploits/templates") {
        return templatesStatus === 200
          ? new Response(
              serializeLikeServer({ count: (opts.templates ?? []).length, templates: opts.templates ?? [] }),
              { status: 200 }
            )
          : new Response(JSON.stringify({ error: "no such endpoint" }), { status: templatesStatus });
      }
      if (url === "/api/sections/vulns/tasks" && method === "POST") {
        return runStatus === 200
          ? new Response(
              JSON.stringify({ enqueued: [{ id: "vt-1", section: "vulns", status: "queued" }] }),
              { status: 200 }
            )
          : new Response(JSON.stringify({ error: opts.runError ?? "exploitation is disabled" }), {
              status: runStatus,
            });
      }
      if (url === "/api/exploits/run" && method === "POST") {
        return runStatus === 200
          ? new Response(
              serializeLikeServer({ executed: (opts.runResults ?? []).length, results: opts.runResults ?? [] }),
              { status: 200 }
            )
          : new Response(JSON.stringify({ error: opts.runError ?? "exploitation is disabled" }), {
              status: runStatus,
            });
      }
      if (url.startsWith("/api/vulns?") || url === "/api/vulns") {
        return listStatus === 200
          ? new Response(list, { status: 200 })
          : new Response(JSON.stringify({ error: opts.listError ?? "boom" }), { status: listStatus });
      }
      if (url.startsWith("/api/vulns/") && method === "POST") {
        return postStatus === 200
          ? new Response(JSON.stringify({ ok: true }), { status: 200 })
          : new Response(JSON.stringify({ error: opts.postError ?? "nope" }), { status: postStatus });
      }
      return new Response("{}", { status: 200 });
    })
  );
  return calls;
}

/** The <tr> containing the given fingerprint text (in a title attribute or aria-label). */
function rowFor(fingerprint: string): HTMLTableRowElement {
  const btn = screen.getByLabelText(`Accept finding ${fingerprint}`);
  const tr = btn.closest("tr");
  if (!tr) throw new Error(`no row for ${fingerprint}`);
  return tr;
}

/** Click a filter pill (the selects became comp filter chips with stable ids). */
function clickFilterChip(kind: "status" | "severity", value: string): void {
  fireEvent.click(document.getElementById(`vulns-filter-${kind}-${value}`) as HTMLElement);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("VulnsView", () => {
  it("renders rows from the stubbed payload", async () => {
    stubBackend();
    render(<VulnsView />);

    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    expect(screen.getByText("[FAIL] Reflected SQL injection in /search")).toBeTruthy();

    const row = rowFor("aa11aa11bb22bb22");
    // Word chip: the word is the accessible body; the letter mark sits in the
    // aria-hidden decorative span in front of it (colour + letter + shape trio).
    expect(within(row).getByText("Medium").textContent).toBe("~Medium");
    expect(within(row).getByText("3")).toBeTruthy();
    expect(within(row).getByText("Open")).toBeTruthy();
    expect(within(row).getByText("missing-csp")).toBeTruthy();

    const highRow = rowFor("cc33cc33dd44dd44");
    expect(within(highRow).getByText("High")).toBeTruthy();
    expect(within(highRow).getByText("12")).toBeTruthy();

    // counts header reflects the loaded data (accepted row is in the payload)
    expect(screen.getByTestId("vuln-counts").textContent).toContain("2 open");
    expect(screen.getByTestId("vuln-counts").textContent).toContain("1 accepted");
  });

  it("renders identically when the server orders keys differently", async () => {
    stubBackend({ list: serializeReversed(PAYLOAD) });
    render(<VulnsView />);

    // "status" before "fingerprint" etc.: every column must still render.
    await screen.findByText("[FAIL] Reflected SQL injection in /search");
    const highRow = rowFor("cc33cc33dd44dd44");
    expect(within(highRow).getByText("High")).toBeTruthy();
    expect(within(highRow).getByText("12")).toBeTruthy();
    expect(within(highRow).getByText("Open")).toBeTruthy();
    expect(within(highRow).getByText("sql-injection-reflected")).toBeTruthy();
  });

  it("Accept posts {status:'accepted'} for that fingerprint and updates the row locally", async () => {
    const calls = stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    // "all" so the row stays visible after it stops being open
    clickFilterChip("status", "all");
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    fireEvent.click(screen.getByLabelText("Accept finding aa11aa11bb22bb22"));

    await waitFor(() => {
      const post = calls.find((c) => c.method === "POST");
      expect(post).toBeDefined();
      expect(post!.url).toBe("/api/vulns/aa11aa11bb22bb22");
      expect(JSON.parse(post!.body!)).toEqual({ status: "accepted" });
    });
    // local row update: the status chip now says Accepted, with a success strip
    await waitFor(() => expect(within(rowFor("aa11aa11bb22bb22")).getByText("Accepted")).toBeTruthy());
    expect(screen.getByText(/marked Accepted/i)).toBeTruthy();
  });

  it("Forget posts {status:'forgotten'} and updates the row", async () => {
    const calls = stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    clickFilterChip("status", "all");
    await screen.findByLabelText("Forget finding ee55ee55ff66ff66");

    fireEvent.click(screen.getByLabelText("Forget finding ee55ee55ff66ff66"));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.url === "/api/vulns/ee55ee55ff66ff66")).toBe(true)
    );
    const post = calls.find((c) => c.method === "POST")!;
    expect(JSON.parse(post.body!)).toEqual({ status: "forgotten" });
    await waitFor(() => expect(within(rowFor("ee55ee55ff66ff66")).getByText("Forgotten")).toBeTruthy());
  });

  it("shows the admin-required message on 403 and the error message on 404", async () => {
    stubBackend({ postStatus: 403, postError: "role viewer cannot triage findings" });
    const { unmount } = render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    fireEvent.click(screen.getByLabelText("Accept finding aa11aa11bb22bb22"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("requires admin");
    // the row is untouched
    expect(within(rowFor("aa11aa11bb22bb22")).getByText("Open")).toBeTruthy();
    unmount();

    stubBackend({ postStatus: 404, postError: "unknown fingerprint" });
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    fireEvent.click(screen.getByLabelText("Forget finding aa11aa11bb22bb22"));
    const notFound = await screen.findByRole("alert");
    expect(notFound.textContent).toContain("unknown fingerprint");
  });

  it("filters narrow rows: status, severity and target text", async () => {
    stubBackend({ list: serializeLikeServer({ count: 3, vulns: PAYLOAD.vulns }) });
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    // status=accepted: only the accepted row remains
    clickFilterChip("status", "accepted");
    expect(await screen.findByText(/TLS 1\.0 still enabled/)).toBeTruthy();
    expect(screen.queryByText(/Missing Content-Security-Policy/)).toBeNull();
    expect(screen.queryByText(/Reflected SQL injection/)).toBeNull();

    // status=all + severity=high: only the injection row
    clickFilterChip("status", "all");
    clickFilterChip("severity", "high");
    await waitFor(() => {
      expect(screen.queryByText(/Missing Content-Security-Policy/)).toBeNull();
      expect(screen.queryByText(/TLS 1.0/)).toBeNull();
    });
    expect(screen.getByText(/Reflected SQL injection/)).toBeTruthy();

    // target text narrows further; here it excludes everything
    fireEvent.change(screen.getByLabelText("Filter by target"), { target: { value: "nope.invalid" } });
    expect(await screen.findByText(/No findings match the current filters/)).toBeTruthy();

    // ...and matches the admin target again
    fireEvent.change(screen.getByLabelText("Filter by target"), { target: { value: "admin.example.com" } });
    expect(await screen.findByText(/Reflected SQL injection/)).toBeTruthy();
    expect(screen.queryByText(/Missing Content-Security-Policy/)).toBeNull();
  });

  it("passes filters through as query params on refetch", async () => {
    const calls = stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    // default status filter is open, so the initial GET carries it
    expect(calls.some((c) => c.method === "GET" && c.url === "/api/vulns?status=open")).toBe(true);

    clickFilterChip("status", "all");
    clickFilterChip("severity", "high");
    await waitFor(() =>
      expect(calls.some((c) => c.method === "GET" && c.url.includes("severity=high"))).toBe(true)
    );
  });

  it("renders the empty state when the backend has no findings", async () => {
    stubBackend({ list: serializeLikeServer({ count: 0, vulns: [] }) });
    render(<VulnsView />);
    expect(await screen.findByText(/No vulnerabilities recorded yet/)).toBeTruthy();
    // exact string: the footer note also mentions the CLI, so avoid a regex match on it
    expect(screen.getByText("readyhai vulns list")).toBeTruthy();
    // .rh-empty is the system's designed empty state: dashed frame, title, honest detail.
    const empty = document.querySelector(".rh-empty");
    expect(empty).toBeTruthy();
    expect(empty?.querySelector(".rh-empty__title")?.textContent).toBe(
      "No vulnerabilities recorded yet"
    );
    expect(empty?.querySelector(".rh-empty__detail")?.textContent).toContain(
      "readyhai vulns list"
    );
  });

  it("shows the filter empty state with .rh-empty and a clear action", async () => {
    stubBackend({ list: serializeLikeServer({ count: 3, vulns: PAYLOAD.vulns }) });
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    fireEvent.change(screen.getByLabelText("Filter by target"), {
      target: { value: "nope.invalid" },
    });

    const empty = await waitFor(() => {
      const el = document.querySelector(".rh-empty");
      expect(el).toBeTruthy();
      return el as Element;
    });
    expect(empty.querySelector(".rh-empty__title")?.textContent).toBe(
      "No findings match the current filters."
    );
    // The way out is offered inside the empty state itself.
    expect(empty.querySelector(".rh-empty__actions")).toBeTruthy();
    fireEvent.click(within(empty as HTMLElement).getByRole("button", { name: "Clear filters" }));
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
  });

  it("pairs every verdict chip with colour, letter mark and shape class (word never alone)", async () => {
    stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    // Severity: medium=cond, high=nogo through the shared severityTone mapper. The chip's
    // accessible body is the WORD; the letter sits in an aria-hidden span, and the shape
    // class rides the chip so it reads in greyscale too.
    const medium = within(rowFor("aa11aa11bb22bb22")).getByText("Medium");
    expect(medium.className).toContain("rh-chip-shape--cond");
    expect(medium.className).toContain("bg-rh-cond");
    expect(medium.querySelector('[aria-hidden="true"]')?.textContent).toBe("~");

    const high = within(rowFor("cc33cc33dd44dd44")).getByText("High");
    expect(high.className).toContain("rh-chip-shape--nogo");
    expect(high.querySelector('[aria-hidden="true"]')?.textContent).toBe("×");

    // Triage status speaks the same vocabulary: open=cond.
    const open = within(rowFor("aa11aa11bb22bb22")).getByText("Open");
    expect(open.className).toContain("rh-chip-shape--cond");
    expect(open.querySelector('[aria-hidden="true"]')?.textContent).toBe("~");

    // Never-verified keeps its own colourless word pill (no tone on purpose).
    const never = within(rowFor("aa11aa11bb22bb22")).getByText("never verified");
    expect(never.className).toContain("rh-queued");
  });

  it("renders the fetch failure state", async () => {
    stubBackend({ listStatus: 500, listError: "vuln db locked" });
    render(<VulnsView />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Loading findings failed (HTTP 500)");
    expect(alert.textContent).toContain("vuln db locked");
    expect(screen.queryByText(/No vulnerabilities recorded yet/)).toBeNull();
  });

  it("Refresh button re-requests the list", async () => {
    const calls = stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    const before = calls.filter((c) => c.method === "GET").length;

    fireEvent.click(screen.getByRole("button", { name: /^Refresh$/ }));
    await waitFor(() => expect(calls.filter((c) => c.method === "GET").length).toBeGreaterThan(before));
  });

  // -------------------------------------------------------------------------
  // Exploitation verification (badges + Verify button)
  // -------------------------------------------------------------------------

  it("shows a verification badge on stamped rows and nothing on unverified rows", async () => {
    const list = serializeLikeServer({
      count: 2,
      vulns: [
        vuln({
          fingerprint: "v1v1v1v1a2a2a2a2",
          rule: "tls-1-0-enabled",
          title: "[WARN] TLS 1.0 still enabled",
          verification: "verified",
          verified_by: "http.tls-legacy-check",
          verified_at: "2026-11-23T09:15:00Z",
        }),
        vuln({ fingerprint: "u1u1u1u1b2b2b2b2" }),
      ],
    });
    stubBackend({ list });
    render(<VulnsView />);
    await screen.findByText("[WARN] TLS 1.0 still enabled");

    const badge = screen.getByTestId("verification-v1v1v1v1a2a2a2a2");
    expect(badge.textContent).toBe("✓verified");
    expect(badge.getAttribute("title")).toContain("http.tls-legacy-check");
    // unverified rows carry no badge at all
    expect(screen.queryByTestId("verification-u1u1u1u1b2b2b2b2")).toBeNull();
  });

  it("Verify enqueues the fingerprint into the vulns section queue", async () => {
    const list = serializeLikeServer({
      count: 1,
      vulns: [vuln({ fingerprint: "en01en01en01en01", rule: "env-file-read", title: "[FAIL] .env exposed" })],
    });
    const calls = stubBackend({
      list,
      templates: [DOTENV_TEMPLATE],
    });
    render(<VulnsView />);
    await screen.findByText("[FAIL] .env exposed");

    const btn = screen.getByLabelText("Verify finding en01en01en01en01");
    fireEvent.click(btn);

    await waitFor(() =>
      expect(calls).toContainEqual(
        expect.objectContaining({ url: "/api/sections/vulns/tasks", method: "POST" })
      )
    );
    const post = calls.find((c) => c.url === "/api/sections/vulns/tasks" && c.method === "POST")!;
    expect(JSON.parse(post.body!)).toEqual(
      expect.objectContaining({
        kind: "exploit_verify",
        payload: { fingerprints: ["en01en01en01en01"] },
      })
    );

    expect(await screen.findByText(/Queued finding en01en01 for exploit verification\./)).toBeTruthy();
  });

  it("Queue Verification enqueues visible open findings into the vulns section queue", async () => {
    const calls = stubBackend();
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    fireEvent.click(screen.getByRole("button", { name: /Queue Verification/ }));

    await waitFor(() =>
      expect(calls).toContainEqual(
        expect.objectContaining({ url: "/api/sections/vulns/tasks", method: "POST" })
      )
    );
    const post = calls.find((c) => c.url === "/api/sections/vulns/tasks" && c.method === "POST")!;
    expect(JSON.parse(post.body!)).toEqual(
      expect.objectContaining({
        kind: "exploit_verify",
        payload: { fingerprints: ["aa11aa11bb22bb22", "cc33cc33dd44dd44"] },
      })
    );
    expect(await screen.findByText(/Queued 2 finding\(s\) for exploit verification\./)).toBeTruthy();
  });

  it("surfaces queue errors on failed Verify and keeps the row unstamped", async () => {
    const list = serializeLikeServer({
      count: 1,
      vulns: [vuln({ fingerprint: "en02en02en02en02", rule: "dotenv-exposed", title: "[WARN] dotenv exposed" })],
    });
    stubBackend({ list, templates: [DOTENV_TEMPLATE], runStatus: 409, runError: "enable exploitation in settings first" });
    const { unmount } = render(<VulnsView />);
    await screen.findByText("[WARN] dotenv exposed");

    fireEvent.click(screen.getByLabelText("Verify finding en02en02en02en02"));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Failed to queue finding en02en02");
    expect(screen.queryByTestId("verification-en02en02en02en02")).toBeNull();
    unmount();
  });

  it("hides Verify buttons when the backend has no templates endpoint", async () => {
    const list = serializeLikeServer({
      count: 1,
      vulns: [vuln({ fingerprint: "en03en03en03en03", rule: "env-file-read", title: "[FAIL] .env exposed" })],
    });
    stubBackend({ list }); // default templatesStatus 404
    render(<VulnsView />);
    await screen.findByText("[FAIL] .env exposed");
    expect(screen.queryByLabelText("Verify finding en03en03en03en03")).toBeNull();
  });

  // -------------------------------------------------------------------------
  // Revamp phase 5: shared subbar, in-panel table scroll, not-evaluated detail
  // -------------------------------------------------------------------------

  it("puts the title in the shared ViewSubbar and scrolls the table inside its panel", async () => {
    stubBackend();
    const { container } = render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");

    // The view header is the shared subbar (one h2 matching the rail label).
    expect(screen.getByRole("heading", { level: 2, name: "Vulns" })).toBeTruthy();
    // The wide table scrolls inside its own panel and declares a min-width, so a
    // 390px page never gains a horizontal scroll of its own.
    const table = container.querySelector("table");
    expect(table?.parentElement?.className).toContain("overflow-x-auto");
    expect(table?.className).toContain("min-w-[46rem]");
    expect(table?.className).toContain("lg:min-w-[64rem]");
  });

  it("shows an unstamped row as a dashed never-verified pill, not a blank cell", async () => {
    stubBackend();
    render(<VulnsView />);
    const row = await waitFor(() => rowFor("aa11aa11bb22bb22"));
    expect(within(row).getByText("never verified")).toBeTruthy();
    // Still no tone chip on unverified rows (the phase-3 rule).
    expect(screen.queryByTestId("verification-aa11aa11bb22bb22")).toBeNull();
  });

  it("expands a row into kv detail where absent fields render as not-evaluated cells", async () => {
    const list = serializeLikeServer({
      count: 1,
      vulns: [
        vuln({
          fingerprint: "nf11nf11nf11nf11",
          rule: "",
          resource: "",
          title: "[WARN] Missing header",
          message: "",
        }),
      ],
    });
    stubBackend({ list });
    const { container } = render(<VulnsView />);
    await screen.findByText("[WARN] Missing header");

    fireEvent.click(screen.getByLabelText("Show detail for finding nf11nf11nf11nf11"));

    // kv rows carry the fields; values the backend never sent are .rh-ne em-dash cells
    // with a caption — never 0, never blank.
    const kvRows = container.querySelectorAll(".rh-kv");
    expect(kvRows.length).toBeGreaterThanOrEqual(8);
    const ne = container.querySelectorAll(".rh-ne");
    const captions = Array.from(ne).map((el) => el.querySelector(".rh-ne__caption")?.textContent);
    expect(captions).toContain("no rule id");
    expect(captions).toContain("no resource");
    expect(ne[0].querySelector(".rh-ne__value")?.textContent).toBe("—");
    // A field that exists renders as a plain mono kv value.
    expect(container.querySelector(".rh-kv__v")?.textContent).toBe("http");
    // The detail row spans the whole 12-column table, so it is as readable as the table is wide.
    const mainRow = screen.getByLabelText("Hide detail for finding nf11nf11nf11nf11").closest("tr");
    expect(mainRow?.nextElementSibling?.querySelector("td")?.getAttribute("colspan")).toBe("12");
  });

  // -------------------------------------------------------------------------
  // A2: arrow-key triage grid (roving tabindex)
  //
  // The grid exposes exactly ONE tab stop, arrow keys move it, Enter/Space run the row's
  // primary action (open/close the kv detail), and typing is never captured. These tests
  // only ADD to the cases above: nothing about filtering, verdicts or the detail row changed.
  // -------------------------------------------------------------------------

  /** The findings grid element. */
  function grid(): HTMLElement {
    const el = document.querySelector('[role="grid"]');
    if (!el) throw new Error("no role=grid");
    return el as HTMLElement;
  }

  /** Every focusable gridcell of the findings grid, in DOM order. */
  function gridCells(): HTMLElement[] {
    return Array.from(document.querySelectorAll<HTMLElement>('[role="grid"] [role="gridcell"]'));
  }

  /** The single cell the grid puts in the tab order. */
  function tabbableCell(): HTMLElement {
    const on = gridCells().filter((c) => c.tabIndex === 0);
    expect(on).toHaveLength(1);
    return on[0];
  }

  function cellAt(row: number, col: number): HTMLElement {
    const el = document.querySelector<HTMLElement>(
      `[role="grid"] [data-grid-row="${row}"][data-grid-col="${col}"]`
    );
    if (!el) throw new Error(`no cell ${row},${col}`);
    return el;
  }

  /** Renders the grid and waits for its cells. Returns the fetch call log. */
  async function renderGrid(opts: StubOptions = {}) {
    const calls = stubBackend(opts);
    render(<VulnsView />);
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    // Row one is the CSP finding, row two the SQL injection; the third fixture row is
    // 'accepted', so the default status=open filter keeps it out of the grid.
    await waitFor(() => expect(gridCells().length).toBe(2 * 12));
    return calls;
  }

  it("exposes the findings as a labelled grid with row/cell roles and positions", async () => {
    await renderGrid();
    const table = grid();
    expect(table.getAttribute("aria-label")).toContain("Findings");
    expect(table.getAttribute("aria-rowcount")).toBe("3"); // header + 2 findings

    const headerRow = table.querySelector('[role="row"]');
    expect(headerRow).toBeTruthy();
    expect(headerRow?.querySelectorAll("[role=columnheader]")).toHaveLength(12);

    // Grid row 1 is the header; the findings carry the rest of the numbering.
    const rows = Array.from(
      table.querySelectorAll<HTMLTableRowElement>('tbody > tr[role="row"][aria-rowindex]')
    );
    expect(rows).toHaveLength(2);
    // Header is grid row 1, so the first finding is row 2 while it is "finding 1 of 2".
    expect(rows[0].getAttribute("aria-rowindex")).toBe("2");
    // A screen reader learns the finding and its position from the row name alone.
    expect(rows[0].getAttribute("aria-label")).toContain("Missing Content-Security-Policy");
    expect(rows[0].getAttribute("aria-label")).toContain("finding 1 of 2");
    expect(rows[1].getAttribute("aria-label")).toContain("finding 2 of 2");
    // Rows are not themselves focusable: only their cells step through the grid.
    expect(rows[0].tabIndex).toBe(-1);

    // The expand control stays exactly where it was (aria-expanded on the chevron button),
    // so nothing about the existing detail behavior moved.
    const chevron = within(rows[0] as HTMLElement).getByLabelText(
      "Show detail for finding aa11aa11bb22bb22"
    );
    expect(chevron.getAttribute("aria-expanded")).toBe("false");
    // ...and the row model ignores the presentational detail row.
    expect(table.getAttribute("aria-rowcount")).toBe("3");
  });

  it("keeps exactly one cell of the grid in the tab order, and no control beside it", async () => {
    await renderGrid();
    const first = tabbableCell();
    expect(first.getAttribute("data-grid-row")).toBe("0");
    // Default stop is the detail cell: its Enter opens the finding like the chevron click.
    expect(first.getAttribute("data-grid-col")).toBe("11");
    expect(first.getAttribute("aria-colindex")).toBe("12");
    expect(first.getAttribute("aria-label")).toContain("Finding 1 of 2");
    // Every other cell is reachable only by arrow keys.
    expect(gridCells().filter((c) => c.tabIndex !== -1)).toHaveLength(1);
    // The in-cell controls do not add tab stops (Escape/Tab-inside-cell reach them).
    const tabbableInside = Array.from(grid().querySelectorAll("button, input, select, a[href]")).filter(
      (el) => (el as HTMLElement).tabIndex >= 0
    );
    expect(tabbableInside).toEqual([]);
  });

  it("ArrowDown and ArrowUp move the focus between finding rows", async () => {
    await renderGrid();
    tabbableCell().focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowDown" });
    expect(document.activeElement).toBe(cellAt(1, 11));
    expect(document.activeElement?.getAttribute("aria-label")).toContain("Reflected SQL injection");
    expect(document.activeElement?.getAttribute("aria-label")).toContain("Finding 2 of 2");
    expect(cellAt(1, 11).tabIndex).toBe(0);
    expect(cellAt(0, 11).tabIndex).toBe(-1);

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowUp" });
    expect(document.activeElement).toBe(cellAt(0, 11));
  });

  it("ArrowLeft, ArrowRight, Home, End and PageDown move within the grid and clamp at its edges", async () => {
    await renderGrid();
    cellAt(0, 11).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(cellAt(0, 10));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowRight" });
    expect(document.activeElement).toBe(cellAt(0, 11));

    // Home/End are row-wise: they never move to another column.
    cellAt(1, 2).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Home" });
    expect(document.activeElement).toBe(cellAt(0, 2));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "End" });
    expect(document.activeElement).toBe(cellAt(1, 2));
    // PageDown/ArrowDown past the last row stay put: focus must not leave the grid.
    const before = document.activeElement;
    fireEvent.keyDown(before as HTMLElement, { key: "PageDown" });
    expect(document.activeElement).toBe(before);
    fireEvent.keyDown(before as HTMLElement, { key: "ArrowDown" });
    expect(document.activeElement).toBe(before);
  });

  it("Enter on the focused row opens its detail, exactly as clicking the chevron does", async () => {
    await renderGrid();
    expect(document.querySelector(".rh-kv")).toBeNull();
    tabbableCell().focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });

    // Same effect as the mouse: the kv detail row is there and the chevron says "Hide".
    await waitFor(() => expect(containerHasKvDetail()).toBe(true));
    expect(screen.getByLabelText("Hide detail for finding aa11aa11bb22bb22")).toBeTruthy();
    // Position is unchanged, and the detail row did not steal the tab stop.
    expect(document.activeElement).toBe(cellAt(0, 11));
    expect(tabbableCell()).toBe(cellAt(0, 11));

    // Enter again closes it: the toggle is symmetric.
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    await waitFor(() => expect(containerHasKvDetail()).toBe(false));
  });

  it("Enter and Space open and close the row from any of its cells", async () => {
    const calls = await renderGrid();
    cellAt(1, 2).focus(); // the Title cell of the second finding
    expect(screen.queryByLabelText("Hide detail for finding cc33cc33dd44dd44")).toBeNull();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    await waitFor(() =>
      expect(screen.getByLabelText("Hide detail for finding cc33cc33dd44dd44")).toBeTruthy()
    );
    expect(containerHasKvDetail()).toBe(true);

    // Space on another cell of the same row closes it again: one action per press, and
    // the tab stop stays where it was.
    cellAt(1, 1).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: " " });
    await waitFor(() =>
      expect(screen.queryByLabelText("Hide detail for finding cc33cc33dd44dd44")).toBeNull()
    );
    expect(containerHasKvDetail()).toBe(false);
    expect(tabbableCell()).toBe(cellAt(1, 1));
    // Triaging never happened on the way: no POST to the findings endpoint.
    expect(calls.some((c) => c.method === "POST" && c.url.startsWith("/api/vulns/"))).toBe(false);
  });

  it("Enter on the select cell runs that cell's action (toggle), not the row's (detail)", async () => {
    const calls = await renderGrid();
    const checkbox = screen.getByLabelText("Select finding aa11aa11bb22bb22") as HTMLInputElement;
    expect(checkbox.checked).toBe(false);

    cellAt(0, 0).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    // Exactly one toggle — the same thing a click on the checkbox does — and no detail row.
    expect(checkbox.checked).toBe(true);
    expect(containerHasKvDetail()).toBe(false);
    expect(calls.some((c) => c.method === "POST" && c.url.startsWith("/api/vulns/"))).toBe(false);
    // Focus and the tab stop stay on the cell, so the arrow keys keep working.
    expect(document.activeElement).toBe(cellAt(0, 0));
    expect(tabbableCell()).toBe(cellAt(0, 0));

    fireEvent.keyDown(document.activeElement as HTMLElement, { key: " " });
    expect(checkbox.checked).toBe(false);
  });

  it("Tab reaches a cell's own control, and Escape hands the single tab stop back", async () => {
    await renderGrid();
    // The Actions cell has no single primary action, so Enter steps into it instead of
    // guessing which triage button the user meant.
    cellAt(0, 10).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    const accept = within(rowFor("aa11aa11bb22bb22")).getByLabelText(
      "Accept finding aa11aa11bb22bb22"
    );
    const forget = within(rowFor("aa11aa11bb22bb22")).getByLabelText(
      "Forget finding aa11aa11bb22bb22"
    );
    expect(document.activeElement).toBe(accept);
    // The in-cell controls are reachable with Tab, and only from inside their cell.
    fireEvent.keyDown(accept, { key: "Tab" });
    expect(document.activeElement).toBe(forget);
    expect(accept.tabIndex).toBe(-1);
    expect(forget.tabIndex).toBe(-1);
    // Escape hands the grid its one tab stop back.
    fireEvent.keyDown(forget, { key: "Escape" });
    expect(document.activeElement).toBe(cellAt(0, 10));
    expect(tabbableCell()).toBe(cellAt(0, 10));
  });

  it("a mouse click moves the roving tab stop to the clicked cell without changing behaviour", async () => {
    const calls = await renderGrid();
    // status=all so the row is still listed after it stops being open (as in the tests above).
    clickFilterChip("status", "all");
    await screen.findByLabelText("Accept finding ee55ee55ff66ff66");
    await waitFor(() => expect(gridCells().length).toBe(3 * 12));
    // Parked on the accepted row (index 2) to prove the pointer really moved the stop.
    expect(tabbableCell()).toBe(cellAt(0, 11));

    fireEvent.mouseDown(screen.getByLabelText("Accept finding cc33cc33dd44dd44"));
    fireEvent.click(screen.getByLabelText("Accept finding cc33cc33dd44dd44"));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.url === "/api/vulns/cc33cc33dd44dd44")).toBe(
        true
      )
    );
    await waitFor(() => expect(within(rowFor("cc33cc33dd44dd44")).getByText("Accepted")).toBeTruthy());
    // The tab stop followed the pointer, so the next arrow key continues from there.
    expect(tabbableCell()).toBe(cellAt(1, 10));
  });

  it("typing and arrow keys in the filter input are never hijacked by the grid", async () => {
    await renderGrid();
    const input = screen.getByLabelText("Filter by target") as HTMLInputElement;
    input.focus();
    // Real typing: the value updates and no navigation happens.
    fireEvent.change(input, { target: { value: "admin" } });
    expect(input.value).toBe("admin");
    expect(tabbableCell()).toBe(cellAt(0, 11));

    for (const key of ["ArrowDown", "ArrowUp", "Home", "End", "PageDown", "Enter", " "]) {
      fireEvent.keyDown(input, { key });
    }
    expect(input.value).toBe("admin");
    expect(document.activeElement).toBe(input);
    expect(tabbableCell()).toBe(cellAt(0, 11));
    // Enter did not open the detail, and the arrows did not move off row 1.
    expect(containerHasKvDetail()).toBe(false);
  });

  it("a text field inside a cell keeps its own keys", () => {
    // Unit-level guard for the rule the grid relies on: no key handling while a text
    // field has focus (the findings grid has no text cell today, so this pins the rule
    // rather than a rendering that does not exist).
    const input = document.createElement("input");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    expect(isTextEntryTarget(input)).toBe(true);
    expect(isTextEntryTarget(checkbox)).toBe(false);
  });

  it("exposes selection state to assistive tech without changing any data behaviour", async () => {
    await renderGrid();
    const table = grid();
    // The grid supports multi-select (the checkboxes feed Queue Verification), so it says so.
    expect(table.getAttribute("aria-multiselectable")).toBe("true");
    const row = rowFor("aa11aa11bb22bb22");
    expect(row.getAttribute("aria-selected")).toBe("false");

    cellAt(0, 0).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Enter" });
    await waitFor(() => expect(row.getAttribute("aria-selected")).toBe("true"));
    // Selection lives on the row, not on every cell (12 cells would say it 12 times), and
    // nothing else moved: no detail row opened.
    expect(cellAt(0, 0).hasAttribute("aria-selected")).toBe(false);
    expect(containerHasKvDetail()).toBe(false);
  });

  it("ArrowLeft/ArrowRight step over the columns hidden below the lg breakpoint", async () => {
    // jsdom applies no Tailwind, so hide the narrow-hidden columns the way the `hidden
    // lg:table-cell` utility does, and check the grid walks around them. (The hidden set
    // is rule, first_seen, last_seen, occurrences — layout indices 6-9 after the comp
    // reorder that moved severity/status/verification leftmost.)
    await renderGrid();
    for (const col of [6, 7, 8, 9]) {
      for (const row of [0, 1]) cellAt(row, col).style.display = "none";
    }
    expect(window.getComputedStyle(cellAt(0, 7)).display).toBe("none");

    cellAt(0, 5).focus(); // Target, the last visible cell before the gap
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowRight" });
    expect(document.activeElement).toBe(cellAt(0, 10));
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(cellAt(0, 5));
  });

  it("keeps one tab stop when the rows shrink under a filter", async () => {
    await renderGrid();
    // Park the tab stop on the last row, then filter that row away.
    cellAt(1, 11).focus();
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "ArrowDown" });
    clickFilterChip("severity", "medium");
    await screen.findByText("[WARN] Missing Content-Security-Policy header");
    await waitFor(() => expect(gridCells().length).toBe(12));
    // The stopped row no longer exists: focus state clamps back onto the only row, so the
    // grid never ends up with zero or two tab stops.
    expect(tabbableCell()).toBe(cellAt(0, 11));
    const before = document.activeElement;
    fireEvent.keyDown(before as HTMLElement, { key: "ArrowDown" });
    expect(document.activeElement).toBe(before);
  });
});

/** True when a kv detail row is currently rendered. */
function containerHasKvDetail(): boolean {
  return document.querySelectorAll(".rh-kv").length > 0;
}
