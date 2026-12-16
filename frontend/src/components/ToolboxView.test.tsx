import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ToolboxView, kindTypeTone } from "./ToolboxView";

// ---------------------------------------------------------------------------
// Wire fixtures for GET /api/toolbox/tools and the enqueue/poll calls. Payloads
// are re-serialised with sorted keys, as the Rust server sends them, so column
// mapping cannot depend on object key order.
// ---------------------------------------------------------------------------

function toolWire(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "nuclei",
    name: "Nuclei",
    description: "Fast vulnerability scanner driven by YAML templates.",
    url: "https://github.com/projectdiscovery/nuclei",
    ref: "main",
    kind: "recon",
    license: "Apache-2.0",
    tags: ["scanner", "templates", "http"],
    cmd: "nuclei",
    installed: false,
    update_available: false,
    status: "available",
    ...over,
  };
}

const CATALOG = [
  toolWire(),
  toolWire({
    id: "metasploit",
    name: "Metasploit Framework",
    description: "The exploitation framework.",
    url: "https://github.com/rapid7/metasploit-framework",
    ref: "master",
    kind: "exploitation",
    license: "BSD-3-Clause",
    tags: ["framework", "c2", "exploits"],
    cmd: "msfconsole",
    installed: true,
    installed_commit: "9f8e7d6c5b4a3210fedcba9876543210abcdef12",
    installed_at: "2026-11-30T09:12:00Z",
    size_bytes: 240 * 1024 * 1024,
    update_available: true,
    remote_commit: "1122334455667788990011223344556677889900",
    status: "installed",
  }),
  toolWire({
    id: "my-fork",
    name: "My Fork",
    description: "",
    url: "https://gitlab.com/ana/my-fork",
    ref: "",
    kind: "payloads",
    license: "unknown",
    tags: [],
    origin: "custom",
    status: "error",
  }),
];

function sortDeep(v: unknown): unknown {
  if (v && typeof v === "object" && !Array.isArray(v)) {
    return Object.fromEntries(
      Object.keys(v as object)
        .sort()
        .map((k) => [k, sortDeep((v as Record<string, unknown>)[k])])
    );
  }
  if (Array.isArray(v)) return v.map(sortDeep);
  return v;
}

interface Call {
  url: string;
  method: string;
  body?: string;
}

interface StubOptions {
  toolsStatus?: number;
  toolsError?: string;
  tools?: unknown[];
  enqueueStatus?: number;
  enqueueError?: string;
  taskPolls?: Array<Record<string, unknown>>;
  addStatus?: number;
  addError?: string;
  removeStatus?: number;
  removeError?: string;
}

function stubBackend(opts: StubOptions = {}) {
  const calls: Call[] = [];
  let pollIndex = 0;

  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init: RequestInit = {}) => {
      const url = String(input);
      const method = init.method ?? "GET";
      calls.push({ url, method, body: typeof init.body === "string" ? init.body : undefined });

      if (url === "/api/toolbox/tools") {
        const status = opts.toolsStatus ?? 200;
        if (status !== 200) {
          return new Response(
            JSON.stringify({
              error: opts.toolsError ?? "the toolbox is disabled ([toolbox] enabled = false)",
            }),
            { status }
          );
        }
        return new Response(
          JSON.stringify(sortDeep({ state: "ok", tools: opts.tools ?? CATALOG })),
          { status: 200 }
        );
      }
      if (url === "/api/toolbox/install" || url === "/api/toolbox/uninstall" || url === "/api/toolbox/update-check") {
        const status = opts.enqueueStatus ?? 202;
        return status === 202
          ? new Response(JSON.stringify({ task_id: "tb-1" }), { status: 202 })
          : new Response(JSON.stringify({ error: opts.enqueueError ?? "already installed" }), { status });
      }
      if (url === "/api/toolbox/sources/add") {
        const status = opts.addStatus ?? 201;
        return status === 201
          ? new Response(JSON.stringify({ ...toolWire(), id: "my-src", origin: "custom" }), { status: 201 })
          : new Response(JSON.stringify({ error: opts.addError ?? "id already exists" }), { status });
      }
      if (url.startsWith("/api/toolbox/sources/") && method === "DELETE") {
        const status = opts.removeStatus ?? 200;
        return status === 200
          ? new Response(JSON.stringify({ state: "ok" }), { status: 200 })
          : new Response(
              JSON.stringify({ error: opts.removeError ?? "builtin sources are not removable" }),
              { status }
            );
      }
      if (url.startsWith("/api/toolbox/tasks/")) {
        const scripted = opts.taskPolls?.[pollIndex];
        pollIndex += 1;
        if (!scripted) {
          return new Response(JSON.stringify({ error: "no such task (tasks are pruned)" }), { status: 404 });
        }
        return new Response(JSON.stringify({ id: "tb-1", ...scripted }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: `unexpected url ${url}` }), { status: 404 });
    })
  );
  return { calls, pollCount: () => pollIndex };
}

/** Waits for the catalog and returns the row of one tool id. */
async function rowOf(id: string): Promise<HTMLTableRowElement> {
  const btn = await screen.findByLabelText(`Remove source ${id}`);
  const tr = btn.closest("tr");
  if (!tr) throw new Error(`no row for ${id}`);
  return tr;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("ToolboxView", () => {
  it("renders catalog rows with kind, license, pin, install state and commit", async () => {
    stubBackend();
    render(<ToolboxView />);

    const nuclei = await rowOf("nuclei");
    expect(within(nuclei).getByText("recon")).toBeTruthy();
    expect(within(nuclei).getByText("Apache-2.0")).toBeTruthy();
    expect(within(nuclei).getByText("Not installed")).toBeTruthy();
    expect(within(nuclei).getByText("builtin")).toBeTruthy();
    expect(within(nuclei).getByText(/projectdiscovery\/nuclei/)).toBeTruthy();
    // Two not-evaluated cells in one row, each with its own reason: no checkout to measure and no
    // update check ever run. A bare dash without a caption would be the failure this guards.
    expect(within(nuclei).getAllByText("—")).toHaveLength(2);
    expect(within(nuclei).getByText("no checkout")).toBeTruthy();
    expect(within(nuclei).getByText("never checked")).toBeTruthy();

    const msf = await rowOf("metasploit");
    expect(within(msf).getByText("exploitation")).toBeTruthy();
    expect(within(msf).getByText("Installed")).toBeTruthy();
    expect(within(msf).getByText("9f8e7d6c5b4a")).toBeTruthy(); // commit, truncated
    expect(within(msf).getByText("240 MB")).toBeTruthy();
    expect(within(msf).getByLabelText("Update available")).toBeTruthy();

    const custom = await rowOf("my-fork");
    expect(within(custom).getByText("custom")).toBeTruthy();
    expect(within(custom).getByText("Failed")).toBeTruthy();
    expect(within(custom).getByText("default")).toBeTruthy(); // floating pin is called out

    expect(screen.getByTestId("toolbox-counts").textContent).toContain("1 installed");
    expect(screen.getByTestId("toolbox-counts").textContent).toContain("3 in catalog");
    expect(screen.getByTestId("toolbox-counts").textContent).toContain("1 update");
  });

  it("installs from the row, polls the task and refetches the catalog when it is done", async () => {
    const { calls } = stubBackend({
      taskPolls: [
        { op: "install", source_id: "nuclei", status: "running", log_tail: ["cloning https://github.com/projectdiscovery/nuclei"] },
        { op: "install", source_id: "nuclei", status: "done", log_tail: ["checkout complete at 1a2b3c4d"] },
      ],
    });
    render(<ToolboxView />);
    const nuclei = await rowOf("nuclei");

    fireEvent.click(within(nuclei).getByLabelText("Install nuclei"));
    await screen.findByTestId("toolbox-tasks-active");
    expect(calls.some((c) => c.url === "/api/toolbox/install" && c.body === '{"id":"nuclei"}')).toBe(true);
    expect(within(nuclei).getByText("queued")).toBeTruthy();

    // Real 2 s cadence: two polls, the second one settling the task and triggering the refetch.
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/toolbox/tools").length).toBeGreaterThanOrEqual(2), {
      timeout: 9000,
    });
    expect(calls.filter((c) => c.url.startsWith("/api/toolbox/tasks/"))).toHaveLength(2);

    fireEvent.click(screen.getByLabelText("Show log for nuclei"));
    const drawer = await screen.findByRole("dialog", { name: /task log/i });
    expect(within(drawer).getByText("done")).toBeTruthy();
    expect(within(drawer).getByText("checkout complete at 1a2b3c4d")).toBeTruthy();

    fireEvent.click(within(drawer).getByLabelText("Close log"));
    expect(screen.queryByRole("dialog", { name: /task log/i })).toBeNull();
  }, 15000);

  it("shows the backend's 409 already-installed message instead of silently ignoring it", async () => {
    const { calls } = stubBackend({ enqueueStatus: 409, enqueueError: "nuclei is already installed" });
    render(<ToolboxView />);
    const nuclei = await rowOf("nuclei");

    fireEvent.click(within(nuclei).getByLabelText("Install nuclei"));

    const alert = await screen.findByTestId("toolbox-action-error");
    expect(alert.textContent).toMatch(/409/);
    expect(alert.textContent).toMatch(/already installed/);
    expect(calls.filter((c) => c.url === "/api/toolbox/install")).toHaveLength(1);
  });

  it("uninstalls an installed tool and blocks further actions while its task is live", async () => {
    const { calls } = stubBackend();
    render(<ToolboxView />);
    const msf = await rowOf("metasploit");

    fireEvent.click(within(msf).getByLabelText("Uninstall metasploit"));
    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/toolbox/uninstall" && c.body === '{"id":"metasploit"}')).toBe(true)
    );
    // A queued task makes the row busy: no second enqueue while the server works on it.
    const uninstall = within(msf).getByLabelText<HTMLButtonElement>("Uninstall metasploit");
    expect(uninstall.disabled).toBe(true);
    expect(within(msf).getByText("queued")).toBeTruthy();
    expect(calls.filter((c) => c.url === "/api/toolbox/uninstall")).toHaveLength(1);
  });

  it("searches and filters the catalog client-side", async () => {
    stubBackend();
    render(<ToolboxView />);
    await rowOf("nuclei");

    fireEvent.change(screen.getByRole("searchbox", { name: /search tools/i }), {
      target: { value: "msfconsole" },
    });
    expect(await screen.findByTestId("toolbox-row-metasploit")).toBeTruthy();
    expect(screen.queryByTestId("toolbox-row-nuclei")).toBeNull();
    expect(screen.getByTestId("toolbox-row-count").textContent).toContain("1 of 3");

    // Kind chips replace the old <select>: one button per kind the catalog holds, aria-pressed for
    // the state. The accessible name leads with the chip's own visible word (WCAG 2.5.3) and carries
    // the count as context, so the accessible name is "exploitation kind, 1 source".
    const chips = screen.getByRole("group", { name: "Filter by kind" });
    expect(within(chips).getByRole("button", { name: "All kinds, 3 sources" })).toBeTruthy();
    expect(within(chips).queryByRole("button", { name: /^kernel\b/ })).toBeNull();
    fireEvent.change(screen.getByRole("searchbox", { name: /search tools/i }), { target: { value: "" } });
    fireEvent.click(within(chips).getByRole("button", { name: "exploitation kind, 1 source" }));
    expect(screen.getByTestId("toolbox-row-metasploit")).toBeTruthy();
    expect(screen.queryByTestId("toolbox-row-nuclei")).toBeNull();
    expect(
      within(chips).getByRole("button", { name: "exploitation kind, 1 source" }).getAttribute("aria-pressed")
    ).toBe("true");

    // Adding the origin filter narrows further to nothing, and the count says so.
    fireEvent.change(screen.getByLabelText("Filter by origin"), { target: { value: "custom" } });
    expect(screen.getByTestId("toolbox-row-count").textContent).toContain("0 of 3");
    fireEvent.click(within(chips).getByRole("button", { name: "All kinds, 3 sources" }));
    expect(await screen.findByTestId("toolbox-row-my-fork")).toBeTruthy();
    expect(screen.getByTestId("toolbox-row-count").textContent).toContain("1 of 3");

    // "Installed only" is the comp's toggle chip, not a checkbox any more; it toggles the same state.
    fireEvent.change(screen.getByLabelText("Filter by origin"), { target: { value: "all" } });
    fireEvent.click(within(chips).getByRole("button", { name: "recon kind, 1 source" }));
    expect(await screen.findByTestId("toolbox-row-nuclei")).toBeTruthy();
    expect(screen.getByTestId("toolbox-row-count").textContent).toContain("1 of 3");
    fireEvent.click(within(chips).getByRole("button", { name: "All kinds, 3 sources" }));
    fireEvent.click(screen.getByRole("button", { name: "Installed only" }));
    expect(await screen.findByTestId("toolbox-row-metasploit")).toBeTruthy();
    expect(screen.queryByTestId("toolbox-row-nuclei")).toBeNull();
    expect(screen.getByRole("button", { name: "Installed only" }).getAttribute("aria-pressed")).toBe("true");

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByTestId("toolbox-row-nuclei")).toBeTruthy();
  });

  it("shows the friendly disabled state when the backend has the toolbox switched off", async () => {
    stubBackend({ toolsStatus: 409 });
    render(<ToolboxView />);

    expect(await screen.findByText(/The toolbox is disabled on this server/)).toBeTruthy();
    const settings = await screen.findByText(/\[toolbox\]/);
    expect(settings.textContent).toContain("enabled = true");
    // No filters or table chrome in that state.
    expect(screen.queryByRole("searchbox")).toBeNull();
    expect(screen.queryByTestId("toolbox-row-nuclei")).toBeNull();
  });

  it("shows a retry-able error for a real failure", async () => {
    stubBackend({ toolsStatus: 500, toolsError: "state file unreadable" });
    render(<ToolboxView />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/HTTP 500/);
    expect(alert.textContent).toMatch(/state file unreadable/);
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
  });

  it("refuses to remove a built-in source in the UI", async () => {
    const { calls } = stubBackend();
    render(<ToolboxView />);
    const nuclei = await rowOf("nuclei");
    const remove = within(nuclei).getByLabelText<HTMLButtonElement>("Remove source nuclei");
    expect(remove.disabled).toBe(true);
    expect(remove.getAttribute("title")).toMatch(/cannot be removed/i);
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  });

  it("removes a custom source behind a confirm dialog, and sends nothing when it is declined", async () => {
    const confirmSpy = vi.spyOn(window, "confirm").mockReturnValue(true);
    const { calls } = stubBackend();
    const { unmount } = render(<ToolboxView />);
    const custom = await rowOf("my-fork");

    fireEvent.click(within(custom).getByLabelText("Remove source my-fork"));
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    await waitFor(() =>
      expect(calls.some((c) => c.method === "DELETE" && c.url === "/api/toolbox/sources/my-fork")).toBe(true)
    );
    expect(screen.getByTestId("toolbox-action-message").textContent).toMatch(/removed/);
    unmount();

    confirmSpy.mockReturnValue(false);
    render(<ToolboxView />);
    const custom2 = await rowOf("my-fork");
    fireEvent.click(within(custom2).getByLabelText("Remove source my-fork"));
    await new Promise((r) => setTimeout(r, 20));
    expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(1);
  });

  it("validates the add-source form before sending anything", async () => {
    const { calls } = stubBackend();
    render(<ToolboxView />);
    await rowOf("nuclei");

    fireEvent.click(screen.getByTestId("toolbox-btn-add-source"));
    const dialog = await screen.findByRole("dialog", { name: /add a custom tool source/i });

    fireEvent.click(within(dialog).getByTestId("toolbox-add-submit"));
    expect(within(dialog).getByTestId("toolbox-src-name-error")).toBeTruthy();
    expect(within(dialog).getByTestId("toolbox-src-url-error")).toBeTruthy();
    expect(calls.some((c) => c.url === "/api/toolbox/sources/add")).toBe(false);

    fireEvent.change(within(dialog).getByLabelText(/Repository URL/i), {
      target: { value: "https://bitbucket.org/o/r" },
    });
    fireEvent.click(within(dialog).getByTestId("toolbox-add-submit"));
    expect(within(dialog).getByTestId("toolbox-src-url-error").textContent).toMatch(/github/i);
    expect(calls.some((c) => c.url === "/api/toolbox/sources/add")).toBe(false);

    fireEvent.change(within(dialog).getByLabelText(/Display name/i), { target: { value: "My Src" } });
    fireEvent.change(within(dialog).getByLabelText(/Repository URL/i), {
      target: { value: "https://github.com/ana/my-src" },
    });
    fireEvent.change(within(dialog).getByLabelText(/Ref \(branch or tag\)/i), {
      target: { value: "bad ref" },
    });
    fireEvent.click(within(dialog).getByTestId("toolbox-add-submit"));
    expect(within(dialog).getByTestId("toolbox-src-ref-error")).toBeTruthy();

    fireEvent.change(within(dialog).getByLabelText(/Ref \(branch or tag\)/i), { target: { value: "v1.2.3" } });
    fireEvent.click(within(dialog).getByTestId("toolbox-add-submit"));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/toolbox/sources/add")).toBe(true));
    const body = JSON.parse(calls.find((c) => c.url === "/api/toolbox/sources/add")?.body ?? "{}");
    expect(body).toMatchObject({
      name: "My Src",
      url: "https://github.com/ana/my-src",
      ref: "v1.2.3",
      kind: "exploitation",
    });
    // The id was auto-derived from the URL, so it is not sent: the server derives the same value.
    expect(body.id).toBeUndefined();
  });

  it("keeps a backend duplicate-id rejection visible in the dialog", async () => {
    stubBackend({ addStatus: 409, addError: "a source with id my-src already exists" });
    render(<ToolboxView />);
    await rowOf("nuclei");

    fireEvent.click(screen.getByTestId("toolbox-btn-add-source"));
    const dialog = await screen.findByRole("dialog", { name: /add a custom tool source/i });
    fireEvent.change(within(dialog).getByLabelText(/Display name/i), { target: { value: "My Src" } });
    fireEvent.change(within(dialog).getByLabelText(/Repository URL/i), {
      target: { value: "https://github.com/ana/my-src" },
    });
    fireEvent.click(within(dialog).getByTestId("toolbox-add-submit"));

    expect(await within(dialog).findByTestId("toolbox-form-error")).toBeTruthy();
    expect(dialog.textContent).toMatch(/already exists/);
    // The dialog stays open so the operator can change the id.
    expect(screen.queryAllByRole("dialog", { name: /add a custom tool source/i })).toHaveLength(1);
  });

  it("enqueues an update check for every installed tool", async () => {
    const { calls } = stubBackend({ taskPolls: [{ op: "update-check", source_id: "*", status: "done" }] });
    render(<ToolboxView />);
    await rowOf("nuclei");

    fireEvent.click(screen.getByTestId("toolbox-btn-update-all"));
    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/toolbox/update-check" && c.body === "{}")).toBe(true)
    );
    const strip = await screen.findByTestId("toolbox-task-strip");
    expect((strip.textContent ?? "").toLowerCase()).toContain("update check");
  });

  it("disables the update-check button when nothing is installed", async () => {
    stubBackend({ tools: [toolWire()] });
    render(<ToolboxView />);
    await rowOf("nuclei");
    expect(screen.getByTestId("toolbox-btn-update-all").hasAttribute("disabled")).toBe(true);
  });

  // -------------------------------------------------------------------------
  // Revamp phase 5: shared subbar, in-panel table scroll, inline failures,
  // queued pill and the kv detail row that carries the narrow-width columns.
  // -------------------------------------------------------------------------

  it("opens with the shared ViewSubbar and scrolls the tools table inside its own panel", async () => {
    stubBackend();
    const { container } = render(<ToolboxView />);
    await rowOf("nuclei");

    // One h2 with the rail label, and the tally chip for what is on screen.
    expect(screen.getByRole("heading", { level: 2, name: "Toolbox" })).toBeTruthy();
    expect(screen.getByTestId("toolbox-counts").textContent).toContain("3 in catalog");

    // The wide table scrolls inside the panel (overflow-x-auto + a min-w on the table), so a
    // 390px page never gets a horizontal scrollbar of its own.
    const table = container.querySelector("table");
    expect(table?.parentElement?.className).toContain("overflow-x-auto");
    expect(table?.className).toContain("min-w-[38rem]");
    expect(table?.className).toContain("lg:min-w-[64rem]");

    // Rows still take their vertical rhythm from --rh-row-h: no py-* utility on any body cell.
    const row = screen.getByTestId("toolbox-row-nuclei");
    expect(row.className).toContain("rh-density-row");
    for (const td of Array.from(row.querySelectorAll("td"))) {
      expect(td.className).not.toMatch(/(^|\s)py-/);
    }
  });

  it("shows the installed / not-installed / update / failed tally as verdict chips", async () => {
    stubBackend();
    const { container } = render(<ToolboxView />);
    await rowOf("nuclei");

    const stack = container.querySelector<HTMLElement>('[data-testid="toolbox-tallies"]');
    // Catalog: 1 installed, 1 not installed, 1 update available, 1 failed last operation.
    expect(stack?.querySelector(".rh-vchip--pass")?.textContent).toContain("1");
    expect(stack?.querySelector(".rh-vchip--neutral")?.textContent).toContain("not installed");
    expect(stack?.querySelector(".rh-vchip--warn")?.textContent).toContain("update available");
    expect(stack?.querySelector(".rh-vchip--fail")?.textContent).toContain("install failed");
    // Counts are counts, so they are tabular; the glyph square is decorative.
    expect(stack?.querySelector(".rh-vchip .tnum")).toBeTruthy();
    expect(stack?.querySelector(".rh-vchip .g")?.getAttribute("aria-hidden")).toBe("true");
  });

  it("reports an install failure inline in its own row with the reason in code", async () => {
    stubBackend();
    render(<ToolboxView />);
    const custom = await rowOf("my-fork");

    // my-fork carries status:"error" from the catalog, so the row itself says so.
    const msg = within(custom).getByTestId("toolbox-rowmsg-my-fork");
    expect(msg.className).toContain("rh-rowmsg");
    expect(msg.textContent).toMatch(/failed/i);
    // The machine-readable part is in <code>, not only in a global banner.
    expect(msg.querySelector("code")).toBeTruthy();
  });

  it("shows an accepted-but-not-started task as a dashed queued pill with a live log button", async () => {
    const { calls } = stubBackend({
      taskPolls: [{ op: "install", source_id: "nuclei", status: "running", log_tail: ["cloning"] }],
    });
    render(<ToolboxView />);
    const nuclei = await rowOf("nuclei");

    fireEvent.click(within(nuclei).getByLabelText("Install nuclei"));
    await waitFor(() =>
      expect(calls.some((c) => c.url === "/api/toolbox/install" && c.body === '{"id":"nuclei"}')).toBe(true)
    );

    const pill = within(nuclei).getByText("queued").closest(".rh-queued");
    expect(pill).toBeTruthy();
    // The pill is the row's log control: same handlers as before, so the log stays reachable.
    expect(pill?.tagName).toBe("BUTTON");
    fireEvent.click(screen.getByLabelText("Show log for nuclei"));
    expect(await screen.findByRole("dialog", { name: /task log/i })).toBeTruthy();
  });

  it("expands a row into kv detail where unreported fields are not-evaluated cells", async () => {
    stubBackend();
    const { container } = render(<ToolboxView />);
    const custom = await rowOf("my-fork");

    const toggle = within(custom).getByTestId("toolbox-detail-toggle-my-fork");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    // Icon-only control, so the hit area is a 44px square.
    expect(toggle.className).toContain("min-h-11");
    expect(toggle.className).toContain("min-w-11");

    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const detail = screen.getByTestId("toolbox-detail-my-fork");
    // Key/value rows with the fields the collapsed columns hid: kind, binary, version, source,
    // last check.
    expect(detail.querySelectorAll(".rh-kv").length).toBeGreaterThanOrEqual(10);
    expect(container.contains(detail)).toBe(true);
    const kindValue = within(detail).getByText("Kind").nextElementSibling;
    expect(kindValue?.textContent).toBe("payloads");
    expect(detail.textContent).toMatch(/gitlab\.com\/ana\/my-fork/);
    // Empty strings are never printed as "0" or as a bare dash: each carries a reason caption.
    expect(detail.querySelectorAll(".rh-ne").length).toBeGreaterThanOrEqual(3);
    expect(within(detail).getByText("never checked")).toBeTruthy();
    expect(within(detail).getByText("no tags")).toBeTruthy();
    expect(within(detail).getByText("floating: remote default branch")).toBeTruthy();

    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("toolbox-detail-my-fork")).toBeNull();
  });

  // -------------------------------------------------------------------------
  // Comp 02 parity: .rh-type kind pills, the framed task strip, the mono totals
  // line, and .rh-empty for a catalog with nothing in it.
  // -------------------------------------------------------------------------

  it("draws each kind as an .rh-type pill whose tone matches the comp mapping", async () => {
    stubBackend();
    render(<ToolboxView />);

    // exploitation → nogo, recon → info, payloads → neutral (see kindTypeTone for the reasoning).
    // The word is on the pill in every case, so colour is never the only signal.
    const probes: Array<[string, string]> = [
      ["metasploit", "rh-type--nogo"],
      ["nuclei", "rh-type--info"],
      ["my-fork", "rh-type--cond"],
    ];
    for (const [id, tone] of probes) {
      const row = await rowOf(id);
      const kindCell = row.querySelector(".rh-type");
      expect(kindCell, `row ${id} has a .rh-type pill`).toBeTruthy();
      expect(kindCell?.className).toContain(tone);
    }
    expect(within(await rowOf("metasploit")).getByText("exploitation")).toBeTruthy();

    // The pure mapping is what the comp encodes, including the kinds the catalog has no row for.
    expect(kindTypeTone("exploitation")).toBe("rh-type--nogo");
    expect(kindTypeTone("recon")).toBe("rh-type--info");
    expect(kindTypeTone("payloads")).toBe("rh-type--cond");
    expect(kindTypeTone("kernel")).toBe("rh-type--neutral");
    expect(kindTypeTone("apple")).toBe("rh-type--neutral");
    // An unknown kind falls back to neutral rather than to a loud tone.
    expect(kindTypeTone("cloud-native")).toBe("rh-type--neutral");
  });

  it("frames a live task as .rh-tstrip with a .rh-logline log, and drops it to a plain row when settled", async () => {
    stubBackend({
      taskPolls: [
        { op: "install", source_id: "nuclei", status: "running", log_tail: ["cloning pinned ref"] },
        { op: "install", source_id: "nuclei", status: "done", log_tail: ["error: checkout refused"] },
      ],
    });
    render(<ToolboxView />);
    const nuclei = await rowOf("nuclei");

    // Nothing is in flight yet: no strip at all.
    expect(screen.queryByTestId("toolbox-task-strip")).toBeNull();

    fireEvent.click(within(nuclei).getByLabelText("Install nuclei"));

    // Active task → the framed strip, the saffron-tinted `rh-tstrip` frame, the in-flight meter, and
    // the log drawer rendered from the same polled task (the toggle's state machine is unchanged).
    const strip = await screen.findByTestId("toolbox-task-strip");
    const card = strip.querySelector(".rh-tstrip");
    expect(card, "active task gets the comp .task frame").toBeTruthy();
    expect(card?.querySelector(".rh-tstrip__title")?.textContent).toContain("nuclei");
    expect(card?.querySelector(".rh-bar__fill--anim"), "no fake percentage, an indeterminate sweep").toBeTruthy();
    expect(screen.getByRole("button", { name: "Show log for Install nuclei" })).toBeTruthy();

    // Level token is read off the line the backend wrote: `error:` gets the error tone, nothing else
    // is dressed up. The second poll settles the task with such a line.
    await waitFor(
      () => {
        const err = strip.querySelector(".rh-logline__lvl--err");
        expect(err?.textContent).toBe("error:");
      },
      { timeout: 9000 }
    );
    // Settled: the frame is gone, the row is quiet, and Dismiss became available.
    expect(strip.querySelector(".rh-tstrip")).toBeNull();
    expect(screen.getByRole("button", { name: /^Dismiss task tb-1/ })).toBeTruthy();
  }, 15000);

  it("states the ledger on one mono totals line and shows .rh-empty for a catalog with no sources", async () => {
    // Comp `.totline`: mono, `·` separated, showing N of M.
    stubBackend();
    const { container, unmount } = render(<ToolboxView />);
    await rowOf("nuclei");
    const totals = screen.getByTestId("toolbox-totals");
    expect(totals.className).toContain("font-mono");
    expect(totals.textContent).toContain("3 sources");
    expect(totals.textContent).toContain("1 installed");
    expect(totals.textContent).toContain("1 update available");
    expect(totals.textContent).toContain("showing 3 of 3");
    // The count is stated once: the filter row no longer carries a second copy.
    expect(screen.getAllByTestId("toolbox-row-count")).toHaveLength(1);
    // No tasks this session, so the queue half of the line is honestly absent.
    expect(totals.textContent).not.toContain("task running");
    expect(container.querySelector('[data-testid="toolbox-totals"] .rh-dot--running')).toBeNull();

    // Empty catalog: the .rh-empty frame (not the generic EmptyState) inside the panel.
    stubBackend({ tools: [] });
    unmount();
    const second = render(<ToolboxView />);
    expect(await second.findByText("The catalog is empty.")).toBeTruthy();
    expect(second.container.querySelector(".rh-empty")).toBeTruthy();
    expect(second.container.querySelector(".rh-empty__title")).toBeTruthy();
    expect(second.getByTestId("toolbox-empty-add-source")).toBeTruthy();
    // The totals line still reports the truth: no sources, none installed, showing none.
    expect(second.getByTestId("toolbox-totals").textContent).toContain("0 sources");
    expect(second.getByTestId("toolbox-totals").textContent).toContain("showing 0 of 0");
  });
});
