import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { UNAUTHORIZED_MESSAGE } from "./api";
import {
  asToolList,
  deriveSourceId,
  formatBytes,
  isDisabledResponse,
  isTaskActive,
  isValidRefName,
  isValidSourceId,
  isValidSourceUrl,
  kindChipClass,
  parseSourcesResponse,
  parseToolsResponse,
  toolStatusChipClass,
  toolStatusLabel,
  useToolbox,
  useToolboxTasks,
  validateAddSource,
  TASK_POLL_MS,
} from "./toolbox";

// ---------------------------------------------------------------------------
// Wire fixtures. The backend is Rust: keys arrive in its own order and optional
// fields are simply absent, so the stubs mirror that shape.
// ---------------------------------------------------------------------------

/** One `GET /api/toolbox/tools` row as the server sends it. */
function toolWire(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "nuclei",
    name: "Nuclei",
    description: "Fast vulnerability scanner driven by YAML templates.",
    url: "https://github.com/projectdiscovery/nuclei",
    ref: "main",
    kind: "recon",
    license: "MIT",
    tags: ["scanner", "templates"],
    cmd: "nuclei",
    installed: false,
    update_available: false,
    status: "available",
    ...over,
  };
}

interface Call {
  url: string;
  method: string;
  body?: string;
}

interface StubOptions {
  toolsStatus?: number;
  tools?: unknown[];
  toolsError?: string;
  enqueueStatus?: number;
  enqueueError?: string;
  /** Statuses returned by successive polls of the task endpoint. */
  taskPolls?: Array<{ status: string; log_tail?: string[]; error?: string; op?: string; source_id?: string }>;
  taskStatus?: number;
  taskError?: string;
  addSourceStatus?: number;
  addSourceError?: string;
  removeStatus?: number;
  removeError?: string;
}

/** Stubs `/api/toolbox/*`; an unexpected path answers 404 so a wrong URL fails loudly. */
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
        return status === 200
          ? new Response(JSON.stringify({ state: "ok", tools: opts.tools ?? [toolWire()] }), { status: 200 })
          : new Response(
              JSON.stringify({
                error: opts.toolsError ?? "the toolbox is disabled ([toolbox] enabled = false)",
              }),
              { status }
            );
      }
      if (url === "/api/toolbox/sources") {
        return new Response(JSON.stringify({ sources: opts.tools ?? [] }), { status: 200 });
      }
      if (
        url === "/api/toolbox/install" ||
        url === "/api/toolbox/uninstall" ||
        url === "/api/toolbox/update-check"
      ) {
        const status = opts.enqueueStatus ?? 202;
        return status === 202
          ? new Response(JSON.stringify({ task_id: "tb-1" }), { status: 202 })
          : new Response(JSON.stringify({ error: opts.enqueueError ?? "already installed" }), { status });
      }
      if (url === "/api/toolbox/sources/add") {
        const status = opts.addSourceStatus ?? 201;
        return status === 201
          ? new Response(JSON.stringify({ ...toolWire(), origin: "custom" }), { status: 201 })
          : new Response(JSON.stringify({ error: opts.addSourceError ?? "invalid url" }), { status });
      }
      if (url.startsWith("/api/toolbox/sources/") && method === "DELETE") {
        const status = opts.removeStatus ?? 200;
        return status === 200
          ? new Response(JSON.stringify({ state: "ok", removed: "nuclei" }), { status: 200 })
          : new Response(
              JSON.stringify({ error: opts.removeError ?? "builtin sources are not removable" }),
              { status }
            );
      }
      if (url.startsWith("/api/toolbox/tasks/")) {
        const scripted = opts.taskPolls?.[pollIndex];
        pollIndex += 1;
        if (!scripted) {
          return new Response(JSON.stringify({ error: opts.taskError ?? "no such task (tasks are pruned)" }), {
            status: opts.taskStatus ?? 404,
          });
        }
        // The real server also answers op / source_id; the scripts that care include them.
        return new Response(JSON.stringify({ id: "tb-1", ...scripted }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: `unexpected url ${url}` }), { status: 404 });
    })
  );
  return { calls, pollCount: () => pollIndex };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

// ---------------------------------------------------------------------------
// Payload parsing
// ---------------------------------------------------------------------------

describe("toolbox payload parsing", () => {
  it("reads a tools response and keeps catalog order", () => {
    const tools = parseToolsResponse({
      state: "ok",
      tools: [toolWire({ id: "metasploit" }), toolWire({ id: "pwntools", kind: "exploitation" })],
    });
    expect(tools.map((t) => t.id)).toEqual(["metasploit", "pwntools"]);
    expect(tools[0].kind).toBe("recon");
    expect(tools[0].license).toBe("MIT");
    expect(tools[0].cmd).toBe("nuclei");
    expect(tools[0].status).toBe("available");
    expect(tools[0].tags).toEqual(["scanner", "templates"]);
  });

  it("maps the serde-renamed ref field and tolerates the Rust field name", () => {
    const [a] = parseToolsResponse({ tools: [toolWire({ ref: "v3.3" })] });
    const [b] = parseToolsResponse({ tools: [toolWire({ ref: undefined, ref_or_commit: "master" })] });
    expect(a.ref).toBe("v3.3");
    expect(b.ref).toBe("master");
  });

  it("drops rows without an id, dedupes ids, survives a missing tools array", () => {
    const tools = asToolList([
      toolWire({ id: "a" }),
      toolWire({ id: "a" }),
      toolWire({ id: "" }),
      null,
      "nope",
      toolWire({ id: "b" }),
    ]);
    expect(tools.map((t) => t.id)).toEqual(["a", "b"]);
    expect(parseToolsResponse(null)).toEqual([]);
    expect(parseToolsResponse({ state: "ok" })).toEqual([]);
  });

  it("treats absent optionals as empty rather than inventing values", () => {
    const [row] = parseToolsResponse({
      tools: [{ id: "bare", name: "Bare", url: "https://github.com/o/bare", kind: "reference" }],
    });
    expect(row.license).toBe("unknown");
    expect(row.tags).toEqual([]);
    expect(row.cmd).toBeNull();
    expect(row.installed).toBe(false);
    expect(row.update_available).toBe(false);
    expect(row.installed_commit).toBe("");
    expect(row.origin).toBe("");
  });

  it("reads a sources response and ignores non-object rows", () => {
    const sources = parseSourcesResponse({
      sources: [
        {
          id: "x",
          name: "X",
          url: "https://github.com/o/x",
          ref: "main",
          kind: "recon",
          license: "MIT",
          tags: [],
          origin: "builtin",
        },
        42,
        null,
      ],
    });
    expect(sources).toHaveLength(1);
    expect(sources[0].origin).toBe("builtin");
    expect(parseSourcesResponse(null)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// Status mapping
// ---------------------------------------------------------------------------

describe("status mapping", () => {
  it("labels the four backend statuses and keeps unknown ones visible", () => {
    expect(toolStatusLabel("installed")).toBe("Installed");
    expect(toolStatusLabel("available")).toBe("Not installed");
    expect(toolStatusLabel("installing")).toBe("Working");
    expect(toolStatusLabel("error")).toBe("Failed");
    expect(toolStatusLabel("weird")).toBe("weird");
    expect(toolStatusLabel("")).toBe("Unknown");
  });

  it("colours installed, working and failed states apart", () => {
    expect(toolStatusChipClass("installed")).toContain("text-rh-go");
    expect(toolStatusChipClass("installing")).toContain("text-rh-info");
    expect(toolStatusChipClass("error")).toContain("text-rh-nogo");
    expect(toolStatusChipClass("available")).toContain("text-rh-muted");
  });

  it("gives every kind its own chip and falls back for unknown kinds", () => {
    expect(kindChipClass("exploitation")).toContain("text-rh-nogo");
    expect(kindChipClass("recon")).toContain("text-rh-info");
    expect(kindChipClass("kernel")).toContain("text-rh-go");
    expect(kindChipClass("exploitation")).not.toBe(kindChipClass("recon"));
    expect(kindChipClass("quantum")).toBe(kindChipClass(""));
  });

  it("classifies queued and running as active", () => {
    expect(isTaskActive("queued")).toBe(true);
    expect(isTaskActive("running")).toBe(true);
    expect(isTaskActive("done")).toBe(false);
    expect(isTaskActive("failed")).toBe(false);
    expect(isTaskActive("unknown")).toBe(false);
  });

  it("recognises a disabled toolbox from 409/404/403 and not from a real failure", () => {
    expect(isDisabledResponse(409, "the toolbox is disabled ([toolbox] enabled = false)")).toBe(true);
    expect(isDisabledResponse(409, "something else conflicted")).toBe(true);
    // 404: a backend too old to have the route. 403: a role that is not admin.
    expect(isDisabledResponse(404, "no such endpoint")).toBe(true);
    expect(isDisabledResponse(403, "admin role required")).toBe(true);
    // 401 belongs to the token banner, and a 500 or a dead socket is a real error.
    expect(isDisabledResponse(401, UNAUTHORIZED_MESSAGE)).toBe(false);
    expect(isDisabledResponse(500, "toolbox exploded")).toBe(false);
    expect(isDisabledResponse(0, "Network connection failed")).toBe(false);
  });

  it("formats sizes without inventing a value for unknown", () => {
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(150 * 1024 * 1024)).toBe("150 MB");
    expect(formatBytes(-1)).toBe("—");
  });
});

// ---------------------------------------------------------------------------
// Add-source validation (mirrors registry.rs + validate_custom_source)
// ---------------------------------------------------------------------------

describe("add-source validation", () => {
  const base = {
    name: "Nuclei",
    url: "https://github.com/projectdiscovery/nuclei",
    ref: "main",
    kind: "recon",
  };

  it("accepts a good github or gitlab url, with or without .git", () => {
    expect(validateAddSource(base)).toEqual({});
    expect(isValidSourceUrl("https://gitlab.com/group/project")).toBe(true);
    expect(isValidSourceUrl("https://github.com/o/r.git")).toBe(true);
  });

  it("rejects anything that is not a two-segment https github/gitlab repo", () => {
    expect(isValidSourceUrl("http://github.com/o/r")).toBe(false);
    expect(isValidSourceUrl("https://github.com/o")).toBe(false);
    expect(isValidSourceUrl("https://github.com/o/r/extra")).toBe(false);
    expect(isValidSourceUrl("https://gitlab.com/group/sub/project")).toBe(false);
    expect(isValidSourceUrl("git@github.com:o/r.git")).toBe(false);
    expect(isValidSourceUrl("https://evil.com/o/r")).toBe(false);
    expect(isValidSourceUrl("https://github.com/o/r?token=secret")).toBe(false);
    expect(isValidSourceUrl("https://user:pw@github.com/o/r")).toBe(false);
    expect(isValidSourceUrl("")).toBe(false);
  });

  it("reports url, name and ref problems as the backend would", () => {
    expect(validateAddSource({ ...base, url: "" }).url).toMatch(/required/i);
    expect(validateAddSource({ ...base, url: "https://bitbucket.org/o/r" }).url).toMatch(/github/i);
    expect(validateAddSource({ ...base, name: "  " }).name).toMatch(/required/i);
    expect(validateAddSource({ ...base, name: "x".repeat(121) }).name).toMatch(/120/);
    expect(validateAddSource({ ...base, ref: "--upload-pack=x" }).ref).toBeTruthy();
    expect(validateAddSource({ ...base, ref: "a..b" }).ref).toBeTruthy();
    expect(validateAddSource({ ...base, ref: "feature/two words" }).ref).toBeTruthy();
    expect(validateAddSource({ ...base, ref: "" })).toEqual({});
  });

  it("checks the optional id, license and description limits", () => {
    expect(validateAddSource({ ...base, id: "Nuclei" }).id).toMatch(/lowercase/i);
    expect(validateAddSource({ ...base, id: "../esc" }).id).toMatch(/lowercase/i);
    expect(validateAddSource({ ...base, id: "nuclei-fork" })).toEqual({});
    expect(validateAddSource({ ...base, license: "x".repeat(61) }).license).toMatch(/60/);
    expect(validateAddSource({ ...base, description: "x".repeat(501) }).description).toMatch(/500/);
  });

  it("accepts only the ref and id grammar the installer accepts", () => {
    expect(isValidRefName("main")).toBe(true);
    expect(isValidRefName("release/3.3")).toBe(true);
    expect(isValidRefName("v6.4.0")).toBe(true);
    expect(isValidRefName("-oProxyCommand=x")).toBe(false);
    expect(isValidRefName("a b")).toBe(false);
    expect(isValidRefName("")).toBe(false);
    expect(isValidSourceId("a".repeat(64))).toBe(true);
    expect(isValidSourceId("a".repeat(65))).toBe(false);
  });

  it("derives the same id the server derives", () => {
    expect(deriveSourceId("https://github.com/projectdiscovery/nuclei")).toBe("nuclei");
    expect(deriveSourceId("https://github.com/projectdiscovery/nuclei/")).toBe("nuclei");
    expect(deriveSourceId("https://github.com/projectdiscovery/nuclei.git")).toBe("nuclei");
    expect(deriveSourceId("https://gitlab.com/Some.Owner/Tool.X")).toBe("tool-x");
    expect(deriveSourceId("")).toBe("");
  });
});

// ---------------------------------------------------------------------------
// useToolbox
// ---------------------------------------------------------------------------

describe("useToolbox", () => {
  it("loads the catalog on mount", async () => {
    stubBackend();
    const { result } = renderHook(() => useToolbox());
    expect(result.current.loading).toBe(true);
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.tools.map((t) => t.id)).toEqual(["nuclei"]);
    expect(result.current.disabled).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it("reports a disabled backend as disabled, not as an error", async () => {
    const { calls } = stubBackend({ toolsStatus: 409 });
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.disabled).toBe(true);
    expect(result.current.error).toBeNull();
    expect(result.current.tools).toEqual([]);
    expect(calls[0].url).toBe("/api/toolbox/tools");
  });

  it("keeps a real failure as an error so the operator can retry", async () => {
    stubBackend({ toolsStatus: 500, toolsError: "state file unreadable" });
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.disabled).toBe(false);
    expect(result.current.error).toMatch(/HTTP 500/);
    expect(result.current.error).toMatch(/state file unreadable/);
  });

  it("enqueues an install and hands back the task id", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));

    let outcome: Awaited<ReturnType<typeof result.current.install>> | undefined;
    await act(async () => {
      outcome = await result.current.install("nuclei");
    });
    expect(outcome).toEqual({ ok: true, taskId: "tb-1" });
    const post = calls.find((c) => c.url === "/api/toolbox/install");
    expect(post?.method).toBe("POST");
    expect(JSON.parse(post?.body ?? "{}")).toEqual({ id: "nuclei" });
  });

  it("passes a 409 already-installed answer back to the caller", async () => {
    stubBackend({ enqueueStatus: 409, enqueueError: "nuclei is already installed" });
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    let outcome: Awaited<ReturnType<typeof result.current.install>> | undefined;
    await act(async () => {
      outcome = await result.current.install("nuclei");
    });
    expect(outcome?.ok).toBe(false);
    expect((outcome as { status: number }).status).toBe(409);
    expect((outcome as { error: string }).error).toMatch(/already installed/);
  });

  it("sends no id for an all-tools update check and an id for one tool", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    await act(async () => {
      await result.current.updateCheck();
      await result.current.updateCheck("nuclei");
    });
    const posts = calls.filter((c) => c.url === "/api/toolbox/update-check");
    expect(JSON.parse(posts[0].body ?? "{}")).toEqual({});
    expect(JSON.parse(posts[1].body ?? "{}")).toEqual({ id: "nuclei" });
  });

  it("only sends fields the operator actually filled in when adding a source", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    let outcome: Awaited<ReturnType<typeof result.current.addSource>> | undefined;
    await act(async () => {
      outcome = await result.current.addSource({
        name: " Nuclei ",
        url: " https://github.com/projectdiscovery/nuclei ",
        ref: "",
        kind: "recon",
        license: "  ",
      });
    });
    expect(outcome).toEqual({ ok: true, taskId: "" });
    const body = JSON.parse(calls.find((c) => c.url === "/api/toolbox/sources/add")?.body ?? "{}");
    expect(body).toEqual({
      name: "Nuclei",
      url: "https://github.com/projectdiscovery/nuclei",
      ref: "",
      kind: "recon",
    });
  });

  it("blocks an invalid source locally, before any request leaves", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    let outcome: Awaited<ReturnType<typeof result.current.addSource>> | undefined;
    await act(async () => {
      outcome = await result.current.addSource({
        name: "X",
        url: "https://evil.example.com/o/r",
        ref: "main",
        kind: "recon",
      });
    });
    expect(outcome?.ok).toBe(false);
    expect((outcome as { error: string }).error).toMatch(/github/);
    expect(calls.some((c) => c.url === "/api/toolbox/sources/add")).toBe(false);
  });

  it("removes a custom source with DELETE and surfaces a 403 for builtins", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    let ok: Awaited<ReturnType<typeof result.current.removeSource>> | undefined;
    await act(async () => {
      ok = await result.current.removeSource("nuclei");
    });
    expect(ok).toEqual({ ok: true, taskId: "" });
    expect(calls.find((c) => c.url === "/api/toolbox/sources/nuclei")?.method).toBe("DELETE");

    stubBackend({ removeStatus: 403, removeError: "builtin sources are not removable" });
    const { result: r2 } = renderHook(() => useToolbox());
    await waitFor(() => expect(r2.current.loading).toBe(false));
    let denied: Awaited<ReturnType<typeof r2.current.removeSource>> | undefined;
    await act(async () => {
      denied = await r2.current.removeSource("metasploit");
    });
    expect(denied?.ok).toBe(false);
    expect((denied as { status: number }).status).toBe(403);
  });

  it("refetches the catalog when load is called again", async () => {
    const { calls } = stubBackend();
    const { result } = renderHook(() => useToolbox());
    await waitFor(() => expect(result.current.loading).toBe(false));
    await act(async () => {
      await result.current.load();
    });
    expect(calls.filter((c) => c.url === "/api/toolbox/tools")).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// useToolboxTasks: the polling contract
// ---------------------------------------------------------------------------

describe("useToolboxTasks", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  /**
   * Advances the fake clock while letting the interleaved fetch promises and React updates settle,
   * so each interval tick is observed in order.
   */
  async function advance(ms: number) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  }

  it("does not poll until a task is tracked", async () => {
    const { pollCount } = stubBackend({ taskPolls: [{ status: "running" }, { status: "done" }] });
    const { result } = renderHook(() => useToolboxTasks());
    await advance(TASK_POLL_MS * 2);
    expect(pollCount()).toBe(0);
    expect(result.current.activeCount).toBe(0);
    expect(result.current.tasks).toEqual([]);
  });

  it("marks a tracked task active at once and polls it on the interval", async () => {
    const { pollCount } = stubBackend({
      taskPolls: [
        { status: "running", log_tail: ["cloning https://github.com/projectdiscovery/nuclei"] },
        { status: "done", log_tail: ["installed at 1a2b3c4"] },
      ],
    });
    const onSettled = vi.fn();
    const { result } = renderHook(() => useToolboxTasks(onSettled));

    act(() => result.current.track("tb-1", { op: "install", sourceId: "nuclei" }));
    expect(result.current.activeCount).toBe(1);
    expect(result.current.tasks[0]).toMatchObject({
      id: "tb-1",
      status: "queued",
      op: "install",
      source_id: "nuclei",
    });

    await advance(TASK_POLL_MS);
    expect(pollCount()).toBe(1);
    expect(result.current.tasks[0].status).toBe("running");
    expect(result.current.activeCount).toBe(1);

    await advance(TASK_POLL_MS);
    expect(pollCount()).toBe(2);
    expect(result.current.tasks[0].status).toBe("done");
    expect(result.current.tasks[0].log_tail).toEqual(["installed at 1a2b3c4"]);
    expect(result.current.tasks[0].op).toBe("install");
    expect(result.current.activeCount).toBe(0);
    expect(onSettled).toHaveBeenCalledTimes(1);
  });

  it("stops polling once the task settles", async () => {
    const { pollCount } = stubBackend({ taskPolls: [{ status: "done" }] });
    const onSettled = vi.fn();
    const { result } = renderHook(() => useToolboxTasks(onSettled));
    act(() => result.current.track("tb-1", { op: "uninstall", sourceId: "nuclei" }));

    await advance(TASK_POLL_MS * 6);
    expect(pollCount()).toBe(1);
    expect(result.current.tasks[0].status).toBe("done");
    expect(onSettled).toHaveBeenCalledTimes(1);
    expect(onSettled.mock.calls[0][0]).toMatchObject({
      id: "tb-1",
      status: "done",
      op: "uninstall",
      source_id: "nuclei",
    });
  });

  it("reports a failed task with its error", async () => {
    stubBackend({ taskPolls: [{ status: "running" }, { status: "failed", error: "git clone failed" }] });
    const onSettled = vi.fn();
    const { result } = renderHook(() => useToolboxTasks(onSettled));
    act(() => result.current.track("tb-1", { op: "install", sourceId: "nuclei" }));
    await advance(TASK_POLL_MS * 2);
    expect(onSettled).toHaveBeenCalledWith(
      expect.objectContaining({ status: "failed", error: "git clone failed" })
    );
    expect(result.current.activeCount).toBe(0);
  });

  it("prefers the op and source id the server reports over the tracker's", async () => {
    stubBackend({
      taskPolls: [{ status: "done", op: "update-check", source_id: "nuclei", log_tail: ["up to date"] }],
    });
    const onSettled = vi.fn();
    const { result } = renderHook(() => useToolboxTasks(onSettled));
    act(() => result.current.track("tb-1", { op: "install", sourceId: "guessed" }));
    await advance(TASK_POLL_MS);
    expect(result.current.tasks[0]).toMatchObject({
      op: "update-check",
      source_id: "nuclei",
      status: "done",
    });
    expect(onSettled).toHaveBeenCalledWith(expect.objectContaining({ op: "update-check", source_id: "nuclei" }));
  });

  it("treats a pruned task (404) as settled instead of retrying forever", async () => {
    const { pollCount } = stubBackend();
    const onSettled = vi.fn();
    const { result } = renderHook(() => useToolboxTasks(onSettled));
    act(() => result.current.track("tb-gone", { op: "update-check", sourceId: "*" }));

    await advance(TASK_POLL_MS * 4);
    expect(pollCount()).toBe(1);
    expect(result.current.activeCount).toBe(0);
    expect(onSettled).toHaveBeenCalledWith(
      expect.objectContaining({ id: "tb-gone", status: "failed" })
    );
    // op and source_id come from the tracker, since a 404 body carries neither.
    expect(result.current.tasks[0].source_id).toBe("*");
    expect(result.current.tasks[0].op).toBe("update-check");
  });

  it("keeps polling several tasks and clears only the finished ones", async () => {
    let first = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string) => {
        const url = String(input);
        if (url.endsWith("/tb-a")) {
          first += 1;
          return new Response(JSON.stringify({ id: "tb-a", status: first >= 2 ? "done" : "running" }), {
            status: 200,
          });
        }
        return new Response(JSON.stringify({ id: "tb-b", status: "running" }), { status: 200 });
      })
    );
    const { result } = renderHook(() => useToolboxTasks());
    act(() => {
      result.current.track("tb-a", { op: "install", sourceId: "a" });
      result.current.track("tb-b", { op: "install", sourceId: "b" });
    });
    expect(result.current.activeCount).toBe(2);

    await advance(TASK_POLL_MS);
    expect(result.current.activeCount).toBe(2);

    await advance(TASK_POLL_MS);
    expect(result.current.activeCount).toBe(1);
    expect(result.current.active.map((t) => t.id)).toEqual(["tb-b"]);

    act(() => result.current.clearFinished());
    expect(result.current.tasks.map((t) => t.id)).toEqual(["tb-b"]);

    act(() => result.current.forget("tb-b"));
    expect(result.current.tasks).toEqual([]);
  });

  it("stops its interval when unmounted mid-task", async () => {
    const { pollCount } = stubBackend({ taskPolls: [{ status: "running" }] });
    const { result, unmount } = renderHook(() => useToolboxTasks());
    act(() => result.current.track("tb-1", { op: "install", sourceId: "nuclei" }));
    unmount();
    await advance(TASK_POLL_MS * 3);
    expect(pollCount()).toBe(0);
  });
});
