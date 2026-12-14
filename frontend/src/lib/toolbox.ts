"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, notify, useApiTokenVersion } from "./api";

/**
 * Data layer for the Toolbox view: the curated third-party tool registry and the
 * `git clone`-only installer behind it (`src/toolbox` + `src/serve/toolbox_api.rs`).
 *
 * The REST contract is enqueue-and-poll: `POST /api/toolbox/install|uninstall|update-check`
 * answers `202 {task_id}` and the client polls `GET /api/toolbox/tasks/{task_id}` until the
 * status leaves `queued|running`. Nothing here updates a row optimistically — after a task
 * finishes the catalog is refetched, because the install record (commit, update flag) is only
 * ever true on the server.
 *
 * The parsers tolerate a missing or unexpected field on purpose: the backend is Rust and may
 * add, omit or reorder fields, and one odd tool must not blank the whole panel.
 */

// ---------------------------------------------------------------------------
// API shapes
// ---------------------------------------------------------------------------

/** The eight closed `kind` values (`SourceKind::ALL` on the backend). */
export const TOOL_KINDS = [
  "exploitation",
  "recon",
  "payloads",
  "kernel",
  "mobile",
  "appliance",
  "reference",
  "apple",
] as const;

export type ToolKind = (typeof TOOL_KINDS)[number];

export type ToolStatus = "installed" | "available" | "installing" | "error";

export type ToolboxTaskStatus = "queued" | "running" | "done" | "failed";

export type ToolboxTaskOp = "install" | "uninstall" | "update-check";

export interface ToolboxSource {
  id: string;
  name: string;
  description: string;
  url: string;
  /** Branch or tag pin. Serde renames the Rust field `ref_or_commit` to `ref`. */
  ref: string;
  kind: string;
  license: string;
  tags: string[];
  /** Display-only binary hint ("msfconsole"). ReadyHai never runs it. */
  cmd: string | null;
  /** "builtin" | "custom"; "" when the backend did not say. */
  origin: string;
}

/** A `GET /api/toolbox/tools` row: the source whole, plus the four state fields. */
export interface ToolboxTool extends ToolboxSource {
  installed: boolean;
  installed_commit: string;
  installed_at: string;
  update_available: boolean;
  remote_commit: string;
  size_bytes: number | null;
  last_check: string;
  status: string;
}

export interface ToolboxTask {
  id: string;
  op: string;
  source_id: string;
  status: ToolboxTaskStatus | string;
  /** Last progress lines, newest last (the backend keeps 50). */
  log_tail: string[];
  error: string | null;
}

export interface AddSourceInput {
  id?: string;
  name: string;
  url: string;
  ref: string;
  kind: string;
  license?: string;
  description?: string;
}

/** Result of an enqueue call: the task id to poll, or the backend's error to show. */
export type EnqueueResult =
  | { ok: true; taskId: string }
  | { ok: false; status: number; error: string };

// ---------------------------------------------------------------------------
// Tolerant readers
// ---------------------------------------------------------------------------

function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function bool(v: unknown): boolean {
  return v === true;
}

function strList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((t): t is string => typeof t === "string") : [];
}

function numOrNull(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function asSource(v: Record<string, unknown>): ToolboxSource {
  return {
    id: str(v.id),
    name: str(v.name),
    description: str(v.description),
    url: str(v.url),
    // Wire name is `ref`; accept the Rust field name too in case it leaks through.
    ref: str(v.ref ?? v.ref_or_commit),
    kind: str(v.kind, "exploitation"),
    license: str(v.license, "unknown"),
    tags: strList(v.tags),
    cmd: typeof v.cmd === "string" && v.cmd ? v.cmd : null,
    origin: str(v.origin),
  };
}

function asTool(v: unknown): ToolboxTool | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const id = str(o.id);
  if (!id) return null;
  return {
    ...asSource(o),
    installed: bool(o.installed),
    installed_commit: str(o.installed_commit),
    installed_at: str(o.installed_at),
    update_available: bool(o.update_available),
    remote_commit: str(o.remote_commit),
    size_bytes: numOrNull(o.size_bytes),
    last_check: str(o.last_check),
    status: str(o.status, "available"),
  };
}

/** Dedupe by id, keeping the first occurrence: catalog order is the backend's and matters. */
export function asToolList(data: unknown): ToolboxTool[] {
  const raw = Array.isArray(data) ? data : [];
  const seen = new Set<string>();
  const out: ToolboxTool[] = [];
  for (const item of raw) {
    const tool = asTool(item);
    if (!tool || seen.has(tool.id)) continue;
    seen.add(tool.id);
    out.push(tool);
  }
  return out;
}

/** `{"state":"ok","tools":[…]}` — anything without a `tools` array reads as empty. */
export function parseToolsResponse(data: unknown): ToolboxTool[] {
  if (!data || typeof data !== "object") return [];
  return asToolList((data as { tools?: unknown }).tools);
}

/** `{"sources":[…]}`. */
export function parseSourcesResponse(data: unknown): ToolboxSource[] {
  if (!data || typeof data !== "object") return [];
  const raw = Array.isArray((data as { sources?: unknown }).sources)
    ? (data as { sources: unknown[] }).sources
    : [];
  return raw
    .filter((s): s is Record<string, unknown> => !!s && typeof s === "object")
    .map(asSource)
    .filter((s) => s.id !== "");
}

function parseTask(data: unknown, fallbackId: string): ToolboxTask {
  const o = (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
  return {
    id: str(o.id, fallbackId),
    op: str(o.op),
    source_id: str(o.source_id),
    status: str(o.status, "queued"),
    log_tail: strList(o.log_tail),
    error: typeof o.error === "string" && o.error ? o.error : null,
  };
}

// ---------------------------------------------------------------------------
// Status helpers
// ---------------------------------------------------------------------------

/** A task still waiting for (or running) work: polling continues while any is active. */
export function isTaskActive(status: string): boolean {
  return status === "queued" || status === "running";
}

export function isTaskSettled(status: string): boolean {
  return status === "done" || status === "failed";
}

/**
 * True when a failed catalog load means "this server will not serve the toolbox", which is a
 * state the operator reads rather than a fault they retry.
 *
 * `GET /api/toolbox/tools` answers `409 the toolbox is disabled ([toolbox] enabled = false)` while
 * the feature is off, 404 on a backend old enough not to have the route, and 403 for a role that
 * is not admin (installs are governing actions). Anything else — 500, a network failure, a 401
 * that the token banner already covers — stays a real error.
 */
export function isDisabledResponse(status: number, error: string): boolean {
  if (status === 409 || status === 404 || status === 403) return true;
  return error.toLowerCase().includes("toolbox is disabled");
}

/** Kind chips. Verdict colours stay off kinds: they describe a category, not a judgement. */
export function kindChipClass(kind: string): string {
  switch (kind.toLowerCase()) {
    case "exploitation":
      return "bg-rh-nogo/10 text-rh-nogo border-rh-nogo/25";
    case "recon":
      return "bg-rh-info/10 text-rh-info border-rh-info/25";
    case "payloads":
      return "bg-rh-primary/10 text-rh-primary border-rh-primary/25";
    case "kernel":
      return "bg-rh-go/10 text-rh-go border-rh-go/25";
    case "mobile":
      return "bg-rh-line text-rh-text border-rh-line-strong";
    case "appliance":
      return "bg-rh-line text-rh-text border-rh-line-strong";
    case "apple":
      return "bg-rh-line text-rh-text border-rh-line-strong";
    case "reference":
      return "bg-rh-raised text-rh-muted border-rh-line";
    default:
      return "bg-rh-raised text-rh-muted border-rh-line";
  }
}

/** Human label for any status string the backend sends, unknown values included. */
export function toolStatusLabel(status: string): string {
  switch (status) {
    case "installed":
      return "Installed";
    case "installing":
      return "Working";
    case "error":
      return "Failed";
    case "available":
      return "Not installed";
    default:
      return status || "Unknown";
  }
}

export function toolStatusChipClass(status: string): string {
  switch (status) {
    case "installed":
      return "bg-rh-go/15 text-rh-go";
    case "installing":
      return "bg-rh-info/15 text-rh-info";
    case "error":
      return "bg-rh-nogo/15 text-rh-nogo";
    default:
      return "bg-rh-raised text-rh-muted";
  }
}

/** Byte counts as the CLI shows them, so the UI and `readyhai toolbox list` agree. */
export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let u = 0;
  while (value >= 1024 && u < units.length - 1) {
    value /= 1024;
    u += 1;
  }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[u]}`;
}

/** "2026-02-11T10:00:00Z" → local date+time; an unparsable stamp is shown as-is. */
export function formatStamp(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

// ---------------------------------------------------------------------------
// Add-source validation (mirrors registry.rs + validate_custom_source)
// ---------------------------------------------------------------------------

export interface AddSourceErrors {
  name?: string;
  url?: string;
  ref?: string;
  id?: string;
  license?: string;
  description?: string;
}

/** `https://github.com/<owner>/<repo>` or `https://gitlab.com/…`, exactly two segments. */
export function isValidSourceUrl(url: string): boolean {
  const rest = url.startsWith("https://") ? url.slice("https://".length) : "";
  if (!rest || rest.includes("@") || rest.includes("?") || rest.includes("#")) return false;
  const slash = rest.indexOf("/");
  if (slash < 0) return false;
  const host = rest.slice(0, slash);
  if (host !== "github.com" && host !== "gitlab.com") return false;
  const seg = (s: string) =>
    s.length > 0 && s.length <= 100 && !s.startsWith(".") && /^[a-zA-Z0-9._-]+$/.test(s);
  const path = rest.slice(slash + 1).replace(/\.git$/, "");
  const parts = path.split("/");
  return parts.length === 2 && seg(parts[0]) && seg(parts[1]);
}

/** Git ref grammar from `valid_ref_name`: no option-looking leading `-`, no `..`, safe segments. */
export function isValidRefName(ref: string): boolean {
  if (!ref || ref.length > 200) return false;
  if (ref.startsWith("-")) return false;
  if (ref.includes("..")) return false;
  if (/[@{}\\:?*[\]^~\s]/.test(ref)) return false;
  return ref.split("/").every((s) => {
    if (!s || s.startsWith(".") || s.endsWith(".lock")) return false;
    return /^[a-zA-Z0-9._+-]+$/.test(s);
  });
}

/** Ids double as directory names: `[a-z0-9._-]`, at most 64 chars, no `/`, no leading `.` or `-`. */
export function isValidSourceId(id: string): boolean {
  return (
    id.length > 0 && id.length <= 64 && /^[a-z0-9][a-z0-9._-]*$/.test(id) && !id.includes("..")
  );
}

/**
 * Client-side gate for the add-source form. These are the same rules the Rust validator applies,
 * so a form that passes here can still fail on duplicate ids or policy — that answer comes back
 * as a 4xx toast.
 */
export function validateAddSource(input: AddSourceInput): AddSourceErrors {
  const errors: AddSourceErrors = {};
  const name = input.name.trim();
  if (!name) errors.name = "Name is required.";
  else if (name.length > 120) errors.name = "Name must be at most 120 characters.";

  const url = input.url.trim();
  if (!url) errors.url = "Repository URL is required.";
  else if (!url.startsWith("https://")) errors.url = "Use an https:// URL.";
  else if (!isValidSourceUrl(url))
    errors.url = "Use https://github.com/<owner>/<repo> or https://gitlab.com/<owner>/<repo> (no credentials, no query).";

  const ref = input.ref.trim();
  if (ref && !isValidRefName(ref))
    errors.ref = "A ref is a plain branch or tag name: no spaces, no `..`, no ~ ^ : ? * [ ] { }.";

  if (input.id?.trim() && !isValidSourceId(input.id.trim()))
    errors.id = "An id uses lowercase letters, digits, dot, underscore or dash (max 64).";

  if ((input.license?.trim().length ?? 0) > 60) errors.license = "License must be at most 60 characters.";
  if ((input.description?.trim().length ?? 0) > 500)
    errors.description = "Description must be at most 500 characters.";
  return errors;
}

export function hasErrors(errors: AddSourceErrors): boolean {
  return Object.keys(errors).length > 0;
}

/** Same derivation the API uses, so the preview matches what the server will store. */
export function deriveSourceId(url: string): string {
  return url
    .trim()
    .replace(/\/+$/, "")
    .replace(/\.git$/, "")
    .split("/")
    .pop()
    ?.toLowerCase()
    .replace(/\./g, "-")
    .slice(0, 64) ?? "";
}

// ---------------------------------------------------------------------------
// Catalog + actions
// ---------------------------------------------------------------------------

export interface ToolboxCatalog {
  tools: ToolboxTool[];
  loading: boolean;
  error: string | null;
  /** The backend has the toolbox switched off (or does not know the route). */
  disabled: boolean;
  loadedAt: number | null;
  load: () => Promise<void>;
  install: (id: string) => Promise<EnqueueResult>;
  uninstall: (id: string) => Promise<EnqueueResult>;
  updateCheck: (id?: string) => Promise<EnqueueResult>;
  addSource: (input: AddSourceInput) => Promise<EnqueueResult>;
  removeSource: (id: string) => Promise<EnqueueResult>;
}

/**
 * Catalog state plus every mutating call. Mutations only return `{task_id}`; the caller hands
 * that to {@link useToolboxTasks} and refreshes once the task settles.
 */
export function useToolbox(): ToolboxCatalog {
  const tokenVersion = useApiTokenVersion();
  const [tools, setTools] = useState<ToolboxTool[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [disabled, setDisabled] = useState(false);
  const [loadedAt, setLoadedAt] = useState<number | null>(null);

  // Every state write lands in a promise continuation, so the effect below stays free of a
  // synchronous setState (the same shape VulnsView's loader uses).
  const load = useCallback((): Promise<void> => {
    return apiRequest<unknown>("/api/toolbox/tools", { label: "Loading toolbox" }).then((r) => {
      if (r.ok) {
        setTools(parseToolsResponse(r.data));
        setError(null);
        setDisabled(false);
        setLoadedAt(Date.now());
      } else {
        // A disabled or absent feature is a state, not a fault: no toast, and the rows stay hidden
        // rather than showing whatever was there under a different configuration.
        const off = isDisabledResponse(r.status, r.error);
        setDisabled(off);
        setError(off ? null : r.error);
        if (off) setTools([]);
      }
      setLoading(false);
    });
  }, []);

  useEffect(() => {
    void load();
  }, [load, tokenVersion]);

  const enqueue = useCallback(
    async (path: string, body: unknown, label: string): Promise<EnqueueResult> => {
      const r = await apiRequest<{ task_id?: string }>(path, {
        method: "POST",
        json: body,
        label,
      });
      if (!r.ok) {
        // The caller shows the message inline too; the toast is what an operator who clicked
        // and looked away still sees.
        notify(r.error, "error");
        return { ok: false, status: r.status, error: r.error };
      }
      const taskId = str(r.data?.task_id);
      if (!taskId) {
        const msg = `${label} failed: the backend returned no task_id.`;
        notify(msg, "error");
        return { ok: false, status: r.status, error: msg };
      }
      return { ok: true, taskId };
    },
    []
  );

  const install = useCallback(
    (id: string) => enqueue("/api/toolbox/install", { id }, "Install"),
    [enqueue]
  );
  const uninstall = useCallback(
    (id: string) => enqueue("/api/toolbox/uninstall", { id }, "Uninstall"),
    [enqueue]
  );
  const updateCheck = useCallback(
    (id?: string) =>
      enqueue(
        "/api/toolbox/update-check",
        id && id !== "*" ? { id } : {},
        "Update check"
      ),
    [enqueue]
  );

  const addSource = useCallback(
    async (input: AddSourceInput): Promise<EnqueueResult> => {
      const errors = validateAddSource(input);
      if (hasErrors(errors)) {
        const first = Object.values(errors)[0] ?? "Fix the form fields.";
        return { ok: false, status: 0, error: first };
      }
      const body: Record<string, unknown> = {
        name: input.name.trim(),
        url: input.url.trim(),
        ref: input.ref.trim(),
        kind: input.kind,
      };
      const id = input.id?.trim();
      if (id) body.id = id;
      const license = input.license?.trim();
      if (license) body.license = license;
      const description = input.description?.trim();
      if (description) body.description = description;

      const r = await apiRequest<unknown>("/api/toolbox/sources/add", {
        method: "POST",
        json: body,
        label: "Add source",
      });
      if (!r.ok) {
        notify(r.error, "error");
        return { ok: false, status: r.status, error: r.error };
      }
      return { ok: true, taskId: "" };
    },
    []
  );

  const removeSource = useCallback(
    async (id: string): Promise<EnqueueResult> => {
      const r = await apiRequest<unknown>(`/api/toolbox/sources/${encodeURIComponent(id)}`, {
        method: "DELETE",
        label: "Remove source",
      });
      if (!r.ok) {
        notify(r.error, "error");
        return { ok: false, status: r.status, error: r.error };
      }
      return { ok: true, taskId: "" };
    },
    []
  );

  return {
    tools,
    loading,
    error,
    disabled,
    loadedAt,
    load,
    install,
    uninstall,
    updateCheck,
    addSource,
    removeSource,
  };
}

// ---------------------------------------------------------------------------
// Task polling
// ---------------------------------------------------------------------------

/** Poll cadence for `GET /api/toolbox/tasks/{id}`. */
export const TASK_POLL_MS = 2000;

/** Most finished tasks remembered for the log slide-over. */
const MAX_REMEMBERED_TASKS = 25;

export interface ToolboxTaskApi {
  tasks: ToolboxTask[];
  /** Queued or running tasks, newest first. */
  active: ToolboxTask[];
  activeCount: number;
  track: (taskId: string, meta?: { op?: string; sourceId?: string }) => void;
  forget: (taskId: string) => void;
  clearFinished: () => void;
}

/**
 * Tracks the toolbox tasks this session started and polls them every {@link TASK_POLL_MS},
 * stopping as soon as none is `queued|running` (the same shape as `useSectionQueue`, which
 * tightens its interval while work is active and idles otherwise).
 *
 * A 404 (task pruned) ends the poll for that task instead of retrying forever, and counts as
 * settled so the catalog still gets its refresh.
 */
export function useToolboxTasks(onSettled?: (task: ToolboxTask) => void): ToolboxTaskApi {
  const [tasks, setTasks] = useState<ToolboxTask[]>([]);
  const activeRef = useRef<Set<string>>(new Set());
  // op/source_id come from the caller, because a 404 response carries neither.
  const metaRef = useRef<Map<string, { op: string; sourceId: string }>>(new Map());
  const onSettledRef = useRef(onSettled);

  useEffect(() => {
    onSettledRef.current = onSettled;
  }, [onSettled]);

  const track = useCallback(
    (taskId: string, meta: { op?: string; sourceId?: string } = {}) => {
      if (!taskId) return;
      activeRef.current.add(taskId);
      const prevMeta = metaRef.current.get(taskId);
      metaRef.current.set(taskId, {
        op: meta.op ?? prevMeta?.op ?? "",
        sourceId: meta.sourceId ?? prevMeta?.sourceId ?? "",
      });
      setTasks((prev) => {
        const existing = prev.find((t) => t.id === taskId);
        const next: ToolboxTask = {
          id: taskId,
          op: meta.op ?? existing?.op ?? "",
          source_id: meta.sourceId ?? existing?.source_id ?? "",
          // Optimistic only about "it is queued", because the POST was just accepted.
          status: existing && isTaskActive(String(existing.status)) ? existing.status : "queued",
          log_tail: existing?.log_tail ?? [],
          error: null,
        };
        return [next, ...prev.filter((t) => t.id !== taskId)].slice(0, MAX_REMEMBERED_TASKS);
      });
    },
    []
  );

  const forget = useCallback((taskId: string) => {
    activeRef.current.delete(taskId);
    setTasks((prev) => prev.filter((t) => t.id !== taskId));
  }, []);

  const clearFinished = useCallback(() => {
    setTasks((prev) => prev.filter((t) => isTaskActive(String(t.status))));
  }, []);

  const activeCount = tasks.filter((t) => isTaskActive(String(t.status))).length;

  // `tasks` is only read to decide whether polling is needed; the poll itself asks the ref which
  // ids are still live, so a response that only changes log lines does not re-create the timer.
  const pollOnce = useCallback(async () => {
    const ids = [...activeRef.current];
    if (ids.length === 0) return;
    const results = await Promise.all(
      ids.map((id) =>
        apiRequest<unknown>(`/api/toolbox/tasks/${encodeURIComponent(id)}`, {
          label: "Toolbox task",
        }).then((r) => {
          const meta = metaRef.current.get(id) ?? { op: "", sourceId: "" };
          if (!r.ok) {
            // Pruned, unknown or switched off mid-flight: stop polling this one so a stale id
            // cannot keep the interval alive forever.
            return {
              id,
              task: {
                id,
                op: meta.op,
                source_id: meta.sourceId,
                status: "failed" as ToolboxTaskStatus,
                log_tail: [] as string[],
                error:
                  r.status === 404
                    ? "the task is no longer in the server's task list"
                    : r.error,
              },
              stop: true,
            };
          }
          const task = parseTask(r.data, id);
          return {
            id,
            task: { ...task, op: task.op || meta.op, source_id: task.source_id || meta.sourceId },
            stop: isTaskSettled(String(task.status)),
          };
        })
      )
    );
    const settled: ToolboxTask[] = [];
    for (const { id, stop, task } of results) {
      if (stop) {
        activeRef.current.delete(id);
        settled.push(task);
      }
    }
    setTasks((prev) => {
      // Keep `track`'s newest-first order: rebuild in the previous order, then append new ids.
      const byId = new Map(results.map(({ task }) => [task.id, task]));
      const merged: ToolboxTask[] = prev.map((t) => {
        const next = byId.get(t.id);
        if (!next) return t;
        // A pruned task answers without a log: keep the lines we already showed.
        return { ...t, ...next, log_tail: next.log_tail.length ? next.log_tail : t.log_tail };
      });
      for (const { task } of results) if (!prev.some((t) => t.id === task.id)) merged.unshift(task);
      return merged.slice(0, MAX_REMEMBERED_TASKS);
    });
    for (const task of settled) onSettledRef.current?.(task);
  }, []);

  // First poll one cadence after the enqueue, then keep going while anything is active.
  useEffect(() => {
    if (activeCount === 0) return;
    const id = window.setInterval(() => {
      if (!activeRef.current.size) return;
      void pollOnce();
    }, TASK_POLL_MS);
    return () => window.clearInterval(id);
  }, [activeCount, pollOnce]);

  return { tasks, active: tasks.filter((t) => isTaskActive(String(t.status))), activeCount, track, forget, clearFinished };
}
