"use client";

import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  CircleDot,
  Download,
  History,
  Loader2,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  Terminal,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { notify } from "@/lib/api";
import { Panel, Skeleton } from "./ui";
import { ViewSubbar } from "./ViewSubbar";
import {
  AddSourceErrors,
  TOOL_KINDS,
  ToolboxTask,
  ToolboxTool,
  deriveSourceId,
  formatBytes,
  formatStamp,
  hasErrors,
  isTaskActive,
  toolStatusLabel,
  useToolbox,
  useToolboxTasks,
  validateAddSource,
} from "@/lib/toolbox";

// Shared control styles, mirroring VulnsView / SettingsView.
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
/** Phones get a 44px box and 16px type (iOS zooms a focused field whose text is smaller);
 *  from `sm` up the field returns to the compact rhythm and the `text-xs` type scale. */
const INPUT =
  "min-h-11 px-3 py-1.5 rounded-[6px] bg-rh-bg border border-rh-line text-[16px] sm:min-h-0 sm:text-xs text-rh-text placeholder:text-rh-muted focus:outline-none focus-visible:border-rh-primary focus-visible:ring-1 focus-visible:ring-rh-primary";
const BTN_SECONDARY = `inline-flex min-h-9 items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_GHOST = `inline-flex min-h-9 items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] border border-rh-line text-rh-muted hover:text-rh-text hover:bg-rh-raised text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_PRIMARY = `inline-flex min-h-9 items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-on-primary text-xs font-semibold transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_DANGER = `inline-flex items-center gap-1.5 px-2 py-1 rounded-[6px] border border-rh-nogo/60 text-rh-nogo hover:bg-rh-nogo/10 text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/** Icon-only controls (row actions, the detail chevron): 44x44 hit area around a 12-16px glyph. */
const BTN_ICON = `inline-flex min-h-11 min-w-11 items-center justify-center rounded-[6px] border border-rh-line text-rh-muted hover:text-rh-text hover:bg-rh-raised text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const CHIP = "px-2 py-0.5 rounded-[6px] text-xs font-semibold whitespace-nowrap";
const KIND_CHIP = "px-1.5 py-0.5 rounded-[5px] text-micro font-semibold border whitespace-nowrap";
const MUTED_NOTE = "text-xs text-rh-muted";
/** Toolbar/body rhythm: the density-aware panel token at phone width, 24px from `lg` up, where
 *  there is room to line the content up with the subbar's own px-6. */
const PAD_X = "px-[var(--rh-pad-panel)] lg:px-6";
/**
 * Table header cells. Comp 02 draws `th` as micro caps on a 45% raised wash; the vertical padding
 * lives here (only `tr.rh-density-row > td` is driven by --rh-row-h), so a density change moves the
 * body rows and leaves the header's own rhythm alone.
 */
const TH =
  "px-3 py-2 text-left align-middle text-micro font-semibold uppercase tracking-[0.07em] whitespace-nowrap";
/** Right-aligned numeric header/cell pair: comp `th.r, td.r`, digits on tabular figures. */
const TH_R = `${TH} text-right`;
const TD_NUM = "px-3 text-right font-mono tabular-nums whitespace-nowrap";
/**
 * Filter chip, comp `.fchip`: 26px pill, hairline, muted word, count in mono. `aria-pressed` carries
 * the state and the selected chip takes the raised wash + strong hairline (comp's `[aria-pressed]`).
 * `.rh-type` is deliberately NOT used here: it is unlayered CSS, so its neutral wash could not be
 * overridden by utilities for the selected state, and this control needs that state.
 */
const FCHIP =
  "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-full border border-rh-line bg-rh-bg px-3 text-xs text-rh-muted transition-colors hover:bg-rh-hover hover:text-rh-text disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-[26px] sm:px-2 " +
  FOCUS;
const FCHIP_ON = "border-rh-line-strong bg-rh-raised font-semibold text-rh-text hover:bg-rh-raised";
/**
 * The count inside a chip: mono, one step smaller (comp `.fchip .num`, which uses `--rh-faint`).
 * Muted instead of faint: faint measures 4.22:1 on `--rh-bg` in dark, under the 4.5:1 floor, and a
 * count is read, not admired.
 */
const FCHIP_NUM = "font-mono text-micro tabular-nums text-rh-muted";
/** One `.rh-type` category pill in the KIND column: the word is the information, the tone only hints. */
const TYPE = "rh-type";
/**
 * `kind` → `.rh-type` tone, and why each choice is what it is:
 *
 * - `exploitation` → `nogo`. The comp tints exactly this one kind (`kind--exploit`), and it is the
 *   kind an operator should notice without reading: the category whose whole purpose is to break
 *   something. The word stays on the pill, so colour is never the only signal.
 * - `recon` → `info`. Comp `kind--recon`; read-only gathering, the calmest of the tinted kinds.
 * - `payloads` → `cond`. Comp `kind--payload`: inert material until it is used, so a caution tint
 *   and not a danger one.
 * - `kernel`, `mobile`, `appliance`, `reference`, `apple` → `neutral`. The comp draws every kind it
 *   does not tint as a plain pill, and the tint set is finite on purpose. `--go` is never used for a
 *   kind: it is a verdict colour, and a category is not a verdict (same reason saffron stays out).
 *
 * An unknown kind (a newer server may add one) falls back to `neutral` rather than to a loud tone.
 */
export function kindTypeTone(kind: string): string {
  switch (kind.toLowerCase()) {
    case "exploitation":
      return "rh-type--nogo";
    case "recon":
      return "rh-type--info";
    case "payloads":
      return "rh-type--cond";
    default:
      return "rh-type--neutral";
  }
}

type OriginFilter = "all" | "builtin" | "custom";

const ORIGIN_OPTIONS: OriginFilter[] = ["all", "builtin", "custom"];

/** Add-source form state, kept as strings because that is what the inputs carry. */
interface SourceForm {
  name: string;
  url: string;
  ref: string;
  kind: string;
  license: string;
  description: string;
  id: string;
  /** True until the operator edits the id field, so it can auto-follow the URL. */
  idTouched: boolean;
}

const EMPTY_FORM: SourceForm = {
  name: "",
  url: "",
  ref: "main",
  kind: "exploitation",
  license: "",
  description: "",
  id: "",
  idTouched: false,
};

export interface ToolboxTaskSignal {
  /** Stable key for one in-flight operation (one FloatingTaskWidget row per key). */
  key: string;
  title: string;
  detail: string;
  status: "running" | "done" | "failed";
}

export interface ToolboxViewProps {
  /**
   * Mirrors this view's in-flight installs, uninstalls and update checks into the app's global
   * task widget, the same way NetworkLabView reports its runs. `key` identifies the operation.
   */
  onTaskChange?: (task: ToolboxTaskSignal) => void;
}

/** Human label for a task op, used in chips, the widget and the log header. */
function opLabel(op: string): string {
  if (op === "install") return "Install";
  if (op === "uninstall") return "Uninstall";
  if (op === "update-check") return "Update check";
  return op || "Task";
}

/**
 * Short form of a stamp for a table cell: `MM-DD HH:MM` in UTC, suffixed `z`. Built from
 * `toISOString()` rather than a locale formatter so the first client render matches the server render
 * (no hydration flicker) and no comparison against "now" is needed — the cell never claims a row is
 * "recent", it prints the moment. The full local stamp belongs to the `title`.
 */
function formatCheckStamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = d.toISOString();
  return `${s.slice(5, 10)} ${s.slice(11, 16)}z`;
}

/**
 * How a single log line should be coloured. The backend appends plain strings — `error: …` from the
 * queue, whatever git and the pin resolver print — and keeps no level or timestamp field, so the
 * level is read off the line itself. Anything that is not visibly an error or a warning stays
 * uncoloured rather than being dressed up as `ok`.
 */
function logLineLevel(line: string): { token: string | null; rest: string; tone: "err" | "warn" | null } {
  const m = /^(error|warn(?:ing)?|warning|note|ok|done)\b[:\s-]?\s*/i.exec(line);
  if (!m) return { token: null, rest: line, tone: null };
  const word = m[1].toLowerCase();
  const tone = word.startsWith("err") ? "err" : word.startsWith("w") || word === "note" ? "warn" : null;
  return { token: `${m[1]}:`, rest: line.slice(m[0].length), tone };
}

/** One `.rh-logline`: leading level token, then the text. No time column — the task payload has none,
 *  so `.rh-logline__t` stays an empty grid cell rather than showing an invented clock. */
function LogLine({ line }: { line: string }) {
  const { token, rest, tone } = logLineLevel(line);
  return (
    <span className="rh-logline">
      <span className="rh-logline__t" aria-hidden="true" />
      {token ? (
        <span className={`rh-logline__lvl${tone ? ` rh-logline__lvl--${tone}` : ""}`}>{token}</span>
      ) : (
        <span className="rh-logline__lvl" aria-hidden="true" />
      )}
      <span>{rest}</span>
    </span>
  );
}

/**
 * A live task: one `.rh-tstrip` frame (comp `.task`). The meter is deliberately an indeterminate
 * sweep — a task carries no progress field, and the honest reading of "in flight, unknown amount" is
 * a moving fill, not a number invented here.
 */
function TaskStripCard({
  task,
  onOpenLog,
}: {
  task: ToolboxTask;
  onOpenLog: () => void;
}) {
  const tail = task.log_tail[task.log_tail.length - 1];
  return (
    <section className="rh-tstrip" aria-label={`${opLabel(task.op)} task in progress`}>
      <div className="rh-tstrip__head">
        {/* `queued` keeps the dashed hollow pill, `running` the pulsing dot: "accepted, not started"
            and "working" must not collapse into one look. */}
        {task.status === "queued" ? (
          <span className="rh-queued shrink-0">queued</span>
        ) : (
          <span className="inline-flex shrink-0 items-center gap-1.5 text-xs font-medium text-rh-info">
            <span className="rh-dot rh-dot--running" aria-hidden="true" />
            {task.status}
          </span>
        )}
        {/* Comp's title is a sentence: `installing pwndbg — cloning depth 1 (54 MB / 112 MB)`. The
            honest version here is operation + source, with the newest real log line carrying the
            "what is happening now" part underneath it. The status word is not repeated — the pill on
            the left already says `queued` or `running`. */}
        <span className="rh-tstrip__title">
          {opLabel(task.op)} <span className="font-mono">{task.source_id || task.id}</span>
        </span>
        <span className="rh-bar w-24 shrink-0" role="img" aria-label="In progress; no progress reported">
          <span className="rh-bar__fill rh-bar__fill--anim block h-full w-full" />
        </span>
        <div className="rh-tstrip__actions">
          <button
            type="button"
            onClick={onOpenLog}
            className={BTN_GHOST}
            title="Show the log of this task"
            aria-label={`Show log for ${opLabel(task.op)} ${task.source_id || task.id}`}
          >
            <History className="w-3 h-3" aria-hidden="true" /> Log
          </button>
          {/* No Dismiss and no Cancel here, deliberately. This view has no way to pause or cancel a
              queued task (the API exposes neither) and a task that is still running must keep being
              polled, so hiding it would only lose sight of live work. The control appears once the
              task settles, on the quiet row below. */}
        </div>
      </div>
      <div className="rh-tstrip__meta">
        task <span className="text-rh-text">{task.id}</span>
        {task.source_id ? ` · src ${task.source_id}` : ""} · {task.status} ·{" "}
        {task.log_tail.length} log line{task.log_tail.length === 1 ? "" : "s"}
      </div>
      <p className="min-w-0 max-w-full overflow-wrap-anywhere text-xs text-rh-muted">
        {tail ?? (task.error ? task.error : "queued")}
      </p>
      {task.log_tail.length > 0 && (
        <div className="rh-tstrip__log">
          <div className="rh-tstrip__loghead">
            <span>log · last {Math.min(task.log_tail.length, 8)} lines</span>
            <span className="font-mono">
              task {task.id.length > 14 ? `${task.id.slice(0, 14)}…` : task.id}
            </span>
          </div>
          <div className="rh-tstrip__logbody">
            {task.log_tail.slice(-8).map((line, i) => (
              <LogLine key={`${i}:${line}`} line={line} />
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

/** A settled task: one quiet row, the same Log / Dismiss controls, no frame. */
function TaskSettledRow({
  task,
  onOpenLog,
  onForget,
}: {
  task: ToolboxTask;
  onOpenLog: () => void;
  onForget: () => void;
}) {
  const failed = task.status === "failed";
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-[6px] border border-rh-line/60 px-3 py-1.5 text-xs">
      {failed ? (
        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-rh-nogo" aria-hidden="true" />
      ) : (
        <Terminal className="h-3.5 w-3.5 shrink-0 text-rh-go" aria-hidden="true" />
      )}
      <span className="shrink-0 font-medium text-rh-text">{opLabel(task.op)}</span>
      {task.source_id ? (
        <span className="shrink-0 font-mono text-micro text-rh-muted">{task.source_id}</span>
      ) : null}
      <span className={`shrink-0 ${failed ? "rh-rowmsg" : "text-rh-muted"}`}>{task.status}</span>
      {/* The tail line keeps the same `.rh-logline` grammar as the framed card and the drawer, so one
          log line looks the same wherever it is read. `rh-rowmsg` on a failed task, as in the comp. */}
      <span
        className={`min-w-0 max-w-full flex-1 basis-full sm:basis-auto ${failed ? "rh-rowmsg" : ""}`}
        title={task.log_tail[task.log_tail.length - 1] ?? task.error ?? ""}
      >
        {(() => {
          const line = task.log_tail[task.log_tail.length - 1] ?? task.error ?? "";
          return line ? <LogLine line={line} /> : <span className="text-rh-muted">no progress lines</span>;
        })()}
      </span>
      <div className="ml-auto flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          onClick={onOpenLog}
          className={BTN_GHOST}
          title="Show the log of this task"
          aria-label={`Show log for ${opLabel(task.op)} ${task.source_id || task.id}`}
        >
          <History className="w-3 h-3" aria-hidden="true" /> Log
        </button>
        <button
          type="button"
          onClick={onForget}
          className={BTN_ICON}
          title="Remove from this list"
          aria-label={`Dismiss task ${task.id}`}
        >
          <X className="w-3 h-3" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}

/**
 * Comp `.totline`: one mono line that states the whole ledger of the table — how many sources the
 * registry holds, how many are installed, how many have an update, how many rows are on screen — and
 * on the right, the task queue in the same grammar. Every number is a count of rows or tasks already
 * loaded (see `counts` and `tasks`); nothing is estimated or extrapolated. Separators are `·` and
 * `aria-hidden` because they are decoration, and the digits sit on tabular figures.
 */
function TotalsLine({
  counts,
  shown,
  activeCount,
  failedCount,
  taskCount,
  showAllTasks,
  onToggleShowAll,
}: {
  counts: { total: number; installed: number; updates: number };
  shown: number;
  activeCount: number;
  failedCount: number;
  taskCount: number;
  showAllTasks: boolean;
  onToggleShowAll: () => void;
}) {
  return (
    <div
      className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-rh-line bg-rh-raised/45 px-[var(--rh-pad-panel)] py-2 font-mono text-micro text-rh-muted lg:px-6"
      data-testid="toolbox-totals"
    >
      <span>
        <span className="text-rh-text">{counts.total}</span> source{counts.total === 1 ? "" : "s"}
      </span>
      <span aria-hidden="true">·</span>
      <span>
        <span className="text-rh-text">{counts.installed}</span> installed
      </span>
      <span aria-hidden="true">·</span>
      <span className="inline-flex items-center gap-1.5">
        {counts.updates > 0 ? <span className="rh-dot rh-dot--cond" aria-hidden="true" /> : null}
        <span className="text-rh-text">{counts.updates}</span> update
        {counts.updates === 1 ? "" : "s"} available
      </span>
      <span aria-hidden="true">·</span>
      <span data-testid="toolbox-row-count">
        showing <span className="text-rh-text">{shown}</span> of {counts.total}
      </span>
      {taskCount > 0 && (
        <span className="ml-auto inline-flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="inline-flex items-center gap-1.5">
            {activeCount > 0 ? <span className="rh-dot rh-dot--running" aria-hidden="true" /> : null}
            <span className="text-rh-text">{activeCount}</span> task{activeCount === 1 ? "" : "s"} running
          </span>
          <span aria-hidden="true">·</span>
          <span>
            <span className={failedCount > 0 ? "text-rh-nogo" : "text-rh-text"}>{failedCount}</span> failed
          </span>
          {taskCount > 3 && (
            <button
              type="button"
              onClick={onToggleShowAll}
              aria-expanded={showAllTasks}
              className="cursor-pointer text-rh-muted underline decoration-dotted underline-offset-2 hover:text-rh-text"
            >
              {showAllTasks ? "Active only" : "Show all"}
            </button>
          )}
        </span>
      )}
    </div>
  );
}

/**
 * Toolbox: the curated third-party tool registry, its install state, and the only two actions
 * the backend allows on it (clone a pinned ref, remove the checkout).
 *
 * Installs never build or run anything, and this view says so plainly instead of hiding it in
 * a tooltip. Nothing here is updated optimistically: after a task settles the catalog is
 * refetched, so the commit hash and update dot on screen are always the server's answer.
 */
export function ToolboxView({ onTaskChange }: ToolboxViewProps) {
  const catalog = useToolbox();
  const { tools, loading, error, disabled, load } = catalog;

  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState<string>("all");
  const [originFilter, setOriginFilter] = useState<OriginFilter>("all");
  const [installedOnly, setInstalledOnly] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [openTaskId, setOpenTaskId] = useState<string | null>(null);
  const [showAllTasks, setShowAllTasks] = useState(false);
  const [showAddSource, setShowAddSource] = useState(false);
  const [form, setForm] = useState<SourceForm>(EMPTY_FORM);
  const [formErrors, setFormErrors] = useState<AddSourceErrors>({});
  const [formBusy, setFormBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  /**
   * Which row's detail (the fields hidden below `lg:`) is open. Only one at a time: the detail is
   * a reading aid on phones, not a way to compare three rows, and a single id keeps the chevron's
   * aria-expanded honest.
   */
  const [openDetailId, setOpenDetailId] = useState<string | null>(null);
  /** A task settled: refresh the catalog (the server owns install state) and tell the app. */
  const handleSettled = useCallback(
    (task: ToolboxTask) => {
      void load();
      const key = `${task.op || "task"}:${task.source_id || task.id}`;
      onTaskChange?.({
        key,
        title: `${opLabel(task.op)} ${task.source_id || task.id}`,
        detail:
          task.status === "failed"
            ? task.error || "the task failed; see its log"
            : `${opLabel(task.op)} finished`,
        status: task.status === "failed" ? "failed" : "done",
      });
    },
    [load, onTaskChange]
  );

  const taskApi = useToolboxTasks(handleSettled);
  const { tasks, active, activeCount, track } = taskApi;
  /** Tasks this session saw fail, for the totals line's right-hand count. */
  const failedCount = useMemo(
    () => tasks.reduce((n, t) => n + (t.status === "failed" ? 1 : 0), 0),
    [tasks]
  );

  /** Starts an enqueue and registers the returned task id for polling. */
  const runOp = useCallback(
    async (
      id: string,
      op: "install" | "uninstall" | "update-check",
      call: () => Promise<{ ok: true; taskId: string } | { ok: false; status: number; error: string }>
    ) => {
      setBusyId(`${op}:${id}`);
      setActionError(null);
      setActionMessage(null);
      const r = await call();
      setBusyId(null);
      if (!r.ok) {
        setActionError(r.error);
        return;
      }
      track(r.taskId, { op, sourceId: id });
      const key = `${op}:${id}`;
      onTaskChange?.({
        key,
        title: `${opLabel(op)} ${id}`,
        detail: op === "install" ? "Shallow clone of the pinned ref" : `Queued ${op}`,
        status: "running",
      });
      // The row goes to "installing" only when the backend says so on the next load, which the
      // first poll triggers; nudge it now so a slow poll does not look like nothing happened.
      setActionMessage(`${opLabel(op)} queued for ${id}.`);
      notify(`${opLabel(op)} queued for ${id}.`, "info");
    },
    [onTaskChange, track]
  );

  const install = (id: string) => runOp(id, "install", () => catalog.install(id));
  const uninstall = (id: string) => runOp(id, "uninstall", () => catalog.uninstall(id));
  const updateOne = (id: string) => runOp(id, "update-check", () => catalog.updateCheck(id));

  async function handleUpdateAll() {
    setBusyId("update-check:*");
    setActionError(null);
    const r = await catalog.updateCheck();
    setBusyId(null);
    if (!r.ok) {
      setActionError(r.error);
      return;
    }
    track(r.taskId, { op: "update-check", sourceId: "*" });
    onTaskChange?.({
      key: "update-check:*",
      title: "Update check (all installed)",
      detail: "Comparing installs against their remote pins",
      status: "running",
    });
  }

  async function handleRemoveSource(tool: ToolboxTool) {
    const ok = window.confirm(
      `Remove the custom source "${tool.name}" (${tool.id})?\n\nThis only removes it from the registry. An installed checkout stays on disk until you uninstall it.`
    );
    if (!ok) return;
    setBusyId(`remove:${tool.id}`);
    setActionError(null);
    const r = await catalog.removeSource(tool.id);
    setBusyId(null);
    if (!r.ok) {
      setActionError(r.error);
      return;
    }
    setActionMessage(`Custom source ${tool.id} removed.`);
    notify(`Custom source ${tool.id} removed.`, "info");
    await load();
  }

  function updateForm(patch: Partial<SourceForm>) {
    setForm((prev) => {
      const next = { ...prev, ...patch };
      // The id follows the repository name until the operator writes their own.
      if (!next.idTouched && (patch.url !== undefined || patch.name !== undefined)) {
        next.id = deriveSourceId(next.url || `https://github.com/x/${next.name}`);
      }
      return next;
    });
    setFormErrors({});
    setFormError(null);
  }

  async function handleSubmitSource(e: React.FormEvent) {
    e.preventDefault();
    const errors = validateAddSource({
      name: form.name,
      url: form.url,
      ref: form.ref,
      kind: form.kind,
      license: form.license,
      description: form.description,
      id: form.id,
    });
    setFormErrors(errors);
    if (hasErrors(errors)) return;

    setFormBusy(true);
    setFormError(null);
    const r = await catalog.addSource({
      name: form.name,
      url: form.url,
      ref: form.ref,
      kind: form.kind,
      license: form.license,
      description: form.description,
      id: form.idTouched ? form.id : undefined,
    });
    setFormBusy(false);
    if (!r.ok) {
      setFormError(r.error);
      return;
    }
    const created = deriveSourceId(form.url);
    setForm(EMPTY_FORM);
    setShowAddSource(false);
    setActionMessage(`Custom source ${form.idTouched ? form.id : created} added.`);
    notify(`Custom source ${form.idTouched ? form.id : created} added.`, "info");
    await load();
  }

  /**
   * Aggregate tallies for the subbar chips. Every number is a count of rows that already carry
   * the field it is derived from (`installed`, `status`, `update_available`, `origin`): nothing
   * is estimated, and a count of 0 here means the catalog genuinely holds no such row.
   */
  const counts = useMemo(() => {
    let installed = 0;
    let updates = 0;
    let custom = 0;
    let available = 0;
    let failing = 0;
    const kinds = new Map<string, number>();
    for (const t of tools) {
      if (t.installed) installed += 1;
      if (t.update_available) updates += 1;
      if (t.origin === "custom") custom += 1;
      if (t.status === "error") failing += 1;
      else if (!t.installed && t.status !== "installing") available += 1;
      kinds.set(t.kind, (kinds.get(t.kind) ?? 0) + 1);
    }
    return {
      installed,
      updates,
      custom,
      available,
      failing,
      total: tools.length,
      kinds,
    };
  }, [tools]);

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return tools.filter((t) => {
      if (kindFilter !== "all" && t.kind !== kindFilter) return false;
      if (originFilter !== "all" && t.origin !== originFilter) return false;
      if (installedOnly && !t.installed) return false;
      if (needle) {
        const hay = `${t.id} ${t.name} ${t.description} ${t.url} ${t.license} ${t.tags.join(" ")} ${t.cmd ?? ""}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [tools, search, kindFilter, originFilter, installedOnly]);

  /**
   * Kind chips: "All" plus one chip per kind the catalog actually holds, in the registry's own
   * `TOOL_KINDS` order so the row is stable. A kind a newer server invents still gets a chip (it
   * appears after the known ones, alphabetically) — offering a chip with a count of 0 would only be
   * a control that can never match a row.
   */
  const kindChipSpecs = useMemo(() => {
    const seen = new Set<string>();
    const specs: { value: string; label: string; count: number | null }[] = [
      { value: "all", label: "All", count: counts.total },
    ];
    const known: readonly string[] = TOOL_KINDS;
    const ordered = [
      ...known.filter((k) => counts.kinds.has(k)),
      ...[...counts.kinds.keys()].filter((k) => !known.includes(k)).sort(),
    ];
    for (const k of ordered) {
      if (seen.has(k)) continue;
      seen.add(k);
      specs.push({ value: k, label: k, count: counts.kinds.get(k) ?? 0 });
    }
    return specs;
  }, [counts]);

  /** Newest task per source id, for the per-row log toggle. */
  const taskBySource = useMemo(() => {
    const map = new Map<string, ToolboxTask>();
    for (const t of tasks) {
      if (t.source_id && !map.has(t.source_id)) map.set(t.source_id, t);
    }
    return map;
  }, [tasks]);

  const openTask = useMemo(
    () => tasks.find((t) => t.id === openTaskId) ?? null,
    [tasks, openTaskId]
  );

  const filtersActive =
    search.trim() !== "" || kindFilter !== "all" || originFilter !== "all" || installedOnly;

  function clearFilters() {
    setSearch("");
    setKindFilter("all");
    setOriginFilter("all");
    setInstalledOnly(false);
  }

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-rh-bg overflow-hidden">
      {/* Shared subbar: the title line now belongs to ViewSubbar. Every control below kept its
          id, data-testid, handler and className — only its position changed (into `actions`) — and
          the old counts string is still rendered verbatim as `aside` for the tests and for the
          "N in catalog" wording the chips alone do not carry. */}
      <ViewSubbar
        icon={Wrench}
        title="Toolbox"
        description="Curated open-source tool repositories; installs are pinned checkouts only"
        count={disabled || (loading && tools.length === 0) ? undefined : rows.length}
        countNoun="tool"
        aside={
          !loading && !disabled ? (
            <>
              <span
                className="ml-1 flex flex-wrap items-center gap-1"
                data-testid="toolbox-tallies"
              >
                <TallyChip tone="pass" glyph="✓" count={counts.installed} label="installed" />
                <TallyChip tone="neutral" glyph="·" count={counts.available} label="not installed" />
                {counts.updates > 0 ? (
                  <TallyChip
                    tone="warn"
                    glyph="↑"
                    count={counts.updates}
                    label={counts.updates === 1 ? "update available" : "updates available"}
                  />
                ) : null}
                {counts.failing > 0 ? (
                  <TallyChip tone="fail" glyph="×" count={counts.failing} label="install failed" />
                ) : null}
              </span>
              <span
                className="ml-2 px-2 py-0.5 rounded-[6px] bg-rh-raised text-rh-text text-xs font-medium tabular-nums"
                data-testid="toolbox-counts"
              >
                {counts.installed} installed · {counts.total} in catalog
                {counts.updates > 0 ? ` · ${counts.updates} update${counts.updates === 1 ? "" : "s"}` : ""}
                {counts.custom > 0 ? ` · ${counts.custom} custom` : ""}
              </span>
            </>
          ) : null
        }
        actions={
          <>
            {activeCount > 0 && (
              <button
                type="button"
                onClick={() => setShowAllTasks(true)}
                className={`${CHIP} cursor-pointer bg-rh-info/15 text-rh-info tabular-nums`}
                data-testid="toolbox-tasks-active"
                title="Tasks in progress — click to see their logs"
              >
                <Loader2 className="w-3 h-3 animate-spin inline-block mr-1" aria-hidden="true" />
                {activeCount} task{activeCount === 1 ? "" : "s"} in progress
              </button>
            )}
            <button
              type="button"
              id="toolbox-btn-update-all"
              data-testid="toolbox-btn-update-all"
              onClick={handleUpdateAll}
              disabled={disabled || loading || counts.installed === 0 || busyId === "update-check:*"}
              className={BTN_SECONDARY}
              title="Compare every installed checkout against the remote tip of its pin"
            >
              {busyId === "update-check:*" ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CircleDot className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              Update check
            </button>
            <button
              type="button"
              id="toolbox-btn-add-source"
              data-testid="toolbox-btn-add-source"
              onClick={() => {
                setShowAddSource(true);
                setFormError(null);
              }}
              disabled={disabled || loading}
              className={BTN_PRIMARY}
              title="Add your own GitHub or GitLab repository to the registry"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" /> Add source
            </button>
            <button
              type="button"
              id="toolbox-btn-refresh"
              data-testid="toolbox-btn-refresh"
              onClick={() => void load()}
              disabled={loading}
              className={BTN_SECONDARY}
              title="Reload the catalog and install state"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
              Refresh
            </button>
          </>
        }
      />

      <div className={`flex-1 min-h-0 overflow-y-auto py-4 ${PAD_X}`}>
        {/* Disabled / error states come before everything: filters would be noise without data. */}
        {disabled ? (
          <div className="rounded-md border border-rh-line bg-rh-surface px-4 py-8 text-center">
            <p className="text-sm text-rh-text font-semibold">The toolbox is disabled on this server.</p>
            <p className={`${MUTED_NOTE} mt-2 max-w-[70ch] mx-auto`}>
              Enable it in the settings file on the server, restart it, then reload this page:
            </p>
            <pre className="mt-3 inline-block text-left font-mono text-xs text-rh-text bg-rh-bg border border-rh-line rounded-[6px] px-3 py-2">
              {"[toolbox]\nenabled = true"}
            </pre>
            <p className={`${MUTED_NOTE} mt-3 max-w-[70ch] mx-auto`}>
              A version too old to expose the toolbox routes, or a role without the admin role, is
              answered the same way. CLI equivalent:{" "}
              <span className="font-mono text-rh-text">readyhai toolbox list</span>
            </p>
          </div>
        ) : error ? (
          <div className="rounded-md border border-rh-nogo/40 bg-rh-nogo/10 px-4 py-3 text-xs text-rh-text" role="alert">
            {error}
            <button type="button" onClick={() => void load()} className={`${BTN_GHOST} ml-3`}>
              Retry
            </button>
          </div>
        ) : (
          <>
            {/* Filter row, comp `.frow`: the search field, one pill per kind the catalog actually
                holds (a kind with zero rows is not offered), then the origin narrow control we keep
                from the previous layout and the "Installed only" toggle. One field per row at 390px,
                wrapped from `sm` up. Handlers are unchanged; the kind select became aria-pressed
                chips so the counts are visible without opening a dropdown. */}
            <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2">
              <div className="relative min-w-0 w-full sm:w-64">
                <Search
                  className="w-3.5 h-3.5 text-rh-muted absolute left-2.5 top-1/2 -translate-y-1/2"
                  aria-hidden="true"
                />
                <input
                  id="toolbox-search"
                  type="search"
                  role="searchbox"
                  aria-label="Search tools"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search name, id, tag, license…"
                  className={`${INPUT} w-full pl-8`}
                />
              </div>

              <div
                className="flex min-w-0 flex-wrap items-center gap-1.5"
                role="group"
                aria-label="Filter by kind"
                data-testid="toolbox-kind-chips"
              >
                {kindChipSpecs.map((k) => {
                  const on = kindFilter === k.value;
                  // The accessible name leads with the chip's own visible word (2.5.3) and carries the
                  // count as context instead of making a screen reader read "recon two".
                  const name =
                    k.value === "all"
                      ? `All kinds, ${k.count} sources`
                      : `${k.label} kind, ${k.count} source${k.count === 1 ? "" : "s"}`;
                  return (
                    <button
                      key={k.value}
                      type="button"
                      data-kind={k.value}
                      aria-pressed={on}
                      aria-label={name}
                      onClick={() => setKindFilter(k.value)}
                      className={`${FCHIP} ${on ? FCHIP_ON : ""}`}
                    >
                      {k.label}
                      {k.count !== null ? <span className={FCHIP_NUM}>{k.count}</span> : null}
                    </button>
                  );
                })}
              </div>

              <label className="flex items-center gap-1.5 text-xs text-rh-muted">
                <span className="font-medium text-rh-text sr-only sm:not-sr-only">Origin</span>
                <select
                  id="toolbox-origin-filter"
                  aria-label="Filter by origin"
                  value={originFilter}
                  onChange={(e) => setOriginFilter(e.target.value as OriginFilter)}
                  className={`${INPUT} cursor-pointer text-xs`}
                >
                  {ORIGIN_OPTIONS.map((o) => (
                    <option key={o} value={o}>
                      {o === "all" ? "Builtin + custom" : o}
                    </option>
                  ))}
                </select>
              </label>

              <button
                type="button"
                id="toolbox-installed-only"
                aria-pressed={installedOnly}
                onClick={() => setInstalledOnly((v) => !v)}
                className={`${FCHIP} ${installedOnly ? FCHIP_ON : ""}`}
              >
                Installed only
              </button>

              {filtersActive && (
                <button type="button" onClick={clearFilters} className={BTN_GHOST}>
                  Clear filters
                </button>
              )}
              {/* The row count is not repeated here: the totals line under the table is the one
                  place this view states "showing N of M". While a filter empties the table the
                  totals line still renders (it sits outside the table branch), so the count is
                  never missing. */}
            </div>
            {actionError && (
              <p
                className="rh-rowmsg mb-3 w-full max-w-full min-w-0 rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 overflow-wrap-anywhere"
                role="alert"
                data-testid="toolbox-action-error"
              >
                {actionError}
              </p>
            )}
            {actionMessage && !actionError && (
              <p className="mb-3 min-w-0 overflow-wrap-anywhere text-xs text-rh-muted" data-testid="toolbox-action-message">
                {actionMessage}
              </p>
            )}

            {/* Task strip. Comp 02 gives ONE live task a framed, primary-tinted strip (`.rh-tstrip`)
                and pushes finished work into a quiet list; the foundation CSS says the same ("the one
                live queue action shown above the list"), so live tasks each get a frame and settled
                ones share a single hairline list. Which tasks are shown, and the Log / Dismiss
                handlers, are exactly what this view did before. */}
            {tasks.length > 0 && (
              <div className="mb-3 flex flex-col gap-2" data-testid="toolbox-task-strip">
                {(showAllTasks ? tasks : active.length > 0 ? active : tasks.slice(0, 3)).map((t) =>
                  isTaskActive(String(t.status)) ? (
                    <TaskStripCard key={t.id} task={t} onOpenLog={() => setOpenTaskId(t.id)} />
                  ) : (
                    <TaskSettledRow
                      key={t.id}
                      task={t}
                      onOpenLog={() => setOpenTaskId(t.id)}
                      onForget={() => taskApi.forget(t.id)}
                    />
                  )
                )}
                {/* The "Show all / Show active only" control lives once, on the totals line below the
                    table, exactly as it does in the comp — two controls for the same state would be
                    two things to keep honest. */}
              </div>
            )}

            {/* Catalog. Mobile-first: the table scrolls inside this panel (overflow-x-auto + min-w)
                so the page itself never gains a horizontal scrollbar, and the columns an operator
                needs least on a phone (License, Ref pin, Origin, Size, Tags) collapse below `lg:`
                and reappear as kv rows in the row's own detail. */}
            {loading && tools.length === 0 ? (
              <Panel title="Tool catalog" flush>
                <div className="px-[var(--rh-pad-panel)] lg:px-6" aria-busy="true">
                  <Skeleton rows={6} />
                </div>
              </Panel>
            ) : (
              <Panel title="Tool catalog" flush>
                {tools.length === 0 ? (
                  <div className="rh-empty m-[var(--rh-pad-panel)] lg:m-6">
                    <p className="rh-empty__title">The catalog is empty.</p>
                    <p className="rh-empty__detail">
                      Built-in sources ship with the server; add your own repository with{" "}
                      <span className="font-mono text-rh-text">Add source</span> or{" "}
                      <span className="font-mono text-rh-text">readyhai toolbox add-source</span>.
                    </p>
                    <div className="rh-empty__actions">
                      <button
                        type="button"
                        onClick={() => {
                          setShowAddSource(true);
                          setFormError(null);
                        }}
                        className={BTN_PRIMARY}
                        data-testid="toolbox-empty-add-source"
                      >
                        <Plus className="w-3.5 h-3.5" aria-hidden="true" /> Add source
                      </button>
                    </div>
                  </div>
                ) : rows.length === 0 ? (
                  <div className="rh-empty m-[var(--rh-pad-panel)] lg:m-6">
                    <p className="rh-empty__title">No tool matches the current filters.</p>
                    <p className="rh-empty__detail">
                      {counts.total} source{counts.total === 1 ? "" : "s"} in the catalog, none of them
                      matching this combination.
                    </p>
                    <div className="rh-empty__actions">
                      <button type="button" onClick={clearFilters} className={BTN_SECONDARY}>
                        Clear filters
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[38rem] text-left text-xs lg:min-w-[64rem]">
                    <thead>
                      <tr className="border-b border-rh-line bg-rh-raised/45 text-rh-muted">
                        <th scope="col" className={`${TH} min-w-0 pl-[var(--rh-pad-panel)] lg:pl-3`}>
                          Source
                        </th>
                        <th scope="col" className={TH}>
                          Kind
                        </th>
                        <th scope="col" className={TH}>
                          Status
                        </th>
                        <th scope="col" className={`${TH} hidden lg:table-cell`}>
                          License
                        </th>
                        <th scope="col" className={`${TH} hidden lg:table-cell`}>
                          Ref pin
                        </th>
                        <th scope="col" className={`${TH} hidden lg:table-cell`}>
                          Origin
                        </th>
                        <th scope="col" className={`${TH_R} hidden lg:table-cell`}>
                          Size
                        </th>
                        <th scope="col" className={`${TH_R} hidden lg:table-cell`}>
                          Last check
                        </th>
                        <th scope="col" className={`${TH_R} hidden lg:table-cell`}>
                          Tags
                        </th>
                        <th scope="col" className={TH}>
                          Actions
                        </th>
                        <th scope="col" className={`${TH} w-12 pr-[var(--rh-pad-panel)]`}>
                          <span className="sr-only">Detail</span>
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((t) => {
                        const detailOpen = openDetailId === t.id;
                        return (
                          <Fragment key={t.id}>
                            <ToolRow
                              tool={t}
                              task={taskBySource.get(t.id) ?? null}
                              busy={busyId !== null}
                              rowBusy={busyId === `install:${t.id}` || busyId === `uninstall:${t.id}`}
                              updateBusy={busyId === `update-check:${t.id}`}
                              removeBusy={busyId === `remove:${t.id}`}
                              detailOpen={detailOpen}
                              onToggleDetail={() => setOpenDetailId(detailOpen ? null : t.id)}
                              onInstall={() => void install(t.id)}
                              onUninstall={() => void uninstall(t.id)}
                              onUpdateCheck={() => void updateOne(t.id)}
                              onRemoveSource={() => void handleRemoveSource(t)}
                              onShowLog={(taskId) => setOpenTaskId(taskId)}
                            />
                            {detailOpen ? (
                              <ToolDetailRow tool={t} />
                            ) : null}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                    </div>
                )}
                {/* Totals line, comp `.totline`: present whether the table has rows or not, so the
                    ledger never disappears exactly when the operator is confused by an empty view. */}
                <TotalsLine
                  counts={counts}
                  shown={rows.length}
                  activeCount={activeCount}
                  failedCount={failedCount}
                  taskCount={tasks.length}
                  showAllTasks={showAllTasks}
                  onToggleShowAll={() => setShowAllTasks((v) => !v)}
                />
              </Panel>
            )}

            <p className={`${MUTED_NOTE} mt-3 max-w-[110ch]`}>
              An install is a hardened <span className="font-mono text-rh-text">git clone --depth 1</span> of
              the pinned ref into the toolbox directory on the server, with submodules, hooks and credentials
              disabled and a size cap. ReadyHai never builds, chmods or executes an installed tool, and the{" "}
              <span className="font-mono text-rh-text">cmd</span> hint is display-only. Same state as{" "}
              <span className="font-mono text-rh-text">readyhai toolbox list</span>. Updates are checked on
              demand — the server never fetches on a timer.
            </p>
          </>
        )}
      </div>

      {openTask && <TaskLogDrawer task={openTask} onClose={() => setOpenTaskId(null)} />}

      {showAddSource && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Add a custom tool source"
          className="fixed inset-0 z-[55] bg-rh-bg/80 flex items-center justify-center p-4"
        >
          <div className="w-full max-w-lg max-h-full overflow-y-auto bg-rh-surface border border-rh-line rounded-[10px] shadow-popover">
            <div className="p-5 border-b border-rh-line flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-[6px] bg-rh-raised flex items-center justify-center shrink-0">
                  <Plus className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-rh-text">Add a custom tool source</h3>
                  <p className="text-xs text-rh-muted">
                    A GitHub or GitLab repository the server may shallow-clone. Nothing is built or run.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowAddSource(false)}
                className={`inline-flex min-h-11 min-w-11 shrink-0 items-center justify-center rounded-[6px] text-rh-muted hover:text-rh-text hover:bg-rh-raised cursor-pointer ${FOCUS}`}
                title="Close"
                aria-label="Close dialog"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleSubmitSource} className="p-5 space-y-4 text-xs" noValidate>
              <FormField label="Display name" error={formErrors.name} htmlFor="toolbox-src-name" required>
                <input
                  id="toolbox-src-name"
                  type="text"
                  value={form.name}
                  onChange={(e) => updateForm({ name: e.target.value })}
                  placeholder="Nuclei"
                  className={`${INPUT} w-full`}
                  autoFocus
                />
              </FormField>

              <FormField
                label="Repository URL"
                error={formErrors.url}
                htmlFor="toolbox-src-url"
                hint="Only https://github.com/<owner>/<repo> or https://gitlab.com/<owner>/<repo>, no credentials."
                required
              >
                <input
                  id="toolbox-src-url"
                  type="url"
                  value={form.url}
                  onChange={(e) => updateForm({ url: e.target.value })}
                  placeholder="https://github.com/projectdiscovery/nuclei"
                  className={`${INPUT} w-full font-mono`}
                />
              </FormField>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <FormField
                  label="Ref (branch or tag)"
                  error={formErrors.ref}
                  htmlFor="toolbox-src-ref"
                  hint="An empty ref follows the remote default branch and installs warn about the floating pin."
                >
                  <input
                    id="toolbox-src-ref"
                    type="text"
                    value={form.ref}
                    onChange={(e) => updateForm({ ref: e.target.value })}
                    placeholder="main"
                    className={`${INPUT} w-full font-mono`}
                  />
                </FormField>

                <FormField label="Kind" htmlFor="toolbox-src-kind">
                  <select
                    id="toolbox-src-kind"
                    value={form.kind}
                    onChange={(e) => updateForm({ kind: e.target.value })}
                    className={`${INPUT} w-full cursor-pointer`}
                  >
                    {TOOL_KINDS.map((k) => (
                      <option key={k} value={k}>
                        {k}
                      </option>
                    ))}
                  </select>
                </FormField>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <FormField
                  label="License (optional)"
                  error={formErrors.license}
                  htmlFor="toolbox-src-license"
                  hint="An SPDX id when you are sure. Never guessed: blank means unknown."
                >
                  <input
                    id="toolbox-src-license"
                    type="text"
                    value={form.license}
                    onChange={(e) => updateForm({ license: e.target.value })}
                    placeholder="MIT"
                    className={`${INPUT} w-full font-mono`}
                  />
                </FormField>

                <FormField
                  label="Id (optional)"
                  error={formErrors.id}
                  htmlFor="toolbox-src-id"
                  hint={`Defaults to the repository name. Currently: ${form.id || deriveSourceId(form.url) || "—"}`}
                >
                  <input
                    id="toolbox-src-id"
                    type="text"
                    value={form.id}
                    onChange={(e) => updateForm({ id: e.target.value, idTouched: true })}
                    placeholder="nuclei"
                    className={`${INPUT} w-full font-mono`}
                  />
                </FormField>
              </div>

              <FormField
                label="Description (optional)"
                error={formErrors.description}
                htmlFor="toolbox-src-description"
              >
                <textarea
                  id="toolbox-src-description"
                  value={form.description}
                  onChange={(e) => updateForm({ description: e.target.value })}
                  rows={2}
                  placeholder="Fast vulnerability scanner driven by YAML templates."
                  className={`${INPUT} w-full resize-y`}
                />
              </FormField>

              {formError && (
                <p
                  className="text-xs text-rh-nogo bg-rh-nogo/10 border border-rh-nogo/40 rounded-[6px] px-3 py-2 break-words"
                  role="alert"
                  data-testid="toolbox-form-error"
                >
                  {formError}
                </p>
              )}

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowAddSource(false)}
                  className={BTN_SECONDARY}
                  data-testid="toolbox-add-cancel"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className={BTN_PRIMARY}
                  disabled={formBusy}
                  data-testid="toolbox-add-submit"
                >
                  {formBusy ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true"
                    />
                  ) : (
                    <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  {formBusy ? "Adding…" : "Add source"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// One catalog row
// ---------------------------------------------------------------------------

interface ToolRowProps {
  tool: ToolboxTool;
  task: ToolboxTask | null;
  /** Another row's call is in flight: keep the operator from double-enqueueing. */
  busy: boolean;
  rowBusy: boolean;
  updateBusy: boolean;
  removeBusy: boolean;
  /** True when this row's kv detail (the columns hidden below `lg:`) is open. */
  detailOpen: boolean;
  onToggleDetail: () => void;
  onInstall: () => void;
  onUninstall: () => void;
  onUpdateCheck: () => void;
  onRemoveSource: () => void;
  onShowLog: (taskId: string) => void;
}

/**
 * Availability of one source's checkout, as an 8px dot plus the word the dot explains. Colour is
 * never the only signal: every dot ships with a word, and the words come from fields the backend
 * reported (`status`, `installed`, `installed_commit`, `cmd`) — nothing is inferred.
 */
function statusDotTone(tool: ToolboxTool, working: boolean): string {
  if (tool.status === "error") return "rh-dot--nogo";
  if (working) return "rh-dot--running";
  if (tool.installed) return tool.update_available ? "rh-dot--cond" : "rh-dot--go";
  return "rh-dot--info";
}

/** The sentence behind the dot — what the dot's shape means, in words, from reported fields only. */
function statusDetail(tool: ToolboxTool, working: boolean): string {
  if (tool.status === "error") return "last operation failed";
  if (working) return "task running";
  if (tool.installed) {
    if (tool.update_available) return "installed, update available";
    return tool.installed_commit ? "installed, commit detected" : "installed";
  }
  return tool.cmd ? `binary not present: ${tool.cmd}` : "not installed";
}

function StatusDot({ tool, working }: { tool: ToolboxTool; working: boolean }) {
  const label = statusDetail(tool, working);
  return (
    <span className="inline-flex items-center gap-1.5" title={label}>
      <span className={`rh-dot ${statusDotTone(tool, working)}`} aria-hidden="true" />
      <span className="text-rh-muted">{label}</span>
    </span>
  );
}

/**
 * A value this source does not have. `.rh-ne` is the only sanctioned not-evaluated cell: the em
 * dash is the value and the caption is the caller's own reason — never 0, never a bare dash.
 * `max-w-full` + `break-words` are load-bearing because `.rh-ne` is unlayered CSS and cannot be
 * width-constrained by utilities.
 */
function NotEvaluated({ caption }: { caption: string }) {
  return (
    <span className="rh-ne max-w-full">
      <span className="rh-ne__value" aria-hidden="true">
        —
      </span>
      <span className="rh-ne__caption break-words">{caption}</span>
    </span>
  );
}

/** One key/value fact for the detail row: micro caps label left, mono tabular value right. */
function KvRow({ k, v, missing }: { k: string; v: string; missing?: string }) {
  return (
    <div className="rh-kv flex-wrap">
      <span className="rh-kv__k min-w-0 break-words">{k}</span>
      {v ? <span className="rh-kv__v">{v}</span> : <NotEvaluated caption={missing ?? "not recorded"} />}
    </div>
  );
}

/**
 * One catalog row. The <td> cells carry horizontal padding only: `tr.rh-density-row > td` derives
 * their vertical padding from --rh-row-h, so adding a `py-*` utility here would fight the density
 * preference. Columns an operator reads least (Tags, License, Pin, Source, Size) are `hidden
 * lg:table-cell`; the detail row below repeats the whole field set as kv rows for that width.
 */
function ToolRow({
  tool,
  task,
  busy,
  rowBusy,
  updateBusy,
  removeBusy,
  detailOpen,
  onToggleDetail,
  onInstall,
  onUninstall,
  onUpdateCheck,
  onRemoveSource,
  onShowLog,
}: ToolRowProps) {
  const status = tool.status || (tool.installed ? "installed" : "available");
  const working = status === "installing" || (task ? isTaskActive(String(task.status)) : false);
  const isActiveTask = Boolean(task && isTaskActive(String(task.status)));
  const isBuiltin = tool.origin !== "custom";
  const repoName = tool.url.split("/").slice(-2).join("/");
  /** The reason shown inside the row: a task that failed in this session knows why. */
  const failedTask = task && String(task.status) === "failed" ? task : null;
  const failureReason = failedTask
    ? failedTask.error || failedTask.log_tail[failedTask.log_tail.length - 1] || ""
    : "";

  return (
    <tr
      className={`rh-density-row rh-lift border-b border-rh-line/50 last:border-0 align-top ${
        status === "error"
          ? "bg-rh-nogo/5"
          : working
            ? /* Comp 02 gives a row with work in flight a primary wash (`tr.is-running`); in this
                 vocabulary only live things take saffron, and this row is the live thing. */
              "bg-rh-primary/10"
            : ""
      }`}
      data-testid={`toolbox-row-${tool.id}`}
    >
      {/* SOURCE — comp `.src`: the name, then the owner/repo and binary hint in mono below it. The
          description is this catalog's own field (the comp invented a one-word owner) so it stays,
          clamped to two lines with the whole text in `title`. */}
      <td className="px-3 min-w-0 max-w-[340px]">
        <span className="block min-w-0 truncate font-semibold text-rh-text" title={tool.name || tool.id}>
          {tool.name || tool.id}
        </span>
        {tool.description && (
          /* One clamped line, not two: the comp holds a row to a single reading line and lets the
             row's detail carry the full text (see the Description kv row). */
          <span className="block min-w-0 text-rh-muted line-clamp-1" title={tool.description}>
            {tool.description}
          </span>
        )}
        <span className="block min-w-0 truncate font-mono text-micro text-rh-muted" title={tool.url}>
          {repoName || tool.id}
          {tool.cmd ? ` · ${tool.cmd}` : ""}
        </span>
      </td>
      {/* KIND — `.rh-type` with the tone from `kindTypeTone`; the word is always on the pill. */}
      <td className="px-3">
        <span className={`${TYPE} ${kindTypeTone(tool.kind)}`}>{tool.kind}</span>
      </td>
      {/* STATUS — comp `.state`: one dot plus the word the backend's `status` field produced, the
          update dot beside it, the queued/running task pill (still the log control), and an inline
          `.rh-rowmsg` with the machine reason when the last operation failed. */}
      <td className="px-3 min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs text-rh-muted"
            title={statusDetail(tool, working)}
          >
            {status === "installed" && tool.installed ? (
              /* Comp 02 draws a check glyph for an installed row beside the word. */
              <Check className="h-3 w-3 shrink-0 text-rh-go" aria-hidden="true" />
            ) : (
              <span className={`rh-dot ${statusDotTone(tool, working)}`} aria-hidden="true" />
            )}
            {toolStatusLabel(status)}
          </span>
          {tool.update_available && (
            <span
              className="rh-dot rh-dot--cond"
              title={
                tool.remote_commit
                  ? `Update available: ${tool.remote_commit.slice(0, 12)}`
                  : "Update available"
              }
              data-testid={`toolbox-update-${tool.id}`}
              aria-label="Update available"
            />
          )}
          {isActiveTask && task ? (
            /* The queued pill: dashed and hollow while the task waits, with the pulse once the
               backend says it is running. It is the task's log button, so the affordance and the
               status are one control (and 44px tall, as every row control is). */
            <button
              type="button"
              onClick={() => onShowLog(task.id)}
              className={`rh-queued min-h-11 cursor-pointer ${FOCUS}`}
              title="Show the log of this task"
            >
              {task.status === "queued" ? null : <span className="rh-dot rh-dot--running" aria-hidden="true" />}
              {task.status}
            </button>
          ) : null}
        </div>
        {status === "error" ? (
          /* Install/uninstall failure, inline in the row it belongs to: reason in failure ink, the
             machine part in `<code>`, and the retry control right next to it in the Actions cell. */
          <p
            className="rh-rowmsg mt-1 min-w-0 max-w-full overflow-wrap-anywhere"
            role="alert"
            data-testid={`toolbox-rowmsg-${tool.id}`}
          >
            {failedTask ? `${opLabel(failedTask.op)} did not complete` : "Last operation failed"}
            {failureReason ? <code>{failureReason}</code> : <code>the task recorded no reason</code>}
          </p>
        ) : null}
        {tool.installed_commit && (
          <span className="block font-mono text-micro text-rh-muted" title={`Installed ${formatStamp(tool.installed_at)}`}>
            {tool.installed_commit.slice(0, 12)}
          </span>
        )}
      </td>
      {/* LICENSE — comp `td.lic`: plain mono, no chip; a license is a fact, not a verdict. */}
      <td className="px-3 font-mono text-micro text-rh-muted whitespace-nowrap hidden lg:table-cell">
        {tool.license || <NotEvaluated caption="license not declared" />}
      </td>
      {/* REF PIN — comp `td code`; a floating pin is the one case the comp tints, because it is the
          only way a row can silently move under the operator. */}
      <td
        className="px-3 font-mono text-micro text-rh-muted whitespace-nowrap hidden lg:table-cell"
        title={tool.ref ? `Pinned to ${tool.ref}` : "Floating pin: the remote default branch"}
      >
        {tool.ref || <span className="text-rh-cond">default</span>}
      </td>
      <td className="px-3 hidden lg:table-cell">
        <span className={`${KIND_CHIP} ${isBuiltin ? "bg-rh-raised text-rh-muted border-rh-line" : "bg-rh-primary/10 text-rh-primary border-rh-primary/25"}`}>
          {isBuiltin ? "builtin" : "custom"}
        </span>
      </td>
      <td className={`${TD_NUM} text-micro hidden lg:table-cell`}>
        {tool.installed ? formatBytes(tool.size_bytes) : <NotEvaluated caption="no checkout" />}
      </td>
      {/* LAST CHECK — comp `td.r time`: the moment the server last compared this checkout with its
          remote pin. The cell carries the short form and the full stamp in `title`; a source no
          update check has ever covered is a `.rh-ne` with that reason, never a made-up date. */}
      <td className={`${TD_NUM} hidden lg:table-cell`}>
        {tool.last_check ? (
          <time className="text-rh-muted" dateTime={tool.last_check} title={formatStamp(tool.last_check)}>
            {formatCheckStamp(tool.last_check)}
          </time>
        ) : (
          <NotEvaluated caption="never checked" />
        )}
      </td>
      <td className="px-3 max-w-[200px] hidden lg:table-cell">
        {tool.tags.length === 0 ? (
          <NotEvaluated caption="no tags" />
        ) : (
          <span className="flex flex-wrap gap-1">
            {tool.tags.slice(0, 4).map((tag) => (
              <span key={tag} className="px-1.5 rounded-[4px] bg-rh-raised text-micro text-rh-muted">
                {tag}
              </span>
            ))}
            {tool.tags.length > 4 && (
              <span className="font-mono text-micro text-rh-muted" title={tool.tags.slice(4).join(", ")}>
                +{tool.tags.length - 4}
              </span>
            )}
          </span>
        )}
      </td>
      <td className="px-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {tool.installed ? (
            <>
              <button
                type="button"
                onClick={onUpdateCheck}
                disabled={busy || updateBusy}
                className={BTN_GHOST}
                title="Compare this checkout against the remote tip of its pin"
                aria-label={`Update check ${tool.id}`}
              >
                {updateBusy ? (
                  <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                ) : (
                  <RotateCw className="w-3 h-3" aria-hidden="true" />
                )}
                Check
              </button>
              <button
                type="button"
                onClick={onUninstall}
                disabled={busy || working || rowBusy}
                className={BTN_DANGER}
                title="Delete the installed checkout (nothing else is touched)"
                aria-label={`Uninstall ${tool.id}`}
              >
                {rowBusy ? (
                  <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
                ) : (
                  <Trash2 className="w-3 h-3" aria-hidden="true" />
                )}
                Uninstall
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onInstall}
              disabled={busy || working || rowBusy}
              className={BTN_SECONDARY}
              title={
                working
                  ? "A task for this tool is already running"
                  : "Shallow-clone the pinned ref into the toolbox directory"
              }
              aria-label={`Install ${tool.id}`}
            >
              {rowBusy || working ? (
                <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
              ) : (
                <Download className="w-3 h-3" aria-hidden="true" />
              )}
              {working ? "Working…" : status === "error" ? "Retry install" : "Install"}
            </button>
          )}
          {task && (
            <button
              type="button"
              onClick={() => onShowLog(task.id)}
              className={BTN_ICON}
              title="Show the log of this tool's latest task"
              aria-label={`Show log for ${tool.id}`}
            >
              <History className="w-3 h-3" aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            onClick={onRemoveSource}
            // Built-in catalog sources are not removable by design; the disabled control says why.
            disabled={isBuiltin || busy || removeBusy}
            className={BTN_ICON}
            title={
              isBuiltin
                ? "Built-in catalog sources cannot be removed (the server answers 403)"
                : "Remove this custom source from the registry"
            }
            aria-label={`Remove source ${tool.id}`}
          >
            {removeBusy ? (
              <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />
            ) : (
              <X className="w-3 h-3" aria-hidden="true" />
            )}
          </button>
        </div>
      </td>
      {/* Vertical padding stays owned by .rh-density-row (no py-* here either): the 44px chevron
          inside grows the row on phones, which is the point of the tap-target rule. */}
      <td className="pl-1 pr-[var(--rh-pad-panel)] text-right align-top">
        <button
          type="button"
          onClick={onToggleDetail}
          aria-expanded={detailOpen}
          aria-label={`${detailOpen ? "Hide" : "Show"} detail for ${tool.id}`}
          title={detailOpen ? "Hide detail" : "Show detail"}
          className={`${BTN_ICON} ml-auto`}
          data-testid={`toolbox-detail-toggle-${tool.id}`}
        >
          {detailOpen ? (
            <ChevronDown className="h-4 w-4" aria-hidden="true" />
          ) : (
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </td>
    </tr>
  );
}

/**
 * The row underneath a catalog row: every field the narrow layout hides, as comp 02 `.rh-kv` rows
 * under two `.rh-eyebrow` groups (source / state). Values are copied from the same row data the
 * table cells use — kind, binary, version, source, last check — and a field the server never
 * reported is a `.rh-ne` em dash with a reason, never 0, never blank.
 */
function ToolDetailRow({ tool }: { tool: ToolboxTool }) {
  const isBuiltin = tool.origin !== "custom";
  const sourceRows: { k: string; v: string; missing?: string; title?: string }[] = [
    { k: "Id", v: tool.id },
    { k: "Kind", v: tool.kind, missing: "no kind set" },
    { k: "Origin", v: isBuiltin ? "builtin" : "custom" },
    { k: "Repository", v: tool.url, missing: "no url recorded" },
    { k: "Pinned ref", v: tool.ref, missing: "floating: remote default branch" },
    { k: "License", v: tool.license, missing: "license not declared" },
    { k: "Tags", v: tool.tags.join(", "), missing: "no tags" },
  ];
  const stateRows: { k: string; v: string; missing?: string }[] = [
    { k: "Binary hint", v: tool.cmd ?? "", missing: "no binary hint" },
    { k: "Installed commit", v: tool.installed_commit, missing: "no checkout to version" },
    { k: "Remote commit", v: tool.remote_commit, missing: "update check not run" },
    { k: "Checkout size", v: tool.installed ? formatBytes(tool.size_bytes) : "", missing: "no checkout" },
    { k: "Installed at", v: tool.installed_at ? formatStamp(tool.installed_at) : "", missing: "never installed" },
    { k: "Last check", v: tool.last_check ? formatStamp(tool.last_check) : "", missing: "never checked" },
  ];
  return (
    <tr
      className="border-b border-rh-line/50 bg-rh-bg/60 last:border-0"
      data-testid={`toolbox-detail-${tool.id}`}
    >
      <td colSpan={11} className="px-[var(--rh-pad-panel)] py-3">
        <div className="grid min-w-0 gap-x-6 gap-y-3 lg:grid-cols-2">
          <div className="min-w-0">
            <p className="rh-eyebrow mb-1">Source</p>
            {sourceRows.map((row) => (
              <KvRow key={row.k} k={row.k} v={row.v} missing={row.missing} />
            ))}
            <p className="rh-kv flex-wrap">
              <span className="rh-kv__k min-w-0 break-words">Task</span>
              <span className="rh-kv__v">
                <StatusDot tool={tool} working={tool.status === "installing"} />
              </span>
            </p>
          </div>
          <div className="min-w-0">
            <p className="rh-eyebrow mb-1">State</p>
            {stateRows.map((row) => (
              <KvRow key={row.k} k={row.k} v={row.v} missing={row.missing} />
            ))}
          </div>
        </div>
      </td>
    </tr>
  );
}

/**
 * One aggregate tally in the subbar: solid glyph square, tabular count, then the words. The tone is
 * picked by the caller from what the number means, and counts come straight from the catalog rows —
 * nothing is recomputed here. `.rh-vchip` pins `white-space: nowrap` unlayered, so the words live on
 * a child that can break; a phone shows the whole stack without a horizontal scroll.
 */
function TallyChip({
  tone,
  glyph,
  count,
  label,
}: {
  tone: "pass" | "warn" | "fail" | "neutral";
  glyph: string;
  count: number;
  label: string;
}) {
  return (
    <span className={`rh-vchip rh-vchip--${tone}`} title={`${count} ${label}`}>
      <span className="g" aria-hidden="true">
        {glyph}
      </span>
      <span className="tnum">{count}</span>
      <span className="whitespace-normal break-words">{label}</span>
    </span>
  );
}

// ---------------------------------------------------------------------------
// Log drawer + form field
// ---------------------------------------------------------------------------

function TaskLogDrawer({ task, onClose }: { task: ToolboxTask; onClose: () => void }) {
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const active = isTaskActive(String(task.status));

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`${opLabel(task.op)} task log`}
      className="fixed inset-0 z-[55] bg-rh-bg/70 flex justify-end"
      onClick={onClose}
    >
      <div
        className="h-full w-full max-w-xl flex flex-col bg-rh-surface border-l border-rh-line shadow-popover"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-rh-line shrink-0">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-rh-text truncate">
              {opLabel(task.op)}
              {task.source_id ? ` · ${task.source_id}` : ""}
            </h3>
            <p className="text-xs text-rh-muted font-mono truncate" title={task.id}>
              {task.id}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <span
              className={`${CHIP} ${
                active
                  ? "bg-rh-info/15 text-rh-info"
                  : task.status === "failed"
                  ? "bg-rh-nogo/15 text-rh-nogo"
                  : "bg-rh-go/15 text-rh-go"
              }`}
              data-testid="toolbox-task-status"
            >
              {task.status}
            </span>
            <button
              type="button"
              onClick={onClose}
              className={`p-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-muted hover:text-rh-text cursor-pointer ${FOCUS}`}
              aria-label="Close log"
              title="Close log (Esc)"
            >
              <X className="w-4 h-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto p-4">
          {task.error && (
            <p
              className="mb-3 text-xs text-rh-nogo bg-rh-nogo/10 border border-rh-nogo/40 rounded-[6px] px-3 py-2 break-words"
              role="alert"
            >
              {task.error}
            </p>
          )}
          {task.log_tail.length === 0 ? (
            <p className="text-xs text-rh-muted">
              {active ? "The task has not written any progress yet." : "No progress lines were recorded."}
            </p>
          ) : (
            /* Same `.rh-tstrip__log` / `.rh-logline` structure the task strip uses, so a line looks
               identical in both places. The leading token is read off the text itself: the backend
               appends plain strings and keeps no level or timestamp field. */
            <div className="rh-tstrip__log">
              <div className="rh-tstrip__loghead">
                <span>log · {task.log_tail.length} line{task.log_tail.length === 1 ? "" : "s"}</span>
                <span className="font-mono">last 50 kept by the server</span>
              </div>
              <div className="rh-tstrip__logbody max-h-none">
                {task.log_tail.map((line, i) => (
                  <LogLine key={`${i}:${line}`} line={line} />
                ))}
              </div>
            </div>
          )}
          <p className="text-micro text-rh-muted mt-3">
            The server keeps the last 50 progress lines per task and prunes old tasks; a task that has
            been pruned stops being polled.
          </p>
        </div>
      </div>
    </div>
  );
}

function FormField({
  label,
  htmlFor,
  error,
  hint,
  required,
  children,
}: {
  label: string;
  htmlFor: string;
  error?: string;
  hint?: string;
  required?: boolean;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-rh-text font-semibold">
        {label}
        {required ? <span className="text-rh-nogo ml-1" aria-hidden="true">*</span> : null}
      </label>
      {children}
      {error ? (
        <p className="text-rh-nogo" role="alert" data-testid={`${htmlFor}-error`}>
          {error}
        </p>
      ) : hint ? (
        <p className="text-rh-muted">{hint}</p>
      ) : null}
    </div>
  );
}
