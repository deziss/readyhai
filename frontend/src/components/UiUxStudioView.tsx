"use client";

import { useState, useEffect, useCallback } from "react";
import { Globe, LayoutTemplate, ListPlus, Loader2, Play, Sparkles } from "lucide-react";
import { UiUxAuditPanel } from "./UiUxAuditPanel";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";
import { ViewSubbar } from "./ViewSubbar";
import { Panel } from "./ui";
import { apiRequest, notify } from "@/lib/api";
import { invalidate } from "@/lib/cache";
import { CACHE_KEYS } from "@/lib/dashboard";
import { runUiAudit, type RunUiAudit } from "@/lib/runs";
import { useSectionQueue } from "@/lib/sectionQueue";
import type { SectionTask } from "@/types/sectionQueue";

interface UiUxStudioViewProps {
  initialTarget: string;
  onSelectTarget?: (url: string) => void;
}

interface RunStatusResponse {
  id: string;
  state?: string;
  verdict?: string;
  finished?: string | null;
  error?: string;
  reasons?: string[];
  qa?: Record<string, unknown> | null;
}

const BROWSER_OPTIONS = [
  { id: "chromium", label: "Chromium" },
  { id: "firefox", label: "Firefox" },
  { id: "webkit", label: "WebKit" },
] as const;

/**
 * Control styles for this view, in the comp 02 (`design-comps/02-graphite-refined`) discipline:
 * one 4px rhythm, 5px control radius, one focus ring idiom (the global `:focus-visible` rule plus
 * the `--rh-focus-offset` convention), mono where the text is a value. `min-h-11` reaches the 44px
 * tap target on phones and `sm:min-h-0` hands the height back to the text rhythm above `sm`; the
 * phone font size is 16px because iOS Safari zooms the page when a smaller field takes focus.
 * These replace the per-field copies of the same classes; no behaviour is attached to them.
 */
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
const INPUT =
  "w-full min-w-0 min-h-11 sm:min-h-0 rounded-sm border border-rh-line bg-rh-bg px-3 py-2 text-[16px] sm:text-ui text-rh-text placeholder:text-rh-muted transition-colors hover:border-rh-line-strong focus-visible:border-rh-primary " +
  FOCUS;
/** Field label above a control (comp `.field`): heading weight, never an uppercase kicker. */
const FIELD_LABEL = "text-ui font-semibold text-rh-text";
const BTN_PRIMARY = `inline-flex min-h-11 w-full cursor-pointer items-center justify-center gap-2 rounded-[6px] bg-rh-primary px-4 text-xs font-semibold text-rh-on-primary transition-colors hover:bg-rh-primary-hover active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 sm:min-h-9 sm:py-1.5 ${FOCUS}`;
const BTN_GHOST = `inline-flex min-h-11 w-full cursor-pointer items-center justify-center gap-2 rounded-[6px] border border-rh-line bg-transparent px-3 py-1.5 text-xs font-medium text-rh-muted transition-colors hover:bg-rh-hover hover:text-rh-text active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 sm:min-h-9 ${FOCUS}`;

/**
 * Task/run lifecycle as the shared status vocabulary: a dot plus the word, so colour never carries
 * the state alone (rule: saffron means "action / live", never a verdict). Queued cells take the
 * dashed colourless pill. Lifecycle words are not verdicts, so no `.rh-vchip` is used here.
 */
function stateVocabulary(state: string): { dot: string; label: string; title: string } {
  const s = state.toLowerCase();
  if (s.includes("run") || s === "in_progress") {
    return { dot: "rh-dot rh-dot--running", label: state, title: "The run is executing now" };
  }
  if (s === "queued" || s === "pending") {
    return { dot: "rh-dot", label: state, title: "The task is waiting for its turn" };
  }
  if (s.includes("fail") || s.includes("error")) {
    return { dot: "rh-dot rh-dot--nogo", label: state, title: "The task ended with an error" };
  }
  if (s.includes("cancel")) {
    return { dot: "rh-dot rh-dot--cond", label: state, title: "The task was stopped before finishing" };
  }
  return { dot: "rh-dot rh-dot--go", label: state, title: "The task finished" };
}

export function UiUxStudioView({ initialTarget, onSelectTarget }: UiUxStudioViewProps) {
  // `initialTarget` is the app-wide target owned by page.tsx; `target` is this view's editable
  // field. They start identical (the old effect's first run wrote back the same string), then the
  // prop follows the field one way through `onSelectTarget`.
  const [target, setTarget] = useState(initialTarget || "http://localhost:3000");
  const [syncedInitialTarget, setSyncedInitialTarget] = useState(initialTarget);
  const [profile, setProfile] = useState<"quick" | "standard" | "deep">("standard");
  const [browsers, setBrowsers] = useState<string[]>(["chromium", "firefox", "webkit"]);
  const [browserMode, setBrowserMode] = useState<"playwright" | "host_cdp">("playwright");
  const [interact, setInteract] = useState(false);
  const [llmBrowser, setLlmBrowser] = useState(false);
  const [lighthouse, setLighthouse] = useState(true);
  const [vlUi, setVlUi] = useState(true);
  const [isRunning, setIsRunning] = useState(false);
  const [isQueueing, setIsQueueing] = useState(false);
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [runState, setRunState] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [audit, setAudit] = useState<RunUiAudit>({
    uiUxRating: null,
    lighthouse: null,
    crossBrowser: null,
  });

  // `initialTarget` changed while mounted (an operator opened a run, or picked a target in another
  // view). The old `useEffect` re-rendered the tree a second time to do this; adjusting during
  // render is React's own pattern for "reset state when a prop changes", so one render is enough.
  // Same rule as the effect: only an absolute http(s) target takes over the field.
  if (initialTarget !== syncedInitialTarget) {
    setSyncedInitialTarget(initialTarget);
    if (initialTarget && initialTarget.startsWith("http")) {
      setTarget(initialTarget);
    }
  }

  // State writes land in the response's continuation (the toolbox.ts loader shape), so effects
  // that kick this off stay free of a synchronous setState.
  const loadRunDetail = useCallback((id: string): Promise<unknown> => {
    return apiRequest<RunStatusResponse>(`/api/scans/${encodeURIComponent(id)}`, {
      label: "Load UI/UX run",
    }).then((res) => {
      if (!res.ok || !res.data) return null;
      setActiveRunId(id);
      const derivedState =
        res.data.state ||
        (res.data.finished || (res.data.verdict && res.data.verdict !== "RUNNING")
          ? "done"
          : "running");
      setRunState(derivedState);
      if (res.data.qa || res.data.finished) {
        setAudit(runUiAudit(res.data as unknown as Record<string, unknown>));
      }
      return { ...res.data, derivedState };
    });
  }, []);

  const handleQueuedUiUxDone = useCallback(
    (task: SectionTask) => {
      if (task.id === activeTaskId) {
        setIsRunning(false);
        setRunState(task.status);
        if (task.status === "failed" || task.error) {
          setRunError(task.error || "UI & UX scan failed");
        }
      }
      if (task.linked_run_id) {
        void loadRunDetail(task.linked_run_id);
      }
      invalidate(CACHE_KEYS.scans);
    },
    [activeTaskId, loadRunDetail]
  );

  const uiUxQueue = useSectionQueue("ui_ux", handleQueuedUiUxDone);

  // Tracks the task this view started against the polled queue snapshot. The snapshot comes from
  // an external system (the section queue API) and a completion must also fetch the run detail, so
  // this cannot be a render-time derivation; the writes are deferred to the next macrotask, the
  // PwaControls/usePlatformModifier idiom, instead of cascading a render from the effect body.
  // Everything the effect used to write still happens, in the same order and from one snapshot.
  useEffect(() => {
    if (!isRunning || !activeTaskId) return;
    const run = () => {
      const runningTask = uiUxQueue.running.find((t) => t.id === activeTaskId);
      if (runningTask) {
        setRunState("running");
        if (runningTask.linked_run_id && runningTask.linked_run_id !== activeRunId) {
          setActiveRunId(runningTask.linked_run_id);
        }
        return;
      }
      const doneTask = uiUxQueue.history.find((t) => t.id === activeTaskId);
      if (doneTask) {
        setIsRunning(false);
        setRunState(doneTask.status);
        if (doneTask.status === "failed" || doneTask.error) {
          setRunError(doneTask.error || "UI & UX scan failed");
        }
        if (doneTask.linked_run_id) {
          void loadRunDetail(doneTask.linked_run_id);
        }
      }
    };
    // Deferred: a synchronous setState in an effect body cascades a render.
    const t = window.setTimeout(run, 0);
    return () => window.clearTimeout(t);
  }, [isRunning, activeTaskId, activeRunId, uiUxQueue.running, uiUxQueue.history, loadRunDetail]);

  function toggleBrowser(engine: string) {
    setBrowsers((prev) => {
      if (prev.includes(engine)) {
        return prev.length > 1 ? prev.filter((b) => b !== engine) : prev;
      }
      return [...prev, engine];
    });
  }

  function buildEnqueueInput(trimmedTarget: string) {
    return {
      title: `UI & UX · ${trimmedTarget}`,
      target: trimmedTarget,
      kind: "ui_ux_audit",
      payload: {
        profile,
        browsers,
        lighthouse,
        vl_ui: vlUi,
        browser_mode: browserMode,
        interact,
        llm_browser: llmBrowser,
      },
    };
  }

  async function handleRun() {
    const trimmed = target.trim();
    if (!trimmed) {
      setRunError("Target URL is required.");
      return;
    }
    setRunError(null);
    setIsRunning(true);
    setRunState("queued");
    onSelectTarget?.(trimmed);

    const enqueued = await uiUxQueue.enqueue(buildEnqueueInput(trimmed));

    if (!enqueued) {
      const msg = "Failed to start UI & UX test";
      setIsRunning(false);
      setRunState(null);
      setRunError(msg);
      notify(msg, "error");
      return;
    }

    const created = enqueued[0];
    if (created) {
      setActiveTaskId(created.id);
      if (created.linked_run_id) {
        setActiveRunId(created.linked_run_id);
      }
      setRunState(created.status || "queued");
      notify(`UI & UX test queued (${created.id})`, "info");
    } else {
      setIsRunning(false);
    }
  }

  async function handleQueue() {
    const trimmed = target.trim();
    if (!trimmed) {
      setRunError("Target URL is required.");
      return;
    }
    setRunError(null);
    setIsQueueing(true);
    onSelectTarget?.(trimmed);
    const enqueued = await uiUxQueue.enqueue(buildEnqueueInput(trimmed));
    setIsQueueing(false);
    if (enqueued) {
      notify(`Queued UI & UX test for ${trimmed}`, "info");
    }
  }

  return (
    <div className="flex flex-1 min-h-0 flex-col bg-rh-bg overflow-hidden">
      {/* Shared 44px subbar. The stack chip that headed the rail lives here now, plus the live
          run status (dot + word, so colour never carries the meaning alone). */}
      <ViewSubbar
        icon={LayoutTemplate}
        title="UI & UX"
        description="Visual, Lighthouse and cross-browser runs of one target"
        count={uiUxQueue.loading ? undefined : uiUxQueue.queue.length + uiUxQueue.running.length}
        countNoun="task"
        aside={
          <span
            className="inline-flex items-center gap-2 rounded-[6px] bg-rh-raised px-2 py-0.5 text-xs text-rh-text"
            title={isRunning ? undefined : "No run started from this view yet"}
          >
            <span
              className={`rh-dot ${
                isRunning ? "rh-dot--running" : runState === "failed" ? "rh-dot--nogo" : "rh-dot--info"
              }`}
              aria-hidden="true"
            />
            {/* The word and the dot travel together; the state value itself is mono + tabular. */}
            {isRunning ? (
              <>
                <span>running</span>
                <span className="rh-kv__v tnum">{runState || "running"}</span>
              </>
            ) : (
              "idle"
            )}
          </span>
        }
        actions={
          <span className="rh-type" title="Models this view drives: Qwen3-VL rating and Playwright browsers">
            Qwen3-VL + Playwright
          </span>
        }
      />

      {/* Phones: the rail stacks above the results, each column scrolling for itself; `lg` restores
          the sidebar + main split. Root never scrolls horizontally at any width. */}
      <div className="flex flex-1 min-h-0 flex-col gap-4 overflow-y-auto p-4 lg:flex-row lg:overflow-hidden">
      {/* Left rail: runner configuration & recent runs */}
      <Panel
        title="Runner settings"
        hint="What the next run does. Nothing runs until Run or Queue."
        className="w-full min-h-0 max-h-[70dvh] shrink-0 lg:max-h-none lg:w-96"
      >
        <div className="flex flex-col gap-4">
          {/* The view's own h1 stays here (document outline, and it is the string the tests refer
              to); the subbar above names the view and carries the run status. */}
          <div className="flex flex-wrap items-center gap-2 border-b border-rh-line pb-3">
            <LayoutTemplate className="h-4 w-4 shrink-0 text-rh-primary" aria-hidden="true" />
            <h1 className="min-w-0 break-words text-base font-semibold text-rh-text">UI & UX Testing</h1>
          </div>

        <div className="flex flex-col gap-1">
          <label htmlFor="uiux-target-url" className={FIELD_LABEL}>
            Target URL
          </label>
          <input
            id="uiux-target-url"
            name="uiux-target-url"
            type="url"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="http://localhost:3000"
            spellCheck={false}
            /* min-h-11 = 44px tap target; 16px on phones only, because iOS Safari zooms the page when
               a smaller field is focused. From sm: the field returns to the usual `text-ui` step.
               The value is a URL, so it is mono (comp: mono where the text is a value). */
            className={`${INPUT} font-mono`}
          />
        </div>

        <div className="flex flex-col gap-1">
          <label htmlFor="uiux-profile" className={FIELD_LABEL}>
            Profile
          </label>
          <select
            id="uiux-profile"
            name="uiux-profile"
            value={profile}
            onChange={(e) => setProfile(e.target.value as "quick" | "standard" | "deep")}
            className={`${INPUT} cursor-pointer`}
          >
            <option value="quick">Quick (smoke + responsive)</option>
            <option value="standard">Standard (visual, Lighthouse, VL)</option>
            <option value="deep">Deep (full matrix + journeys)</option>
          </select>
        </div>

        <fieldset className="flex min-w-0 flex-col gap-1">
          {/* Group label above, chips below: the same field grammar as the selects — the label is a
              heading-weight label, the choices are one segmented chip each (comp 02 chips). */}
          <legend className={FIELD_LABEL}>Browsers</legend>
          {/* One engine per line at 390px (each stays a 44px target); the 3-up grid is the `sm` case. */}
          <div className="grid grid-cols-1 gap-1 sm:grid-cols-3">
            {BROWSER_OPTIONS.map((b) => {
              const checked = browsers.includes(b.id);
              return (
                <label
                  key={b.id}
                  htmlFor={`uiux-browser-${b.id}`}
                  className={`flex min-h-11 cursor-pointer items-center justify-center gap-1.5 rounded-sm border px-2 py-1 text-xs font-medium transition-colors hover:bg-rh-hover has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-1 has-[:focus-visible]:outline-rh-primary ${
                    checked
                      ? "border-rh-primary/60 bg-rh-primary/12 text-rh-text"
                      : "border-rh-line bg-rh-bg text-rh-muted hover:text-rh-text"
                  }`}>
                  <input
                    id={`uiux-browser-${b.id}`}
                    name={`uiux-browser-${b.id}`}
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleBrowser(b.id)}
                    className="sr-only"
                  />
                  <Globe className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  {/* Labels here are one word (browser names): never break them mid-word. */}
                  <span className="min-w-0">{b.label}</span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <div className="flex flex-col gap-1">
          <label htmlFor="uiux-browser-engine" className={FIELD_LABEL}>
            Browser Engine
          </label>
          <select
            id="uiux-browser-engine"
            name="uiux-browser-engine"
            value={browserMode}
            onChange={(e) => setBrowserMode(e.target.value as "playwright" | "host_cdp")}
            className={`${INPUT} cursor-pointer`}
          >
            <option value="playwright">Playwright (in-container)</option>
            <option value="host_cdp">Host Browser (CDP)</option>
          </select>
        </div>

        <div className="flex min-w-0 flex-col gap-2 rounded-sm border border-rh-line bg-rh-bg p-3">
          {/* Group label above the option list: a heading-weight field label, not an uppercase kicker
              (comp 02 bans eyebrows above headings; here the label heads a control group). */}
          <span className={FIELD_LABEL}>What the run includes</span>
          <label htmlFor="uiux-toggle-lighthouse" className="flex min-h-11 cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span className="min-w-0 break-words">Lighthouse audit (Perf, A11y, SEO)</span>
            <input
              id="uiux-toggle-lighthouse"
              name="uiux-toggle-lighthouse"
              type="checkbox"
              checked={lighthouse}
              onChange={(e) => setLighthouse(e.target.checked)}
              className="h-4 w-4 shrink-0 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-vl" className="flex min-h-11 cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span className="inline-flex min-w-0 items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 shrink-0 text-rh-primary" aria-hidden="true" />
              <span className="min-w-0 break-words">Rate UI &amp; UX with Qwen3-VL-8B</span>
            </span>
            <input
              id="uiux-toggle-vl"
              name="uiux-toggle-vl"
              type="checkbox"
              checked={vlUi}
              onChange={(e) => setVlUi(e.target.checked)}
              className="h-4 w-4 shrink-0 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-interact" className="flex min-h-11 cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span className="min-w-0 break-words">Interactive feature test (clicks, scroll, keys)</span>
            <input
              id="uiux-toggle-interact"
              name="uiux-toggle-interact"
              type="checkbox"
              checked={interact}
              onChange={(e) => setInteract(e.target.checked)}
              className="h-4 w-4 shrink-0 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-llm-browser" className="flex min-h-11 cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span className="min-w-0 break-words">Reasoning Browser Agent (e.g. qwen3.8-flash-next)</span>
            <input
              id="uiux-toggle-llm-browser"
              name="uiux-toggle-llm-browser"
              type="checkbox"
              checked={llmBrowser}
              onChange={(e) => setLlmBrowser(e.target.checked)}
              className="h-4 w-4 shrink-0 accent-rh-primary"
            />
          </label>
        </div>

        {runError && (
          /* Error that belongs to this panel: `.rh-rowmsg` styling, wrapped, never page-widening. */
          <p
            role="alert"
            className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere rounded-sm border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2"
          >
            {runError}
          </p>
        )}

        {/* One primary action per group (comp: one saffron per group), the queue action sits
            beside it as a ghost. Handlers, ids and disabled logic are unchanged. */}
        <div className="flex flex-col gap-2">
          <button
            id="btn-run-uiux"
            type="button"
            onClick={handleRun}
            disabled={isRunning}
            className={BTN_PRIMARY}
          >
            {isRunning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                Running UI & UX ({runState || "running"})...
              </>
            ) : (
              <>
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                Run UI & UX test
              </>
            )}
          </button>

          <button
            id="btn-queue-uiux"
            type="button"
            onClick={() => void handleQueue()}
            disabled={isQueueing}
            className={BTN_GHOST}
          >
            {isQueueing ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                Queueing...
              </>
            ) : (
              <>
                <ListPlus className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
                Queue UI & UX test
              </>
            )}
          </button>
        </div>
        </div>
      </Panel>

      {/* Right panel: Section queue + UiUxAuditPanel. It scrolls for itself at every width, so the
          audit table (`.overflow-x-auto` inside UiUxAuditPanel) never reaches the page. */}
      {/* Phones: this column grows with its content and the split above scrolls as one page column
          (the rail keeps its own capped scroll). From `lg` it becomes the scrolling right pane. */}
      <main className="flex min-h-0 w-full min-w-0 flex-1 flex-col gap-4 rounded-md border border-rh-line bg-rh-surface p-[var(--rh-pad-panel)] lg:overflow-y-auto lg:p-4">
        <SectionTaskQueuePanel
          section="ui_ux"
          sectionLabel="UI & UX"
          queue={uiUxQueue.queue}
          running={uiUxQueue.running}
          history={uiUxQueue.history}
          policy={uiUxQueue.policy}
          paused={uiUxQueue.paused}
          onReorder={uiUxQueue.reorder}
          onSetPosition={uiUxQueue.setPosition}
          onTogglePause={uiUxQueue.togglePause}
          onBatchEnqueue={uiUxQueue.enqueue}
          onRemove={uiUxQueue.remove}
          onRefresh={() => void uiUxQueue.refresh()}
          onOpenTask={(task) => {
            if (task.linked_run_id) void loadRunDetail(task.linked_run_id);
          }}
          defaultKind="ui_ux_audit"
          defaultPayload={{
            profile,
            browsers,
            lighthouse,
            vl_ui: vlUi,
            browser_mode: browserMode,
            interact,
            llm_browser: llmBrowser,
          }}
          compact
        />

        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line pb-3">
          <div className="flex min-w-0 flex-col gap-1">
            <h2 className="text-base font-semibold text-rh-text">UI &amp; UX Audit Results</h2>
            {activeRunId ? (
              // The run this panel is showing is read-only metadata: kv rows, mono tabular id,
              // the state word carrying its own status dot.
              <div className="flex flex-col">
                <div className="rh-kv flex-wrap">
                  <span className="rh-kv__k">Run</span>
                  <span className="rh-kv__v tnum">{activeRunId}</span>
                </div>
                <div className="rh-kv flex-wrap">
                  <span className="rh-kv__k">State</span>
                  <span
                    className="inline-flex min-w-0 items-center justify-end gap-2"
                    title={stateVocabulary(runState ?? "loaded").title}
                  >
                    <span className={stateVocabulary(runState ?? "loaded").dot} aria-hidden="true" />
                    <span className="rh-kv__v tnum">{runState ?? "loaded"}</span>
                  </span>
                </div>
              </div>
            ) : (
              // One quiet line while the empty state below carries the call to action.
              <p className="min-w-0 break-words text-xs text-rh-muted">
                Nothing is measured until a run finishes: ratings, gauges and diffs appear here for the run you open.
              </p>
            )}
          </div>
        </div>
        {activeRunId ? (
          <UiUxAuditPanel
            uiUxRating={audit.uiUxRating}
            lighthouse={audit.lighthouse}
            crossBrowser={audit.crossBrowser}
          />
        ) : (
          /* Designed onboarding state (comp 02 `.rh-empty`): what is missing, why, and the one
             action that fixes it. It renders nothing measured — an empty run listing is not zero
             findings. The action duplicates handleRun with its own wording so the rail button
             stays the single control the tests name. */
          <div className="rh-empty">
            <p className="rh-empty__title">No UI &amp; UX results yet</p>
            <p className="rh-empty__detail">
              This view measures one target per run: visual diffs, Lighthouse scores and the
              Qwen3-VL rating appear here once a run finishes. Start one below, or open a finished
              run from History &amp; Reports.
            </p>
            <div className="rh-empty__actions">
              <button
                type="button"
                id="btn-empty-run-uiux"
                onClick={handleRun}
                disabled={isRunning}
                className="inline-flex min-h-11 cursor-pointer items-center justify-center gap-2 rounded-sm bg-rh-primary px-4 text-ui font-semibold text-rh-bg transition-colors hover:bg-rh-primary-hover active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 sm:min-h-0 sm:h-9 sm:py-0 focus-visible:outline-2 focus-visible:outline-rh-primary"
              >
                <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                Start a UI &amp; UX run
              </button>
              <button
                type="button"
                id="btn-empty-queue-uiux"
                onClick={() => void handleQueue()}
                disabled={isQueueing}
                className="inline-flex min-h-11 cursor-pointer items-center justify-center gap-2 rounded-sm border border-rh-line bg-transparent px-3 py-2 text-xs font-semibold text-rh-muted transition-colors hover:bg-rh-hover hover:text-rh-text active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-60 sm:min-h-0 sm:h-9 sm:py-0 focus-visible:outline-2 focus-visible:outline-rh-primary"
              >
                <ListPlus className="h-3.5 w-3.5" aria-hidden="true" />
                Queue it behind the section queue
              </button>
            </div>
          </div>
        )}
      </main>
      </div>
    </div>
  );
}
