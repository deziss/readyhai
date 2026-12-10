"use client";

import { useState, useEffect, useCallback } from "react";
import { Globe, LayoutTemplate, ListPlus, Loader2, Play, Sparkles } from "lucide-react";
import { UiUxAuditPanel } from "./UiUxAuditPanel";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";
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

export function UiUxStudioView({ initialTarget, onSelectTarget }: UiUxStudioViewProps) {
  const [target, setTarget] = useState(initialTarget || "http://localhost:3000");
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

  useEffect(() => {
    if (initialTarget && initialTarget.startsWith("http")) {
      setTarget(initialTarget);
    }
  }, [initialTarget]);

  const loadRunDetail = useCallback(async (id: string) => {
    const res = await apiRequest<RunStatusResponse>(`/api/scans/${encodeURIComponent(id)}`, {
      label: "Load UI/UX run",
    });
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

  useEffect(() => {
    if (!isRunning || !activeTaskId) return;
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
    <div className="flex flex-1 min-h-0 flex-col gap-4 overflow-y-auto p-4 lg:flex-row lg:overflow-hidden">
      {/* Left rail: runner configuration & recent runs */}
      <aside className="flex w-full shrink-0 flex-col gap-4 rounded-md border border-rh-line bg-rh-surface p-4 lg:w-96 lg:overflow-y-auto">
        <div className="flex items-center justify-between gap-2 border-b border-rh-line pb-3">
          <div className="flex items-center gap-2">
            <LayoutTemplate className="h-4 w-4 text-rh-primary" aria-hidden="true" />
            <h1 className="text-base font-semibold text-rh-text">UI & UX Testing</h1>
          </div>
          <span className="rounded-sm bg-rh-primary/10 px-2 py-0.5 text-xs font-medium text-rh-primary">
            Qwen3-VL + Playwright
          </span>
        </div>

        <div className="flex flex-col gap-1.5">
          <label htmlFor="uiux-target-url" className="text-ui font-medium text-rh-text">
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
            className="w-full rounded-sm border border-rh-line bg-rh-bg px-3 py-2 font-mono text-ui text-rh-text placeholder:text-rh-muted"
          />
        </div>

        <div className="flex flex-col gap-1.5">
          <label htmlFor="uiux-profile" className="text-ui font-medium text-rh-text">
            Profile
          </label>
          <select
            id="uiux-profile"
            name="uiux-profile"
            value={profile}
            onChange={(e) => setProfile(e.target.value as "quick" | "standard" | "deep")}
            className="w-full rounded-sm border border-rh-line bg-rh-bg px-3 py-2 text-ui text-rh-text"
          >
            <option value="quick">Quick (smoke + responsive)</option>
            <option value="standard">Standard (visual, Lighthouse, VL)</option>
            <option value="deep">Deep (full matrix + journeys)</option>
          </select>
        </div>

        <fieldset className="flex flex-col gap-2">
          <legend className="text-ui font-medium text-rh-text">Browsers</legend>
          <div className="grid grid-cols-3 gap-2">
            {BROWSER_OPTIONS.map((b) => {
              const checked = browsers.includes(b.id);
              return (
                <label
                  key={b.id}
                  htmlFor={`uiux-browser-${b.id}`}
                  className={`flex cursor-pointer items-center justify-center gap-1.5 rounded-sm border px-2 py-1.5 text-xs font-medium ${
                    checked
                      ? "border-rh-primary bg-rh-primary/10 text-rh-text"
                      : "border-rh-line bg-rh-bg text-rh-muted"
                  }`}
                >
                  <input
                    id={`uiux-browser-${b.id}`}
                    name={`uiux-browser-${b.id}`}
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleBrowser(b.id)}
                    className="h-3.5 w-3.5 accent-rh-primary"
                  />
                  <Globe className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{b.label}</span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <div className="flex flex-col gap-1.5">
          <label htmlFor="uiux-browser-engine" className="text-ui font-medium text-rh-text">
            Browser Engine
          </label>
          <select
            id="uiux-browser-engine"
            name="uiux-browser-engine"
            value={browserMode}
            onChange={(e) => setBrowserMode(e.target.value as "playwright" | "host_cdp")}
            className="w-full rounded-sm border border-rh-line bg-rh-bg px-3 py-2 text-ui text-rh-text"
          >
            <option value="playwright">Playwright (in-container)</option>
            <option value="host_cdp">Host Browser (CDP)</option>
          </select>
        </div>

        <div className="flex flex-col gap-2.5 rounded-sm border border-rh-line bg-rh-bg p-3">
          <label htmlFor="uiux-toggle-lighthouse" className="flex cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span>Lighthouse audit (Perf, A11y, SEO)</span>
            <input
              id="uiux-toggle-lighthouse"
              name="uiux-toggle-lighthouse"
              type="checkbox"
              checked={lighthouse}
              onChange={(e) => setLighthouse(e.target.checked)}
              className="h-4 w-4 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-vl" className="flex cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span className="inline-flex items-center gap-1.5">
              <Sparkles className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
              Rate UI & UX with Qwen3-VL-8B
            </span>
            <input
              id="uiux-toggle-vl"
              name="uiux-toggle-vl"
              type="checkbox"
              checked={vlUi}
              onChange={(e) => setVlUi(e.target.checked)}
              className="h-4 w-4 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-interact" className="flex cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span>Interactive feature test (clicks, scroll, keys)</span>
            <input
              id="uiux-toggle-interact"
              name="uiux-toggle-interact"
              type="checkbox"
              checked={interact}
              onChange={(e) => setInteract(e.target.checked)}
              className="h-4 w-4 accent-rh-primary"
            />
          </label>
          <label htmlFor="uiux-toggle-llm-browser" className="flex cursor-pointer items-center justify-between gap-2 text-ui text-rh-text">
            <span>Reasoning Browser Agent (e.g. qwen3.8-flash-next)</span>
            <input
              id="uiux-toggle-llm-browser"
              name="uiux-toggle-llm-browser"
              type="checkbox"
              checked={llmBrowser}
              onChange={(e) => setLlmBrowser(e.target.checked)}
              className="h-4 w-4 accent-rh-primary"
            />
          </label>
        </div>

        {runError && (
          <p role="alert" className="rounded-sm border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 text-xs text-rh-nogo">
            {runError}
          </p>
        )}

        <div className="flex flex-col gap-2">
          <button
            id="btn-run-uiux"
            type="button"
            onClick={handleRun}
            disabled={isRunning}
            className="inline-flex h-10 w-full cursor-pointer items-center justify-center gap-2 rounded-sm bg-rh-primary px-4 text-sm font-semibold text-rh-bg hover:bg-rh-primary-hover disabled:cursor-not-allowed disabled:opacity-60"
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
            className="inline-flex h-9 w-full cursor-pointer items-center justify-center gap-2 rounded-sm border border-rh-line bg-rh-bg px-3 text-xs font-semibold text-rh-text hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-60"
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
      </aside>

      {/* Right panel: Section queue + UiUxAuditPanel */}
      <main className="flex flex-1 min-h-0 flex-col gap-4 overflow-y-auto rounded-md border border-rh-line bg-rh-surface p-4">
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
          <div>
            <h2 className="text-base font-semibold text-rh-text">UI & UX Audit Results</h2>
            <p className="text-xs text-rh-muted">
              {activeRunId ? `Run ${activeRunId} · ${runState ?? "loaded"}` : "Run a UI & UX test or select a completed run from History & Reports to inspect Qwen3-VL ratings, Lighthouse gauges, and cross-browser diffs."}
            </p>
          </div>
        </div>
        <UiUxAuditPanel
          uiUxRating={audit.uiUxRating}
          lighthouse={audit.lighthouse}
          crossBrowser={audit.crossBrowser}
        />
      </main>
    </div>
  );
}
