"use client";

import { useState, useEffect, useCallback } from "react";
import { Globe, LayoutTemplate, Loader2, Play, RefreshCw, Sparkles } from "lucide-react";
import { UiUxAuditPanel } from "./UiUxAuditPanel";
import { apiRequest, notify } from "@/lib/api";
import { invalidate } from "@/lib/cache";
import { CACHE_KEYS } from "@/lib/dashboard";
import { runUiAudit, type RunUiAudit } from "@/lib/runs";

interface UiUxStudioViewProps {
  initialTarget: string;
  onSelectTarget?: (url: string) => void;
}

interface ScanSummaryItem {
  id: string;
  target: string;
  profile: string;
  verdict: string;
  state: string;
  started?: string;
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
  const [lighthouse, setLighthouse] = useState(true);
  const [vlUi, setVlUi] = useState(true);
  const [isRunning, setIsRunning] = useState(false);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [runState, setRunState] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [audit, setAudit] = useState<RunUiAudit>({
    uiUxRating: null,
    lighthouse: null,
    crossBrowser: null,
  });
  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);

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

  const refreshScans = useCallback(async () => {
    const res = await apiRequest<{ scans?: ScanSummaryItem[] }>("/api/scans", {
      label: "List scans",
    });
    if (res.ok && res.data?.scans) {
      const urlScans = res.data.scans.filter((s) => s.target.startsWith("http"));
      setRecentScans(urlScans.slice(0, 10));
    }
  }, []);

  useEffect(() => {
    void refreshScans();
  }, [refreshScans]);

  useEffect(() => {
    if (!isRunning || !activeRunId) return;
    let cancelled = false;
    const timer = setInterval(async () => {
      if (cancelled) return;
      const detail = await loadRunDetail(activeRunId);
      if (!detail) return;
      if (detail.derivedState === "done" || detail.derivedState === "failed" || detail.derivedState === "error") {
        setIsRunning(false);
        if (detail.derivedState === "failed" || detail.derivedState === "error") {
          setRunError(detail.error || detail.reasons?.[0] || "UI & UX scan failed");
        }
        invalidate(CACHE_KEYS.scans);
        void refreshScans();
      }
    }, 2000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isRunning, activeRunId, loadRunDetail, refreshScans]);

  function toggleBrowser(engine: string) {
    setBrowsers((prev) => {
      if (prev.includes(engine)) {
        return prev.length > 1 ? prev.filter((b) => b !== engine) : prev;
      }
      return [...prev, engine];
    });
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

    const res = await apiRequest<{ id?: string; state?: string }>("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: trimmed,
        profile,
        qa_mode: true,
        browsers,
        lighthouse,
        vl_ui: vlUi,
      }),
      label: "Start UI & UX test",
    });

    if (!res.ok || !res.data?.id) {
      const msg = (!res.ok && res.error) || "Failed to start UI & UX test";
      setIsRunning(false);
      setRunState(null);
      setRunError(msg);
      notify(msg, "error");
      return;
    }

    setActiveRunId(res.data.id);
    setRunState(res.data.state || "queued");
    notify(`UI & UX test queued (${res.data.id})`, "info");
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
        </div>

        {runError && (
          <p role="alert" className="rounded-sm border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 text-xs text-rh-nogo">
            {runError}
          </p>
        )}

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

        {/* Recent URL QA / UI-UX runs */}
        <div className="flex flex-col gap-2 border-t border-rh-line pt-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-rh-muted">Recent web & QA runs</span>
            <button
              type="button"
              onClick={() => void refreshScans()}
              className="inline-flex cursor-pointer items-center gap-1 text-xs text-rh-muted hover:text-rh-text"
              title="Refresh recent runs"
            >
              <RefreshCw className="h-3 w-3" aria-hidden="true" />
              Refresh
            </button>
          </div>
          {recentScans.length === 0 ? (
            <p className="text-xs text-rh-muted">No web UI/UX runs recorded yet.</p>
          ) : (
            <ul className="flex flex-col gap-1.5">
              {recentScans.map((s) => (
                <li key={s.id}>
                  <button
                    type="button"
                    onClick={() => void loadRunDetail(s.id)}
                    className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-sm border px-2.5 py-1.5 text-left text-xs ${
                      activeRunId === s.id
                        ? "border-rh-primary bg-rh-raised text-rh-text"
                        : "border-rh-line bg-rh-bg text-rh-muted hover:text-rh-text"
                    }`}
                  >
                    <span className="truncate font-mono">{s.target}</span>
                    <span className="shrink-0 uppercase text-[10px] font-medium">{s.verdict}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </aside>

      {/* Right panel: UiUxAuditPanel */}
      <main className="flex-1 min-h-0 overflow-y-auto rounded-md border border-rh-line bg-rh-surface p-4">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-rh-line pb-3">
          <div>
            <h2 className="text-base font-semibold text-rh-text">UI & UX Audit Results</h2>
            <p className="text-xs text-rh-muted">
              {activeRunId ? `Run ${activeRunId} · ${runState ?? "loaded"}` : "Run a UI & UX test or select a recent web run to inspect Qwen3-VL ratings, Lighthouse gauges, and cross-browser diffs."}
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
