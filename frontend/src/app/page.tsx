"use client";

import { useState, useEffect, useRef, useCallback, useMemo } from "react";
import { Header, SaaSViewMode } from "@/components/Header";
import NavRail from "@/components/NavRail";
import { KeyLegend, paletteLegendItem } from "@/components/KeyLegend";
import { NAV_ITEMS, isTypingTarget, useRailCollapsed, useCompactNav } from "@/lib/ui-nav";
import { CommandPalette, type PaletteContext } from "@/components/CommandPalette";
import { usePlatformModifier } from "@/lib/platform";
import { Composer } from "@/components/Composer";
import { ToolCallList, applyStageStatuses, buildStages, type StageState } from "@/components/ToolCallList";
import { RunBudgetsStrip } from "@/components/RunBudgetsStrip";
import { SideCanvas } from "@/components/SideCanvas";
import { ApprovalCard, type SignOffAction } from "@/components/ApprovalCard";
import { GlobalNotices } from "@/components/GlobalNotices";
import { ChunkErrorBoundary } from "@/components/ChunkErrorBoundary";
import { PwaControls } from "@/components/PwaControls";
import { ScansHistoryView } from "@/components/ScansHistoryView";
import { AgentHistoryView } from "@/components/AgentHistoryView";
import { NetworkLabView } from "@/components/NetworkLabView";
import { SettingsView } from "@/components/SettingsView";
import { VulnsView } from "@/components/VulnsView";
import { TrendsView } from "@/components/TrendsView";
import { ToolboxView, type ToolboxTaskSignal } from "@/components/ToolboxView";
import { UiUxStudioView } from "@/components/UiUxStudioView";
import { FloatingTaskWidget, ActiveTaskItem, newTaskInstanceId } from "@/components/FloatingTaskWidget";
import { SectionTaskQueuePanel } from "@/components/SectionTaskQueuePanel";
import { AgentAllSectionsPanel } from "@/components/AgentAllSectionsPanel";
import DashboardView from "@/components/DashboardView";
import { apiRequest, errorText, notify } from "@/lib/api";
import { invalidate, useCachedApi } from "@/lib/cache";
import { initPrefs, pollIntervalMs, PREF_CHOICES, setPref, usePrefs } from "@/lib/prefs";
import { CACHE_KEYS } from "@/lib/dashboard";
import { useSectionQueue } from "@/lib/sectionQueue";
import type { SectionTask } from "@/types/sectionQueue";
import {
  buildLedger,
  canApproveVerdict,
  confirmedSignOffStatus,
  isGateVerdict,
  ledgerScore,
  ledgerVerdict,
  mergeRetestResult,
  runCases,
  runDefectCount,
  runId as getRunId,
  runThreats,
  runUiAudit,
  strOrNull,
} from "@/lib/runs";
import type { RunUiAudit } from "@/lib/runs";
import type {
  AgentRunRecord,
  ModelTier,
  RawCaseResult,
  TestCaseResult,
  ThreatFinding,
  EvidenceLedger,
  DiscoveredTarget,
} from "@/types/agent";

/** UTF-8 byte length of a string (the backend caps directives by bytes, not characters). */
function directivesByteLength(text: string): number {
  return typeof TextEncoder !== "undefined" ? new TextEncoder().encode(text).length : text.length;
}

export default function Home() {
  // The dashboard is the landing view: an operator opens the app to ask whether a release is safe,
  // not to configure a run. prefs.landingView honours anyone who prefers the Studio.
  const prefs = usePrefs();
  const [activeView, setActiveView] = useState<SaaSViewMode>(prefs.landingView);

  // Rail icon-collapse is page state: the NavRail renders it and the `b` shortcut mutates it.
  // toggle is a stable callback (module-level store), safe in the shortcut effect's deps.
  const { collapsed: railCollapsed, toggle: toggleRail } = useRailCollapsed();
  // Phone width: the rail is off-canvas, so the topbar needs a way to open it.
  const compactNav = useCompactNav();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const mod = usePlatformModifier();

  /*
   * The destination every palette action needs, and the two shell affordances that have no
   * button elsewhere (re-focus the composer target, print the readiness report). Built inline so
   * it always closes over the current setters; the palette only reads it when an item runs.
   */
  const paletteCtx: PaletteContext = {
    goTo: (view) => {
      setActiveView(view);
      setDrawerOpen(false);
    },
    focusTarget: () => {
      setActiveView("studio");
      requestAnimationFrame(() => document.getElementById("composer-target-url")?.focus());
    },
    toggleRail,
    showShortcuts: () => {
      const legend = document.getElementById("key-legend-popover");
      if (legend) legend.hidden = false;
    },
    printReport: () => window.print(),
  };

  // The palette owns the caret, so every other chord stands down while it is open.
  const paletteOpenRef = useRef(false);
  useEffect(() => {
    paletteOpenRef.current = paletteOpen;
  }, [paletteOpen]);

  /*
   * Global shortcuts (FINALIST spec): t cycles the theme, b folds the rail, and a "g" chord
   * jumps to a view (g d = Dashboard, keys per nav item). They stay silent while an input,
   * textarea or menu owns the caret or a modifier is held, so nothing fires mid-typing.
   */
  useEffect(() => {
    let gPendingUntil = 0;
    function onKeyDown(e: KeyboardEvent) {
      // ⌘K / Ctrl+K opens the command palette. It sits above the modifier guard on purpose:
      // the chord IS a modifier chord. Escape and backdrop are handled by the dialog itself.
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((open) => !open);
        return;
      }
      if (paletteOpenRef.current) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (isTypingTarget(e.target)) return;
      // While the More-style menus or dialogs hold focus, they own Esc and arrows; we stand down.
      if (e.shiftKey && e.key !== "?") return;
      const now = Date.now();
      if (e.key === "?" || e.key === "Escape") {
        const legend = document.getElementById("key-legend-popover");
        if (legend && !legend.hidden) {
          e.preventDefault();
          legend.hidden = true;
          return;
        }
        if (e.key === "?") {
          e.preventDefault();
          if (legend) legend.hidden = false;
          return;
        }
      }
      if (e.key === "/") {
        // "search" in this app begins with the target, which the Studio composer owns.
        e.preventDefault();
        setActiveView("studio");
        requestAnimationFrame(() => document.getElementById("composer-target-url")?.focus());
        return;
      }
      if (now < gPendingUntil) {
        const item = NAV_ITEMS.find((n) => n.go === e.key.toLowerCase());
        if (item) {
          e.preventDefault();
          setActiveView(item.view);
        }
        gPendingUntil = 0;
        return;
      }
      if (e.key === "g") {
        gPendingUntil = now + 1500;
        return;
      }
      if (e.key === "t") {
        e.preventDefault();
        const order = PREF_CHOICES.theme;
        const cur = document.documentElement.dataset.theme as (typeof order)[number];
        const idx = order.indexOf(cur);
        setPref("theme", order[(idx + 1 + order.length) % order.length]);
        return;
      }
      if (e.key === "b") {
        e.preventDefault();
        toggleRail();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [toggleRail]);

  // Studio Form state
  const [target, setTarget] = useState("https://example.com");
  const [specUrl, setSpecUrl] = useState("");
  const [directives, setDirectives] = useState("Strict QA and verify resilience, contracts, and authz");
  const [profile, setProfile] = useState("standard");
  const [maxSteps, setMaxSteps] = useState(15);
  const [thinking, setThinking] = useState(true);
  const [modelTier, setModelTier] = useState<ModelTier>("high");
  const [thinkingBudget, setThinkingBudget] = useState(8192);

  // Discovered Routes
  const [discoveredData, setDiscoveredData] = useState<DiscoveredTarget | null>(null);
  const [isDiscovering, setIsDiscovering] = useState(false);
  const [isCrawling, setIsCrawling] = useState(false);

  // Execution Stages
  const [stages, setStages] = useState<StageState[]>(() => buildStages());
  const [isRunning, setIsRunning] = useState(false);
  // Wall-clock start of the current run as this console observed it (budgets strip).
  const [launchStartedAt, setLaunchStartedAt] = useState<number | null>(null);

  // Results State
  const [testCases, setTestCases] = useState<TestCaseResult[]>([]);
  const [threats, setThreats] = useState<ThreatFinding[]>([]);
  const [evidenceLedger, setEvidenceLedger] = useState<EvidenceLedger | null>(null);
  const [defectCount, setDefectCount] = useState<number | null>(null);
  // UI/UX (rating / Lighthouse / cross-browser) sections of the loaded run. Backend-gated: the agent
  // run endpoint does not emit `qa` yet, so these stay null and the UI/UX tab shows "did not run".
  const [uiAudit, setUiAudit] = useState<RunUiAudit>({ uiUxRating: null, lighthouse: null, crossBrowser: null });
  const [currentRunId, setCurrentRunId] = useState<string | null>(null);
  const [activeTasks, setActiveTasks] = useState<ActiveTaskItem[]>([]);
  const [isQueueingAgent, setIsQueueingAgent] = useState(false);
  const [isOrchestratingAll, setIsOrchestratingAll] = useState(false);

  const stageTimers = useRef<number[]>([]);
  const loadSeq = useRef(0);
  // Mirrors currentRunId synchronously so async handlers can tell whether the run they started
  // with is still the one on screen.
  const currentRunIdRef = useRef<string | null>(null);

  const updateCurrentRunId = useCallback((id: string | null) => {
    currentRunIdRef.current = id;
    setCurrentRunId(id);
  }, []);

  // Runs and scans feed the nav badge, the Studio history list and the dashboard. They come from
  // the shared cache, so switching views paints instantly and one poll serves all three readers.
  // Errors are deliberately not surfaced here: a 401 raises the token banner via the API helper, and
  // a flaky background poll should not spam notices.
  const runsCache = useCachedApi<AgentRunRecord[] | { runs?: AgentRunRecord[] }>(CACHE_KEYS.runs, {
    label: "Runs list",
    pollMs: pollIntervalMs(prefs),
  });
  const scansCache = useCachedApi<
    { scans?: Array<{ section?: string; qa_mode?: string }> } | Array<{ section?: string; qa_mode?: string }>
  >(`${CACHE_KEYS.scans}?section=scans`, {
    label: "Scans list",
    pollMs: pollIntervalMs(prefs),
  });
  const runsHistory = useMemo<AgentRunRecord[]>(() => {
    const d = runsCache.data;
    if (!d) return [];
    return Array.isArray(d) ? d : d.runs || [];
  }, [runsCache.data]);
  const scansCount = useMemo(() => {
    const d = scansCache.data;
    if (!d) return 0;
    const list = Array.isArray(d) ? d : d.scans || [];
    return list.filter((s) => {
      if (!s || typeof s !== "object") return true;
      if (typeof s.section === "string") return s.section === "scans";
      if (typeof s.qa_mode === "string") return !s.qa_mode;
      return true;
    }).length;
  }, [scansCache.data]);

  /** Drops cached runs/scans so the next read hits the API: use after anything that changes them. */
  const refreshLists = useCallback(() => {
    void Promise.allSettled([runsCache.refresh(), scansCache.refresh()]);
  }, [runsCache, scansCache]);

  // Applies persisted preferences to <html> (the layout bootstrap already did a first pass).
  useEffect(() => {
    initPrefs();
  }, []);

  // The simulated stage-progress timers must never outlive the launch (or the page).
  const clearStageTimers = useCallback(() => {
    stageTimers.current.forEach((id) => window.clearTimeout(id));
    stageTimers.current = [];
  }, []);
  useEffect(() => clearStageTimers, [clearStageTimers]);

  async function handleDiscover() {
    if (!target) return;
    setIsDiscovering(true);
    try {
      const r = await apiRequest<DiscoveredTarget>("/api/agent/discover", {
        method: "POST",
        json: { target },
        label: "Discovery",
      });
      if (r.ok && r.data) setDiscoveredData(r.data);
      else notify(r.ok ? "Discovery returned no data." : r.error);
    } finally {
      setIsDiscovering(false);
    }
  }

  async function handleCrawl() {
    if (!target) return;
    setIsCrawling(true);
    try {
      const r = await apiRequest<DiscoveredTarget>("/api/agent/crawl", {
        method: "POST",
        json: { target, max_pages: 35 },
        label: "Crawl",
      });
      if (r.ok && r.data) setDiscoveredData(r.data);
      else notify(r.ok ? "Crawl returned no data." : r.error);
    } finally {
      setIsCrawling(false);
    }
  }

  async function handleTestEndpoint(path: string, method: string = "GET") {
    if (!target) return;
    const testId = `CRAWL-${Math.floor(100 + Math.random() * 900)}`;
    const newCase: TestCaseResult = {
      id: testId,
      title: `Direct Probe: ${path}`,
      component: path,
      technique: "crawled_url_probe",
      method: method,
      status: "PENDING",
      latency_ms: null,
      curl: `curl -i -X ${method} "${target.replace(/\/$/, "")}${path}"`,
      assertion_details: "Active verification of crawled real URL",
    };
    setTestCases((prev) => [newCase, ...prev.filter((c) => c.component !== path && c.id !== testId)]);

    const r = await apiRequest<RawCaseResult>("/api/agent/retest", {
      method: "POST",
      json: {
        target,
        case: {
          id: testId,
          title: `Direct Probe: ${path}`,
          component: path,
          method: method,
          technique: "crawled_url_probe",
          input_hint: "Target crawl verification",
          payload: null,
          expected_behavior: "Returns valid HTTP response (non-500)",
          expected_status: 200,
          risk_level: "low",
        },
        run_id: currentRunId || null,
      },
      label: "Endpoint probe",
    });

    if (r.ok && r.data) {
      const result = r.data;
      setTestCases((prev) => prev.map((c) => (c.id === testId ? mergeRetestResult(c, result) : c)));
      return;
    }
    // The probe itself did not run: do not report it as a pass or as a target failure.
    const msg = r.ok ? "Endpoint probe returned no result." : r.error;
    setTestCases((prev) =>
      prev.map((c) =>
        c.id === testId ? { ...c, status: "SKIPPED", assertion_details: `Probe did not run: ${msg}` } : c
      )
    );
    notify(msg);
  }

  async function handleLaunch() {
    if (isRunning) return;
    clearStageTimers();
    setIsRunning(true);
    setActiveTasks((prev) => [
      ...prev.filter((t) => t.id !== "agent_swarm"),
      {
        id: "agent_swarm",
        instanceId: newTaskInstanceId(),
        title: "Agent QA run",
        target,
        view: "studio",
        status: "running",
        detail: "Planning, running and verifying test cases",
        startTime: Date.now(),
      },
    ]);
    const launchAt = Date.now();
    setLaunchStartedAt(launchAt);
    setStages(buildStages((idx) => (idx === 0 ? "running" : "standby")).map((st) => (st.status === "running" ? { ...st, observedStartedAt: launchAt } : st)));

    // Cosmetic progress only (the run endpoint is synchronous); cleared as soon as the
    // request settles and on unmount.
    stageTimers.current.push(
      window.setTimeout(() => {
        const at = Date.now();
        setStages((prev) => applyStageStatuses(prev, { 0: "succeeded", 1: "running" }, at));
      }, 800),
      window.setTimeout(() => {
        const at = Date.now();
        setStages((prev) => applyStageStatuses(prev, { 0: "succeeded", 1: "succeeded", 2: "running" }, at));
      }, 1500)
    );

    const failLaunch = (message: string) => {
      clearStageTimers();
      // Every stage that had started is marked failed; untouched stages stay on standby.
      const failAt = Date.now();
      setStages((prev) =>
        prev.map((s) =>
          s.status === "standby"
            ? s
            : { ...s, status: "failed" as const, observedEndedAt: failAt }
        )
      );
      setActiveTasks((prev) =>
        prev.map((t) => (t.id === "agent_swarm" ? { ...t, status: "failed", detail: message } : t))
      );
      notify(message);
    };

    try {
      const directivesBytes = directivesByteLength(directives);
      if (directivesBytes > 32768) {
        failLaunch(`Agent directives are ${directivesBytes.toLocaleString()} bytes, which exceeds the 32,768 bytes limit. Please shorten your directives.`);
        return;
      }

      const payload = {
        target,
        spec_url: specUrl || null,
        directives,
        profile,
        max_steps: maxSteps,
        thinking,
        model_tier: modelTier,
        thinking_budget_tokens: thinkingBudget,
      };

      const r = await apiRequest<AgentRunRecord & { report?: AgentRunRecord }>("/api/agent/run", {
        method: "POST",
        json: payload,
        label: "Agent run",
      });
      clearStageTimers();

      if (!r.ok) {
        failLaunch(r.error);
        return;
      }
      const rep = r.data?.report ?? r.data;
      if (!rep) {
        failLaunch("Agent run failed: the backend returned an empty response.");
        return;
      }

      await handleLoadRun(rep);

      if (rep.status === "failed" || rep.error) {
        failLaunch(`Agent run failed: ${rep.error || "the backend reported status \"failed\""}`);
        return;
      }

      if (rep.status === "cancelled") {
        // Stopped on request: partial results are loaded, but this is neither a failure nor a finished gate run.
        setStages((prev) =>
          prev.map((s) =>
            s.status === "running"
              ? { ...s, status: "standby" as const, observedStartedAt: undefined, observedEndedAt: undefined }
              : s
          )
        );
        setActiveTasks((prev) =>
          prev.map((t) =>
            t.id === "agent_swarm" ? { ...t, status: "cancelled", detail: "Cancelled. Partial results only" } : t
          )
        );
        notify("Agent run was cancelled. Partial results are shown; no gate decision was made.", "info");
        refreshLists();
        return;
      }

      const doneAt = Date.now();
      setStages((prev) =>
        prev.map((s) => ({ ...s, status: "succeeded" as const, observedEndedAt: s.observedEndedAt ?? doneAt }))
      );
      setActiveTasks((prev) =>
        prev.map((t) =>
          t.id === "agent_swarm"
            ? { ...t, status: "completed", detail: "Done. The evidence ledger is ready" }
            : t
        )
      );
      refreshLists();
    } catch (err) {
      failLaunch(`Agent run failed: ${errorText(err)}`);
    } finally {
      setIsRunning(false);
    }
  }

  async function handleRetestCase(tc: TestCaseResult) {
    const r = await apiRequest<RawCaseResult>("/api/agent/retest", {
      method: "POST",
      json: {
        target,
        case: {
          id: tc.id,
          title: tc.title,
          component: tc.component,
          method: tc.method,
          technique: tc.technique,
          input_hint: "Interactive verification",
          payload: tc.request_payload || null,
          expected_behavior: tc.assertion_details || "Valid response",
          expected_status: tc.response_status || 200,
          risk_level: "medium",
        },
        run_id: currentRunId || null,
      },
      label: "Retest",
    });

    if (!r.ok) {
      notify(r.error);
      return;
    }
    if (!r.data) {
      notify("Retest returned no result.");
      return;
    }
    const result = r.data;
    setTestCases((prev) => prev.map((item) => (item.id === tc.id ? mergeRetestResult(item, result) : item)));
  }

  async function handleLoadRun(run: AgentRunRecord | null | undefined) {
    if (!run) return;
    const seq = ++loadSeq.current;

    // Reset every piece of result state first so nothing from the previous run can leak into this one.
    setTestCases([]);
    setThreats([]);
    setEvidenceLedger(null);
    setDefectCount(null);
    setUiAudit({ uiUxRating: null, lighthouse: null, crossBrowser: null });
    setDiscoveredData(null);

    const id = getRunId(run);
    updateCurrentRunId(id);
    if (run.target) setTarget(run.target);

    // If shallow summary, fetch full report details
    let fullRun: AgentRunRecord = run;
    if (id && (!run.executed_results || run.executed_results.length === 0) && (!run.steps || run.steps.length === 0)) {
      const r = await apiRequest<AgentRunRecord>(`/api/agent/runs/${encodeURIComponent(id)}`, {
        label: `Loading run ${id}`,
      });
      if (r.ok && r.data) fullRun = r.data;
      else notify(r.ok ? `Loading run ${id} failed: empty response. Showing the summary only.` : `${r.error} Showing the summary only.`);
    }

    // A newer load started while we were fetching: drop this one.
    if (seq !== loadSeq.current) return;

    setTestCases(runCases(fullRun));

    const routes = fullRun.discovered_routes ?? [];
    if (routes.length > 0) {
      setDiscoveredData({
        target: fullRun.target ?? run.target ?? "",
        is_spa: routes.some((r) => r.is_spa_shell),
        app_architecture: fullRun.app_architecture,
        framework: fullRun.framework,
        detected_tech: fullRun.detected_tech,
        count: routes.length,
        routes,
      });
    }

    setThreats(runThreats(fullRun));
    setDefectCount(runDefectCount(fullRun));
    // UI/UX sections come from the nested `qa` object; null sections render "did not run".
    setUiAudit(runUiAudit(fullRun));

    // Evidence ledger: only what the backend reported. No default score, verdict or pillar text.
    setEvidenceLedger(buildLedger(fullRun));
  }

  function handleLoadIntoStudio(run: AgentRunRecord) {
    handleLoadRun(run);
    setActiveView("studio");
  }

  const handleOpenAgentQueueTask = useCallback(
    (task: SectionTask) => {
      if (task.linked_run_id) {
        const match = runsHistory.find((r) => getRunId(r) === task.linked_run_id);
        void handleLoadRun(match ?? ({ id: task.linked_run_id, run_id: task.linked_run_id } as AgentRunRecord));
      }
      refreshLists();
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [runsHistory, refreshLists]
  );

  const agentQueue = useSectionQueue("agent_studio", handleOpenAgentQueueTask);

  async function handleQueueAgentTask() {
    const trimmed = target.trim();
    if (!trimmed) {
      notify("Enter a target URL before queueing an agent task.", "error");
      return;
    }
    setIsQueueingAgent(true);
    const enqueued = await agentQueue.enqueue({
      title: `Agent QA · ${trimmed}`,
      target: trimmed,
      kind: "agent_qa",
      payload: {
        spec_url: specUrl || null,
        custom_instructions: directives,
        profile,
        max_steps: maxSteps,
        thinking,
        model_tier: modelTier,
        thinking_budget_tokens: thinkingBudget,
      },
    });
    setIsQueueingAgent(false);
    if (enqueued) {
      notify(`Queued Agent QA task for ${trimmed}.`, "info");
    }
  }

  async function handleOrchestrateAllSections() {
    const trimmed = target.trim();
    if (!trimmed) {
      notify("Enter a target URL before orchestrating all sections.", "error");
      return;
    }
    setIsOrchestratingAll(true);
    const r = await apiRequest<{ dispatched?: unknown[] }>("/api/agent/orchestrate-sections", {
      method: "POST",
      json: {
        target: trimmed,
        profile,
        directives,
      },
      label: "Orchestrate all sections",
    });
    setIsOrchestratingAll(false);
    if (!r.ok) {
      notify(r.error, "error");
      return;
    }
    const count = Array.isArray(r.data?.dispatched) ? r.data.dispatched.length : 4;
    notify(
      `Agent simultaneous run started across ${count} sections — only Agents can run across all sections simultaneously.`,
      "info"
    );
    void agentQueue.refresh();
  }

  async function handleDeleteRun(runId: string) {
    const r = await apiRequest<unknown>(`/api/agent/runs/${encodeURIComponent(runId)}`, {
      method: "DELETE",
      label: "Delete run",
    });
    if (!r.ok) {
      notify(r.error);
      return;
    }
    // The list is cached, so drop the cache and let the backend confirm the deletion.
    invalidate(CACHE_KEYS.runs);
    refreshLists();
    // The deleted run can no longer be signed off.
    if (currentRunIdRef.current === runId) updateCurrentRunId(null);
  }

  function handleNetworkRunningChange(running: boolean, detail: string, failed = false) {
    if (running) {
      setActiveTasks((prev) => [
        ...prev.filter((t) => t.id !== "network_test"),
        {
          id: "network_test",
          instanceId: newTaskInstanceId(),
          title: "Network lab",
          target,
          view: "network_lab",
          status: "running",
          detail,
          startTime: Date.now(),
        },
      ]);
    } else {
      setActiveTasks((prev) =>
        prev.map((t) =>
          t.id === "network_test"
            ? { ...t, status: failed ? "failed" : "completed", detail }
            : t
        )
      );
    }
  }

  // Dismissal is by task instance, so a stale timer or click can never remove a relaunched task of the same type.
  /**
   * Mirrors a Toolbox install/uninstall/update-check into the floating task widget. The view
   * reports the same `key` for one operation twice (queued, then settled), so a settled signal
   * updates the row it started instead of stacking a second one.
   */
  function handleToolboxTaskChange(signal: ToolboxTaskSignal) {
    const id = `toolbox_${signal.key}`;
    setActiveTasks((prev) => {
      const existing = prev.find((t) => t.id === id && t.status === "running");
      if (signal.status === "running") {
        if (existing) {
          return prev.map((t) => (t === existing ? { ...t, detail: signal.detail, title: signal.title } : t));
        }
        return [
          ...prev.filter((t) => t.id !== id),
          {
            id,
            instanceId: newTaskInstanceId(),
            title: signal.title,
            target: "toolbox",
            view: "toolbox" as SaaSViewMode,
            status: "running" as const,
            detail: signal.detail,
            startTime: Date.now(),
          },
        ];
      }
      const finished = { status: signal.status === "failed" ? ("failed" as const) : ("completed" as const) };
      if (!existing) return prev;
      return prev.map((t) => (t === existing ? { ...t, ...finished, detail: signal.detail, title: signal.title } : t));
    });
  }

  function handleDismissTask(instanceId: string) {
    setActiveTasks((prev) => prev.filter((t) => t.instanceId !== instanceId));
  }

  /** Resolves to an error message when the sign-off failed (state is NOT changed), or null on success. */
  async function handleSignOff(action: SignOffAction, operator: string, notes: string): Promise<string | null> {
    const runId = currentRunIdRef.current;
    if (!runId) return "No stored run is loaded, so there is nothing to sign off.";
    if (action === "approve" && !canApproveVerdict(ledgerVerdict(evidenceLedger))) {
      return "Only a GO or CONDITIONAL_GO run can be approved for deployment. A NO_GO run can only be blocked.";
    }
    const seq = loadSeq.current;

    const r = await apiRequest<AgentRunRecord>(`/api/agent/runs/${encodeURIComponent(runId)}/${action}`, {
      method: "POST",
      json: { user: operator, notes },
      label: action === "approve" ? "Approve" : "Reject",
    });
    if (!r.ok) return r.error;

    // The backend recorded a sign-off: refresh the lists whatever is on screen now.
    refreshLists();

    // Only the status the backend echoed back is shown; never the action that was clicked.
    const confirmedStatus = confirmedSignOffStatus(r.data?.approval_status);
    if (!confirmedStatus) {
      return "The backend did not confirm the sign-off status, so the review state was not changed. Reload the run to check it.";
    }

    // The operator switched to another run (or reloaded) while the request was in flight: the result
    // belongs to the run it was sent for, so it must not touch what is displayed now.
    if (currentRunIdRef.current !== runId || loadSeq.current !== seq) {
      notify(`Run ${runId} was ${confirmedStatus}. Open it again to see the updated review state.`, "info");
      return null;
    }

    const confirmed = r.data;
    setEvidenceLedger((prev) =>
      prev
        ? {
            ...prev,
            approval_status: confirmedStatus.toUpperCase(),
            approved_by: strOrNull(confirmed?.approved_by) ?? undefined,
            approval_notes: strOrNull(confirmed?.approval_notes) ?? undefined,
          }
        : prev
    );
    return null;
  }

  // Number shown as the Studio rail dot: floating tasks still executing plus the agent run.
  const runningTaskCount =
    activeTasks.filter((t) => t.status === "running").length + (isRunning ? 1 : 0);

  return (
    <div className="rh-shell flex h-dvh w-screen overflow-hidden bg-rh-bg text-rh-text">
      {/* Left rail: every view, one click or one g-chord away at every width. */}
      <NavRail
        activeView={activeView}
        onViewChange={(view) => {
          setActiveView(view);
          setDrawerOpen(false);
        }}
        collapsed={railCollapsed}
        onToggleCollapsed={toggleRail}
        runningAgentTasks={runningTaskCount}
        scansCount={scansCount}
        asDrawer={compactNav}
        drawerOpen={drawerOpen}
        onCloseDrawer={() => setDrawerOpen(false)}
      />
      {/* Phone drawer scrim: tapping outside the rail returns you to the view. */}
      {compactNav && drawerOpen ? (
        <div
          className="fixed inset-0 z-30 bg-rh-overlay"
          data-testid="nav-drawer-scrim"
          onClick={() => setDrawerOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      {/* The rest of the shell: a thin topbar above the view stack, which keeps its old
          column-flex layout so none of the persistent mounts below need to change. */}
      <div className="rh-main flex min-w-0 flex-1 flex-col">
      <Header
        currentTarget={target}
        onTargetClick={() => setActiveView("studio")}
        onOpenNav={() => setDrawerOpen(true)}
        showNavButton={compactNav}
        onOpenCommands={() => setPaletteOpen(true)}
        modifierKey={mod}
      />

      {/* Offline notice + the browser's own Install affordance (PWA). */}
      <PwaControls />

      {/* API-token prompt (after a 401) and error notices */}
      <GlobalNotices />

      {/*
        Stale-chunk resilience (A4): every view lives in this region, and a view that lazily pulls in
        a bundle is the one thing that dies when a redeploy replaces the hashed chunks. The boundary
        says "ReadyHai was updated while this page was open" and hands over a working Reload instead of
        leaving a dead panel; resetKey follows activeView, so switching views clears it. Any error that
        is NOT a bundle-load failure still gets its own wording, so a real bug is never blamed on an
        update. The shell (rail, topbar, palette, drawer, notices, floating widget) stays outside: it
        must keep working while a view is down.
      */}
      <ChunkErrorBoundary
        resetKey={activeView}
        region={`the ${NAV_ITEMS.find((item) => item.view === activeView)?.label ?? "current view"}`}
      >
      {/* 0. Dashboard: release gate first. Read-only and cache-fed, so it is safe to mount always. */}
      <div className={`min-h-0 flex-1 overflow-y-auto ${activeView === "dashboard" ? "flex flex-col" : "hidden"}`}>
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <DashboardView
            onSelectRun={(id) => {
              const run = runsHistory.find((r) => getRunId(r) === id);
              if (run) handleLoadIntoStudio(run);
            }}
            onSelectScan={() => setActiveView("scans_history")}
            onOpenView={(view) => setActiveView(view as SaaSViewMode)}
          />
        </div>
      </div>

      {/* 1. Agent studio (persistent background mount) */}
      <div className={`min-h-0 flex-1 overflow-hidden ${activeView === "studio" ? "flex flex-col" : "hidden"}`}>
        {/*
          Layout: below 1024px the two columns stack and the page scrolls once (this <main>).
          From 1024px up the page itself never scrolls: each column is a flex column with min-h-0
          and scrolls inside its own panel. min-h-0 is lg-only on purpose: on a grid item in a
          fixed-height grid it would let the stacked rows shrink and overlap.
        */}
        <main className="relative grid min-h-0 w-full flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-12 lg:grid-rows-1 lg:overflow-hidden">
          {/* Left: command center. Mode tabs pinned top, Run agent pinned bottom, controls scroll between. */}
          <div className="flex flex-col lg:col-span-5 lg:min-h-0 lg:overflow-y-auto">
            <div className="flex flex-col lg:min-h-[24rem] lg:flex-1 lg:[&>*]:min-h-0 lg:[&>*]:flex-1">
              <Composer
                target={target}
                setTarget={setTarget}
                specUrl={specUrl}
                setSpecUrl={setSpecUrl}
                directives={directives}
                setDirectives={setDirectives}
                profile={profile}
                setProfile={setProfile}
                maxSteps={maxSteps}
                setMaxSteps={setMaxSteps}
                onDiscover={handleDiscover}
                isDiscovering={isDiscovering}
                onCrawl={handleCrawl}
                isCrawling={isCrawling}
                discoveredData={discoveredData}
                onLaunch={handleLaunch}
                isRunning={isRunning}
                thinking={thinking}
                setThinking={setThinking}
                modelTier={modelTier}
                setModelTier={setModelTier}
                thinkingBudget={thinkingBudget}
                setThinkingBudget={setThinkingBudget}
                onOpenAgentHistory={() => setActiveView("agent_history")}
                onQueueTask={handleQueueAgentTask}
                onOrchestrateAll={handleOrchestrateAllSections}
                isQueueing={isQueueingAgent}
                isOrchestrating={isOrchestratingAll}
              />
            </div>
          </div>

          {/* Right: workspace. Pipeline, release gate, then the evidence tabs. */}
          <div className="flex flex-col gap-3 lg:col-span-7 lg:min-h-0 lg:overflow-y-auto">
            <ToolCallList
              stages={stages}
              verdict={ledgerVerdict(evidenceLedger)}
              stats={{
                discovery: discoveredData ? `${discoveredData.routes.length} routes` : undefined,
                execute: testCases.length > 0 ? `${testCases.length} cases` : undefined,
              }}
            />
            <div
              className={
                activeView === "studio"
                  ? "grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch"
                  : undefined
              }
            >
              <div className={activeView === "studio" ? "xl:col-span-5 [&>*]:h-full" : undefined}>
                <RunBudgetsStrip
                  isRunning={isRunning}
                  maxSteps={maxSteps}
                  modelTier={modelTier}
                  thinking={thinking}
                  thinkingBudget={thinkingBudget}
                  directivesBytes={directivesByteLength(directives)}
                  startedAt={launchStartedAt}
                  caseCount={testCases.length}
                />
              </div>
              {activeView === "studio" && (
                <div className="xl:col-span-7 [&>*]:h-full">
                  <AgentAllSectionsPanel defaultTarget={target} />
                </div>
              )}
            </div>

            {evidenceLedger && (
              <ApprovalCard
                key={currentRunId ?? "no-run"}
                runId={currentRunId}
                evidenceLedger={evidenceLedger}
                defectCount={defectCount}
                onSignOff={handleSignOff}
              />
            )}

            <SectionTaskQueuePanel
              section="agent_studio"
              sectionLabel="Agent Studio"
              queue={agentQueue.queue}
              running={agentQueue.running}
              history={agentQueue.history}
              policy={agentQueue.policy}
              paused={agentQueue.paused}
              onReorder={agentQueue.reorder}
              onSetPosition={agentQueue.setPosition}
              onTogglePause={agentQueue.togglePause}
              onBatchEnqueue={agentQueue.enqueue}
              onRemove={agentQueue.remove}
              onRefresh={() => void agentQueue.refresh()}
              onOpenTask={handleOpenAgentQueueTask}
              defaultKind="agent_run"
              compact
            />

            {/* SideCanvas fills its parent (h-full), so this wrapper gives it a definite height. */}
            <div className="flex min-h-[28rem] flex-1 flex-col lg:min-h-[24rem] [&>*]:min-h-0 [&>*]:flex-1">
              <SideCanvas
                testCases={testCases}
                discoveredRoutes={discoveredData?.routes || []}
                threats={threats}
                evidenceLedger={evidenceLedger}
                isSpa={discoveredData?.is_spa ?? false}
                appArchitecture={discoveredData?.app_architecture}
                onRetestCase={handleRetestCase}
                runsHistory={runsHistory}
                onLoadRun={handleLoadRun}
                onDeleteRun={handleDeleteRun}
                onCrawlSite={handleCrawl}
                isCrawling={isCrawling}
                onTestEndpoint={handleTestEndpoint}
                onOpenAgentHistory={() => setActiveView("agent_history")}
                uiUxRating={uiAudit.uiUxRating}
                lighthouse={uiAudit.lighthouse}
                crossBrowser={uiAudit.crossBrowser}
              />
            </div>
          </div>
        </main>
      </div>

      {/* 2. Agent run history (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "agent_history" ? "flex flex-col" : "hidden"}`}>
        <AgentHistoryView
          onLoadRunInStudio={handleLoadIntoStudio}
          onRetestCase={handleRetestCase}
          onBackToStudio={() => setActiveView("studio")}
        />
      </div>

      {/* 2.5. UI & UX testing studio (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "ui_ux" ? "flex flex-col" : "hidden"}`}>
        <UiUxStudioView initialTarget={target} onSelectTarget={setTarget} />
      </div>

      {/* 3. Scans history (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "scans_history" ? "flex flex-col" : "hidden"}`}>
        <ScansHistoryView
          onSelectTarget={(t) => {
            setTarget(t);
            setActiveView("studio");
          }}
        />
      </div>

      {/* 4. Network lab (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "network_lab" ? "flex flex-col" : "hidden"}`}>
        <NetworkLabView
          initialTarget={target}
          onRunningChange={handleNetworkRunningChange}
          ledgerScore={
            isGateVerdict(ledgerVerdict(evidenceLedger)) ? ledgerScore(evidenceLedger) : null
          }
        />
      </div>

      {/* 5. Vulns (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "vulns" ? "flex flex-col" : "hidden"}`}>
        <VulnsView />
      </div>

      {/* 5.5. Toolbox (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "toolbox" ? "flex flex-col" : "hidden"}`}>
        <ToolboxView onTaskChange={handleToolboxTaskChange} />
      </div>

      {/* 6. Fleet trends (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "trends" ? "flex flex-col" : "hidden"}`}>
        <TrendsView />
      </div>

      {/* 7. Settings (persistent background mount) */}
      <div className={`flex-1 min-h-0 overflow-hidden ${activeView === "settings" ? "flex flex-col" : "hidden"}`}>
        <SettingsView onBackToStudio={() => setActiveView("studio")} />
      </div>
      </ChunkErrorBoundary>

        {/* ? opens the same key list the Dashboard footer shows, as a card: below xl the
            footer strip is hidden, so without this the keys would be undiscoverable there. */}
        <div
          id="key-legend-popover"
          hidden
          className="fixed bottom-4 left-4 z-[60] w-80 rounded-md border border-rh-line bg-rh-surface p-3 text-xs shadow-lg"
        >
          <KeyLegend label="Shortcuts" className="flex-wrap gap-y-2" extra={[paletteLegendItem(mod)]} />
        </div>

        {/* 7b. Command palette (Finalist phase 4): ⌘K/Ctrl+K opens the Go/Run/Triage menu.
            Rendered after the views so it is always in the last stacking context that owns it. */}
        {paletteOpen ? (
          <CommandPalette onClose={() => setPaletteOpen(false)} ctx={paletteCtx} />
        ) : null}

        {/* 8. Floating task status window */}
        <FloatingTaskWidget
          tasks={activeTasks}
          currentView={activeView}
          onJumpToView={(view) => setActiveView(view)}
          onDismiss={handleDismissTask}
        />
      </div>
    </div>
  );
}
