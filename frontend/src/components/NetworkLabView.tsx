"use client";

import { useState, useEffect, useCallback } from "react";
import { Activity, ListPlus } from "lucide-react";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import { copyTextSafely } from "@/lib/clipboard";
import { useSectionQueue } from "@/lib/sectionQueue";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";
import { ViewSubbar } from "./ViewSubbar";
import type { SectionTask } from "@/types/sectionQueue";
import {
  deepAuditKey,
  isDeepAuditFresh,
  readDeepAuditCache,
  writeDeepAuditCache,
  type DeepAuditEntry,
} from "@/lib/deepAuditCache";
import type {
  RegressRequest,
  RegressReport,
  IterationResult,
  CurlTestResponse,
  DeepAuditReport,
  MultiRegionReport,
  PrCommentResponse,
} from "@/types/network";
import {
  exportHar,
  LAB_PAD_X,
  LabHeader,
  RegressConfigPanel,
  RegressResultsView,
  DeepAuditView,
  MultiRegionView,
  PrGateView,
  CurlProbeCard,
} from "./network-lab";

export interface NetworkLabViewProps {
  initialTarget?: string;
  /** `failed` is true when the run ended in an error rather than a result. */
  onRunningChange?: (running: boolean, detail: string, failed?: boolean) => void;
  /** Score of the currently loaded agent run's evidence ledger, or null when there is no real one. */
  ledgerScore?: number | null;
}

export function NetworkLabView({
  initialTarget = "https://example.com",
  onRunningChange,
  ledgerScore = null,
}: NetworkLabViewProps) {
  // Mode selection
  const [activeTab, setActiveTab] = useState<"regress" | "deep_audit" | "multi_region" | "pr_gate">("regress");

  // Common target
  const [target, setTarget] = useState(initialTarget);
  const targetKey = deepAuditKey(target);
  const [timeoutMs, setTimeoutMs] = useState(5000);

  // Keep target in sync when initialTarget changes from outside. This uses the
  // React-recommended "adjust state during render" pattern rather than an
  // effect + setState, which would cause an extra cascading render.
  const [prevInitialTarget, setPrevInitialTarget] = useState(initialTarget);
  if (initialTarget !== prevInitialTarget) {
    setPrevInitialTarget(initialTarget);
    if (initialTarget.trim()) {
      setTarget(initialTarget.trim());
    }
  }

  // Regressive test configuration
  const [method, setMethod] = useState("GET");
  const [iterations, setIterations] = useState(10);
  const [isCustomIterations, setIsCustomIterations] = useState(false);
  const [throttleProfile, setThrottleProfile] = useState("unthrottled");
  const [customLatency] = useState(120);
  // Never toggled from the UI (the lab always asks for separate sessions); the setter was
  // dead code, so the state is a constant, same idiom as `customLatency` above.
  const [separateSessions] = useState(true);
  const [delayBetweenMs, setDelayBetweenMs] = useState(25);
  const [customHeaders, setCustomHeaders] = useState("");
  const [showAdvancedHeaders, setShowAdvancedHeaders] = useState(false);
  const [customPayload] = useState("");

  // Regressive Results
  const [isRegressRunning, setIsRegressRunning] = useState(false);
  const [regressReport, setRegressReport] = useState<RegressReport | null>(null);
  const [selectedIteration, setSelectedIteration] = useState<IterationResult | null>(null);

  // Deep Audit Results
  const [isDeepAuditRunning, setIsDeepAuditRunning] = useState(false);
  const [deepAuditEntries, setDeepAuditEntries] = useState<Record<string, DeepAuditEntry>>({});
  const deepAuditEntry: DeepAuditEntry | null = deepAuditEntries[targetKey] ?? null;
  const deepAuditReport: DeepAuditReport | null = deepAuditEntry?.report ?? null;
  const [deepAuditError, setDeepAuditError] = useState<string | null>(null);
  const [showRemediation, setShowRemediation] = useState(false);

  // Restore this target's cached deep audit when the target changes
  useEffect(() => {
    let cancelled = false;
    queueMicrotask(() => {
      if (cancelled) return;
      const cached = readDeepAuditCache(targetKey);
      if (cached) setDeepAuditEntries((prev) => (prev[targetKey] ? prev : { ...prev, [targetKey]: cached }));
    });
    return () => {
      cancelled = true;
    };
  }, [targetKey]);

  // cURL Runner & Multi-Region
  const [isCurlRunning, setIsCurlRunning] = useState(false);
  const [curlResult, setCurlResult] = useState<CurlTestResponse | null>(null);
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const [isMultiRegionRunning, setIsMultiRegionRunning] = useState(false);
  const [multiRegionReport, setMultiRegionReport] = useState<MultiRegionReport | null>(null);

  // PR Comment Entry
  const [prCommentEntry, setPrCommentEntry] = useState<{
    key: string;
    auditTs: number;
    data: PrCommentResponse;
  } | null>(null);
  const [prLoadingKey, setPrLoadingKey] = useState<string | null>(null);
  const prCommentData =
    prCommentEntry && prCommentEntry.key === targetKey && prCommentEntry.auditTs === deepAuditEntry?.ts
      ? prCommentEntry.data
      : null;
  const isPrCommentLoading = prLoadingKey === targetKey;

  const [labError, setLabError] = useState<string | null>(null);
  const [probeIp, setProbeIp] = useState<string | null>(null);
  const [isQueueingNetwork, setIsQueueingNetwork] = useState(false);
  const tokenVersion = useApiTokenVersion();

  const loadNetworkTaskReport = useCallback(async (task: SectionTask) => {
    if (task.status !== "done") return;
    const res = await apiRequest<{ task?: SectionTask; result?: unknown }>(
      `/api/sections/network_lab/tasks/${encodeURIComponent(task.id)}/report/json`,
      { label: "Load network task report" }
    );
    if (!res.ok || !res.data) {
      if (!res.ok) notify(res.error, "error");
      return;
    }
    const result = res.data.result;
    if (!result || typeof result !== "object") return;

    if (task.kind === "network_deep_audit") {
      const rep = result as DeepAuditReport;
      const key = deepAuditKey(rep.target || task.target);
      const entry: DeepAuditEntry = { key, ts: Date.now(), report: rep };
      setDeepAuditEntries((prev) => ({ ...prev, [key]: entry }));
      writeDeepAuditCache(entry);
      if (rep.target || task.target) setTarget(rep.target || task.target);
      setActiveTab("deep_audit");
    } else if (task.kind === "network_multi_region") {
      setMultiRegionReport(result as MultiRegionReport);
      if (task.target) setTarget(task.target);
      setActiveTab("multi_region");
    } else if (task.kind === "network_curl") {
      setCurlResult(result as CurlTestResponse);
      if (task.target) setTarget(task.target);
    } else {
      const rep = result as RegressReport;
      setRegressReport(rep);
      if (rep.iterations && rep.iterations.length > 0) {
        setSelectedIteration(rep.iterations[0]);
      }
      if (task.target) setTarget(task.target);
      setActiveTab("regress");
    }
  }, []);

  const networkQueue = useSectionQueue("network_lab", loadNetworkTaskReport);

  // Requester egress IP lookup
  useEffect(() => {
    let cancelled = false;
    apiRequest<{ egress_public_ip?: string }>("/api/network/requester-ip", { label: "Requester IP lookup" }).then((r) => {
      if (cancelled) return;
      setProbeIp(r.ok && r.data?.egress_public_ip ? r.data.egress_public_ip : null);
    });
    return () => {
      cancelled = true;
    };
  }, [tokenVersion]);

  const requesterIp = regressReport?.requester_ip || deepAuditReport?.requester_ip || probeIp;

  // Honest count for the subbar chip: how many measurements this view is actually
  // holding. Everything unmeasured counts as nothing, so the chip never implies data
  // that was not fetched.
  const liveProbeCount = [
    Boolean(regressReport),
    Boolean(deepAuditReport),
    Boolean(multiRegionReport),
    Boolean(curlResult),
  ].filter(Boolean).length;
  const queuedTaskCount = networkQueue.queue.length + networkQueue.running.length;

  // Header parsing helper
  const getParsedHeaders = (): Record<string, string> => {
    const res: Record<string, string> = {};
    if (!customHeaders.trim()) return res;
    for (const line of customHeaders.split("\n")) {
      const idx = line.indexOf(":");
      if (idx !== -1) {
        const k = line.substring(0, idx).trim();
        const v = line.substring(idx + 1).trim();
        if (k) res[k] = v;
      }
    }
    return res;
  };

  function validTarget(): string | null {
    const t = target.trim();
    if (!t) {
      return "Enter a target URL first (e.g. http://host.docker.internal:3000 or https://app.example.com).";
    }
    let u: URL;
    try {
      u = new URL(t);
    } catch {
      return `"${t}" is not a valid URL. Include the scheme, e.g. https://${t}.`;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return "Target must be an http:// or https:// URL.";
    }
    return null;
  }

  async function handleRunRegress() {
    const bad = validTarget();
    if (bad) {
      setLabError(bad);
      notify(bad);
      return;
    }
    setIsRegressRunning(true);
    setCurlResult(null);
    setLabError(null);
    onRunningChange?.(true, `Regressive network test (${iterations}x iterations)`);
    let failure: string | null = null;
    {
      const payload: RegressRequest = {
        target,
        method,
        headers: getParsedHeaders(),
        payload: customPayload.trim() ? customPayload.trim() : null,
        iterations,
        timeout_ms: timeoutMs,
        throttle_profile: throttleProfile,
        simulated_latency_ms: throttleProfile === "custom" ? customLatency : 0,
        separate_sessions: separateSessions,
        delay_between_ms: delayBetweenMs,
      };

      const r = await apiRequest<RegressReport>("/api/network/regress", {
        method: "POST",
        json: payload,
        label: "Regressive test",
      });

      if (r.ok && r.data) {
        setRegressReport(r.data);
        if (r.data.iterations && r.data.iterations.length > 0) {
          setSelectedIteration(r.data.iterations[0]);
        }
      } else {
        failure = r.ok ? "Regressive test failed: empty response." : r.error;
      }
    }
    if (failure) {
      setLabError(failure);
      notify(failure);
    }
    setIsRegressRunning(false);
    onRunningChange?.(false, failure ? "Regressive test failed" : `Completed ${iterations}x regressive test`, !!failure);
  }

  async function handleRunDeepAudit() {
    const bad = validTarget();
    if (bad) {
      setDeepAuditError(bad);
      notify(bad);
      return;
    }
    const auditKey = targetKey;
    setIsDeepAuditRunning(true);
    setDeepAuditError(null);
    onRunningChange?.(true, "6-pillar deep network and protocol audit");
    const r = await apiRequest<DeepAuditReport>("/api/network/deep-audit", {
      method: "POST",
      json: { target: auditKey, timeout_ms: timeoutMs },
      label: "Deep audit",
    });
    let failed = false;
    if (r.ok && r.data) {
      const entry: DeepAuditEntry = { key: auditKey, ts: Date.now(), report: r.data };
      setDeepAuditEntries((prev) => ({ ...prev, [auditKey]: entry }));
      writeDeepAuditCache(entry);
    } else {
      failed = true;
      setDeepAuditError(r.ok ? "Deep audit failed: empty response." : r.error);
    }
    setIsDeepAuditRunning(false);
    onRunningChange?.(false, failed ? "6-pillar deep protocol audit failed" : "Completed 6-pillar deep protocol audit", failed);
  }

  async function handleRunCurl() {
    const bad = validTarget();
    if (bad) {
      setLabError(bad);
      notify(bad);
      return;
    }
    setIsCurlRunning(true);
    setLabError(null);
    const r = await apiRequest<CurlTestResponse>("/api/network/curl", {
      method: "POST",
      json: {
        target,
        method,
        headers: getParsedHeaders(),
        payload: customPayload.trim() ? customPayload.trim() : null,
        timeout_ms: timeoutMs,
      },
      label: "cURL probe",
    });
    if (r.ok && r.data) {
      setCurlResult(r.data);
    } else {
      const msg = r.ok ? "cURL probe failed: empty response." : r.error;
      setLabError(msg);
      notify(msg);
    }
    setIsCurlRunning(false);
  }

  async function handleRunMultiRegion() {
    const bad = validTarget();
    if (bad) {
      setLabError(bad);
      notify(bad);
      return;
    }
    setIsMultiRegionRunning(true);
    setLabError(null);
    onRunningChange?.(true, `Probing 4-region edge mesh (${target})`);
    const r = await apiRequest<MultiRegionReport>("/api/network/multi-region", {
      method: "POST",
      json: { target, timeout_ms: timeoutMs },
      label: "Multi-region probe",
    });
    let failed = false;
    if (r.ok && r.data) {
      setMultiRegionReport(r.data);
    } else {
      failed = true;
      const msg = r.ok ? "Multi-region probe failed: empty response." : r.error;
      setLabError(msg);
      notify(msg);
    }
    setIsMultiRegionRunning(false);
    onRunningChange?.(false, failed ? "4-region edge mesh probe failed" : "Completed 4-region edge mesh probe", failed);
  }

  async function handleFetchPrComment() {
    if (!deepAuditEntry) {
      setLabError(`Run the 6-pillar protocol audit for ${targetKey || "this target"} first: the PR comment needs its measured verdict and score.`);
      return;
    }
    if (!isDeepAuditFresh(deepAuditEntry)) {
      setLabError(
        `The 6-pillar audit for ${targetKey} is from ${new Date(deepAuditEntry.ts).toLocaleString()} and is too old to post. Re-run it first.`
      );
      return;
    }
    const { key, ts, report } = deepAuditEntry;
    setPrLoadingKey(key);
    setLabError(null);
    const r = await apiRequest<PrCommentResponse>("/api/github/pr-comment", {
      method: "POST",
      json: {
        target: key,
        verdict: report.overall_verdict,
        score: report.health_score,
      },
      label: "PR comment",
    });
    if (r.ok && r.data) {
      setPrCommentEntry({ key, auditTs: ts, data: r.data });
    } else {
      const msg = r.ok ? "PR comment failed: empty response." : r.error;
      setLabError(msg);
      notify(msg);
    }
    setPrLoadingKey((cur) => (cur === key ? null : cur));
  }

  function handleExportHar() {
    if (!regressReport || regressReport.iterations.length === 0) {
      const msg = "Nothing to export: run a regressive test first (the HAR is built from its measured iterations).";
      setLabError(msg);
      notify(msg);
      return;
    }
    exportHar(regressReport, method);
  }

  const copyToClipboard = async (text: string, id: string) => {
    if (!(await copyTextSafely(text))) return;
    setCopiedText(id);
    setTimeout(() => setCopiedText(null), 2000);
  };

  async function handleQueueNetworkTask(kindOverride?: "network_regress" | "network_deep_audit" | "network_multi_region" | "network_curl") {
    const bad = validTarget();
    if (bad) {
      setLabError(bad);
      notify(bad, "error");
      return;
    }
    const effectiveKind =
      kindOverride ??
      (activeTab === "deep_audit"
        ? "network_deep_audit"
        : activeTab === "multi_region"
          ? "network_multi_region"
          : "network_regress");

    const titleMap: Record<typeof effectiveKind, string> = {
      network_regress: `Regress (${iterations}x ${method}) · ${target}`,
      network_deep_audit: `6-pillar deep audit · ${targetKey}`,
      network_multi_region: `4-region edge mesh · ${target}`,
      network_curl: `cURL probe (${method}) · ${target}`,
    };

    const payloadMap: Record<typeof effectiveKind, Record<string, unknown>> = {
      network_regress: {
        target,
        method,
        headers: getParsedHeaders(),
        payload: customPayload.trim() ? customPayload.trim() : null,
        iterations,
        timeout_ms: timeoutMs,
        throttle_profile: throttleProfile,
        simulated_latency_ms: throttleProfile === "custom" ? customLatency : 0,
        separate_sessions: separateSessions,
        delay_between_ms: delayBetweenMs,
      },
      network_deep_audit: { target: targetKey, timeout_ms: timeoutMs },
      network_multi_region: { target, timeout_ms: timeoutMs },
      network_curl: {
        target,
        method,
        headers: getParsedHeaders(),
        payload: customPayload.trim() ? customPayload.trim() : null,
        timeout_ms: timeoutMs,
      },
    };

    setIsQueueingNetwork(true);
    setLabError(null);
    const enqueued = await networkQueue.enqueue({
      title: titleMap[effectiveKind],
      target: effectiveKind === "network_deep_audit" ? targetKey : target,
      kind: effectiveKind,
      payload: payloadMap[effectiveKind],
    });
    setIsQueueingNetwork(false);
    if (enqueued) {
      notify(`Added ${titleMap[effectiveKind]} to Network Lab queue`, "info");
    }
  }

  return (
    <div className="flex-1 min-h-0 flex flex-col h-full overflow-hidden bg-rh-bg text-rh-text">
      {/* Shared view subbar (REVAMP PHASE 5): Network Lab had no title line at all,
          so the tab bar below is now preceded by the same 44px bar every view uses.
          The description states what the view actually holds — measured probes against
          one target — and nothing more. */}
      <ViewSubbar
        icon={Activity}
        title="Network Lab"
        description="Measured probes against one target"
        count={liveProbeCount}
        countNoun="measured result"
        countLabel={`${liveProbeCount} of 4 probes measured`}
        aside={
          queuedTaskCount > 0 ? (
            <span className="rh-queued ml-1">
              <span className="rh-dot rh-dot--running" aria-hidden="true" />
              <span className="tabular-nums">{queuedTaskCount}</span>
              queued
            </span>
          ) : null
        }
      />

      {/* Sub-header navigation tabs */}
      <LabHeader
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        deepAuditReport={deepAuditReport}
        isDeepAuditRunning={isDeepAuditRunning}
        handleRunDeepAudit={handleRunDeepAudit}
        multiRegionReport={multiRegionReport}
        isMultiRegionRunning={isMultiRegionRunning}
        handleRunMultiRegion={handleRunMultiRegion}
        isDeepAuditFreshEntry={isDeepAuditFresh(deepAuditEntry)}
        prCommentData={prCommentData}
        isPrCommentLoading={isPrCommentLoading}
        handleFetchPrComment={handleFetchPrComment}
        target={target}
        requesterIp={requesterIp}
        copyToClipboard={copyToClipboard}
        copiedText={copiedText}
        handleExportHar={handleExportHar}
      />

      {/* Main Content Area */}
      <div
        className={`flex-1 min-h-0 ${
          activeTab === "regress"
            ? "grid grid-cols-1 xl:grid-cols-12 xl:grid-rows-1 overflow-y-auto xl:overflow-hidden"
            : "flex flex-col overflow-hidden bg-rh-bg"
        }`}
      >
        {/* Left config sidebar (regressive lab only) */}
        {activeTab === "regress" && (
          <RegressConfigPanel
            target={target}
            setTarget={setTarget}
            method={method}
            setMethod={setMethod}
            iterations={iterations}
            setIterations={setIterations}
            isCustomIterations={isCustomIterations}
            setIsCustomIterations={setIsCustomIterations}
            throttleProfile={throttleProfile}
            setThrottleProfile={setThrottleProfile}
            timeoutMs={timeoutMs}
            setTimeoutMs={setTimeoutMs}
            delayBetweenMs={delayBetweenMs}
            setDelayBetweenMs={setDelayBetweenMs}
            customHeaders={customHeaders}
            setCustomHeaders={setCustomHeaders}
            showAdvancedHeaders={showAdvancedHeaders}
            setShowAdvancedHeaders={setShowAdvancedHeaders}
            isRegressRunning={isRegressRunning}
            isCurlRunning={isCurlRunning}
            onRunRegress={handleRunRegress}
            onRunCurl={handleRunCurl}
          />
        )}

        {/* Right visualization / subtab pane */}
        <main
          className={`${
            activeTab === "regress"
              ? "xl:col-span-8 xl:min-h-0 xl:overflow-y-auto"
              : "flex-1 min-h-0 overflow-y-auto"
          } ${LAB_PAD_X} py-4 space-y-4 lg:space-y-6`}
        >
          <div className="w-full space-y-4 lg:space-y-6">
            {labError && (
              <section className="w-full max-w-full min-w-0 rounded-md border border-rh-nogo/40 bg-rh-nogo/10 px-[var(--rh-pad-panel)] py-3">
                {/* The failure names itself before it explains itself: a muted eyebrow for the
                    kind of message, then the reason the backend gave in failure ink. */}
                <p className="rh-eyebrow mb-1">Network Lab request failed</p>
                <p
                  role="alert"
                  className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere"
                >
                  {labError}
                </p>
              </section>
            )}

            {/* Queue actions for the active tab + cURL: the comp's panel-note band — a context
                line on the left, the controls it belongs to on the right, one hairline frame. */}
            {activeTab !== "pr_gate" && (
              <div className={`rounded-[10px] border border-rh-line bg-rh-raised/45 ${LAB_PAD_X} py-2 text-xs`}>
                <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
                  {isQueueingNetwork ? (
                    // A request is in flight: the note is replaced by a skeleton of exactly its
                    // shape, so the band does not jump when the enqueue answer arrives. The
                    // disabled buttons already state the wait; no new live region is added.
                    <span className="rh-skeleton h-3.5 w-56 max-w-full" aria-hidden="true" />
                  ) : (
                    <span className="min-w-0 text-rh-muted">
                      <span className="rh-eyebrow mr-2 align-middle">Queue</span>
                      Run this configuration sequentially in Network Lab without blocking.
                    </span>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      id={`btn-queue-${activeTab}`}
                      type="button"
                      disabled={isQueueingNetwork}
                      onClick={() => void handleQueueNetworkTask()}
                      className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-[6px] border border-rh-line bg-rh-bg px-3 py-1.5 text-xs font-semibold text-rh-text transition-colors hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-0"
                    >
                      <ListPlus className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
                      <span>Add to queue</span>
                    </button>
                    <button
                      id="btn-queue-curl"
                      type="button"
                      disabled={isQueueingNetwork}
                      onClick={() => void handleQueueNetworkTask("network_curl")}
                      className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-[6px] border border-rh-line bg-rh-bg px-3 py-1.5 text-xs font-medium text-rh-text transition-colors hover:bg-rh-raised disabled:cursor-not-allowed disabled:opacity-50 sm:min-h-0"
                    >
                      <ListPlus className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
                      <span>Queue cURL probe</span>
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* Nothing measured anywhere and nothing in flight: one honest empty statement for
                the whole lab, in the system's .rh-empty (dashed frame like .rh-ne). It carries no
                new affordance — the probes are still started from their own panels — and it leaves
                as soon as any probe is running or has returned a measurement. */}
            {liveProbeCount === 0 &&
              !isRegressRunning &&
              !isDeepAuditRunning &&
              !isMultiRegionRunning &&
              !isCurlRunning &&
              !labError && (
                <div className="rh-empty">
                  <p className="rh-empty__title">Nothing has been measured yet.</p>
                  <p className="rh-empty__detail">
                    No result is held for{" "}
                    <span className="break-all font-mono text-rh-text">{target || "no target set"}</span>{" "}
                    — 0 of the 4 probes (regressive, 6-pillar audit, 4-region mesh, cURL) has run.
                    Every value below is therefore shown as not evaluated, never as a zero.
                  </p>
                </div>
              )}

            {/* TAB 1: REGRESS */}
            {activeTab === "regress" && (
              <RegressResultsView
                regressReport={regressReport}
                isRegressRunning={isRegressRunning}
                selectedIteration={selectedIteration}
                setSelectedIteration={setSelectedIteration}
                copiedText={copiedText}
                copyToClipboard={copyToClipboard}
              />
            )}

            {/* TAB 2: DEEP AUDIT */}
            {activeTab === "deep_audit" && (
              <DeepAuditView
                target={target}
                setTarget={setTarget}
                isDeepAuditRunning={isDeepAuditRunning}
                deepAuditError={deepAuditError}
                deepAuditReport={deepAuditReport}
                deepAuditEntry={deepAuditEntry}
                showRemediation={showRemediation}
                setShowRemediation={setShowRemediation}
                onRunDeepAudit={handleRunDeepAudit}
              />
            )}

            {/* TAB 3: MULTI-REGION */}
            {activeTab === "multi_region" && (
              <MultiRegionView
                target={target}
                multiRegionReport={multiRegionReport}
                isMultiRegionRunning={isMultiRegionRunning}
                handleRunMultiRegion={handleRunMultiRegion}
              />
            )}

            {/* TAB 4: PR GATE */}
            {activeTab === "pr_gate" && (
              <PrGateView
                target={target}
                deepAuditReport={deepAuditReport}
                multiRegionReport={multiRegionReport}
                ledgerScore={ledgerScore}
                prCommentData={prCommentData}
                isPrCommentLoading={isPrCommentLoading}
                handleFetchPrComment={handleFetchPrComment}
                copyToClipboard={copyToClipboard}
                copiedText={copiedText}
              />
            )}

            {/* cURL diagnostic probe + Network Lab Queue / History & Reports */}
            <div
              className={
                activeTab === "regress" || curlResult
                  ? "grid grid-cols-1 gap-4 lg:grid-cols-12 items-start"
                  : undefined
              }
            >
              {(activeTab === "regress" || curlResult) && (
                <div className="min-w-0 lg:col-span-6">
                  <CurlProbeCard
                    target={target}
                    curlResult={curlResult}
                    isCurlRunning={isCurlRunning}
                    handleRunCurl={handleRunCurl}
                    copyToClipboard={copyToClipboard}
                    copiedText={copiedText}
                  />
                </div>
              )}

              <div className={activeTab === "regress" || curlResult ? "min-w-0 lg:col-span-6" : undefined}>
                <SectionTaskQueuePanel
                  section="network_lab"
                  sectionLabel="Network Lab"
                  queue={networkQueue.queue}
                  running={networkQueue.running}
                  history={networkQueue.history}
                  policy={networkQueue.policy}
                  paused={networkQueue.paused}
                  onReorder={networkQueue.reorder}
                  onSetPosition={networkQueue.setPosition}
                  onTogglePause={networkQueue.togglePause}
                  onBatchEnqueue={networkQueue.enqueue}
                  onRemove={networkQueue.remove}
                  onRefresh={() => void networkQueue.refresh()}
                  onOpenTask={(task) => void loadNetworkTaskReport(task)}
                  defaultKind="network_regress"
                  defaultPayload={{
                    method,
                    headers: getParsedHeaders(),
                    payload: customPayload.trim() ? customPayload.trim() : null,
                    iterations,
                    timeout_ms: timeoutMs,
                    throttle_profile: throttleProfile,
                    simulated_latency_ms: throttleProfile === "custom" ? customLatency : 0,
                    separate_sessions: separateSessions,
                    delay_between_ms: delayBetweenMs,
                  }}
                  compact
                />
              </div>
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
export default NetworkLabView;
