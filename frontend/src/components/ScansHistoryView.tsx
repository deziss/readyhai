"use client";

import { useState, useEffect, useMemo, useCallback } from "react";
import {
  Play,
  Globe,
  Plus,
  ShieldCheck,
  AlertTriangle,
  FileCode2,
  Download,
  ExternalLink,
  Search,
  RefreshCw,
  Trash2,
  Copy,
  Check,
  Maximize2,
  X,
  FileText,
  Layers,
  GitBranch,
  Box,
  Terminal,
  ListPlus,
} from "lucide-react";
import type { ScanSummary, ScanDetail } from "@/types/scans";
import { TimeRangeFilter, useNowTick, withinTimeRange, type TimeRangeId } from "./TimeRangeFilter";
import { TONE_LETTER, severityTone, toneChipClasses } from "@/lib/tone";
import { ViewSubbar } from "./ViewSubbar";
import { formatAge } from "./ui";
import type { SectionTask } from "@/types/sectionQueue";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import { copyTextSafely } from "@/lib/clipboard";
import { useSectionQueue } from "@/lib/sectionQueue";
import { ReportButton, ReportFrame } from "./ReportButton";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";

interface ScansHistoryViewProps {
  onSelectTarget?: (target: string) => void;
}

/**
 * Display order for the sessions list. Only `recent` (the backend's own order: newest run id first)
 * and orders over fields the list response already carries; no sort reads a field the API did not
 * send, so a sort can never invent a value.
 */
type ListSortId = "recent" | "oldest" | "findings" | "verdict";

const LIST_SORTS: ReadonlyArray<{ id: ListSortId; label: string }> = [
  { id: "recent", label: "Newest" },
  { id: "oldest", label: "Oldest" },
  { id: "findings", label: "Most findings" },
  { id: "verdict", label: "Verdict" },
];

/** Verdict rank for the "Verdict" sort: worst first, unknown last. Display-only ordering. */
const VERDICT_RANK: Record<string, number> = { FAIL: 0, WARN: 1, PASS: 2 };

/** Epoch ms for a backend timestamp, or null when it is missing or unparseable. */
function isoMs(iso: string | undefined | null): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
}

/** Elapsed wall time of a finished run, in ms; null until the backend reports `finished`. */
function elapsedMs(started: string | undefined, finished: string | undefined): number | null {
  const a = isoMs(started);
  const b = isoMs(finished);
  if (a === null || b === null || b < a) return null;
  return b - a;
}

/** 4px-rhythm duration word: `12m 22s`, `2.4s`, `—` when a bound is unknown (never a fake 0). */
function durationWord(ms: number | null): string {
  if (ms === null) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/** Absolute local time for a `title` tooltip; the honest word when the stamp is missing. */
function absoluteWord(iso: string | undefined | null): string {
  const t = isoMs(iso);
  return t === null ? "no timestamp recorded" : new Date(t).toLocaleString();
}
export function ScansHistoryView({ onSelectTarget }: ScansHistoryViewProps) {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  // Detail result is keyed by scan id, so switching scans never shows another scan's data.
  const [detailResult, setDetailResult] = useState<{ id: string; detail: ScanDetail | null; error: string | null } | null>(
    null
  );
  const [isLoadingList, setIsLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const tokenVersion = useApiTokenVersion();
  const [searchQuery, setSearchQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<"ALL" | "PASS" | "WARN" | "FAIL">("ALL");
  const [timeRange, setTimeRange] = useState<TimeRangeId>("all");
  const nowMs = useNowTick();
  const [kindFilter, setKindFilter] = useState<string>("ALL");
  // Display order only, over fields the list response already carries. "recent" leaves the array in
  // the order the backend sent it (newest run id first), which is what the view did before.
  const [listSort, setListSort] = useState<ListSortId>("recent");
  const [activeTab, setActiveTab] = useState<"findings" | "checks" | "raw">("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [categoryFilter, setCategoryFilter] = useState<string>("ALL");
  const [findingSearch, setFindingSearch] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showHtmlModal, setShowHtmlModal] = useState(false);
  const [showScanModal, setShowScanModal] = useState(false);
  const [newScanTarget, setNewScanTarget] = useState("");
  const [newScanProfile, setNewScanProfile] = useState<"quick" | "standard" | "deep">("quick");
  const [isSubmittingScan, setIsSubmittingScan] = useState(false);
  const [isQueueingScan, setIsQueueingScan] = useState(false);
  const [quickQueueTarget, setQuickQueueTarget] = useState("");
  const [quickQueueProfile, setQuickQueueProfile] = useState<"quick" | "standard" | "deep">("quick");
  const [scanSubmitError, setScanSubmitError] = useState<string | null>(null);

  // Fetch scans list
  const loadScans = useCallback(
    () =>
      apiRequest<{ scans?: ScanSummary[] }>("/api/scans?section=scans", { label: "Loading scans" }).then((r) => {
        if (r.ok && r.data) {
          const list: ScanSummary[] = r.data.scans || [];
          setScans(list);
          setListError(null);
          setSelectedScanId((cur) => cur ?? list[0]?.id ?? null);
        } else {
          setListError(r.ok ? "Loading scans failed: empty response." : r.error);
        }
        setIsLoadingList(false);
      }),
    []
  );

  // Manual refresh (button / after starting a scan): shows the spinner.
  const fetchScans = () => {
    setIsLoadingList(true);
    return loadScans();
  };

  const handleQueuedScanDone = useCallback(
    (task: SectionTask) => {
      void loadScans();
      if (task.linked_run_id) {
        setSelectedScanId(task.linked_run_id);
      }
    },
    [loadScans]
  );

  const scansQueue = useSectionQueue("scans", handleQueuedScanDone);

  const handleQueueScan = async (targetRaw: string, profile: "quick" | "standard" | "deep", fromModal = false) => {
    const trimmed = targetRaw.trim();
    if (!trimmed) {
      if (fromModal) {
        setScanSubmitError("Enter a repository URL, image, host, or web target to queue.");
      } else {
        notify("Enter a repository URL, image, host, or web target to queue.", "error");
      }
      return;
    }
    setIsQueueingScan(true);
    if (fromModal) setScanSubmitError(null);
    const enqueued = await scansQueue.enqueue({
      title: `Scan · ${trimmed}`,
      target: trimmed,
      kind: "scan",
      payload: { profile, qa_mode: false },
    });
    setIsQueueingScan(false);
    if (enqueued) {
      notify(`Queued ${profile} scan for ${trimmed}`, "info");
      if (fromModal) {
        setShowScanModal(false);
        setNewScanTarget("");
      } else {
        setQuickQueueTarget("");
      }
    }
  };

  // Auto-refresh when any scan is queued or running (silent: a 401 raises the token banner)
  useEffect(() => {
    const hasPending = scans.some((s) => s.state === "queued" || s.state === "running");
    if (!hasPending) return;
    const interval = setInterval(() => {
      loadScans();
      if (selectedScanId) {
        apiRequest<ScanDetail>(`/api/scans/${encodeURIComponent(selectedScanId)}`, { label: "Refreshing scan" }).then(
          (r) => {
            if (r.ok && r.data) setDetailResult({ id: selectedScanId, detail: r.data, error: null });
          }
        );
      }
    }, 2500);
    return () => clearInterval(interval);
  }, [scans, selectedScanId, loadScans]);

  const handleLaunchScan = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = newScanTarget.trim();
    if (!trimmed) {
      setScanSubmitError("Enter a repository URL or path, for example https://github.com/org/repo, then start the scan again.");
      return;
    }
    setIsSubmittingScan(true);
    setScanSubmitError(null);
    const enqueued = await scansQueue.enqueue({
      title: `Scan · ${trimmed}`,
      target: trimmed,
      kind: "scan",
      payload: { profile: newScanProfile, qa_mode: false },
    });
    if (!enqueued) {
      setScanSubmitError("Failed to queue scan.");
      setIsSubmittingScan(false);
      return;
    }
    notify(`Queued ${newScanProfile} scan for ${trimmed}`, "info");
    setShowScanModal(false);
    setNewScanTarget("");
    await fetchScans();
    const linkedId = enqueued[0]?.linked_run_id;
    if (linkedId) {
      setSelectedScanId(linkedId);
    }
    setIsSubmittingScan(false);
  };

  useEffect(() => {
    loadScans();
  }, [loadScans, tokenVersion]);

  // Fetch scan detail when selectedScanId changes
  useEffect(() => {
    if (!selectedScanId) return;
    let isCancelled = false;
    apiRequest<ScanDetail>(`/api/scans/${encodeURIComponent(selectedScanId)}`, {
      label: "Loading scan detail",
    }).then((r) => {
      if (isCancelled) return;
      if (r.ok && r.data) {
        setDetailResult({ id: selectedScanId, detail: r.data, error: null });
      } else {
        setDetailResult({
          id: selectedScanId,
          detail: null,
          error: r.ok ? "Scan detail was empty." : r.error,
        });
      }
    });
    return () => {
      isCancelled = true;
    };
  }, [selectedScanId, tokenVersion]);

  const currentDetail = detailResult && detailResult.id === selectedScanId ? detailResult : null;
  const selectedScanDetail: ScanDetail | null = currentDetail?.detail ?? null;
  const detailError = currentDetail?.error ?? null;
  const isLoadingDetail = !!selectedScanId && currentDetail === null;

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!confirm(`Delete scan session ${id}?`)) return;
    const r = await apiRequest<unknown>(`/api/scans/${encodeURIComponent(id)}`, {
      method: "DELETE",
      label: "Delete scan",
    });
    if (!r.ok) {
      notify(r.error);
      return;
    }
    setScans((prev) => prev.filter((s) => s.id !== id));
    if (selectedScanId === id) {
      const remaining = scans.filter((s) => s.id !== id);
      setSelectedScanId(remaining.length > 0 ? remaining[0].id : null);
    }
  };

  const handleCopy = async (text: string, id: string) => {
    if (!(await copyTextSafely(text))) return;
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const filteredScans = useMemo(() => {
    const matched = scans.filter((s) => {
      if (verdictFilter !== "ALL" && s.verdict !== verdictFilter) return false;
      if (kindFilter !== "ALL" && s.kind !== kindFilter) return false;
      if (!withinTimeRange(s.started, timeRange, nowMs)) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchTarget = s.target.toLowerCase().includes(q);
        const matchId = s.id.toLowerCase().includes(q);
        if (!matchTarget && !matchId) return false;
      }
      return true;
    });

    // Ordering is display-only. "Newest" is a no-op: the list endpoint already returns the newest
    // run first, so the default view keeps the backend's order exactly as it did before.
    if (listSort !== "recent") {
      const rank = (verdict: string) => VERDICT_RANK[String(verdict).toUpperCase()] ?? 9;
      matched.sort((a, b) => {
        switch (listSort) {
          case "oldest":
            return (isoMs(a.started) ?? 0) - (isoMs(b.started) ?? 0);
          case "findings":
            return (b.findings_count ?? 0) - (a.findings_count ?? 0);
          case "verdict":
            return rank(a.verdict) - rank(b.verdict) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
          default:
            return 0;
        }
      });
    }
    return matched;
  }, [scans, verdictFilter, kindFilter, timeRange, nowMs, searchQuery, listSort]);

  const filteredFindings = useMemo(() => {
    if (!selectedScanDetail?.findings) return [];
    return selectedScanDetail.findings.filter((f) => {
      if (severityFilter !== "ALL" && f.severity?.toLowerCase() !== severityFilter.toLowerCase()) {
        return false;
      }
      if (categoryFilter !== "ALL" && f.category?.toLowerCase() !== categoryFilter.toLowerCase()) {
        return false;
      }
      if (findingSearch.trim()) {
        const q = findingSearch.toLowerCase();
        const matchTitle = f.title?.toLowerCase().includes(q);
        const matchRule = f.rule?.toLowerCase().includes(q);
        const matchLoc = f.location?.toLowerCase().includes(q);
        const matchDet = f.detail?.toLowerCase().includes(q);
        if (!matchTitle && !matchRule && !matchLoc && !matchDet) return false;
      }
      return true;
    });
  }, [selectedScanDetail, severityFilter, categoryFilter, findingSearch]);

  const availableCategories = useMemo(() => {
    if (!selectedScanDetail?.findings) return [];
    const set = new Set<string>();
    for (const f of selectedScanDetail.findings) {
      if (f.category) set.add(f.category);
    }
    return Array.from(set);
  }, [selectedScanDetail]);

  const getSeverityBadge = (severity?: string) => {
    const s = (severity || "low").toLowerCase();
    const chip = "px-2 py-0.5 text-xs font-semibold";
    switch (s) {
      case "critical":
        return <span className={`${chip} ${toneChipClasses("nogo")}`}>Critical</span>;
      case "high":
        return <span className={`${chip} ${toneChipClasses("cond")}`}>High</span>;
      case "medium":
        return <span className={`${chip} ${toneChipClasses("cond")}`}>Medium</span>;
      case "low":
        return <span className={`${chip} ${toneChipClasses("info")}`}>Low</span>;
      default:
        return <span className={`${chip} ${toneChipClasses("neutral")}`}>{severity}</span>;
    }
  };

  const sentence = (v: string) => (v ? v.charAt(0).toUpperCase() + v.slice(1) : v);
  const focusRing = "focus-visible:outline-2 focus-visible:outline-rh-primary";

  /**
   * Comp 02 `.vchip`: a row's aggregate result as colour + solid glyph + word. The tone comes from
   * severityTone applied to the canonical value; call sites pass the backend's own status word.
   */
  const summaryChip = (value: string, word: string) => {
    const tone = severityTone(value);
    const mod = tone === "go" ? "--pass" : tone === "cond" ? "--warn" : tone === "nogo" ? "--fail" : "--neutral";
    return (
      <span className={`rh-vchip rh-vchip${mod}`}>
        <span className="g" aria-hidden="true">
          {TONE_LETTER[tone]}
        </span>
        {word}
      </span>
    );
  };

  const inputRing =
    "focus:outline-none focus-visible:border-rh-primary focus-visible:ring-1 focus-visible:ring-rh-primary";
  const criticalCount = selectedScanDetail?.findings?.filter((f) => f.severity === "critical").length || 0;

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-rh-bg overflow-hidden">
      {/* Shared view subbar: same buttons, classNames and ids, just moved into `actions`. */}
      <ViewSubbar
        icon={ShieldCheck}
        title="Scans"
        description="Static scans and SAST sessions"
        count={scans.length}
        countNoun="session"
        actions={
          <>
            <button
              type="button"
              id="btn-open-scan-modal"
              onClick={() => setShowScanModal(true)}
              className={`flex items-center gap-2 px-3.5 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg text-xs font-semibold transition-colors cursor-pointer ${focusRing}`}
            >
              <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
              <span>Scan repository</span>
            </button>
            <button
              type="button"
              onClick={fetchScans}
              className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text transition-colors cursor-pointer text-xs ${focusRing}`}
              title="Refresh scans"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isLoadingList ? "animate-spin" : ""}`} aria-hidden="true" />
              <span>Refresh</span>
            </button>
          </>
        }
      />

      {/* Master-detail split: stacked at phone width so nothing forces a page-level horizontal scroll. */}
      <div className="flex-1 flex flex-col lg:flex-row min-h-0 overflow-hidden">
        {/* Sessions list */}
        <div className="h-[45%] max-h-[45%] lg:h-auto lg:max-h-none lg:w-80 xl:w-96 border-b lg:border-b-0 lg:border-r border-rh-line bg-rh-surface flex flex-col shrink-0 min-h-0 min-w-0">
          {/* Panel head (comp `.panel__head`): title + count chip + spacer + the one control. */}
          <div className="flex items-center gap-2 border-b border-rh-line px-3 h-9 shrink-0">
            <h2 className="text-ui font-semibold text-rh-text truncate">Sessions</h2>
            <span className="rh-type tnum" title={`${filteredScans.length} of ${scans.length} sessions shown`}>
              {filteredScans.length}/{scans.length}
            </span>
            <div className="flex-1" />
            <button
              type="button"
              id="btn-quick-new-scan"
              onClick={() => setShowScanModal(true)}
              className={`inline-flex min-h-11 items-center gap-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-semibold px-2.5 transition-colors cursor-pointer sm:min-h-7 ${focusRing}`}
              title="Start a repository scan"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>New repository scan</span>
            </button>
          </div>

          <div className="p-3 border-b border-rh-line space-y-2 shrink-0">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-rh-muted" aria-hidden="true" />
              <input
                type="text"
                placeholder="Filter by repository or run ID"
                aria-label="Filter scans by repository or run ID"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className={`w-full pl-9 pr-3 py-1.5 bg-rh-bg border border-rh-line rounded-[6px] text-xs text-rh-text placeholder:text-rh-muted ${inputRing}`}
              />
            </div>

            <div
              role="group"
              aria-label="Filter by verdict"
              className="flex items-center gap-1 bg-rh-bg p-1 rounded-[6px] border border-rh-line"
            >
              {(["ALL", "PASS", "WARN", "FAIL"] as const).map((v) => (
                <button
                  type="button"
                  key={v}
                  onClick={() => setVerdictFilter(v)}
                  aria-pressed={verdictFilter === v}
                  className={`flex-1 min-h-11 text-xs rounded-[6px] transition-colors text-center cursor-pointer sm:min-h-0 sm:py-1 ${focusRing} ${
                    verdictFilter === v
                      ? "bg-rh-raised text-rh-text font-semibold"
                      : "text-rh-muted hover:text-rh-text hover:bg-rh-raised"
                  }`}
                >
                  {v === "ALL" ? "All" : sentence(v.toLowerCase())}
                </button>
              ))}
            </div>

            <TimeRangeFilter value={timeRange} onChange={setTimeRange} idPrefix="scans" />

            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <div
                role="group"
                aria-label="Filter by scan type"
                className="flex items-center gap-1 text-xs text-rh-muted overflow-x-auto"
              >
                <span className="pl-0.5">Type:</span>
                {(["ALL", "repo", "image", "host"] as const).map((k) => (
                  <button
                    type="button"
                    key={k}
                    onClick={() => setKindFilter(k)}
                    aria-pressed={kindFilter === k}
                    className={`px-2 min-h-11 rounded-[6px] text-xs cursor-pointer transition-colors sm:min-h-0 sm:py-1 ${focusRing} ${
                      kindFilter === k
                        ? "bg-rh-raised text-rh-text font-semibold"
                        : "hover:bg-rh-raised text-rh-muted"
                    }`}
                  >
                    {k === "ALL" ? "All" : sentence(k)}
                  </button>
                ))}
              </div>

              {/* Display order over fields the list already carries; see LIST_SORTS. */}
              <label className="flex items-center gap-1.5 text-xs text-rh-muted ml-auto">
                <span>Order</span>
                <select
                  aria-label="Order scan sessions"
                  value={listSort}
                  onChange={(e) => setListSort(e.target.value as ListSortId)}
                  className={`bg-rh-bg border border-rh-line rounded-[6px] px-2 py-1 text-xs text-rh-text cursor-pointer ${focusRing}`}
                >
                  {LIST_SORTS.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

          </div>

          <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-rh-line">
            {/* Micro header row (comp `th`): the same columns the body rows use, in the same order,
                inside the scroll container and sticky so it stays aligned with them. */}
            {!isLoadingList && !listError && filteredScans.length > 0 ? (
              <div className="sticky top-0 z-10 hidden sm:flex items-center gap-2 border-l-2 border-l-transparent bg-rh-surface pl-3 pr-2 py-2 text-micro font-semibold uppercase tracking-[0.07em] text-rh-muted">
                <span className="flex-1 min-w-0">Session</span>
                <span className="w-[70px] shrink-0 text-right">Verdict</span>
                <span className="w-[44px] shrink-0 text-right" title="Findings recorded by this run">
                  Find
                </span>
                <span className="w-[58px] shrink-0 text-right" title="Elapsed wall time from start to finish">
                  Dur.
                </span>
                <span className="w-[60px] shrink-0 text-right" title="When the run finished">
                  Done
                </span>
                <span className="w-11 shrink-0" aria-hidden="true" />
              </div>
            ) : null}

            {isLoadingList && scans.length === 0 ? (
              // Designed loading state: skeleton rows in the same columns as the real body, not a spinner.
              <div className="p-3 space-y-2.5" role="status" aria-label="Loading scan sessions">
                <span className="sr-only">Loading scan sessions...</span>
                {[0, 1, 2, 3, 4].map((i) => (
                  <div key={i} className="flex items-center gap-2">
                    <div className="flex-1 min-w-0 space-y-1.5">
                      <span className="rh-skeleton block h-3 w-[62%]" />
                      <span className="rh-skeleton block h-2.5 w-[38%]" />
                    </div>
                    <span className="rh-skeleton h-4 w-[60px] shrink-0 rounded-full" />
                    <span className="rh-skeleton h-3 w-[44px] shrink-0" />
                    <span className="rh-skeleton h-3 w-[48px] shrink-0" />
                  </div>
                ))}
              </div>
            ) : listError ? (
              // Same shape as a failed row (failure ink + code), but it owns the empty list.
              <div className="p-3" role="alert">
                <div className="rh-empty">
                  <p className="rh-rowmsg font-semibold">Could not load scans</p>
                  <p className="rh-empty__detail break-words text-rh-muted">{listError}</p>
                  <p className="rh-empty__detail">Select Refresh to try again.</p>
                </div>
              </div>
            ) : filteredScans.length === 0 ? (
              <div className="p-3">
                <div className="rh-empty">
                  <p className="rh-empty__title">{scans.length === 0 ? "No scan sessions yet" : "No scans match these filters"}</p>
                  <p className="rh-empty__detail">
                    {scans.length === 0
                      ? "Select Scan repository to run your first static analysis."
                      : "Clear the search text or set the verdict and type filters back to All."}
                  </p>
                  {scans.length === 0 ? (
                    <span className="rh-empty__actions">
                      <button
                        type="button"
                        onClick={() => setShowScanModal(true)}
                        className={`inline-flex min-h-11 items-center gap-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg text-xs font-semibold px-3 transition-colors cursor-pointer sm:min-h-8 ${focusRing}`}
                      >
                        <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Scan repository</span>
                      </button>
                    </span>
                  ) : null}
                </div>
              </div>
            ) : (
              filteredScans.map((scan) => {
                const isSelected = selectedScanId === scan.id;
                const isGit = scan.target.includes("github.com") || scan.target.includes("git:");
                const displayName = scan.target.replace(/^git:/, "").replace(/^https?:\/\//, "");
                const elapsed = elapsedMs(scan.started, scan.finished);
                // Human age comes from the shared `now` tick; the absolute stamp lives in the title.
                const stampMs = isoMs(scan.finished) ?? isoMs(scan.started);
                const finishedAge = stampMs === null ? "unknown" : formatAge(nowMs - stampMs);
                const finishedTitle = `${scan.finished ? "Finished" : "Started"} ${absoluteWord(scan.finished ?? scan.started)}`;

                return (
                  <div
                    key={scan.id}
                    role="button"
                    tabIndex={0}
                    aria-current={isSelected ? "true" : undefined}
                    onClick={() => setSelectedScanId(scan.id)}
                    onKeyDown={(e) => {
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedScanId(scan.id);
                      }
                    }}
                    className={`rh-lazy-row cursor-pointer transition-colors border-l-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-rh-primary ${
                      scan.state === "error"
                        ? "bg-rh-nogo/10 border-l-rh-nogo"
                        : scan.state === "running"
                          ? "bg-rh-primary/10 border-l-rh-primary"
                          : isSelected
                            ? "bg-rh-raised border-l-rh-primary"
                            : "border-l-transparent hover:bg-rh-raised"
                    }`}
                  >
                    {/* Data row: one --rh-row-h track, columns in the order the header row declares. */}
                    <div
                      className="flex items-center gap-2 pl-3 pr-2"
                      style={{ minHeight: "var(--rh-row-h)" }}
                    >
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-1.5">
                          {isGit ? (
                            <GitBranch className="w-3.5 h-3.5 text-rh-muted shrink-0" aria-hidden="true" />
                          ) : (
                            <Box className="w-3.5 h-3.5 text-rh-muted shrink-0" aria-hidden="true" />
                          )}
                          <h3 className="text-ui font-semibold text-rh-text truncate" title={scan.target}>
                            {displayName}
                          </h3>
                        </div>
                        <div className="flex items-center gap-1.5 mt-0.5 min-w-0">
                          <span className="text-micro text-rh-muted font-mono">#{scan.id.slice(-8)}</span>
                          <span className="rh-type" title="Scan kind">
                            {scan.kind}
                          </span>
                          <span className="rh-type" title="Scan profile">
                            {scan.profile}
                          </span>
                        </div>
                      </div>

                      <div className="w-[70px] shrink-0 flex justify-end">
                        {scan.state === "queued" ? (
                          // Queued has no verdict yet and no colour: the dashed hollow pill is the comp's only queue state.
                          <span className="rh-queued">Queued</span>
                        ) : scan.state === "running" ? (
                          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rh-text">
                            <span className="rh-dot rh-dot--running" aria-hidden="true" />
                            running
                          </span>
                        ) : scan.state === "error" ? (
                          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rh-nogo">
                            <span className="rh-dot rh-dot--nogo" aria-hidden="true" />
                            error
                          </span>
                        ) : (
                          summaryChip(scan.verdict, sentence(scan.verdict.toLowerCase()) || "Unknown")
                        )}
                      </div>

                      <div
                        className="w-[44px] shrink-0 text-right font-mono text-xs tabular-nums"
                        title={`${scan.findings_count} findings${
                          scan.hard_fail_count > 0 ? `, ${scan.hard_fail_count} critical` : ""
                        }`}
                      >
                        {scan.findings_count > 0 ? (
                          <span className={scan.hard_fail_count > 0 ? "text-rh-nogo" : "text-rh-text"}>
                            {scan.findings_count}
                          </span>
                        ) : (
                          <span className="text-rh-muted">0</span>
                        )}
                      </div>

                      {/* No duration field on the list payload: derived from started..finished, em dash otherwise. */}
                      <span
                        className="w-[58px] shrink-0 text-right font-mono text-xs tabular-nums text-rh-muted"
                        title={elapsed === null ? "No start and finish timestamp pair" : `Run took ${durationWord(elapsed)}`}
                      >
                        {durationWord(elapsed)}
                      </span>

                      <time
                        className="w-[60px] shrink-0 text-right font-mono text-xs tabular-nums text-rh-muted block truncate"
                        title={finishedTitle}
                        dateTime={scan.finished ?? scan.started ?? undefined}
                      >
                        {finishedAge}
                      </time>

                      <div className="w-11 shrink-0 flex justify-end">
                        <button
                          type="button"
                          onClick={(e) => handleDelete(scan.id, e)}
                          className={`min-h-11 min-w-11 -mr-2 inline-flex items-center justify-center text-rh-muted hover:text-rh-nogo transition-colors rounded-[6px] cursor-pointer ${focusRing}`}
                          title="Delete scan"
                          aria-label={`Delete scan ${scan.id}`}
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </div>

                    {scan.state === "error" ? (
                      // Inline reason instead of a banner: this row failed and the row says why. An
                      // empty reasons list is reported as unrecorded, never as a made-up reason.
                      <div className="rh-rowmsg pl-5 pb-2 min-w-0">
                        <span>failed:</span>
                        <code className="min-w-0 break-words">
                          {scan.reasons && scan.reasons.length > 0
                            ? scan.reasons[0]
                            : "no reason recorded by the backend"}
                        </code>
                      </div>
                    ) : null}

                    {/* Second line, in the .rh-kv voice (muted caps label, mono tabular value right) but
                        composed by hand so the row owns its padding: the facts that do not fit a 34px
                        track. An exit code is deliberately absent - the list payload has no such field. */}
                    <div className="flex items-baseline justify-between gap-3 py-1.5 pl-5 pr-3 border-t border-rh-line">
                      <span className="rh-kv__k shrink-0">Started</span>
                      <div className="flex items-center gap-2 min-w-0 flex-wrap justify-end">
                        {scan.hard_fail_count > 0 && (
                          <span className="rh-type rh-type--nogo tnum" title="Hard failures (blocking)">
                            {scan.hard_fail_count} critical
                          </span>
                        )}
                        <span className="rh-kv__v" title={absoluteWord(scan.started)}>
                          {scan.started ? `${formatAge(nowMs - isoMs(scan.started)!)}${scan.finished ? ", done" : ""}` : "unknown"}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Scan inspector */}
        <div className="flex-1 flex flex-col bg-rh-bg min-h-0 min-w-0 overflow-y-auto">
          <div className="px-6 pt-5 pb-2 max-w-6xl w-full mx-auto space-y-3 shrink-0">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleQueueScan(quickQueueTarget, quickQueueProfile, false);
              }}
              className="flex flex-wrap items-center gap-2 rounded-[10px] border border-rh-line bg-rh-surface p-2.5 text-xs"
            >
              <input
                id="input-quick-queue-scan"
                type="text"
                value={quickQueueTarget}
                onChange={(e) => setQuickQueueTarget(e.target.value)}
                placeholder="Queue scan target (repo URL, container image, host, or web URL)"
                aria-label="Queue scan target"
                className={`flex-1 min-w-[14rem] px-3 py-1.5 bg-rh-bg border border-rh-line rounded-[6px] text-rh-text placeholder:text-rh-muted font-mono ${inputRing}`}
              />
              <select
                aria-label="Queued scan profile"
                value={quickQueueProfile}
                onChange={(e) => setQuickQueueProfile(e.target.value as "quick" | "standard" | "deep")}
                className={`px-2.5 py-1.5 bg-rh-bg border border-rh-line rounded-[6px] text-rh-text cursor-pointer ${inputRing}`}
              >
                <option value="quick">Quick</option>
                <option value="standard">Standard</option>
                <option value="deep">Deep</option>
              </select>
              <button
                id="btn-quick-queue-scan"
                type="submit"
                disabled={isQueueingScan}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] border border-rh-line bg-rh-raised hover:bg-rh-line text-rh-text font-semibold transition-colors cursor-pointer disabled:opacity-50 ${focusRing}`}
              >
                <ListPlus className="w-3.5 h-3.5 text-rh-primary" aria-hidden="true" />
                <span>{isQueueingScan ? "Queueing..." : "Queue scan"}</span>
              </button>
            </form>

            <SectionTaskQueuePanel
              section="scans"
              sectionLabel="Scans"
              queue={scansQueue.queue}
              running={scansQueue.running}
              history={scansQueue.history}
              policy={scansQueue.policy}
              paused={scansQueue.paused}
              onReorder={scansQueue.reorder}
              onSetPosition={scansQueue.setPosition}
              onTogglePause={scansQueue.togglePause}
              onBatchEnqueue={scansQueue.enqueue}
              onRemove={scansQueue.remove}
              onRefresh={() => void scansQueue.refresh()}
              onOpenTask={(task) => {
                if (task.linked_run_id) {
                  setSelectedScanId(task.linked_run_id);
                }
              }}
              defaultKind="scan"
              defaultPayload={{ profile: quickQueueProfile, qa_mode: false }}
              compact
            />
          </div>

          {!selectedScanId ? (
            <div className="flex-1 flex flex-col items-center justify-center p-8 text-center">
              <div className="rh-empty max-w-lg w-full">
                <ShieldCheck className="w-8 h-8 text-rh-muted" aria-hidden="true" />
                <h3 className="rh-empty__title">Select a scan session</h3>
                <p className="rh-empty__detail">
                  Pick a session from the list to inspect its findings, security checks and generated SARIF or HTML
                  reports. No sessions yet? Start with a repository scan.
                </p>
                <span className="rh-empty__actions">
                  <button
                    type="button"
                    onClick={() => setShowScanModal(true)}
                    className={`inline-flex min-h-11 items-center gap-2 px-3.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg text-xs font-semibold transition-colors cursor-pointer ${focusRing}`}
                  >
                    <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
                    <span>Scan repository</span>
                  </button>
                </span>
              </div>
            </div>
          ) : isLoadingDetail && !selectedScanDetail ? (
            // Designed loading state for the inspector: skeleton blocks, not a centred spinner.
            <div className="p-6 max-w-6xl w-full mx-auto space-y-3" role="status" aria-label="Loading scan detail">
              <span className="sr-only">Loading scan detail</span>
              <span className="rh-skeleton block h-3.5 w-[42%]" />
              <span className="rh-skeleton block h-5 w-[58%]" />
              <div className="flex gap-2 pt-1">
                <span className="rh-skeleton h-8 w-28 rounded-full" />
                <span className="rh-skeleton h-8 w-24 rounded-md" />
                <span className="rh-skeleton h-8 w-24 rounded-md" />
              </div>
              <span className="rh-skeleton block h-24 w-full" />
              <span className="rh-skeleton block h-3 w-[70%]" />
              <span className="rh-skeleton block h-3 w-[55%]" />
            </div>
          ) : detailError && !selectedScanDetail ? (
            <div className="p-6 max-w-6xl w-full mx-auto" role="alert">
              <div className="rh-empty">
                <p className="rh-rowmsg font-semibold text-sm">Could not load this scan</p>
                <p className="rh-empty__detail break-words">{detailError}</p>
                <p className="rh-empty__detail">Pick the session again or select Refresh to retry.</p>
              </div>
            </div>
          ) : selectedScanDetail ? (
            <div className="p-6 space-y-5 max-w-6xl w-full mx-auto">
              {/* Summary panel */}
              <div className="p-5 rounded-[10px] bg-rh-surface border border-rh-line">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="rh-type">{sentence(selectedScanDetail.target.kind || "repo")} audit</span>
                      <span className="rh-type">Profile {selectedScanDetail.profile}</span>
                      <span className="text-xs text-rh-muted">
                        ID: <span className="font-mono tabular-nums">{selectedScanDetail.id}</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy(selectedScanDetail.id, "id")}
                        className={`min-h-11 min-w-11 inline-flex items-center justify-center text-rh-muted hover:text-rh-text cursor-pointer p-1 rounded-[6px] ${focusRing}`}
                        title="Copy session ID"
                        aria-label="Copy session ID"
                      >
                        {copiedId === "id" ? (
                          <Check className="w-3.5 h-3.5 text-rh-go" aria-hidden="true" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                      </button>
                    </div>

                    <h2 className="text-lg font-semibold text-rh-text break-all flex items-center gap-2">
                      <span className="font-mono text-base">{selectedScanDetail.target.raw}</span>
                      <button
                        type="button"
                        onClick={() => handleCopy(selectedScanDetail.target.raw, "target")}
                        className={`min-h-11 min-w-11 inline-flex items-center justify-center text-rh-muted hover:text-rh-text cursor-pointer p-1 rounded-[6px] shrink-0 ${focusRing}`}
                        title="Copy target URL"
                        aria-label="Copy target URL"
                      >
                        {copiedId === "target" ? (
                          <Check className="w-4 h-4 text-rh-go" aria-hidden="true" />
                        ) : (
                          <Copy className="w-4 h-4" aria-hidden="true" />
                        )}
                      </button>
                      {onSelectTarget && /^https?:\/\//.test(selectedScanDetail.target.raw) && (
                        <button
                          type="button"
                          onClick={() => onSelectTarget(selectedScanDetail.target.raw)}
                          className={`ml-1 px-2 py-1 text-xs font-sans font-medium text-rh-text border border-rh-line hover:bg-rh-raised rounded-[6px] cursor-pointer shrink-0 ${focusRing}`}
                        >
                          Test in studio
                        </button>
                      )}
                    </h2>

                    {/* Timestamps: mono tabular value, human age in the row, absolute stamp in the title. */}
                    <div className="pt-1 max-w-md">
                      <div className="rh-kv">
                        <span className="rh-kv__k shrink-0">Started</span>
                        <span className="rh-kv__v">
                          {selectedScanDetail.started ? absoluteWord(selectedScanDetail.started) : "not recorded"}
                          <span className="text-rh-muted">
                            {selectedScanDetail.started
                              ? ` · ${formatAge(nowMs - (isoMs(selectedScanDetail.started) ?? nowMs))}`
                              : ""}
                          </span>
                        </span>
                      </div>
                      <div className="rh-kv">
                        <span className="rh-kv__k shrink-0">Finished</span>
                        <span className="rh-kv__v">
                          {selectedScanDetail.finished
                            ? `${absoluteWord(selectedScanDetail.finished)} · ${formatAge(
                                nowMs - (isoMs(selectedScanDetail.finished) ?? nowMs)
                              )}`
                            : "not finished yet"}
                        </span>
                      </div>
                      <div className="rh-kv">
                        <span className="rh-kv__k shrink-0">Duration</span>
                        <span className="rh-kv__v">
                          {durationWord(elapsedMs(selectedScanDetail.started, selectedScanDetail.finished))}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="shrink-0 flex items-center gap-2 self-start">
                    <span className="text-xs text-rh-muted">Verdict:</span>
                    {summaryChip(selectedScanDetail.verdict, sentence(String(selectedScanDetail.verdict).toLowerCase()) || "Unknown")}
                  </div>
                </div>

                {selectedScanDetail.reasons && selectedScanDetail.reasons.length > 0 && (
                  <ul
                    aria-label="Verdict reasons"
                    className="mt-4 flex max-h-44 flex-col gap-1.5 overflow-y-auto rounded-[6px] border border-rh-cond/30 bg-rh-cond/10 px-3 py-2.5 text-xs leading-relaxed text-rh-cond break-words"
                  >
                    {selectedScanDetail.reasons.map((reason, idx) => (
                      <li key={idx} className="break-all sm:break-words">
                        • {reason}
                      </li>
                    ))}
                  </ul>
                )}

                {/* Generated reports */}
                <div className="mt-5 pt-4 border-t border-rh-line flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <FileText className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                    <span className="text-xs font-semibold text-rh-text">Generated reports</span>
                  </div>

                  <div className="flex items-center gap-2 flex-wrap">
                    <button
                      type="button"
                      onClick={() => setShowHtmlModal(true)}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg text-xs font-semibold transition-colors cursor-pointer ${focusRing}`}
                    >
                      <Maximize2 className="w-3.5 h-3.5" aria-hidden="true" />
                      View HTML report
                    </button>

                    <ReportButton
                      path={`/api/scans/${selectedScanDetail.id}/report/sarif`}
                      mode="download"
                      filename={`readyhai-${selectedScanDetail.id}.sarif`}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer ${focusRing}`}
                    >
                      <Download className="w-3.5 h-3.5 text-rh-muted" aria-hidden="true" />
                      SARIF 2.1.0
                    </ReportButton>

                    <ReportButton
                      path={`/api/scans/${selectedScanDetail.id}/report/json`}
                      mode="download"
                      filename={`readyhai-${selectedScanDetail.id}.json`}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer ${focusRing}`}
                    >
                      <Download className="w-3.5 h-3.5 text-rh-muted" aria-hidden="true" />
                      JSON
                    </ReportButton>

                    <ReportButton
                      path={`/api/scans/${selectedScanDetail.id}/report/junit`}
                      mode="download"
                      filename={`readyhai-${selectedScanDetail.id}.junit.xml`}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer ${focusRing}`}
                    >
                      <Download className="w-3.5 h-3.5 text-rh-muted" aria-hidden="true" />
                      JUnit XML
                    </ReportButton>

                    <ReportButton
                      path={`/api/scans/${selectedScanDetail.id}/report/html`}
                      mode="tab"
                      className={`p-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-muted hover:text-rh-text transition-colors cursor-pointer ${focusRing}`}
                      title="Open HTML report in a new tab"
                    >
                      <ExternalLink className="w-3.5 h-3.5" aria-label="Open HTML report in a new tab" />
                    </ReportButton>
                  </div>
                </div>
              </div>

              {/* KPI cards */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
                <div className="p-3.5 rounded-[10px] bg-rh-surface border border-rh-line">
                  <div className="text-xs text-rh-muted">Total findings</div>
                  <div className="text-2xl font-semibold text-rh-text mt-1 tabular-nums">
                    {selectedScanDetail.findings?.length || 0}
                  </div>
                  <div className="text-xs text-rh-muted mt-0.5">Identified defects</div>
                </div>

                <div className="p-3.5 rounded-[10px] bg-rh-surface border border-rh-line">
                  <div className="text-xs text-rh-muted">Critical / hard fails</div>
                  <div className={`text-2xl font-semibold mt-1 tabular-nums ${criticalCount > 0 ? "text-rh-nogo" : "text-rh-go"}`}>
                    {criticalCount}
                  </div>
                  <div className="text-xs text-rh-muted mt-0.5">Gate blockers</div>
                </div>

                <div className="p-3.5 rounded-[10px] bg-rh-surface border border-rh-line">
                  <div className="text-xs text-rh-muted">Security checks</div>
                  <div className="text-2xl font-semibold text-rh-text mt-1 tabular-nums">
                    {selectedScanDetail.checks?.length || 0}
                  </div>
                  <div className="text-xs text-rh-muted mt-0.5 tabular-nums">
                    {selectedScanDetail.checks?.filter((c) => c.status.state === "passed").length || 0} passed
                  </div>
                </div>

                <div className="p-3.5 rounded-[10px] bg-rh-surface border border-rh-line">
                  <div className="text-xs text-rh-muted">Categories scanned</div>
                  <div className="text-2xl font-semibold text-rh-text mt-1 tabular-nums">
                    {selectedScanDetail.categories?.length || availableCategories.length || 0}
                  </div>
                  <div className="text-xs text-rh-muted mt-0.5">SAST, secrets, dependencies</div>
                </div>
              </div>

              {/* Tabs */}
              <div role="tablist" aria-label="Scan detail sections" className="border-b border-rh-line flex items-center gap-1 overflow-x-auto">
                {(
                  [
                    { id: "findings", icon: AlertTriangle, label: `Findings and vulnerabilities (${selectedScanDetail.findings?.length || 0})` },
                    { id: "checks", icon: Layers, label: `Check execution (${selectedScanDetail.checks?.length || 0})` },
                    { id: "raw", icon: Terminal, label: "Raw JSON" },
                  ] as const
                ).map((t) => {
                  const Icon = t.icon;
                  const active = activeTab === t.id;
                  return (
                    <button
                      type="button"
                      key={t.id}
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveTab(t.id)}
                      className={`pb-2.5 pt-1 px-3 text-xs font-medium flex items-center gap-2 border-b-2 whitespace-nowrap transition-colors cursor-pointer ${focusRing} ${
                        active
                          ? "border-rh-primary text-rh-text font-semibold"
                          : "border-transparent text-rh-muted hover:text-rh-text"
                      }`}
                    >
                      <Icon className="w-3.5 h-3.5" aria-hidden="true" />
                      {t.label}
                    </button>
                  );
                })}
              </div>

              {/* Findings */}
              {activeTab === "findings" && (
                <div className="space-y-4" role="tabpanel">
                  <div className="p-3 rounded-[10px] bg-rh-surface border border-rh-line flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="flex items-center gap-2 flex-1 min-w-[200px]">
                      <Search className="w-3.5 h-3.5 text-rh-muted shrink-0" aria-hidden="true" />
                      <input
                        type="text"
                        placeholder="Search findings by rule, title or file location"
                        aria-label="Search findings"
                        value={findingSearch}
                        onChange={(e) => setFindingSearch(e.target.value)}
                        className={`w-full bg-transparent border border-transparent rounded-[6px] px-1.5 py-1 text-rh-text placeholder:text-rh-muted text-xs ${inputRing}`}
                      />
                    </div>

                    <div className="flex items-center gap-2 flex-wrap text-xs">
                      <span className="text-rh-muted">Severity:</span>
                      <div role="group" aria-label="Filter by severity" className="flex items-center gap-1 flex-wrap">
                        {(["ALL", "critical", "high", "medium", "low"] as const).map((sev) => (
                          <button
                            type="button"
                            key={sev}
                            onClick={() => setSeverityFilter(sev)}
                            aria-pressed={severityFilter === sev}
                            className={`px-2 py-1 rounded-[6px] cursor-pointer transition-colors ${focusRing} ${
                              severityFilter === sev
                                ? "bg-rh-raised text-rh-text font-semibold"
                                : "text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                            }`}
                          >
                            {sev === "ALL" ? "All" : sentence(sev)}
                          </button>
                        ))}
                      </div>

                      {availableCategories.length > 0 && (
                        <div className="flex items-center gap-1.5 pl-2 border-l border-rh-line">
                          <label htmlFor="finding-category-filter" className="text-rh-muted">
                            Category:
                          </label>
                          <select
                            id="finding-category-filter"
                            value={categoryFilter}
                            onChange={(e) => setCategoryFilter(e.target.value)}
                            className={`bg-rh-bg border border-rh-line text-rh-text rounded-[6px] px-2 py-1 text-xs cursor-pointer ${inputRing}`}
                          >
                            <option value="ALL">All categories</option>
                            {availableCategories.map((c) => (
                              <option key={c} value={c}>
                                {sentence(c)}
                              </option>
                            ))}
                          </select>
                        </div>
                      )}
                    </div>
                  </div>

                  {filteredFindings.length === 0 ? (
                    <div className="p-8 text-center text-xs text-rh-muted bg-rh-surface rounded-[10px] border border-rh-line">
                      <p className="font-semibold text-rh-text text-sm">
                        {(selectedScanDetail.findings?.length || 0) === 0
                          ? "This scan reported no findings"
                          : "No findings match the current filters"}
                      </p>
                      <p className="mt-1">
                        {(selectedScanDetail.findings?.length || 0) === 0
                          ? "Check the Check execution tab to confirm which checks ran."
                          : "Clear the search text, or set severity and category back to All."}
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {filteredFindings.map((f, idx) => (
                        <div
                          key={f.fingerprint || f.rule + idx}
                          className="p-4 rounded-[10px] bg-rh-surface border border-rh-line space-y-2.5"
                        >
                          <div className="flex items-start justify-between gap-3">
                            <div className="space-y-1 min-w-0">
                              <div className="flex items-center gap-2 flex-wrap">
                                {getSeverityBadge(f.severity)}
                                <span className="text-xs text-rh-muted font-mono">{f.rule}</span>
                                <span className="text-xs px-1.5 py-0.5 rounded-[6px] bg-rh-raised text-rh-muted">
                                  {f.category}
                                </span>
                                {f.check && <span className="text-xs text-rh-muted">via {f.check}</span>}
                              </div>
                              <h4 className="text-sm font-semibold text-rh-text mt-1">{f.title}</h4>
                            </div>

                            {f.location && (
                              <div className="shrink-0 flex items-center gap-1.5 px-2.5 py-1 rounded-[6px] bg-rh-bg border border-rh-line text-xs text-rh-text max-w-xs">
                                <FileCode2 className="w-3.5 h-3.5 text-rh-muted shrink-0" aria-hidden="true" />
                                <span className="truncate font-mono" title={f.location}>{f.location}</span>
                              </div>
                            )}
                          </div>

                          {f.detail && (
                            <div className="p-2.5 rounded-[6px] bg-rh-bg border border-rh-line text-xs text-rh-text whitespace-pre-wrap">
                              {f.detail}
                            </div>
                          )}

                          {f.remediation && (
                            <div className="p-2.5 rounded-[6px] bg-rh-go/10 text-xs flex items-start gap-2">
                              <span className="text-rh-go font-semibold shrink-0">Remediation:</span>
                              <span className="text-rh-text">{f.remediation}</span>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Checks */}
              {activeTab === "checks" && (
                <div role="tabpanel" className="rounded-[10px] bg-rh-surface border border-rh-line overflow-hidden">
                  {!selectedScanDetail.checks || selectedScanDetail.checks.length === 0 ? (
                    <div className="p-8 text-center text-xs text-rh-muted">
                      <p className="font-semibold text-rh-text text-sm">No check results were reported</p>
                      <p className="mt-1">Start a new scan to see which security checks ran.</p>
                    </div>
                  ) : (
                    <div className="min-h-0 max-h-[70vh] overflow-x-auto overflow-y-auto">
                      <table className="w-full min-w-[34rem] text-xs">
                        <thead>
                          <tr className="text-left text-rh-muted">
                            <th scope="col" className="sticky top-0 z-10 bg-rh-raised px-4 py-2.5 font-semibold">
                              Security check
                            </th>
                            <th scope="col" className="sticky top-0 z-10 bg-rh-raised px-4 py-2.5 font-semibold text-right tabular-nums">
                              Duration
                            </th>
                            <th scope="col" className="sticky top-0 z-10 bg-rh-raised px-4 py-2.5 font-semibold text-right tabular-nums">
                              Findings
                            </th>
                            <th scope="col" className="sticky top-0 z-10 bg-rh-raised px-4 py-2.5 font-semibold text-right">
                              Result
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-rh-line">
                          {selectedScanDetail.checks.map((chk) => {
                            const state = chk.status?.state || "unknown";
                            const isPassed = state === "passed";
                            const isFailed = state === "failed" || state === "errored";
                            const statusWord = isFailed && state === "errored" ? "Errored" : isFailed ? "Failed" : sentence(state);
                            return (
                              <tr key={chk.id} className="hover:bg-rh-raised transition-colors align-top">
                                <td className="px-4 py-3 align-top min-w-0">
                                  <div className="font-semibold text-rh-text flex items-center gap-2 flex-wrap min-w-0">
                                    <span className="min-w-0 truncate max-w-full">{chk.title}</span>
                                    <span className="text-xs text-rh-muted font-mono font-normal tnum shrink-0">{chk.id}</span>
                                  </div>
                                  {chk.status?.reason ? (
                                    isFailed || state === "partial" ? (
                                      // Inline failure reason with the value that caused it, not a banner.
                                      <div className="rh-rowmsg mt-1 min-w-0">
                                        {sentence(state)}: <code className="min-w-0 max-w-[28rem] truncate">{chk.status.reason}</code>
                                      </div>
                                    ) : (
                                      <div className="text-xs text-rh-muted mt-0.5 min-w-0 break-words">
                                        Reason: {chk.status.reason}
                                      </div>
                                    )
                                  ) : null}
                                </td>
                                <td className="px-4 py-3 text-right text-rh-muted font-mono tabular-nums whitespace-nowrap align-top">
                                  {chk.duration_ms} ms
                                </td>
                                <td
                                  className={`px-4 py-3 text-right font-semibold font-mono tabular-nums align-top ${
                                    chk.findings > 0 ? "text-rh-cond" : "text-rh-muted"
                                  }`}
                                >
                                  {chk.findings}
                                </td>
                                <td className="px-4 py-3 text-right align-top">
                                  {/* Table summary column: colour + glyph + word from the reported state. */}
                                  {summaryChip(
                                    isPassed
                                      ? "pass"
                                      : isFailed
                                      ? "fail"
                                      : state === "partial"
                                      ? "warn"
                                      : state === "skipped" || state === "not_applicable"
                                      ? ""
                                      : "unknown",
                                    statusWord,
                                  )}
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* Raw JSON */}
              {activeTab === "raw" && (
                <div role="tabpanel" className="rounded-[10px] bg-rh-surface border border-rh-line p-4 flex flex-col gap-3 min-h-0">
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={() => handleCopy(JSON.stringify(selectedScanDetail, null, 2), "raw")}
                      className={`px-2.5 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-xs text-rh-text flex items-center gap-1.5 cursor-pointer transition-colors ${focusRing}`}
                    >
                      {copiedId === "raw" ? (
                        <Check className="w-3.5 h-3.5 text-rh-go" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      )}
                      Copy JSON
                    </button>
                  </div>
                  <pre className="font-mono text-xs text-rh-text bg-rh-bg border border-rh-line rounded-[6px] overflow-auto p-3 max-h-[60vh]">
                    {JSON.stringify(selectedScanDetail, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          ) : null}
        </div>
      </div>

      {/* Fullscreen HTML report */}
      {showHtmlModal && selectedScanDetail && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="HTML audit report"
          className="fixed inset-0 z-50 bg-rh-bg/80 flex flex-col p-4 md:p-8"
        >
          <div className="flex-1 min-h-0 flex flex-col bg-rh-surface border border-rh-line rounded-[10px] overflow-hidden shadow-lg">
            <div className="min-h-12 px-5 py-2 border-b border-rh-line bg-rh-surface flex items-center justify-between gap-3 shrink-0">
              <div className="flex items-center gap-2.5 min-w-0">
                <FileText className="w-4 h-4 text-rh-muted shrink-0" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-rh-text truncate">ReadyHai security audit report (HTML)</h3>
                <span className="text-xs text-rh-muted font-mono truncate">#{selectedScanDetail.id}</span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <ReportButton
                  path={`/api/scans/${selectedScanDetail.id}/report/html`}
                  mode="tab"
                  className={`flex items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-xs text-rh-text transition-colors cursor-pointer ${focusRing}`}
                >
                  <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
                  Open in new tab
                </ReportButton>
                <button
                  type="button"
                  onClick={() => setShowHtmlModal(false)}
                  className={`p-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-nogo/15 hover:text-rh-nogo text-rh-muted transition-colors cursor-pointer ${focusRing}`}
                  title="Close report"
                  aria-label="Close report"
                >
                  <X className="w-4 h-4" aria-hidden="true" />
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0 bg-white relative">
              <ReportFrame
                path={`/api/scans/${selectedScanDetail.id}/report/html`}
                title="ReadyHai HTML Report"
                className="w-full h-full border-0"
              />
            </div>
          </div>
        </div>
      )}

      {/* New scan dialog */}
      {showScanModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Scan a repository"
          className="fixed inset-0 z-50 bg-rh-bg/80 flex items-center justify-center p-4"
        >
          <div className="w-full max-w-lg max-h-full overflow-y-auto bg-rh-surface border border-rh-line rounded-[10px] shadow-lg">
            <div className="p-5 border-b border-rh-line flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-[6px] bg-rh-raised flex items-center justify-center shrink-0">
                  <GitBranch className="w-4 h-4 text-rh-muted" aria-hidden="true" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-rh-text">Scan a repository</h3>
                  <p className="text-xs text-rh-muted">Static analysis, secret leakage, CI checks and vulnerability audit</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowScanModal(false)}
                className={`text-rh-muted hover:text-rh-text p-1.5 rounded-[6px] hover:bg-rh-raised cursor-pointer ${focusRing}`}
                title="Close"
                aria-label="Close dialog"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>

            <form onSubmit={handleLaunchScan} className="p-5 space-y-4 text-xs">
              <div className="space-y-1.5">
                <label htmlFor="input-scan-target" className="text-rh-text font-semibold">
                  Git repository URL or path
                </label>
                <div className="relative">
                  <Globe className="w-4 h-4 text-rh-muted absolute left-3 top-2.5" aria-hidden="true" />
                  <input
                    id="input-scan-target"
                    type="text"
                    value={newScanTarget}
                    onChange={(e) => {
                      setNewScanTarget(e.target.value);
                      setScanSubmitError(null);
                    }}
                    placeholder="https://github.com/org/repo"
                    className={`w-full pl-9 pr-3 py-2 bg-rh-bg border border-rh-line rounded-[6px] text-rh-text placeholder:text-rh-muted font-mono text-xs ${inputRing}`}
                    autoFocus
                  />
                </div>
                <div className="flex items-center gap-x-3 gap-y-1 pt-1 text-xs text-rh-muted flex-wrap">
                  <span>Examples:</span>
                  {[
                    { label: "deziss/prism", url: "https://github.com/deziss/prism" },
                    { label: "deziss/readyhai", url: "https://github.com/deziss/readyhai" },
                    { label: "expressjs/express", url: "https://github.com/expressjs/express" },
                  ].map((s) => (
                    <button
                      key={s.url}
                      type="button"
                      onClick={() => setNewScanTarget(s.url)}
                      className={`text-rh-primary hover:text-rh-primary-hover hover:underline rounded-[6px] cursor-pointer font-mono ${focusRing}`}
                    >
                      {s.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5" role="group" aria-labelledby="scan-profile-label">
                <div id="scan-profile-label" className="text-rh-text font-semibold">
                  Scan profile
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {[
                    { id: "quick", label: "Quick", desc: "SAST and CI checks (about 2s)" },
                    { id: "standard", label: "Standard", desc: "Full rules and dependencies" },
                    { id: "deep", label: "Deep", desc: "Exhaustive matrix" },
                  ].map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setNewScanProfile(p.id as "quick" | "standard" | "deep")}
                      aria-pressed={newScanProfile === p.id}
                      className={`p-2.5 rounded-[6px] border text-left cursor-pointer transition-colors ${focusRing} ${
                        newScanProfile === p.id
                          ? "bg-rh-primary/15 border-rh-primary text-rh-text"
                          : "bg-rh-bg border-rh-line text-rh-muted hover:bg-rh-raised"
                      }`}
                    >
                      <div className="font-semibold text-xs text-rh-text">{p.label}</div>
                      <div className="text-xs text-rh-muted mt-0.5">{p.desc}</div>
                    </button>
                  ))}
                </div>
              </div>

              {scanSubmitError && (
                <div role="alert" className="p-3 rounded-[6px] bg-rh-nogo/15 text-rh-nogo text-xs">
                  {scanSubmitError}
                </div>
              )}

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-rh-line">
                <button
                  type="button"
                  onClick={() => setShowScanModal(false)}
                  className={`px-4 py-2 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text cursor-pointer transition-colors ${focusRing}`}
                >
                  Cancel
                </button>
                <button
                  id="btn-modal-queue-scan"
                  type="button"
                  disabled={isQueueingScan || isSubmittingScan}
                  onClick={() => void handleQueueScan(newScanTarget, newScanProfile, true)}
                  className={`flex items-center gap-1.5 px-4 py-2 rounded-[6px] border border-rh-line bg-rh-bg hover:bg-rh-raised text-rh-text font-semibold transition-colors cursor-pointer disabled:opacity-50 ${focusRing}`}
                >
                  <ListPlus className="w-3.5 h-3.5 text-rh-primary" aria-hidden="true" />
                  <span>{isQueueingScan ? "Queueing..." : "Queue"}</span>
                </button>
                <button
                  id="btn-submit-scan"
                  type="submit"
                  disabled={isSubmittingScan}
                  className={`flex items-center gap-2 px-5 py-2 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-bg font-semibold transition-colors cursor-pointer disabled:opacity-50 ${focusRing}`}
                >
                  {isSubmittingScan ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                      <span>Cloning and scanning...</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5 fill-current" aria-hidden="true" />
                      <span>Run now</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
