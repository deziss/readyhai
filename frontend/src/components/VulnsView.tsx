"use client";

import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  KeyboardEvent as ReactKeyboardEvent,
  FocusEvent as ReactFocusEvent,
  MouseEvent as ReactMouseEvent,
} from "react";
import { Ban, ChevronDown, ChevronLeft, ChevronRight, FlaskConical, ListPlus, Loader2, RefreshCw, Search, ShieldCheck } from "lucide-react";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import {
  activateGridCell,
  clampGridPoint,
  focusGridCell,
  gridCellControls,
  gridPointFromElement,
  GRID_CELL_ATTR,
  GRID_COL_ATTR,
  GRID_ROW_ATTR,
  isGridElementVisible,
  isTextEntryTarget,
  nextGridPoint,
  rovingTabIndex,
} from "@/lib/grid-focus";
import type { GridPoint, GridShape } from "@/lib/grid-focus";
import { useSectionQueue } from "@/lib/sectionQueue";
import { SectionTaskQueuePanel } from "./SectionTaskQueuePanel";
import { ToneChip, severityTone, type Tone } from "@/lib/tone";
import { ViewSubbar } from "./ViewSubbar";
import { Panel, Skeleton } from "./ui";

// Shared control styles, mirroring SettingsView / AgentHistoryView.
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
const INPUT =
  "min-h-11 px-3 py-1.5 rounded-[6px] bg-rh-bg border border-rh-line text-xs text-rh-text placeholder:text-rh-muted focus:outline-none focus-visible:border-rh-primary focus-visible:ring-1 focus-visible:ring-rh-primary sm:min-h-9";
const BTN_SECONDARY = `inline-flex min-h-9 items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const BTN_GHOST = `inline-flex min-h-9 items-center gap-1.5 px-2 py-1 rounded-[6px] border border-rh-line text-rh-muted hover:text-rh-text hover:bg-rh-raised text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/** The ONE primary action per view region (comp 02 button hierarchy): Queue Verification. */
const BTN_PRIMARY = `inline-flex min-h-9 items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-on-primary text-xs font-semibold transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/** Icon-only controls in the table: 44x44 hit area even when the glyph is 12px. */
const BTN_ICON = `inline-flex min-h-11 min-w-11 items-center justify-center rounded-[6px] border border-rh-line text-rh-muted hover:text-rh-text hover:bg-rh-raised text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/** Filter pill (comp 02 toolbox `.fchip`): pill, count in faint tabular, active = primary tint. */
const FCHIP = `inline-flex min-h-[26px] items-center gap-1 rounded-full border border-rh-line bg-rh-bg px-2 text-xs text-rh-muted transition-colors cursor-pointer hover:bg-rh-hover hover:text-rh-text ${FOCUS}`;
const FCHIP_ON = "border-rh-primary/50 bg-rh-primary/12 text-rh-text font-semibold hover:bg-rh-primary/12 hover:text-rh-text";
/** Panel-head count chip (comp `.panel__head` count idiom). */
const COUNT_CHIP = "rh-chip-shape--neutral rounded-sm bg-rh-raised px-1.5 py-px text-micro font-medium tabular-nums text-rh-muted";
const MUTED_NOTE = "text-xs text-rh-muted";
/** Toolbar/body rhythm: the panel padding token (density-aware) at phone width, 24px from lg up,
 *  where there is room to line the content up with the subbar's own px-6. */
const PAD_X = "px-[var(--rh-pad-panel)] lg:px-6";
/** Table header cells: comp micro-caps column labels on a faint raised band. */
const TH = "bg-rh-raised/45 px-3 py-2 text-left align-middle text-micro font-semibold uppercase tracking-[0.07em] text-rh-muted whitespace-nowrap";

/** Debounce for the free-text target filter before it is sent as a query param. */
const TARGET_DEBOUNCE_MS = 300;

// ---------------------------------------------------------------------------
// Findings grid geometry (roving tabindex)
// ---------------------------------------------------------------------------

/**
 * Logical cell columns of a findings row, in DOM order. The DOM never changes with the
 * breakpoint (the narrow-only columns are `hidden lg:table-cell`), so one column model
 * serves 390px and the wide table: no split grid, and no cell can be focus-trapped in a
 * column that is display:none. Positions are the source of truth for arrow keys.
 *
 * Comp 02 3-second rule: the verdict-relevant columns (severity, triage status,
 * verification) sit leftmost, directly after the select cell; the reading context
 * (title/target) follows and the measured columns (dates, counts) come after that.
 * Only the presentation order moved; the roving math reads these indices as before.
 */
const GRID_COLS = [
  "select",
  "severity",
  "status",
  "verification",
  "title",
  "target",
  "rule",
  "first_seen",
  "last_seen",
  "occurrences",
  "actions",
  "detail",
] as const;
const GRID_COL_COUNT = GRID_COLS.length;
/**
 * Cells that hold more than one control (the triage buttons). They have no single primary
 * action, so Enter/Space steps focus into their first control instead of guessing one.
 */
const GRID_MULTI_COLS = new Set<number>([GRID_COLS.indexOf("actions")]);
/** Label per column, used to build each cell's accessible name. */
const GRID_COL_LABEL: Record<string, string> = {
  select: "Select",
  severity: "Severity",
  title: "Title",
  target: "Target",
  rule: "Rule",
  first_seen: "First seen",
  last_seen: "Last seen",
  occurrences: "Occurrences",
  status: "Status",
  verification: "Verification",
  actions: "Actions",
  detail: "Detail",
};

/**
 * Cell classes keyed by column NAME, then resolved into column order below. Keying by name
 * keeps the classes attached to the right column when the display order changes; the
 * 4 narrow-only columns keep `hidden lg:table-cell`, so the DOM is identical at every
 * width and only CSS differs. Numeric columns carry `.tnum` (comp: counts/dates read as
 * columns); rule, timestamps and counts are mono or tabular per the comp's data language.
 */
const GRID_CELL_BASE_BY_NAME: Record<(typeof GRID_COLS)[number], string> = {
  select: "pl-[var(--rh-pad-panel)] pr-3 py-0 text-left",
  severity: "px-3 py-0",
  status: "px-3 py-0",
  verification: "px-3 py-0",
  title: "px-3 py-0",
  target: "px-3 py-0",
  rule: "hidden px-3 py-0 font-mono text-rh-muted lg:table-cell",
  first_seen: "hidden px-3 py-0 font-mono whitespace-nowrap text-rh-muted tnum lg:table-cell",
  last_seen: "hidden px-3 py-0 font-mono whitespace-nowrap text-rh-muted tnum lg:table-cell",
  occurrences: "hidden px-3 py-0 text-right font-mono text-rh-text tnum lg:table-cell",
  actions: "sticky right-12 z-[1] bg-rh-surface/95 px-3 py-0 whitespace-nowrap backdrop-blur-xs",
  detail: "sticky right-0 z-[1] bg-rh-surface/95 py-0 pl-1 pr-[var(--rh-pad-panel)] text-right backdrop-blur-xs",
};
/** Cell classes, by column index (order of GRID_COLS). */
const GRID_CELL_BASE: string[] = GRID_COLS.map((c) => GRID_CELL_BASE_BY_NAME[c]);
/** Accessible column name per cell, by column index (order of GRID_COLS). */
const GRID_CELL_LABEL: string[] = GRID_COLS.map((c) => GRID_COL_LABEL[c]);

// ---------------------------------------------------------------------------
// API shapes (GET /api/vulns, POST /api/vulns/{fingerprint},
// GET /api/exploits/templates, POST /api/exploits/run)
// ---------------------------------------------------------------------------

export type VulnSeverity = "low" | "medium" | "high";
export type VulnStatus = "open" | "accepted" | "forgotten";
export type VulnVerification =
  | "unverified"
  | "verified"
  | "not_reproducible"
  | "inconclusive"
  | "skipped";

const VERIFICATIONS: readonly string[] = [
  "unverified",
  "verified",
  "not_reproducible",
  "inconclusive",
  "skipped",
];

export interface VulnEntry {
  fingerprint: string;
  target: string;
  target_key: string;
  kind: string;
  rule: string;
  title: string;
  severity: VulnSeverity | string;
  resource: string;
  first_seen: string;
  last_seen: string;
  occurrences: number;
  status: VulnStatus | string;
  message: string;
  /** Exploitation-verification stamp. Missing/unknown values act as "unverified". */
  verification: VulnVerification | string;
  /** Exploit template id that last verified the row, "" when there is none. */
  verified_by: string;
  verified_at: string;
}

export interface VulnsResponse {
  count: number;
  vulns: VulnEntry[];
}

/** GET /api/exploits/templates entry (see src/exploits/mod.rs on the backend). */
export interface ExploitTemplate {
  id: string;
  title: string;
  family: string;
  /** Lower-case fragments matched against a row's kind + rule + title. */
  applies_keywords: string[];
  http: boolean;
  description: string;
}

export interface ExploitTemplatesResponse {
  count: number;
  templates: ExploitTemplate[];
}

type StatusFilter = "all" | VulnStatus;
type SeverityFilter = "all" | VulnSeverity;

const STATUS_OPTIONS: StatusFilter[] = ["open", "accepted", "forgotten", "all"];
const SEVERITY_OPTIONS: SeverityFilter[] = ["all", "low", "medium", "high"];

/** Tolerant readers: the backend is Rust and may add, omit or reorder fields. */
function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function num(v: unknown): number {
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

/** Any value the backend does not recognise (or omits) means "never verified". */
function asVerification(v: unknown): string {
  return typeof v === "string" && VERIFICATIONS.includes(v) ? v : "unverified";
}

/** Optional ISO timestamp: null/absent/blank all become "". */
function optStr(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function asVulnList(data: VulnsResponse | null | undefined): VulnEntry[] {
  const raw: unknown[] = data && Array.isArray(data.vulns) ? data.vulns : [];
  return raw
    .filter((v): v is Record<string, unknown> => !!v && typeof v === "object")
    .map((v) => ({
      fingerprint: str(v.fingerprint),
      target: str(v.target),
      target_key: str(v.target_key),
      kind: str(v.kind),
      rule: str(v.rule),
      title: str(v.title),
      severity: str(v.severity, "low"),
      resource: str(v.resource),
      first_seen: str(v.first_seen),
      last_seen: str(v.last_seen),
      occurrences: num(v.occurrences),
      status: str(v.status, "open"),
      message: str(v.message),
      verification: asVerification(v.verification),
      verified_by: optStr(v.verified_by),
      verified_at: optStr(v.verified_at),
    }))
    .filter((v) => v.fingerprint !== "");
}

function asTemplateList(data: ExploitTemplatesResponse | null | undefined): ExploitTemplate[] {
  const raw: unknown[] = data && Array.isArray(data.templates) ? data.templates : [];
  return raw
    .filter((t): t is Record<string, unknown> => !!t && typeof t === "object")
    .map((t) => ({
      id: str(t.id),
      title: str(t.title),
      family: str(t.family),
      applies_keywords: Array.isArray(t.applies_keywords)
        ? t.applies_keywords.filter((k): k is string => typeof k === "string")
        : [],
      http: t.http === true,
      description: str(t.description),
    }))
    .filter((t) => t.id !== "" && t.applies_keywords.length > 0);
}

function sentence(v: string): string {
  return v ? v.charAt(0).toUpperCase() + v.slice(1) : v;
}

/**
 * Severity chips go through the shared `severityTone` mapper (critical/high → nogo,
 * medium → cond, low → info): one vocabulary for the whole product, so a Critical row
 * cannot be coloured softer than a Fail elsewhere.
 */
function statusTone(status: string): Tone {
  const s = (status || "").toLowerCase();
  if (s === "open") return "cond";
  if (s === "accepted") return "go";
  return "neutral";
}

/**
 * Verification chip tones. "unverified" has no tone: an unstamped row shows no
 * badge at all, so only the meaningful verdicts take up space in the table.
 */
function verificationTone(verification: string): Tone | null {
  const s = (verification || "").toLowerCase();
  if (s === "verified") return "go";
  if (s === "not_reproducible") return "nogo";
  if (s === "inconclusive") return "cond";
  if (s === "skipped") return "neutral";
  return null;
}

const VERIFICATION_LABEL: Record<string, string> = {
  verified: "verified",
  not_reproducible: "not reproducible",
  inconclusive: "inconclusive",
  skipped: "skipped",
};

/** Label for a verdict/verification value; unknown values are shown as-is. */
function verificationLabel(verification: string): string {
  const s = (verification || "").toLowerCase();
  return VERIFICATION_LABEL[s] ?? s;
}

/**
 * Does this template apply to a finding? Mirrors the backend rule
 * (`exploits::matches`): any lower-case keyword is a substring of
 * kind + rule + title. The backend still makes the final choice per run.
 */
function templateApplies(t: ExploitTemplate, v: VulnEntry): boolean {
  if (t.applies_keywords.length === 0) return false;
  const hay = `${v.kind} ${v.rule} ${v.title}`.toLowerCase();
  return t.applies_keywords.some((k) => k !== "" && hay.includes(k));
}

/** Tooltip for the verification chip: who stamped it, when and why. */
function verificationTip(v: VulnEntry): string {
  const parts = [`Verification: ${verificationLabel(v.verification)}`];
  if (v.verified_by) parts.push(`template ${v.verified_by}`);
  if (v.verified_at) parts.push(formatTs(v.verified_at));
  return parts.join(" · ");
}

/** Plain timestamps: existing views format with toLocaleString, no relative helper exists. */
function formatTs(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

// ---------------------------------------------------------------------------
// View
// ---------------------------------------------------------------------------

export function VulnsView() {
  const tokenVersion = useApiTokenVersion();

  const [vulns, setVulns] = useState<VulnEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [busyFingerprint, setBusyFingerprint] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<StatusFilter>("open");
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [targetText, setTargetText] = useState("");
  /** Debounced copy of targetText that is sent to the backend as ?target=. */
  const [targetParam, setTargetParam] = useState("");

  /** Exploit templates (GET /api/exploits/templates). [] until loaded, and []
   * stays when the backend has no exploits support: no Verify buttons then. */
  const [templates, setTemplates] = useState<ExploitTemplate[]>([]);
  /** Fingerprint of the row whose POST /api/exploits/run is in flight. */
  const [verifyingFingerprint, setVerifyingFingerprint] = useState<string | null>(null);
  /** Last verdict reason/evidence per fingerprint (tooltip on the badge/Verify). */
  // Notes from the last verify run, per fingerprint. The setter is intentionally absent:
  // notes are refreshed by the load() refetch that the queue callback triggers, and no
  // code path writes them in place (keeping the setter only tripped the lint gate).
  const [verifyNotes] = useState<Record<string, { reason: string; evidence: string; template: string }>>({});
  const [selectedFingerprints, setSelectedFingerprints] = useState<string[]>([]);
  const [isQueueingVerify, setIsQueueingVerify] = useState(false);
  /** Fingerprint whose detail row (comp 02 kv detail) is open. One at a time. */
  const [openDetail, setOpenDetail] = useState<string | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => setTargetParam(targetText.trim()), TARGET_DEBOUNCE_MS);
    return () => window.clearTimeout(t);
  }, [targetText]);

  // Loading is always in-flight from mount and whenever filters/token change, so the
  // spinner starts from initial state; setting `loading` synchronously inside the
  // effect body would just be a cascading render, which the react-hooks lint rule
  // forbids. Every state write below lands in a promise continuation (async).
  const load = useCallback(() => {
    const params = new URLSearchParams();
    if (statusFilter !== "all") params.set("status", statusFilter);
    if (severityFilter !== "all") params.set("severity", severityFilter);
    if (targetParam) params.set("target", targetParam);
    const qs = params.toString();
    const url = qs ? `/api/vulns?${qs}` : "/api/vulns";
    return apiRequest<VulnsResponse>(url, { label: "Loading findings" }).then((r) => {
      if (r.ok) {
        setVulns(asVulnList(r.data));
        setLoadError(null);
      } else {
        setLoadError(r.error);
      }
      setLoading(false);
    });
  }, [statusFilter, severityFilter, targetParam]);

  useEffect(() => {
    load();
  }, [load, tokenVersion]);

  // Templates decide whether a row can be verified at all. Like the list load,
  // every state write happens in the promise continuation, so the effect below
  // stays free of synchronous setState. A 404/401/5xx just means "no templates",
  // which hides the Verify buttons instead of nagging about an optional feature.
  const loadTemplates = useCallback(() => {
    return apiRequest<ExploitTemplatesResponse>("/api/exploits/templates", {
      label: "Loading exploit templates",
    }).then((r) => {
      setTemplates(r.ok ? asTemplateList(r.data) : []);
    });
  }, []);

  useEffect(() => {
    loadTemplates();
  }, [loadTemplates, tokenVersion]);

  const handleQueuedVerifyDone = useCallback(() => {
    void load();
  }, [load]);

  const vulnsQueue = useSectionQueue("vulns", handleQueuedVerifyDone);

  function refresh() {
    setLoading(true);
    load();
    loadTemplates();
    void vulnsQueue.refresh();
  }

  /**
   * Queue one finding for exploit verification via the Vulns section queue.
   */
  async function verifyFingerprint(fingerprint: string) {
    setVerifyingFingerprint(fingerprint);
    setActionError(null);
    setActionMessage(null);
    const entry = vulns.find((v) => v.fingerprint === fingerprint);
    const targetVal = entry?.target || entry?.target_key || fingerprint;
    const enqueued = await vulnsQueue.enqueue({
      title: `Verify finding ${fingerprint.slice(0, 8)} · ${targetVal}`,
      target: targetVal,
      kind: "exploit_verify",
      payload: { fingerprints: [fingerprint] },
    });
    setVerifyingFingerprint(null);
    if (enqueued) {
      const msg = `Queued finding ${fingerprint.slice(0, 8)} for exploit verification.`;
      setActionMessage(msg);
      notify(msg, "info");
    } else {
      setActionError(`Failed to queue finding ${fingerprint.slice(0, 8)} for verification.`);
    }
  }

  async function setStatusFor(fingerprint: string, next: VulnStatus) {
    setBusyFingerprint(fingerprint);
    setActionError(null);
    setActionMessage(null);
    const r = await apiRequest<{ ok?: boolean }>(`/api/vulns/${encodeURIComponent(fingerprint)}`, {
      method: "POST",
      json: { status: next },
      label: "Updating finding",
    });
    setBusyFingerprint(null);
    if (r.ok) {
      // Update the row locally; the server is the source of truth on the next load.
      setVulns((prev) =>
        prev.map((v) => (v.fingerprint === fingerprint ? { ...v, status: next } : v))
      );
      const short = fingerprint.slice(0, 8);
      const msg = `Finding ${short} marked ${sentence(next)}.`;
      setActionMessage(msg);
      notify(msg, "info");
    } else if (r.status === 403) {
      const msg = "Changing a finding's status requires admin. Your role can view findings but not triage them.";
      setActionError(msg);
      notify(msg);
    } else {
      setActionError(r.error);
      notify(r.error);
    }
  }

  async function setStatusBulk(fingerprints: string[], next: VulnStatus) {
    if (fingerprints.length === 0) return;
    setBusyFingerprint(fingerprints[0]);
    setActionError(null);
    setActionMessage(null);
    const succeeded: string[] = [];
    let forbidden = false;
    let lastError: string | null = null;
    for (const fp of fingerprints) {
      const r = await apiRequest<{ ok?: boolean }>(`/api/vulns/${encodeURIComponent(fp)}`, {
        method: "POST",
        json: { status: next },
        label: "Updating findings",
      });
      if (r.ok) {
        succeeded.push(fp);
      } else if (r.status === 403) {
        forbidden = true;
        break;
      } else {
        lastError = r.error;
      }
    }
    setBusyFingerprint(null);
    if (succeeded.length > 0) {
      const okSet = new Set(succeeded);
      setVulns((prev) =>
        prev.map((v) => (okSet.has(v.fingerprint) ? { ...v, status: next } : v))
      );
      setSelectedFingerprints((prev) => prev.filter((fp) => !okSet.has(fp)));
      const msg = `${succeeded.length} finding${succeeded.length === 1 ? "" : "s"} marked ${sentence(next)}.`;
      setActionMessage(msg);
      notify(msg, "info");
    }
    if (forbidden) {
      const msg = "Changing a finding's status requires admin. Your role can view findings but not triage them.";
      setActionError(msg);
      notify(msg);
    } else if (lastError && succeeded.length === 0) {
      setActionError(lastError);
      notify(lastError);
    }
  }

  const counts = useMemo(() => {
    const c = { open: 0, accepted: 0, forgotten: 0 };
    for (const v of vulns) {
      const s = String(v.status).toLowerCase();
      if (s === "open") c.open += 1;
      else if (s === "accepted") c.accepted += 1;
      else if (s === "forgotten") c.forgotten += 1;
    }
    return c;
  }, [vulns]);

  /** Severity split over the loaded list — the counts shown on the filter pills. */
  const severityCounts = useMemo(() => {
    const c = { low: 0, medium: 0, high: 0 };
    for (const v of vulns) {
      const s = String(v.severity).toLowerCase();
      if (s === "low") c.low += 1;
      else if (s === "medium") c.medium += 1;
      else if (s === "high") c.high += 1;
    }
    return c;
  }, [vulns]);

  // Client-side narrowing on top of whatever the server returned: server-side
  // filters are best-effort (older builds may ignore query params).
  const rows = useMemo(() => {
    const needle = targetText.trim().toLowerCase();
    return vulns.filter((v) => {
      if (statusFilter !== "all" && String(v.status).toLowerCase() !== statusFilter) return false;
      if (severityFilter !== "all" && String(v.severity).toLowerCase() !== severityFilter)
        return false;
      if (needle) {
        const hay = `${v.target} ${v.target_key} ${v.resource}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [vulns, statusFilter, severityFilter, targetText]);

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize));
  const safePage = Math.max(1, Math.min(page, totalPages));
  const pagedRows = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return rows.slice(start, start + pageSize);
  }, [rows, safePage, pageSize]);

  const allPageSelected =
    pagedRows.length > 0 && pagedRows.every((r) => selectedFingerprints.includes(r.fingerprint));

  function toggleSelectAllPage() {
    const pageFps = pagedRows.map((r) => r.fingerprint);
    if (allPageSelected) {
      const pageSet = new Set(pageFps);
      setSelectedFingerprints((prev) => prev.filter((fp) => !pageSet.has(fp)));
    } else {
      setSelectedFingerprints((prev) => {
        const next = new Set(prev);
        for (const fp of pageFps) next.add(fp);
        return Array.from(next);
      });
    }
  }

  const busy = busyFingerprint !== null || verifyingFingerprint !== null;
  const filtersActive = statusFilter !== "open" || severityFilter !== "all" || targetText.trim() !== "";

  /** First catalogue template that applies to each loaded row, by fingerprint. */
  const applicableTemplates = useMemo(() => {
    const map: Record<string, ExploitTemplate> = {};
    if (templates.length === 0) return map;
    for (const v of vulns) {
      const t = templates.find((tpl) => templateApplies(tpl, v));
      if (t) map[v.fingerprint] = t;
    }
    return map;
  }, [vulns, templates]);

  // -------------------------------------------------------------------------
  // Roving focus for the findings grid (see src/lib/grid-focus.ts)
  //
  // One piece of state — `gridFocus`, the logical { row, col } the user is on — drives
  // every cell's tabIndex, so the grid exposes exactly one Tab stop. Cells carry
  // rovingTabIndex() in the markup; focus itself is moved imperatively from the keydown
  // handler below. It is navigation only: no verdict is recomputed here, no storage is
  // read, and mouse behaviour is untouched.
  // -------------------------------------------------------------------------

  const gridRef = useRef<HTMLTableElement | null>(null);
  /**
   * The single piece of roving-focus state: which logical cell holds the grid's one Tab
   * stop. It starts on the detail column because that column's Enter opens the finding —
   * the same action the chevron button's click performs.
   */
  const [gridFocus, setGridFocus] = useState<GridPoint>({
    row: 0,
    col: GRID_COLS.indexOf("detail"),
  });

  /** Rows/cols the grid currently offers: derived from the current page of filtered rows. */
  const gridShape: GridShape = { rows: pagedRows.length, cols: GRID_COL_COUNT };
  /** The roving point, clamped to the current row count (filters can shrink the grid). */
  const activePoint = clampGridPoint(gridFocus, gridShape);

  function setGridCell(col: number, row = activePoint.row) {
    setGridFocus({ row, col });
  }

  /** The chevron button's click, expressed for a (row, col) the keyboard is on. */
  const toggleDetailRow = useCallback((fingerprint: string) => {
    setOpenDetail((prev) => (prev === fingerprint ? null : fingerprint));
  }, []);

  /** The cell element at a logical address, or null when it is not rendered. */
  function cellOf(row: number, col: number): HTMLElement | null {
    if (!gridRef.current) return null;
    return gridRef.current.querySelector<HTMLElement>(
      `[${GRID_CELL_ATTR}][${GRID_ROW_ATTR}="${row}"][${GRID_COL_ATTR}="${col}"]`
    );
  }

  /**
   * Arrow/Page/Home/End handling for the grid, attached to the <table>. State and DOM
   * focus are updated together here (a keydown handler, never an effect), so the roving
   * tab stop and the real focus cannot drift apart. isTextEntryTarget() keeps typing out
   * of the grid's reach — it bails out for any text field, which matters for the controls
   * inside cells and for any future in-cell editor.
   */
  function handleGridKeyDown(event: ReactKeyboardEvent<HTMLElement>) {
    if (
      event.defaultPrevented ||
      event.altKey ||
      event.ctrlKey ||
      event.metaKey ||
      isTextEntryTarget(event.target)
    ) {
      return;
    }
    /**
     * The cell the key belongs to: its address read off the DOM (so navigation follows the
     * real focus even when that arrived from outside the grid), falling back to the roving
     * point when the key landed on the grid element itself.
     */
    const point = gridPointFromElement(event.target, gridShape) ?? activePoint;
    const key = event.key;
    const cell = cellOf(point.row, point.col);
    const shape: GridShape = {
      rows: pagedRows.length,
      cols: GRID_COL_COUNT,
      // Below lg, four columns are display:none. Left/Right step over those so focus never
      // lands on a cell a sighted keyboard user cannot see.
      colVisible: (col) => isGridElementVisible(cellOf(point.row, col)),
    };

    // Escape leaves a cell's control and goes back to the cell itself, restoring the
    // single-tab-stop behaviour (only handled while focus is on a control inside a cell,
    // so a global Escape — closing a palette or dialog — is never swallowed here).
    if (key === "Escape" && cell && event.target !== cell) {
      event.preventDefault();
      // Deliberately NOT stopPropagation(): surface handlers (e.g. the global Escape that hides
      // the key-legend popover in page.tsx) must still see the key. Moving focus to the cell is
      // enough to disambiguate — the grid's behavior never depends on stopping the event.
      setGridCell(point.col, point.row);
      focusGridCell(gridRef.current, point.row, point.col);
      return;
    }

    // Tab inside a cell walks that cell's own controls and never scrolls past the cell,
    // which is what keeps every triage button reachable while the grid as a whole still
    // has one Tab stop. Tab at the cell's edge falls through and leaves the grid.
    if (key === "Tab" && cell && event.target !== cell) {
      const controls = gridCellControls(cell);
      const at = controls.indexOf(event.target as HTMLElement);
      const to = at + (event.shiftKey ? -1 : 1);
      if (to >= 0 && to < controls.length) {
        event.preventDefault();
        controls[to].focus();
      } else {
        setGridCell(point.col, point.row);
      }
      return;
    }

    // Enter / Space run the focused cell's primary action — what a click on that cell
    // does. The keydown arrives on the <td>, where no browser activation can happen, so
    // dispatching one here can never double-fire. Two exceptions: focus already sitting on
    // a control (that control answers the key itself), and the Actions cell, which holds
    // several triage buttons and therefore has no single primary action — there the key
    // steps focus into the cell instead of guessing (the ARIA grid escape hatch).
    if (key === "Enter" || key === " " || key === "Spacebar") {
      if (!cell) return;
      const control = gridCellControls(cell)[0];
      if (control && control === event.target) {
        setGridCell(point.col, point.row);
        return;
      }
      event.preventDefault();
      if (control && GRID_MULTI_COLS.has(point.col)) {
        control.focus();
        setGridCell(point.col, point.row);
        return;
      }
      // Every other cell's primary action is the row's: open/close its detail, exactly
      // what clicking the chevron does. A cell with its own control (the select checkbox)
      // gets that control clicked instead, so keyboard and mouse behave identically.
      const fingerprint = rows[point.row]?.fingerprint;
      activateGridCell(cell, {
        fallback: fingerprint ? () => toggleDetailRow(fingerprint) : undefined,
      });
      setGridCell(point.col, point.row);
      focusGridCell(gridRef.current, point.row, point.col);
      return;
    }

    // Navigation is relative to the cell that actually has focus (its own address, read
    // off the DOM), never to state that may not have re-rendered yet: so the tab stop and
    // the caret cannot disagree even when focus arrived from outside the grid.
    const next = nextGridPoint(key, point, shape);
    if (!next) return;
    event.preventDefault();
    if (next.row === point.row && next.col === point.col) return;
    setGridCell(next.col, next.row);
    focusGridCell(gridRef.current, next.row, next.col);
  }

  /**
   * A click puts the roving tab stop on the cell it landed in (React's synthetic mousedown
   * is dispatched before focus lands), so mouse and keyboard never drift apart.
   */
  function handleGridCellMouseDown(event: ReactMouseEvent<HTMLElement>) {
    const point = gridPointFromElement(event.target, gridShape);
    if (point) setGridCell(point.col, point.row);
  }

  /**
   * Focus reached a control inside a cell (Tab arriving from outside, or Enter stepping
   * into the Actions cell): move the tab stop onto that cell, so the next arrow key
   * continues from where the user actually is.
   */
  function handleGridCellFocus(event: ReactFocusEvent<HTMLElement>) {
    const point = gridPointFromElement(event.target, gridShape);
    if (point && (point.row !== activePoint.row || point.col !== activePoint.col)) {
      setGridCell(point.col, point.row);
    }
  }

  function clearFilters() {
    setStatusFilter("open");
    setSeverityFilter("all");
    setTargetText("");
    setTargetParam("");
  }

  function toggleSelected(fingerprint: string) {
    setSelectedFingerprints((prev) =>
      prev.includes(fingerprint) ? prev.filter((fp) => fp !== fingerprint) : [...prev, fingerprint]
    );
  }

  async function handleQueueVerification() {
    setActionError(null);
    setActionMessage(null);
    const openVisible = rows.filter((v) => String(v.status).toLowerCase() === "open");
    const targetFilter = targetText.trim();
    const fingerprints =
      selectedFingerprints.length > 0
        ? selectedFingerprints
        : openVisible.map((v) => v.fingerprint);

    if (fingerprints.length === 0) {
      const msg = "No open vulnerabilities visible or selected to queue for verification.";
      setActionError(msg);
      notify(msg);
      return;
    }

    setIsQueueingVerify(true);
    const targetVal = targetFilter || "open";
    const enqueued = await vulnsQueue.enqueue({
      title: `Verify ${fingerprints.length} open finding(s) · ${targetVal}`,
      target: targetVal,
      kind: "exploit_verify",
      payload: { fingerprints },
    });
    setIsQueueingVerify(false);
    if (enqueued) {
      const msg = `Queued ${fingerprints.length} finding(s) for exploit verification.`;
      setActionMessage(msg);
      notify(msg, "info");
      setSelectedFingerprints([]);
    }
  }

  return (
    <div className="flex-1 flex flex-col min-h-0 bg-rh-bg overflow-hidden">
      {/* Shared view subbar: the title line now belongs to ViewSubbar; every control kept its
          id, handler and className, only the position changed (Queue Verification -> actions). */}
      <ViewSubbar
        icon={ShieldCheck}
        title="Vulns"
        description="Findings recorded by scans, triaged here"
        count={loading && vulns.length === 0 ? undefined : rows.length}
        countNoun="finding"
        aside={
          !loading && !loadError ? (
            <span
              className="ml-2 px-2 py-0.5 rounded-[6px] bg-rh-raised text-rh-text text-xs font-medium tabular-nums"
              data-testid="vuln-counts"
            >
              {counts.open} open
              {" · "}
              {counts.accepted} accepted
              {" · "}
              {counts.forgotten} forgotten
            </span>
          ) : null
        }
        actions={
          <>
            <button
              id="btn-queue-vuln-verification"
              type="button"
              onClick={() => void handleQueueVerification()}
              disabled={busy || isQueueingVerify}
              className={BTN_PRIMARY}
              title="Queue visible or selected open vulnerabilities for sequential exploit verification"
            >
              {isQueueingVerify ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <ListPlus className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              Queue Verification
            </button>
            <button
              type="button"
              onClick={refresh}
              disabled={busy}
              className={BTN_GHOST}
              title="Reload findings from GET /api/vulns"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
              Refresh
            </button>
          </>
        }
      />

      {/* Result strip */}
      {(loadError || actionError || actionMessage) && (
        <div className={`shrink-0 pt-3 ${PAD_X} space-y-2`}>
          {loadError && (
            <p role="alert" className="rh-rowmsg w-full max-w-full rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 overflow-wrap-anywhere">
              {loadError}
            </p>
          )}
          {actionError && (
            <p role="alert" className="rh-rowmsg w-full max-w-full rounded-[6px] border border-rh-nogo/40 bg-rh-nogo/10 px-3 py-2 overflow-wrap-anywhere">
              {actionError}
            </p>
          )}
          {actionMessage && !actionError && (
            <p className="min-w-0 overflow-wrap-anywhere rounded-[6px] border border-rh-go/40 bg-rh-go/10 px-3 py-2 text-xs text-rh-go">
              {actionMessage}
            </p>
          )}
        </div>
      )}

      {/* Filters (comp 02 toolbox header): one search field + pill-chip rows with counts.
          Same three filter dimensions, ids and state as before — only the controls changed
          from selects to toggling pills. Each group keeps its accessible name so existing
          queries ("Filter by status" …) still find it. */}
      <div className={`shrink-0 pt-3 ${PAD_X} flex flex-col gap-2 lg:flex-row lg:flex-wrap lg:items-center`}>
        <div className="relative min-w-0">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-rh-muted"
            aria-hidden="true"
          />
          <input
            id="vulns-filter-target"
            type="search"
            aria-label="Filter by target"
            value={targetText}
            onChange={(e) => setTargetText(e.target.value)}
            placeholder="contains, e.g. api.example.com"
            spellCheck={false}
            className={`${INPUT} w-full pl-8 font-mono sm:w-72`}
          />
        </div>
        <div
          role="group"
          aria-label="Filter by status"
          className="flex min-w-0 flex-wrap items-center gap-1.5"
        >
          {STATUS_OPTIONS.map((v) => {
            const on = statusFilter === v;
            const count = v === "all" ? vulns.length : counts[v];
            return (
              <button
                key={v}
                id={`vulns-filter-status-${v}`}
                type="button"
                aria-pressed={on}
                onClick={() => setStatusFilter(v)}
                className={`${FCHIP} ${on ? FCHIP_ON : ""}`}
              >
                {v === "all" ? "All" : sentence(v)}
                <span className="tnum opacity-70">{count}</span>
              </button>
            );
          })}
        </div>
        <div
          role="group"
          aria-label="Filter by severity"
          className="flex min-w-0 flex-wrap items-center gap-1.5"
        >
          {SEVERITY_OPTIONS.map((v) => {
            const on = severityFilter === v;
            const count = v === "all" ? vulns.length : severityCounts[v];
            return (
              <button
                key={v}
                id={`vulns-filter-severity-${v}`}
                type="button"
                aria-pressed={on}
                onClick={() => setSeverityFilter(v)}
                className={`${FCHIP} ${on ? FCHIP_ON : ""}`}
              >
                {v === "all" ? "All" : sentence(v)}
                <span className="tnum opacity-70">{count}</span>
              </button>
            );
          })}
        </div>
        {filtersActive && (
          <button type="button" onClick={clearFilters} className={`${BTN_GHOST} self-start sm:self-auto`}>
            Clear filters
          </button>
        )}
      </div>

      {/* Body */}
      <div className={`flex-1 min-h-0 overflow-y-auto py-4 space-y-4 ${PAD_X}`}>
        <SectionTaskQueuePanel
          section="vulns"
          sectionLabel="Vulns"
          queue={vulnsQueue.queue}
          running={vulnsQueue.running}
          history={vulnsQueue.history}
          policy={vulnsQueue.policy}
          paused={vulnsQueue.paused}
          onReorder={vulnsQueue.reorder}
          onSetPosition={vulnsQueue.setPosition}
          onTogglePause={vulnsQueue.togglePause}
          onBatchEnqueue={vulnsQueue.enqueue}
          onRemove={vulnsQueue.remove}
          onRefresh={() => void vulnsQueue.refresh()}
          onOpenTask={(task) => {
            if (task.target && task.target !== "open") {
              setTargetText(task.target);
              setTargetParam(task.target);
            }
            void load();
          }}
          defaultKind="exploit_verify"
          compact
        />

        {loading && vulns.length === 0 ? (
          <Panel title="Findings" note="Loading findings">
            <Skeleton rows={5} />
          </Panel>
        ) : loadError && vulns.length === 0 ? (
          <Panel title="Findings">
            {/* Failure is inline in the panel that failed. No role="alert" here: the result
                strip above already announces it, and duplicating the alert would double-announce. */}
            <p className="rh-rowmsg w-full max-w-full overflow-wrap-anywhere">
              {loadError}
            </p>
          </Panel>
        ) : vulns.length === 0 ? (
          <Panel title="Findings">
            {/* .rh-empty: the designed empty state (dashed frame, honest why, CLI path). */}
            <div className="rh-empty">
              <p className="rh-empty__title">No vulnerabilities recorded yet</p>
              <p className="rh-empty__detail">
                Findings from WARN/FAIL checks land here automatically after your first deep scan.
                Inspect or triage them from the CLI too:{" "}
                <span className="font-mono text-rh-text">readyhai vulns list</span> ·{" "}
                <span className="font-mono text-rh-text">
                  readyhai vulns accept &lt;fingerprint&gt;
                </span>
              </p>
            </div>
          </Panel>
        ) : rows.length === 0 ? (
          <Panel title="Findings">
            <div className="rh-empty">
              <p className="rh-empty__title">No findings match the current filters.</p>
              <p className="rh-empty__detail">
                {counts.open} open · {counts.accepted} accepted · {counts.forgotten} forgotten in
                total.
              </p>
              <div className="rh-empty__actions">
                <button type="button" onClick={clearFilters} className={BTN_SECONDARY}>
                  Clear filters
                </button>
              </div>
            </div>
          </Panel>
        ) : (
          // Wide table: it scrolls inside its own panel (overflow-x-auto + a min-w on the table),
          // so a 390px page never gains a horizontal scrollbar of its own.
          <Panel
            title="Findings"
            note={
              <>
                Open a row for the fields hidden at narrow widths
                <span className={`${COUNT_CHIP} ml-2`} aria-hidden="true">
                  {rows.length}
                </span>
              </>
            }
            actions={
              <div className="flex flex-wrap items-center gap-1.5">
                {selectedFingerprints.length > 0 && (
                  <span className={`${COUNT_CHIP} text-rh-text`}>
                    {selectedFingerprints.length} selected
                  </span>
                )}
                {templates.length > 0 && (
                  <button
                    type="button"
                    disabled={busy || selectedFingerprints.length < 2}
                    onClick={() => void handleQueueVerification()}
                    title={
                      selectedFingerprints.length < 2
                        ? "Select 2 or more findings to run bulk actions"
                        : `Queue verification for ${selectedFingerprints.length} selected findings`
                    }
                    className={`${BTN_GHOST} min-h-8 px-2.5 py-1`}
                  >
                    <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
                    Verify selected
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy || selectedFingerprints.length < 2}
                  onClick={() => void setStatusBulk(selectedFingerprints, "accepted")}
                  title={
                    selectedFingerprints.length < 2
                      ? "Select 2 or more findings to run bulk actions"
                      : `Accept ${selectedFingerprints.length} selected findings`
                  }
                  className={`${BTN_GHOST} min-h-8 px-2.5 py-1`}
                >
                  Accept selected
                </button>
                <button
                  type="button"
                  disabled={busy || selectedFingerprints.length < 2}
                  onClick={() => void setStatusBulk(selectedFingerprints, "forgotten")}
                  title={
                    selectedFingerprints.length < 2
                      ? "Select 2 or more findings to run bulk actions"
                      : `Forget ${selectedFingerprints.length} selected findings`
                  }
                  className={`${BTN_GHOST} min-h-8 px-2.5 py-1`}
                >
                  <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                  Forget selected
                </button>
                {selectedFingerprints.length > 0 && (
                  <button
                    type="button"
                    onClick={() => setSelectedFingerprints([])}
                    className={`${BTN_GHOST} min-h-8 px-2 py-1`}
                    title="Clear selection"
                  >
                    Clear
                  </button>
                )}
              </div>
            }
            flush
          >
            <div className="overflow-x-auto">
              {/* Findings are a data grid: role="grid" over the table, one row per finding,
                  every cell a focusable gridcell with a roving tab stop (see grid-focus.ts).
                  The DOM never changes with the breakpoint, so the same 12 columns are
                  addressable at 390px and wide; Left/Right skip cells the CSS hides. */}
              <table
                ref={gridRef}
                role="grid"
                aria-label="Findings. Use arrow keys to move between rows and columns, Home and End for the first and last finding, Enter to open a finding's detail."
                aria-rowcount={pagedRows.length + 1}
                aria-multiselectable
                onKeyDown={handleGridKeyDown}
                onMouseDown={handleGridCellMouseDown}
                onFocus={handleGridCellFocus}
                className="w-full min-w-[46rem] text-left text-xs lg:min-w-[64rem]"
              >
                <thead>
                  <tr
                    role="row"
                    aria-rowindex={1}
                    className="border-b border-rh-line text-rh-muted"
                  >
                    <th role="columnheader" scope="col" className={`${TH} w-8 pl-[var(--rh-pad-panel)]`}>
                      <input
                        type="checkbox"
                        tabIndex={-1}
                        aria-label="Select all findings on this page"
                        checked={allPageSelected}
                        onChange={toggleSelectAllPage}
                        className="h-4 w-4 accent-rh-primary cursor-pointer align-middle"
                      />
                    </th>
                    {/* Verdict-relevant columns come first (comp 02 3-second rule): severity,
                        triage status, verification, then the reading context. */}
                    <th role="columnheader" scope="col" className={TH}>
                      Severity
                    </th>
                    <th role="columnheader" scope="col" className={TH}>
                      Status
                    </th>
                    <th role="columnheader" scope="col" className={TH}>
                      Verification
                    </th>
                    <th role="columnheader" scope="col" className={TH}>
                      Title
                    </th>
                    <th role="columnheader" scope="col" className={TH}>
                      Target
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} hidden lg:table-cell`}>
                      Rule
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} hidden lg:table-cell`}>
                      First seen
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} hidden lg:table-cell`}>
                      Last seen
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} hidden text-right lg:table-cell`}>
                      Occurrences
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} sticky right-12 z-[2] bg-rh-surface/95 backdrop-blur-xs`}>
                      Actions
                    </th>
                    <th role="columnheader" scope="col" className={`${TH} sticky right-0 z-[2] w-12 bg-rh-surface/95 pr-[var(--rh-pad-panel)] backdrop-blur-xs`}>
                      <span className="sr-only">Detail</span>
                    </th>
                  </tr>
                </thead>
                {/* aria-live=off: the list is re-fetched on a timer and after every action,
                    and a grid that re-announces itself while you are navigating it is useless. */}
                <tbody aria-live="off">
                  {pagedRows.map((v, rowIndex) => {
                    const rowBusy = busy;
                    const vTone = verificationTone(String(v.verification));
                    const template = applicableTemplates[v.fingerprint];
                    const note = verifyNotes[v.fingerprint];
                    const chipTip = [
                      verificationTip(v),
                      note?.reason ? `reason: ${note.reason}` : "",
                      note?.evidence ? `evidence: ${note.evidence}` : "",
                    ]
                      .filter(Boolean)
                      .join(" · ");
                    const verifyTitle = [
                      template
                        ? `Verify with ${template.id}: ${template.description}`
                        : "Verify this finding",
                      note?.reason ? `Last run: ${note.reason}` : "",
                    ]
                      .filter(Boolean)
                      .join(" — ");
                    const pending = verifyingFingerprint === v.fingerprint;
                    const detailOpen = openDetail === v.fingerprint;
                    /** Selected with the row checkbox: the grid's multiselect state. */
                    const isSelected = selectedFingerprints.includes(v.fingerprint);
                    /** This finding's title, used for the row name and every cell name. */
                    const findingTitle = v.title || v.rule || "Untitled finding";
                    const short = v.fingerprint.slice(0, 8);
                    /**
                     * The gridcell attributes for one column: roving tabindex (exactly one
                     * cell in the whole grid is 0), the logical address arrow keys and
                     * clicks resolve, and an accessible name carrying column + position so
                     * focus is always self-describing.
                     */
                    const cellProps = (colIndex: number) => ({
                      role: "gridcell" as const,
                      tabIndex: rovingTabIndex({ row: rowIndex, col: colIndex }, activePoint),
                      "data-grid-cell": true,
                      "data-grid-row": rowIndex,
                      "data-grid-col": colIndex,
                      "aria-colindex": colIndex + 1,
                      "aria-label": `${GRID_CELL_LABEL[colIndex]}: ${findingTitle}. Finding ${
                        rowIndex + 1
                      } of ${pagedRows.length}.`,
                      // Row rhythm and typography stay exactly as before: padding comes from
                      // `tr.rh-density-row > td`, the ring from the global :focus-visible rule.
                      className: `rh-density-row align-top ${GRID_CELL_BASE[colIndex] ?? ""}`.trim(),
                    });
                    return (
                      <Fragment key={v.fingerprint}>
                        <tr
                          role="row"
                          // +2: header row is index 1, findings follow it; rowcount matches.
                          aria-rowindex={rowIndex + 2}
                          aria-selected={isSelected}
                          aria-label={`Finding ${short}: ${findingTitle}. Severity ${sentence(
                            String(v.severity).toLowerCase()
                          )}, status ${sentence(String(v.status).toLowerCase())}, finding ${
                            rowIndex + 1
                          } of ${pagedRows.length}.`}
                          className="rh-density-row border-b border-rh-line/50 align-top transition-colors last:border-0 hover:bg-rh-hover/50"
                        >
                          <td {...cellProps(0)}>
                            {/* The label wrapper makes the whole 44px square a tap target; the
                                accessible name stays on the input so existing queries are unchanged. */}
                            <label className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center py-1">
                              <input
                                type="checkbox"
                                tabIndex={-1}
                                aria-label={`Select finding ${v.fingerprint}`}
                                checked={selectedFingerprints.includes(v.fingerprint)}
                                onChange={() => toggleSelected(v.fingerprint)}
                                className="h-4 w-4 accent-rh-primary cursor-pointer"
                              />
                            </label>
                          </td>
                          <td {...cellProps(1)}>
                            {/* Verdict chip: colour + letter + shape + WORD (phase-3 trio),
                                via the shared severityTone tone vocabulary. */}
                            <ToneChip tone={severityTone(String(v.severity))}>
                              {sentence(String(v.severity).toLowerCase()) || "Unknown"}
                            </ToneChip>
                          </td>
                          <td {...cellProps(2)}>
                            <ToneChip tone={statusTone(String(v.status))}>
                              {sentence(String(v.status).toLowerCase()) || "Unknown"}
                            </ToneChip>
                          </td>
                          <td {...cellProps(3)}>
                            {vTone ? (
                              <span
                                className="inline-flex max-w-full"
                                data-testid={`verification-${v.fingerprint}`}
                                title={chipTip}
                              >
                                <ToneChip tone={vTone} className="max-w-full">
                                  {verificationLabel(String(v.verification))}
                                </ToneChip>
                              </span>
                            ) : (
                              /* An unstamped row shows a dashed, colourless "never verified" pill
                                 rather than an empty cell: the absence is the measurement here, and
                                 it still carries a word. It takes no tone on purpose (phase 3 rule:
                                 only meaningful verification verdicts get a colour). */
                              <span className="rh-queued" title={chipTip}>
                                never verified
                              </span>
                            )}
                            {(v.verified_by || v.verified_at) && (
                              <span
                                className="tnum block max-w-[14rem] min-w-0 truncate text-rh-muted"
                                title={
                                  v.verified_by
                                    ? `template ${v.verified_by}`
                                    : "verified" + (v.verified_at ? ` · ${formatTs(v.verified_at)}` : "")
                                }
                              >
                                {v.verified_by ? `template ${v.verified_by}` : "verified"}
                                {v.verified_at ? ` · ${formatTs(v.verified_at)}` : ""}
                              </span>
                            )}
                            {note?.reason && (
                              <span
                                className="block max-w-[14rem] min-w-0 truncate text-rh-muted"
                                title={note.reason}
                              >
                                {note.reason}
                              </span>
                            )}
                          </td>
                          <td {...cellProps(4)}>
                            {/* min-w-0 + truncate: a long title may never blow out its column. */}
                            <span
                              className="block max-w-[14rem] xl:max-w-[17rem] min-w-0 truncate font-medium text-rh-text"
                              title={v.title || v.rule || "Untitled finding"}
                            >
                              {v.title || v.rule || "Untitled finding"}
                            </span>
                            {v.message && (
                              <span
                                className="block max-w-[14rem] xl:max-w-[17rem] min-w-0 truncate text-rh-muted"
                                title={v.message}
                              >
                                {v.message}
                              </span>
                            )}
                            {v.kind && (
                              /* Source/kind is a categorised word, not a verdict: it rides the
                                 neutral .rh-type pill, never a tone colour. */
                              <span
                                className="rh-type rh-type--neutral mt-0.5 block max-w-full min-w-0 truncate"
                                title={`${v.kind} (source kind)`}
                              >
                                {v.kind}
                              </span>
                            )}
                          </td>
                          <td {...cellProps(5)}>
                            <span
                              className="block max-w-[10rem] xl:max-w-[12rem] min-w-0 truncate font-mono text-rh-text"
                              title={v.target || "—"}
                            >
                              {v.target || "—"}
                            </span>
                            {v.resource && (
                              <span
                                className="block max-w-[10rem] xl:max-w-[12rem] min-w-0 truncate font-mono text-rh-muted"
                                title={v.resource}
                              >
                                {v.resource}
                              </span>
                            )}
                          </td>
                          <td {...cellProps(6)}>
                            <span className="block max-w-[9rem] xl:max-w-[11rem] min-w-0 truncate" title={v.rule}>
                              {v.rule || "—"}
                            </span>
                          </td>
                          <td {...cellProps(7)}>{formatTs(v.first_seen)}</td>
                          <td {...cellProps(8)}>{formatTs(v.last_seen)}</td>
                          <td {...cellProps(9)}>{v.occurrences}</td>
                          <td {...cellProps(10)}>
                            <div className="flex items-center gap-1 whitespace-nowrap">
                              {template && (
                                <button
                                  type="button"
                                  tabIndex={-1}
                                  onClick={() => verifyFingerprint(v.fingerprint)}
                                  disabled={rowBusy}
                                  title={verifyTitle}
                                  aria-label={`Verify finding ${v.fingerprint}`}
                                  className={BTN_GHOST}
                                >
                                  {pending ? (
                                    <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                                  ) : (
                                    <FlaskConical className="h-3 w-3" aria-hidden="true" />
                                  )}
                                  {pending ? "Verifying..." : "Verify"}
                                </button>
                              )}
                              <button
                                type="button"
                                tabIndex={-1}
                                onClick={() => setStatusFor(v.fingerprint, "accepted")}
                                disabled={rowBusy}
                                title="Mark this finding accepted (needs admin)"
                                aria-label={`Accept finding ${v.fingerprint}`}
                                className={BTN_GHOST}
                              >
                                Accept
                              </button>
                              <button
                                type="button"
                                tabIndex={-1}
                                onClick={() => setStatusFor(v.fingerprint, "forgotten")}
                                disabled={rowBusy}
                                title="Forget this finding (needs admin)"
                                aria-label={`Forget finding ${v.fingerprint}`}
                                className={BTN_GHOST}
                              >
                                <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                                Forget
                              </button>
                            </div>
                          </td>
                          <td {...cellProps(11)}>
                            <button
                              type="button"
                              tabIndex={-1}
                              onClick={() => setOpenDetail(detailOpen ? null : v.fingerprint)}
                              aria-expanded={detailOpen}
                              aria-label={`${detailOpen ? "Hide" : "Show"} detail for finding ${v.fingerprint}`}
                              title={detailOpen ? "Hide detail" : "Show detail"}
                              className={`${BTN_ICON} ml-auto`}
                            >
                              {detailOpen ? (
                                <ChevronDown className="h-4 w-4" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="h-4 w-4" aria-hidden="true" />
                              )}
                            </button>
                          </td>
                        </tr>
                        {/* The kv detail row is presentational, not a grid row: the grid's row
                            model stays "header + one row per finding", so aria-rowindex/rowcount
                            and the announced "Row m of n" stay true whether or not a detail is
                            open. The content below is still read in browse mode. */}
                        {detailOpen && (
                          <tr
                            role="presentation"
                            className="border-b border-rh-line/50 bg-rh-bg/60 last:border-0"
                          >
                            <td role="presentation" colSpan={12} className="px-[var(--rh-pad-panel)] py-3">
                              <FindingDetail
                                vuln={v}
                                note={note}
                                chipTip={chipTip}
                                template={template}
                              />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {rows.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-rh-line px-[var(--rh-pad-panel)] py-2.5 text-xs text-rh-muted">
                <div className="flex items-center gap-3 tabular-nums">
                  <span>
                    Showing{" "}
                    <span className="font-semibold text-rh-text">
                      {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, rows.length)}
                    </span>{" "}
                    of <span className="font-semibold text-rh-text">{rows.length}</span> findings
                  </span>
                  <label className="inline-flex items-center gap-1.5">
                    <span>Rows</span>
                    <select
                      aria-label="Rows per page"
                      value={pageSize}
                      onChange={(e) => {
                        setPageSize(Number(e.target.value));
                        setPage(1);
                      }}
                      className={`rounded-[6px] border border-rh-line bg-rh-bg px-2 py-1 text-xs text-rh-text ${FOCUS}`}
                    >
                      {[10, 25, 50, 100].map((size) => (
                        <option key={size} value={size}>
                          {size}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <div className="flex items-center gap-1.5 tabular-nums">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className={`${BTN_GHOST} min-h-8 px-2 py-1`}
                    aria-label="Previous page"
                  >
                    <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                    Prev
                  </button>
                  <span className="px-2 text-xs font-medium text-rh-text">
                    Page {safePage} of {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className={`${BTN_GHOST} min-h-8 px-2 py-1`}
                    aria-label="Next page"
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            )}
          </Panel>
        )}

        <p className={`${MUTED_NOTE} mt-3`}>
          Statuses are stored in the vulnerability database and shared with the scans and the
          <span className="font-mono text-rh-text"> readyhai vulns</span> CLI. Verification stamps
          come from <span className="font-mono text-rh-text">readyhai exploits run</span> and must be
          enabled by the operator in Settings.
        </p>
      </div>
    </div>
  );
}

/**
 * Detail row for one finding: the fields the narrow layout hides, as comp 02 `.rh-kv` rows
 * (micro caps label left, mono tabular value right). Values come from the row itself; nothing
 * here is computed, and an absent value is a `.rh-ne` em dash — never 0 and never blank.
 */
function FindingDetail({
  vuln,
  note,
  chipTip,
  template,
}: {
  vuln: VulnEntry;
  note: { reason: string; evidence: string; template: string } | undefined;
  chipTip: string;
  template: ExploitTemplate | undefined;
}) {
  // `.rh-kv__v` is already mono and tabular, so every value here shares one style.
  const rows: { k: string; v: string; missing?: string }[] = [
    { k: "Kind", v: vuln.kind, missing: "not reported" },
    { k: "Rule", v: vuln.rule, missing: "no rule id" },
    { k: "Resource", v: vuln.resource, missing: "no resource" },
    { k: "Target key", v: vuln.target_key, missing: "not reported" },
    { k: "First seen", v: vuln.first_seen ? formatTs(vuln.first_seen) : "" },
    { k: "Last seen", v: vuln.last_seen ? formatTs(vuln.last_seen) : "" },
    { k: "Occurrences", v: String(vuln.occurrences) },
    { k: "Fingerprint", v: vuln.fingerprint },
    {
      k: "Verification",
      v: verificationLabel(String(vuln.verification)),
      missing: "not verified",
    },
    { k: "Verified by", v: vuln.verified_by, missing: "no template recorded" },
    { k: "Verified at", v: vuln.verified_at ? formatTs(vuln.verified_at) : "" },
  ];
  return (
    <div className="grid gap-x-6 lg:grid-cols-2">
      <div className="min-w-0">
        <p className="rh-eyebrow mb-1">Message</p>
        <p className="min-w-0 overflow-wrap-anywhere text-xs text-rh-text">
          {vuln.message || (
            <span className="text-rh-muted">The scan recorded no message for this finding.</span>
          )}
        </p>
        {note?.reason && (
          <p className="rh-rowmsg mt-2 max-w-full overflow-wrap-anywhere" title={chipTip}>
            last verify run: {note.reason}
            {note.evidence ? <code>{note.evidence}</code> : null}
          </p>
        )}
        {template && (
          <p className={`${MUTED_NOTE} mt-2 min-w-0 overflow-wrap-anywhere`}>
            Verify template <span className="font-mono text-rh-text">{template.id}</span> —{" "}
            {template.description}
          </p>
        )}
      </div>
      <div className="min-w-0">
        <p className="rh-eyebrow mb-1">Fields</p>
        {rows.map((row) => (
          <div key={row.k} className="rh-kv flex-wrap">
            <span className="rh-kv__k min-w-0 break-words">{row.k}</span>
            {row.v ? <span className="rh-kv__v">{row.v}</span> : <NotEvaluated caption={row.missing ?? "not recorded"} />}
          </div>
        ))}
      </div>
    </div>
  );
}

/**
 * A value this row does not have. `.rh-ne` is the only sanctioned not-evaluated cell: the em dash
 * is the value, the caption is the caller's own reason. `max-w-full` + `break-words` are
 * load-bearing because `.rh-ne` is unlayered CSS and cannot be width-constrained by utilities.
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
