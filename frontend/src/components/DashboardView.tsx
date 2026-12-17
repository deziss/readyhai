"use client";

import { useCallback, useMemo, useState, type ReactNode } from "react";
import {
  Activity,
  CheckCircle2,
  Clock,
  FileSearch,
  ShieldAlert,
  ShieldQuestion,
  Waypoints,
  XCircle,
} from "lucide-react";
import { useCachedApi } from "@/lib/cache";
import { pollIntervalMs, setPref, usePrefs } from "@/lib/prefs";
import {
  asList,
  CACHE_KEYS,
  gateLight,
  gateSummary,
  ledgerSummary,
  targetLabel,
  targetsFrom,
  type GateLight,
  type LedgerSummary,
  type TargetRow,
} from "@/lib/dashboard";
import { runId, ledgerVerdict, normalizeVerdict } from "@/lib/runs";
import type { AgentRunRecord } from "@/types/agent";
import type { ScanSummary } from "@/types/scans";
import type { SectionId, SectionPolicyStatus, SectionSnapshot } from "@/types/sectionQueue";
import type { VulnsResponse } from "./VulnsView";
import { RunTimeline, type TimelineRun } from "./RunTimeline";
import { KeyLegend } from "./KeyLegend";
import { AgeStamp, EmptyState, Panel, Skeleton, formatAge, useNow, useReveal } from "./ui";

/**
 * The operator's front page: what the release gate says right now, which targets sit behind it, and
 * how much of that answer is measured rather than assumed. Every number here comes from a backend
 * field; where a field is absent the panel says so instead of drawing a zero.
 */

/**
 * Touch floor shared by every control in this view: 44px tall below `sm` (390px is a supported
 * width), the intrinsic compact height from `sm` up, where the pointer context matches the row
 * rhythm the rest of the system uses.
 */
const TAP = "min-h-11 sm:min-h-0";

const BTN = `inline-flex items-center gap-1.5 rounded-[6px] border border-rh-line bg-rh-raised px-2.5 py-1 text-xs font-medium text-rh-text transition-colors hover:bg-rh-line focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-not-allowed disabled:opacity-50 ${TAP}`;

/** The same control without a border, for destinations inside panel heads and rows. */
const BTN_GHOST = `inline-flex items-center gap-1.5 rounded-[6px] border border-rh-line px-2.5 py-1 text-xs font-medium text-rh-muted transition-colors hover:bg-rh-raised hover:text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-not-allowed disabled:opacity-50 ${TAP}`;

/**
 * The one primary control a panel is allowed to carry (house rule from 02 Graphite, Refined):
 * saffron means "action", so it never sits on a verdict chip and never appears twice per panel.
 */
const BTN_PRIMARY = `inline-flex items-center gap-1.5 rounded-[6px] bg-rh-primary px-2.5 py-1 text-xs font-semibold text-rh-on-primary transition-colors hover:bg-rh-primary-hover focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-not-allowed disabled:opacity-50 ${TAP}`;

/** Count chip in a panel head (comp `.chip--kind` with the neutral shape token). */
const COUNT_CHIP = "rh-chip-shape--neutral rounded-sm bg-rh-raised px-1.5 py-px text-micro font-medium tabular-nums text-rh-muted";

type Focus = "gate" | "targets" | "evidence";

/**
 * Absolute stamps, house style (same guard ToolboxView and VulnsView use): the short form is what
 * appears in the cell, the long form goes in `title`. A locale/timezone read, so both live in
 * attributes or in a `<time>` element whose `dateTime` carries the machine value.
 */
function formatClock(ts: number): string {
  if (!Number.isFinite(ts)) return "";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

function formatStamp(ts: number): string {
  if (!Number.isFinite(ts)) return "";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleString();
}

/**
 * Digits only (mono + tabular figures), for any cell the comp sets as `.num`: a count, a duration,
 * a score, an id. Typography, never a meaning of its own.
 */
function Num({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <span className={`tnum font-mono ${className}`}>{children}</span>;
}

/**
 * Seconds a run took, or null when the record does not bound it. A pass that is still executing has
 * no finish time in the payload, and a stored record whose times do not parse is treated the same
 * way: an unbounded duration is shown as the em dash, never as 0s and never as time-so-far.
 */
function runDurationSec(run: AgentRunRecord | null): number | null {
  if (!run || typeof run.started_at !== "string") return null;
  const raw = run as Record<string, unknown>;
  const start = Date.parse(run.started_at);
  const end = Date.parse(typeof raw.finished_at === "string" ? raw.finished_at : "");
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return null;
  return (end - start) / 1000;
}

/** The comp's duration voice: whole minutes, two-digit seconds, hours past an hour. */
function formatDuration(sec: number): string {
  const s = Math.round(sec);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, "0")}m`;
}

/** The gate word for a table or list cell: the light as two lowercase words, never a bare colour. */
function gateWord(light: GateLight): string {
  return light === "unknown" ? "no verdict" : light.replace("_", " ");
}

/** Verdict as the house chip: glyph square + word, colour only ever as the third signal. */
function VerdictChip({ light }: { light: GateLight }) {
  const look =
    light === "go"
      ? { cls: "rh-vchip--pass", glyph: "✓" }
      : light === "conditional"
        ? { cls: "rh-vchip--warn", glyph: "!" }
        : light === "no_go"
          ? { cls: "rh-vchip--fail", glyph: "✕" }
          : { cls: "rh-vchip--neutral", glyph: "?" };
  return (
    <span className={`rh-vchip ${look.cls}`}>
      <span className="g" aria-hidden="true">
        {look.glyph}
      </span>
      {gateWord(light)}
    </span>
  );
}

/**
 * The runs the timeline needs, built only from what the /api/agent/runs report actually carries.
 *
 * A report has `started_at` always and `finished_at` once it is done, plus the verdict in the ledger
 * or the flat fields. A run that is still executing therefore has no duration and is drawn as a
 * minimum-width bar that says so; a verdict nobody reported stays "unknown" instead of becoming a
 * green bar. Nothing here invents a length or a colour.
 */
function timelineRunsFrom(records: readonly AgentRunRecord[]): TimelineRun[] {
  return records
    .map((run) => {
      // `finished_at` is on the run report the list endpoint returns; the shared record type omits it.
      const raw = run as Record<string, unknown>;
      const startedAt = typeof run.started_at === "string" ? run.started_at : "";
      const finishedAt = typeof raw.finished_at === "string" ? (raw.finished_at as string) : "";
      const start = Date.parse(startedAt);
      const end = Date.parse(finishedAt);
      const durationSec =
        Number.isFinite(start) && Number.isFinite(end) && end >= start ? (end - start) / 1000 : -1;
      const verdict = ledgerVerdict(run.evidence_ledger) ?? normalizeVerdict(run.gate_verdict) ?? normalizeVerdict(run.verdict);
      return {
        id: runId(run) ?? startedAt ?? "run",
        verdict:
          verdict === "GO"
            ? ("pass" as const)
            : verdict === "CONDITIONAL_GO" || verdict === "WARN"
              ? ("warn" as const)
              : verdict === "NO_GO" || verdict === "FAIL"
                ? ("fail" as const)
                : ("unknown" as const),
        startedAt,
        durationSec,
        section: targetLabel(run.target),
      };
    })
    .filter((r) => r.startedAt.trim() !== "");
}

/**
 * The last few finished runs, bucketed by gate verdict — the comp prints this as three dots with
 * counts next to the recommendation. Only runs with a reported finish time are counted, because a
 * running pass has no verdict yet; a finished run whose ledger never reached one is counted in
 * `none`, which keeps the four buckets honest about the total they share.
 */
const TALLY_WINDOW = 5;

interface VerdictTally {
  GO: number;
  CONDITIONAL: number;
  NO_GO: number;
  none: number;
  /** Runs that actually finished inside the window — the denominator every count is read against. */
  total: number;
  /** Finished runs the window left out, so the chip can say "last 5 of 12". */
  older: number;
}

function verdictTallyFrom(records: readonly AgentRunRecord[]): VerdictTally {
  const finished = records
    .map((run) => {
      const raw = run as Record<string, unknown>;
      const finishedAt = typeof raw.finished_at === "string" ? Date.parse(raw.finished_at) : Number.NaN;
      return {
        ts: finishedAt,
        verdict: ledgerVerdict(run.evidence_ledger) ?? normalizeVerdict(run.gate_verdict) ?? normalizeVerdict(run.verdict),
      };
    })
    .filter((r) => Number.isFinite(r.ts))
    .sort((a, b) => b.ts - a.ts);

  const window = finished.slice(0, TALLY_WINDOW);
  const tally: VerdictTally = {
    GO: 0,
    CONDITIONAL: 0,
    NO_GO: 0,
    none: 0,
    total: window.length,
    older: Math.max(0, finished.length - window.length),
  };
  for (const run of window) {
    if (run.verdict === "GO") tally.GO += 1;
    else if (run.verdict === "CONDITIONAL_GO" || run.verdict === "WARN") tally.CONDITIONAL += 1;
    else if (run.verdict === "NO_GO" || run.verdict === "FAIL") tally.NO_GO += 1;
    else tally.none += 1;
  }
  return tally;
}

interface Props {
  /** @deprecated Dashboard is read-only; section navigation uses onOpenView. */
  onRunTarget?: (target: string) => void;
  onSelectRun?: (runId: string) => void;
  onSelectScan?: (id: string) => void;
  onOpenView?: (view: string) => void;
}

export default function DashboardView({ onSelectRun, onSelectScan, onOpenView }: Props) {
  const prefs = usePrefs();
  const pollMs = pollIntervalMs(prefs);
  const focus = prefs.dashboardFocus;
  // One clock per render pass, passed down, so every age on screen agrees and render stays pure.
  const [showAllTargets, setShowAllTargets] = useState(false);
  const [showAllSignOff, setShowAllSignOff] = useState(false);
  const now = useNow();

  // Neither endpoint promises an envelope in the shared types, so both are unwrapped via asList.
  const runs = useCachedApi<unknown>(CACHE_KEYS.runs, { label: "agent runs", pollMs });
  const scans = useCachedApi<unknown>(CACHE_KEYS.scans, { label: "scans", pollMs });
  const vulns = useCachedApi<VulnsResponse>(`${CACHE_KEYS.vulns}?status=open`, {
    label: "open findings",
    pollMs,
  });
  const sectionsOverview = useCachedApi<SectionsOverviewResponse>("/api/agent/sections/overview", {
    label: "section queues",
    pollMs,
  });

  // Runs are unwrapped once and shared: the target rollup and the timeline strip read the same list.
  const runRecords = useMemo(() => asList<AgentRunRecord>(runs.data, "runs"), [runs.data]);
  const timelineRuns = useMemo(() => timelineRunsFrom(runRecords), [runRecords]);

  const rows = useMemo(
    () =>
      targetsFrom({
        runs: runRecords,
        scans: asList<ScanSummary>(scans.data, "scans"),
        vulns: vulns.data?.vulns ?? [],
      }),
    [runRecords, scans.data, vulns.data]
  );
  const summary = useMemo(() => gateSummary(rows), [rows]);
  const tally = useMemo(() => verdictTallyFrom(runRecords), [runRecords]);
  const queuedScans = useMemo(
    () => asList<ScanSummary>(scans.data, "scans").filter((s) => s.state === "queued").length,
    [scans.data]
  );
  const reveal = useReveal(!runs.loading && !scans.loading);

  const refreshAll = useCallback(
    () =>
      void Promise.allSettled([
        runs.refresh(),
        scans.refresh(),
        vulns.refresh(),
        sectionsOverview.refresh(),
      ]),
    [runs, scans, vulns, sectionsOverview]
  );

  const loading = runs.loading && !runs.data;
  const failed = !runs.data && runs.error !== null;

  return (
    /*
     * One entrance for the view. It sits on a new outer element rather than on the element `reveal`
     * drives, because both are a single `animation` shorthand and the same node can only run one:
     * the wrapper fades the view in, the inner block keeps its first-data rise.
     */
    <div className="rh-view-enter flex w-full min-w-0 flex-col gap-[var(--rh-gap)]">
      <div className={`flex min-w-0 flex-col gap-[var(--rh-gap)] ${reveal}`}>
      <Panel
        title="Release gate"
        note={summary.latest?.label}
        className={`rh-bento-card rh-specular rh-stagger-1 ${focus === "gate" ? "ring-1 ring-rh-primary/30" : ""}`}
        /*
         * Flush so the three verdict cells can be separated by the panel's own hairlines instead of
         * floating inside a padded box. Every other branch of this body therefore sets its own
         * padding, exactly as the Targets panel does for the same reason.
         */
        flush
        actions={
          /*
           * `Panel` puts actions in a non-wrapping flex row, which at 390px would clip this group of
           * five controls out of reach. Wrapping them here (rather than editing Panel, which every
           * other view relies on) costs nothing on a wide screen, where they still sit on one line.
           */
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-1.5">
            <LiveCount
              activeRuns={summary.activeRuns}
              queuedScans={queuedScans}
              updating={runs.loading || scans.loading}
              lastTs={runs.ts ?? scans.ts}
              now={now}
            />
            {prefs.showFreshness ? (
              <AgeStamp
                ts={runs.ts ?? scans.ts}
                cached={runs.cached || scans.cached}
                stale={runs.stale || scans.stale}
                updating={runs.loading || scans.loading}
              />
            ) : null}
            <button type="button" className={BTN} onClick={refreshAll} disabled={runs.loading || scans.loading}>
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </button>
            {onOpenView ? (
              <>
                <button type="button" className={BTN} onClick={() => onOpenView("ui_ux")}>
                  Open UI &amp; UX
                </button>
                <button type="button" className={BTN} onClick={() => onOpenView("studio")}>
                  Open Agent studio
                </button>
                <button type="button" className={BTN} onClick={() => onOpenView("scans_history")}>
                  Open Scans
                </button>
                <button type="button" className={BTN} onClick={() => onOpenView("vulns")}>
                  Open Vulns
                </button>
              </>
            ) : null}
          </div>
        }
      >
        {loading ? (
          <div className="p-[var(--rh-pad-panel)]">
            <Skeleton rows={5} />
          </div>
        ) : failed ? (
          <div className="px-[var(--rh-pad-panel)]">
            <EmptyState
              className="w-full"
              title="No data from the API"
              detail={runs.error ?? "The scanner did not answer the runs request."}
              action={
                <button type="button" className={BTN} onClick={refreshAll}>
                  Try again
                </button>
              }
            />
          </div>
        ) : summary.nothingMeasured ? (
          <div className="px-[var(--rh-pad-panel)]">
            <EmptyState
              className="w-full"
              title="Nothing has been measured yet"
              detail="A run has to finish before a release decision exists. Scans on their own do not produce a gate verdict."
              action={
                onOpenView ? (
                  <button type="button" className={BTN} onClick={() => onOpenView("studio")}>
                    Open Studio and start a run
                  </button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <GateBlock row={summary.latest} onSelectRun={onSelectRun} focus={focus} now={now} tally={tally} />
        )}
      </Panel>

      {/*
       * The strip only appears once the runs endpoint has answered: with no answer there is nothing
       * to plot, and an empty strip next to "no data" would read as "no runs", which is a lie.
       */}
      {!loading && !failed ? (
        <Panel
          title="Run timeline"
          className="rh-bento-card rh-stagger-2"
          note={
            <span className={COUNT_CHIP} title="Bars in the strip over the last 8 hours">
              <Num>{timelineRuns.length}</Num> runs · last 8 hours
            </span>
          }
          hint="One bar per run: position is its start, width is how long it took, colour is its verdict with the word in the tooltip. Runs with no reported finish are drawn at minimum width and say so."
          /* Flush on purpose: the padded body scrolls, which would clip a bar's tooltip against the
             panel edge. The strip sets its own padding instead. */
          flush
        >
          <div className="p-[var(--rh-pad-panel)]">
            <RunTimeline runs={timelineRuns} now={now} onSelect={onSelectRun} />
          </div>
        </Panel>
      ) : null}

      {/* Single column at 390px; the two-up split only engages once both panels have room. */}
      <div
        className={`grid grid-cols-1 gap-[var(--rh-gap)] ${
          prefs.reduceColumns ? "" : "lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]"
        }`}
      >
        <Panel
          title="Targets"
          note={
            /*
             * The split count is only honest when the runs endpoint answered. If it did not, the rows
             * the scans produced would print "0 of 3 with a run", which reads as uncovered targets
             * rather than "nobody asked".
             */
            !runs.data && runs.error !== null ? (
              <span className="text-rh-faint">with a run — the runs endpoint did not answer</span>
            ) : (
              <span className={COUNT_CHIP}>{`${summary.targetsWithRuns} of ${summary.targetsTotal} with a run`}</span>
            )
          }
          actions={
            rows.length > 1 ? (
              <button
                type="button"
                className={BTN_GHOST}
                aria-expanded={showAllTargets}
                onClick={() => setShowAllTargets((v) => !v)}
              >
                {showAllTargets ? "Show latest only" : `View more (${rows.length - 1})`}
              </button>
            ) : onOpenView ? (
              <button type="button" className={BTN_GHOST} onClick={() => onOpenView("scans_history")}>
                All history →
              </button>
            ) : null
          }
          flush
          className={`rh-bento-card rh-specular rh-stagger-3 ${focus === "targets" ? "ring-1 ring-rh-primary/30" : ""}`}
        >
          {loading ? (
            <div className="p-[var(--rh-pad-panel)]">
              <Skeleton rows={6} />
            </div>
          ) : rows.length === 0 ? (
            <div className="p-[var(--rh-pad-panel)]">
              <EmptyState title="No targets yet" detail="Run a scan or an agent pass and the target shows up here." />
            </div>
          ) : (
            <>
              {/*
               * One idiom, two shapes: at 390px a six-column table is either unreadable or a
               * page-wide horizontal scroll, so the narrow view gets key/value rows per target and
               * the table appears from `sm` up, where it can scroll inside the panel instead.
               */}
              <div className="p-[var(--rh-pad-panel)] sm:hidden">
                <TargetList
                  rows={rows}
                  limit={showAllTargets ? 12 : 1}
                  now={now}
                  showFreshness={prefs.showFreshness}
                  onSelectRun={onSelectRun}
                  onSelectScan={onSelectScan}
                />
              </div>
              <div className="hidden sm:block">
                <TargetTable
                  rows={rows}
                  limit={showAllTargets ? 12 : 1}
                  now={now}
                  showFreshness={prefs.showFreshness}
                  onSelectRun={onSelectRun}
                  onSelectScan={onSelectScan}
                />
              </div>
              {rows.length > 1 && (
                <div className="flex items-center justify-between border-t border-rh-line/60 px-[var(--rh-pad-panel)] py-2 text-xs text-rh-muted">
                  <span>
                    Showing {showAllTargets ? Math.min(rows.length, 12) : 1} of {rows.length} targets
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      className={BTN_GHOST}
                      onClick={() => setShowAllTargets((v) => !v)}
                    >
                      {showAllTargets ? "Show latest only" : `View more (${rows.length - 1} more)`}
                    </button>
                    {onOpenView && (
                      <button type="button" className={BTN_GHOST} onClick={() => onOpenView("scans_history")}>
                        All history →
                      </button>
                    )}
                  </div>
                </div>
              )}
            </>
          )}
        </Panel>

        <Panel
          title="Evidence integrity"
          note={summary.latest ? `newest run on ${summary.latest.label}` : undefined}
          className={`rh-bento-card rh-specular rh-stagger-3 ${focus === "evidence" ? "ring-1 ring-rh-primary/30" : ""}`}
        >
          {loading ? (
            <Skeleton rows={5} />
          ) : (
            <EvidenceBlock row={summary.latest} />
          )}
        </Panel>
      </div>

      <div
        className={`grid grid-cols-1 gap-[var(--rh-gap)] ${
          prefs.reduceColumns ? "" : "lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]"
        }`}
      >
        <Panel
          title="Open findings"
          className="rh-bento-card rh-specular rh-stagger-4"
          note={
            vulns.data ? (
              <span className={COUNT_CHIP} title="Open findings rows the findings endpoint counts">
                <Num>{vulns.data.count}</Num> open
              </span>
            ) : undefined
          }
          hint="Verified means exploitation was demonstrated. Unverified means a rule matched and nobody has run an exploit template against it."
          actions={
            onOpenView ? (
              <button type="button" className={BTN} onClick={() => onOpenView("vulns")}>
                <FileSearch className="h-3.5 w-3.5" aria-hidden="true" />
                Triage
              </button>
            ) : null
          }
        >
          {vulns.loading && !vulns.data && vulns.error === null ? (
            <Skeleton rows={3} />
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              {/*
               * The findings count is only a number when the findings endpoint answered. Without it the
               * severity stack is drawn as unknown, never as three zeroes an operator could trust. The
               * skeleton therefore stops when the request *fails*, not only when it succeeds: a panel
               * that spins forever on a dead endpoint reads as "still working" rather than "no answer".
               */}
              {vulns.data ? (
                summary.verifiedOpen + summary.unverifiedOpen === 0 ? (
                  <p className="text-ui text-rh-muted">
                    No open findings across {summary.targetsTotal} target{summary.targetsTotal === 1 ? "" : "s"}.
                  </p>
                ) : (
                  <>
                    <FindingCount tone="fail" glyph="✕" count={summary.verifiedOpen} label="Exploit demonstrated" />
                    <FindingCount
                      tone="neutral"
                      glyph="?"
                      count={summary.unverifiedOpen}
                      label="Rule match, unverified"
                    />
                  </>
                )
              ) : (
                <UnknownMetric caption="open findings — the findings endpoint did not answer" />
              )}
              <FindingCount tone="warn" glyph="!" count={summary.failingScans} label="Scans failing" />
            </div>
          )}
        </Panel>

        <QueuesPanel
          sections={sectionsOverview.data?.sections ?? []}
          onOpenView={onOpenView}
        />
      </div>

      {summary.awaitingSignOff.length > 0 ? (
        <Panel
          title="Awaiting sign-off"
          note="A verdict becomes a release decision when someone signs it"
          actions={
            summary.awaitingSignOff.length > 1 ? (
              <button
                type="button"
                className={BTN_GHOST}
                aria-expanded={showAllSignOff}
                onClick={() => setShowAllSignOff((v) => !v)}
              >
                {showAllSignOff ? "Show latest only" : `View more (${summary.awaitingSignOff.length - 1})`}
              </button>
            ) : null
          }
          className="rh-bento-card rh-specular rh-stagger-4"
        >
          {/*
           * One key/value row per target: the verdict word is the value, so it is mono, tabular and
           * right-aligned; the micro label sits left and the divider does the separation. The row is
           * a flex column at 390px so the Review control keeps a full 44px hit area.
           */}
          <div className="flex flex-col">
            {(showAllSignOff ? summary.awaitingSignOff : summary.awaitingSignOff.slice(0, 1)).map((row) => (
              <div key={row.key} className="rh-kv flex-wrap">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="min-w-0 break-words text-ui text-rh-text">{row.label}</span>
                  {prefs.showFreshness && row.runTs ? (
                    <time
                      className="rh-eyebrow tnum shrink-0"
                      dateTime={new Date(row.runTs).toISOString()}
                      title={formatStamp(row.runTs)}
                    >
                      {formatAge(now - row.runTs)}
                    </time>
                  ) : null}
                </div>
                <div className="flex w-full min-w-0 items-center justify-between gap-3 sm:w-auto sm:justify-end">
                  {/* A row whose verdict disappeared says so in words; it never renders as blank. */}
                  {row.verdict ? <VerdictChip light={gateLight(row)} /> : <span className="text-xs text-rh-faint">not evaluated</span>}
                  {onOpenView ? (
                    <button
                      type="button"
                      className={`${BTN_GHOST} shrink-0`}
                      onClick={() => onOpenView("agent_history")}
                    >
                      Review
                    </button>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        </Panel>
      ) : null}
      </div>

      {/* Wider screens have room for the strip; below xl it would cost a row of vertical space. */}
      <div className="hidden w-full xl:flex">
        <KeyLegend className="w-full" />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Gate
// ---------------------------------------------------------------------------

const FOCUS_OPTIONS: { id: Focus; label: string }[] = [
  { id: "gate", label: "gate" },
  { id: "targets", label: "targets" },
  { id: "evidence", label: "evidence" },
];

/**
 * The three looks of the decision block. One object per gate light so the word, its glyph square and
 * the tint behind the main cell can never drift apart — and `unknown` is the neutral token, never a
 * verdict colour and never saffron (saffron means "action" everywhere else in the product).
 */
const VERDICT_LOOK: Record<GateLight, { word: string; text: string; glyphBg: string; tint: string }> = {
  go: {
    word: "text-rh-go",
    text: "text-rh-go",
    glyphBg: "bg-rh-go text-rh-bg",
    tint: "var(--tint-go)",
  },
  conditional: {
    word: "text-rh-cond",
    text: "text-rh-cond",
    glyphBg: "bg-rh-cond text-rh-bg",
    tint: "var(--tint-cond)",
  },
  no_go: {
    word: "text-rh-nogo",
    text: "text-rh-nogo",
    glyphBg: "bg-rh-nogo text-rh-bg",
    tint: "var(--tint-nogo)",
  },
  unknown: {
    word: "text-rh-muted",
    text: "text-rh-text",
    glyphBg: "bg-rh-line-strong text-rh-text",
    tint: "var(--rh-raised)",
  },
};

/** What the gate light means for the release, in one phrase. The word itself stays on the chip. */
const READING: Record<GateLight, string> = {
  go: "clear to release",
  conditional: "release with the open conditions",
  no_go: "blocking release",
  unknown: "nothing to release on yet",
};

/**
 * The headline word: the backend's own verdict, uppercase, underscore-free, at the size everything
 * else on the page is read against (`--text-display`, the largest type token in the system). The
 * colour comes from the gate light, so a word the light does not know (a run-level `FAIL`, for
 * instance) is still printed — in the neutral ink — instead of collapsing into "no verdict".
 */
function headlineWord(row: TargetRow, light: GateLight): string {
  if (light === "go") return "GO";
  if (light === "conditional") return "CONDITIONAL GO";
  if (light === "no_go") return "NO_GO";
  if (row.verdict) return row.verdict.replace(/_/g, " ");
  return "NO VERDICT";
}

/**
 * What the newest finished run says about the next release.
 *
 * Comp 02 lays this as three cells on hairlines — the word, the human reading of it, the score — and
 * every one of them admits what it does not know: the exit code the backend does not report and a
 * score nobody measured are both drawn as `.rh-ne` em dashes, never as a number.
 */
function GateBlock({
  row,
  onSelectRun,
  focus,
  now,
  tally,
}: {
  row: TargetRow | null;
  onSelectRun?: (id: string) => void;
  focus: Focus;
  now: number;
  tally: VerdictTally;
}) {
  if (!row) {
    return (
      <div className="p-[var(--rh-pad-panel)]">
        <p className="text-ui text-rh-muted">A finished run shows up here.</p>
      </div>
    );
  }
  const light = gateLight(row);
  const look = VERDICT_LOOK[light];
  const gateRun = row.finishedRun ?? row.run;
  const id = gateRun ? runId(gateRun) : null;
  const ledger = ledgerSummary(gateRun);
  const blockers = ledger?.blockers ?? [];
  const stamp = row.finishedRunTs;

  return (
    /* Flush body: the three cells are separated by the panel's own hairlines, so the block sets no
       padding and no frame of its own. Cells stack at 390px and sit side by side from `xl`. */
    <div
      data-testid="verdict-block"
      className="grid min-w-0 grid-cols-1 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_minmax(0,0.85fr)]"
    >
      {/* ---- cell 1 · the word, readable in under a second ---- */}
      <div
        className="min-w-0 border-b border-rh-line p-[var(--rh-pad-panel)] xl:border-b-0 xl:border-r"
        style={{ backgroundImage: `linear-gradient(to right, ${look.tint}, transparent 62%)` }}
      >
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <h3 className={`rh-eyebrow ${look.text}`}>
            Latest verdict{stamp !== null ? ` · ${formatClock(stamp)}` : ""}
          </h3>
          {stamp !== null ? (
            <time
              dateTime={new Date(stamp).toISOString()}
              title={formatStamp(stamp)}
              className="rh-type tnum rh-lift"
            >
              {formatAge(now - stamp)}
            </time>
          ) : (
            <span className="text-micro text-rh-faint">no finish time reported</span>
          )}
        </div>

        {/*
         * The decision block: colour plus glyph plus the word, never colour alone, and never saffron
         * (that hue means "action" everywhere else in the product).
         */}
        <div className="mt-3 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2" data-testid="verdict-word">
          <span className={`grid h-9 w-9 shrink-0 place-items-center rounded-[9px] ${look.glyphBg}`} aria-hidden="true">
            {light === "go" ? (
              <CheckCircle2 className="h-5 w-5" />
            ) : light === "conditional" ? (
              <ShieldAlert className="h-5 w-5" />
            ) : light === "no_go" ? (
              <XCircle className="h-5 w-5" />
            ) : (
              <ShieldQuestion className="h-5 w-5" />
            )}
          </span>
          <span
            className={`min-w-0 break-words text-display font-bold ${look.word}`}
            title={`${gateText(row, light)} · ${READING[light]}`}
          >
            {headlineWord(row, light)}
          </span>
          {/*
           * The comp sets the process exit code next to the word. The run record does not carry one
           * (see the field request in the report), so this is the sanctioned not-evaluated cell:
           * an em dash with the reason, never a 0 or 2 derived from the verdict.
           */}
          <span
            className="rh-ne ms-auto max-w-full self-center"
            title="The backend does not report the gate's exit code on a run record, so it is not shown."
          >
            <span className="rh-ne__value" aria-hidden="true">
              —
            </span>
            <span className="rh-ne__caption break-words">exit not reported</span>
          </span>
        </div>

        {/* Target and where the word came from: target, run id, and the product's own caveat. */}
        <p className="mt-2 min-w-0 max-w-[46ch] break-words text-ui leading-relaxed text-rh-muted">
          <Num className="font-medium text-rh-text">{row.label}</Num>
          {id ? (
            <>
              {" · run "}
              <Num className="text-rh-faint">{id}</Num>
            </>
          ) : (
            " · no run id reported"
          )}
          {" · defects "}
          {row.defects === null ? (
            <span className="text-rh-faint">not reported</span>
          ) : (
            <Num className={row.defects > 0 ? "text-rh-nogo" : ""}>{row.defects}</Num>
          )}
          .{" "}
          <span className="text-rh-faint">
            The verdict comes from the run&rsquo;s own ledger, not from a model.
          </span>
        </p>

        {/* Sign-off is the human act that turns a verdict into a release decision: word, never colour. */}
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span
            className={`rh-type ${
              row.approval === "approved"
                ? "rh-type--go"
                : row.approval === "rejected"
                  ? "rh-type--nogo"
                  : "rh-type--neutral"
            }`}
            title={
              row.approval === "approved"
                ? "A reviewer signed this verdict off"
                : row.approval === "rejected"
                  ? "A reviewer rejected this verdict"
                  : "Nobody has signed this verdict off yet"
            }
          >
            {row.approval === "approved" ? "signed off" : row.approval === "rejected" ? "rejected" : "unsigned"}
          </span>
          <span
            className={`min-w-0 break-words text-micro text-rh-faint ${
              focus === "gate" ? "text-rh-text" : ""
            }`}
          >
            {blockers.length > 0
              ? `${blockers.length} blocking reason${blockers.length === 1 ? "" : "s"} recorded`
              : "no blocking reason recorded"}
          </span>
        </div>

        {/* The two controls the block needs and nothing more: what to look at, and the run behind it. */}
        <div className="mt-3 flex min-w-0 flex-wrap items-center gap-2">
          <div className="flex gap-1" role="group" aria-label="Which section to highlight">
            {FOCUS_OPTIONS.map((option) => (
              <button
                key={option.id}
                type="button"
                onClick={() => setPref("dashboardFocus", option.id)}
                aria-pressed={focus === option.id}
                className={`rounded-[6px] border px-3 py-1 text-micro font-medium transition-colors focus-visible:outline-2 focus-visible:outline-rh-primary ${TAP} ${
                  focus === option.id
                    ? "border-rh-primary/50 bg-rh-primary/12 text-rh-text"
                    : "border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                }`}
              >
                {option.label}
              </button>
            ))}
          </div>
          {id && onSelectRun ? (
            <button type="button" className={`${BTN_PRIMARY} ms-auto`} onClick={() => onSelectRun(id)}>
              <Waypoints className="h-3.5 w-3.5" aria-hidden="true" />
              Open the run
            </button>
          ) : null}
        </div>

        {ledger && !ledger.evaluated && row.score === null ? (
          <p className="mt-3 rounded-[6px] border border-rh-line-strong bg-rh-raised px-3 py-2 text-xs leading-relaxed text-rh-muted">
            The ledger could not evaluate this run, so there is no readiness score to show. What follows is
            what the run collected, not a verdict on the target.
          </p>
        ) : null}
      </div>

      {/* ---- cell 2 · what the word means, in one breath ---- */}
      <div className="min-w-0 border-b border-rh-line p-[var(--rh-pad-panel)] xl:border-b-0 xl:border-r">
        <p className="rh-eyebrow">Reading</p>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span
            className={`rh-vchip ${
              light === "go"
                ? "rh-vchip--pass"
                : light === "conditional"
                  ? "rh-vchip--warn"
                  : light === "no_go"
                    ? "rh-vchip--fail"
                    : "rh-vchip--neutral"
            }`}
          >
            <span className="g" aria-hidden="true">
              {light === "go" ? "✓" : light === "conditional" ? "!" : light === "no_go" ? "✕" : "?"}
            </span>
            {gateText(row, light)}
          </span>
          <span className="min-w-0 break-words text-micro text-rh-faint">{READING[light]}</span>
        </div>

        {/* Which rule fired — the ledger's own sentence or blocker, never a paraphrase of it. */}
        <p className="mt-3 min-w-0 max-w-[42ch] break-words text-ui leading-relaxed text-rh-muted">
          {ledger?.basis ? (
            ledger.basis
          ) : blockers.length > 0 ? (
            <>
              <span className="font-semibold text-rh-text">{blockers[0].label}</span>
              {blockers[0].detail ? ` ${blockers[0].detail}` : ""}
              {blockers[0].nextStep ? (
                <span className="text-rh-faint"> Next step: {blockers[0].nextStep}</span>
              ) : null}
            </>
          ) : (
            "The run recorded no blocking reason and no gate basis."
          )}
        </p>

        {/* Every blocker that fired. The ledger caps at four in body text; here all of them are listed. */}
        {blockers.length > 0 ? (
          <ul className="mt-3 flex flex-col gap-2 border-t border-rh-line pt-3">
            {blockers.map((b, i) => (
              <li key={`${b.reason}-${i}`} className="flex gap-2 text-xs">
                <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-rh-cond" aria-hidden="true" />
                <span className="min-w-0">
                  <span className="font-semibold text-rh-text">{b.label}</span>
                  {b.detail ? <span className="text-rh-muted"> {b.detail}</span> : null}
                  {b.nextStep ? <span className="text-rh-faint"> Next step: {b.nextStep}</span> : null}
                </span>
              </li>
            ))}
          </ul>
        ) : null}

        {/* Last few finished verdicts, as the comp's P/W/F dots: counts printed beside the dots. */}
        <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-rh-line pt-3">
          <span className="rh-eyebrow">
            {tally.total === 0
              ? "Recent finished runs"
              : `Last ${tally.total} run${tally.total === 1 ? "" : "s"}${
                  tally.older > 0 ? ` of ${tally.total + tally.older}` : ""
                }`}
          </span>
          {(
            [
              { key: "GO", n: tally.GO, fill: "bg-rh-go", tone: "text-rh-go" },
              { key: "CONDITIONAL_GO", n: tally.CONDITIONAL, fill: "bg-rh-cond", tone: "text-rh-cond" },
              { key: "NO_GO", n: tally.NO_GO, fill: "bg-rh-nogo", tone: "text-rh-nogo" },
              { key: "none", n: tally.none, fill: "bg-rh-line-strong", tone: "text-rh-muted" },
            ] as const
          ).map((item) => (
            <span
              key={item.key}
              className="flex items-center gap-1.5 text-micro"
              title={
                tally.total === 0
                  ? "No finished run has been reported yet"
                  : item.key === "none"
                    ? `${item.n} of these finished runs carried no gate verdict`
                    : `${item.n} of these finished runs ended ${item.key.replace(/_/g, " ")}`
              }
            >
              <span className={`h-2.5 w-2.5 rounded-[3px] ${item.fill}`} aria-hidden="true" />
              <Num className={item.tone}>{item.n}</Num>
            </span>
          ))}
        </div>

        {/* Evidence confidence, the one number that says how much of the verdict is grounded. */}
        <div className="rh-kv mt-3 border-t border-rh-line pt-3">
          <span className="rh-kv__k min-w-0 flex-1">Evidence confidence</span>
          <span
            className="rh-kv__v tnum"
            title="Share of applicable cases that reached a conclusive result."
          >
            {ledger?.confidence == null ? "no conclusive cases" : <Num>{ledger.confidence}%</Num>}
          </span>
        </div>
      </div>

      {/* ---- cell 3 · the score, or the honest reason there is none ---- */}
      <div className="min-w-0 p-[var(--rh-pad-panel)]">
        <p className="rh-eyebrow">Readiness</p>
        {row.score === null ? (
          /*
           * The one cell the comp draws as a big number and this product must not: a score of zero
           * would read as "measured, and awful". `.rh-ne` is the sanctioned shape — em dash plus the
           * reason the ledger could not score the target.
           */
          <div className="rh-ne mt-2 max-w-full">
            <span className="rh-ne__value" aria-hidden="true">
              —
            </span>
            <p className="rh-ne__caption break-words">
              {ledger && !ledger.evaluated
                ? "The ledger could not evaluate this run, so no pillar produced a score."
                : "not evaluated — no pillar of this run reached a conclusive result."}
            </p>
            <p className="mt-1 text-micro text-rh-faint" title="The scale the score would use once measured.">
              of 100 once measured
            </p>
          </div>
        ) : (
          <>
            <p className="mt-1 text-display font-bold leading-none tabular-nums text-rh-text">
              <Num>{row.score}</Num>
              <span className="ms-1 align-top text-micro font-medium text-rh-faint">/100</span>
            </p>
            <div
              className="rh-bar mt-2"
              title={`Readiness ${row.score} of 100 (backend overall_readiness)`}
            >
              <span
                className={`rh-bar__fill ${
                  row.score >= 70 ? "rh-bar__fill--go" : row.score >= 40 ? "rh-bar__fill--cond" : "rh-bar__fill--nogo"
                }`}
                style={{ width: `${Math.max(0, Math.min(100, row.score))}%` }}
              />
            </div>
            <p className="mt-2 text-micro text-rh-faint">Backend overall_readiness, 0&ndash;100.</p>
          </>
        )}

        <div className="mt-3 border-t border-rh-line pt-1">
          <div className="rh-kv">
            <span className="rh-kv__k min-w-0 flex-1">Defects</span>
            <span className="rh-kv__v tnum">
              {row.defects === null ? (
                "not reported"
              ) : (
                <Num className={row.defects > 0 ? "text-rh-nogo" : ""}>{row.defects}</Num>
              )}
            </span>
          </div>
          <div className="rh-kv">
            <span className="rh-kv__k min-w-0 flex-1">Sign-off</span>
            <span className="rh-kv__v">
              {row.approval === "approved" ? "Approved" : row.approval === "rejected" ? "Rejected" : "Unsigned"}
            </span>
          </div>
          <div className="rh-kv">
            <span className="rh-kv__k min-w-0 flex-1">Blocking reasons</span>
            <span className={`rh-kv__v tnum ${blockers.length ? "text-rh-cond" : "text-rh-muted"}`}>
              <Num>{blockers.length}</Num>
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

function gateText(row: TargetRow, light: GateLight): string {
  if (light === "go") return row.approval === "approved" ? "Go, signed off" : "Go, unsigned";
  if (light === "conditional") return "Conditional go";
  if (light === "no_go") return "No go";
  if (row.verdict === "SCANNED") return "Scanned, no verdict";
  return "No verdict yet";
}

// ---------------------------------------------------------------------------
// Targets table
// ---------------------------------------------------------------------------

/**
 * Targets at 390px. The table's six columns do not fit a phone without pushing the page sideways, so
 * the same `TargetRow` is rendered as key/value rows instead: target and gate light on the left, the
 * mono tabular figures on the right, one hairline per target. Identical data, no new fields.
 */
function TargetList({
  rows,
  limit = 1,
  now,
  showFreshness,
  onSelectRun,
  onSelectScan,
}: {
  rows: TargetRow[];
  limit?: number;
  now: number;
  showFreshness: boolean;
  onSelectRun?: (id: string) => void;
  onSelectScan?: (id: string) => void;
}) {
  return (
    <div className="flex flex-col">
      {rows.slice(0, limit).map((row) => {
        const light = gateLight(row);
        const id = row.run ? runId(row.run) : null;
        return (
          // `.rh-kv` sets its own 8px vertical padding unlayered, so the row rhythm comes from the
          // design system rather than a utility; `flex-wrap` lets the metric group drop under the
          // target name when 390px cannot hold them side by side.
          <div key={row.key} className="rh-kv flex-wrap">
            <div className="flex min-w-0 items-center gap-2">
              <button
                type="button"
                className={`min-w-0 break-words text-left text-ui font-medium text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-default disabled:text-rh-muted ${TAP}`}
                disabled={!id || !onSelectRun}
                onClick={() => id && onSelectRun?.(id)}
                title={row.target}
              >
                {row.label}
              </button>
            </div>
            {/* Comp `.runsub`: id · target in mono, so two runs of one host stay tellable. */}
            <span className="w-full min-w-0 truncate font-mono text-micro text-rh-faint" title={row.target}>
              {id ? `${id} \u00b7 ` : ""}
              {row.target}
            </span>

            {/* The metric group takes the second line at 390px and joins the name's line from `sm`. */}
            <div className="flex w-full min-w-0 flex-wrap items-center gap-x-3 gap-y-1 sm:w-auto sm:justify-end">
              <VerdictChip light={light} />
              {row.score === null ? (
                <UnknownMetric caption="no score reported" />
              ) : (
                <span className="rh-kv__v">{row.score}</span>
              )}
              {row.defects === null ? (
                <UnknownMetric caption="defects not reported" />
              ) : (
                // Tone goes on an inner element: `.rh-kv__v` is unlayered, so a text-colour utility
                // on the same node would lose the cascade and never show.
                <span className="rh-kv__v">
                  {row.defects > 0 ? <span className="text-rh-nogo">{row.defects}</span> : row.defects}
                </span>
              )}
              {/* A real zero: the findings feed answered and this target has nothing open. */}
              <span className="rh-kv__v">
                {row.openVulns}
                {row.verifiedOpen > 0 ? <span className="text-rh-nogo"> ·{row.verifiedOpen}</span> : null}
              </span>
              {showFreshness && row.lastSeen ? (
                <span className="rh-kv__v">
                  <time
                    className="inline-flex items-center gap-1 text-rh-faint"
                    dateTime={new Date(row.lastSeen).toISOString()}
                    title={formatStamp(row.lastSeen)}
                  >
                    <Clock className="h-3 w-3" aria-hidden="true" />
                    {formatAge(now - row.lastSeen)}
                  </time>
                </span>
              ) : null}
            </div>

            {row.active ? (
              <span className="rh-live text-micro text-rh-primary">running</span>
            ) : row.scan && !row.run && onSelectScan ? (
              <button
                type="button"
                className={`-mx-2 px-2 py-2 text-micro text-rh-faint underline-offset-2 hover:text-rh-text hover:underline focus-visible:outline-2 focus-visible:outline-rh-primary ${TAP}`}
                onClick={() => row.scan && onSelectScan(row.scan.id)}
              >
                {row.scan.verdict.toLowerCase()} scan
              </button>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

function TargetTable({
  rows,
  limit = 1,
  now,
  showFreshness,
  onSelectRun,
  onSelectScan,
}: {
  rows: TargetRow[];
  limit?: number;
  now: number;
  showFreshness: boolean;
  onSelectRun?: (id: string) => void;
  onSelectScan?: (id: string) => void;
}) {
  return (
    <div className="overflow-x-auto">
      {/* Fixed floor so the columns never crush into unreadability; the panel scrolls, the page does not. */}
      <table className="w-full min-w-[620px] border-collapse text-left">
        <thead>
          <tr className="border-b border-rh-line text-micro text-rh-faint">
            <th scope="col" className="py-1.5 pl-[var(--rh-pad-panel)] pr-2 text-left font-medium">
              Target
            </th>
            <th scope="col" className="px-2 py-1.5 text-left font-medium">
              Gate
            </th>
            <th scope="col" className="px-2 py-1.5 text-right font-medium">
              Score
            </th>
            <th scope="col" className="px-2 py-1.5 text-right font-medium">
              Defects
            </th>
            <th scope="col" className="px-2 py-1.5 text-right font-medium">
              Open
            </th>
            <th scope="col" className="px-2 py-1.5 text-right font-medium">
              Duration
            </th>
            <th scope="col" className="py-1.5 pl-2 pr-[var(--rh-pad-panel)] text-right font-medium">
              Age
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.slice(0, limit).map((row) => {
            const light = gateLight(row);
            const id = row.run ? runId(row.run) : null;
            const duration = runDurationSec(row.run);
            return (
              <tr
                key={row.key}
                className="border-b border-rh-line/60 transition-colors last:border-b-0 hover:bg-rh-raised"
                style={{ height: "var(--rh-row-h)" }}
              >
                <th
                  scope="row"
                  className="max-w-[280px] truncate py-0 pl-[var(--rh-pad-panel)] pr-2 text-left font-normal"
                >
                  <button
                    type="button"
                    className="block max-w-full truncate text-left text-ui text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-default disabled:text-rh-muted"
                    disabled={!id || !onSelectRun}
                    onClick={() => id && onSelectRun?.(id)}
                    title={row.target}
                  >
                    {row.label}
                  </button>
                  {/* Comp `.runsub`: id · target in mono, so two runs of one host stay tellable. */}
                  <span className="block max-w-full truncate font-mono text-micro text-rh-faint">
                    {id ? `${id} \u00b7 ` : ""}
                    {row.target}
                  </span>
                  {row.active ? (
                    <span className="rh-live text-micro text-rh-primary">running</span>
                  ) : row.scan && !row.run && onSelectScan ? (
                    <button
                      type="button"
                      className="text-micro text-rh-faint underline-offset-2 hover:text-rh-text hover:underline focus-visible:outline-2 focus-visible:outline-rh-primary"
                      onClick={() => row.scan && onSelectScan(row.scan.id)}
                    >
                      {row.scan.verdict.toLowerCase()} scan
                    </button>
                  ) : null}
                </th>
                <td className="px-2 py-0">
                  <VerdictChip light={light} />
                </td>
                <td className="px-2 py-1 text-right text-ui text-rh-text tabular-nums">
                  {/* An unmeasured score is an unknown, so it is drawn as one instead of "n/a". */}
                  {row.score === null ? <UnknownMetric caption="no score" /> : <Num>{row.score}</Num>}
                </td>
                <td className="px-2 py-1 text-right text-ui tabular-nums">
                  {row.defects === null ? (
                    <UnknownMetric caption="not reported" />
                  ) : (
                    <span className={row.defects > 0 ? "text-rh-nogo" : "text-rh-muted"}>
                      <Num>{row.defects}</Num>
                    </span>
                  )}
                </td>
                <td className="px-2 py-1 text-right text-ui tabular-nums">
                  {row.openVulns === 0 ? (
                    <span className="text-rh-muted">
                      <Num>0</Num>
                    </span>
                  ) : (
                    <span className="text-rh-text">
                      <Num>{row.openVulns}</Num>
                      {row.verifiedOpen > 0 ? <span className="text-rh-nogo"> ·{row.verifiedOpen}</span> : null}
                    </span>
                  )}
                </td>
                {/*
                  * Duration is derived from the record's own two timestamps; the payload has no
                  * duration field. A run that reports no finish time is unbounded, so it prints the
                  * em dash instead of a length nobody measured.
                  */}
                <td className="px-2 py-1 text-right text-ui">
                  {duration === null ? (
                    <span
                      className="font-mono text-rh-faint"
                      title="The run reports no finish time, so its duration is unbounded."
                    >
                      \u2014
                    </span>
                  ) : (
                    <time className="tnum font-mono text-rh-text" dateTime={row.run?.started_at}>
                      {formatDuration(duration)}
                    </time>
                  )}
                </td>
                <td className="py-0 pl-2 pr-[var(--rh-pad-panel)] text-right">
                  {showFreshness && row.lastSeen ? (
                    <time
                      className="inline-flex items-center gap-1 text-micro text-rh-faint tabular-nums"
                      dateTime={new Date(row.lastSeen).toISOString()}
                      title={formatStamp(row.lastSeen)}
                    >
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {formatAge(now - row.lastSeen)}
                    </time>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

 /**
 * What the machine is doing right now. Counts come from props (`activeRuns` is a rollup of the run
 * statuses); nothing here infers a queue the backend did not report.
 */
function LiveCount({
  activeRuns,
  queuedScans,
  updating,
  lastTs,
  now,
}: {
  activeRuns: number;
  /** Scans the backend still holds in its queue (`state === "queued"`). */
  queuedScans: number;
  updating: boolean;
  /** Newest answer this view has seen, for the honest idle state. */
  lastTs: number | null;
  now: number;
}) {
  if (activeRuns > 0) {
    // Comp's running row: pulsing dot plus the animated meter, under the honest count.
    return (
      <span
        className="flex items-center gap-1.5 text-micro text-rh-text"
        title="Agent runs the backend is executing right now"
      >
        <span className="rh-dot rh-dot--running" aria-hidden="true" />
        <span className="tnum font-mono">{activeRuns}</span> running
        {queuedScans > 0 ? (
          <span className="rh-queued" title="Scans waiting in the backend queue">
            <Num>{queuedScans}</Num> queued
          </span>
        ) : null}
        <span className="rh-bar w-10" role="presentation" aria-hidden="true">
          <span className="rh-bar__fill rh-bar__fill--anim rh-bar__fill--go" style={{ width: "45%" }} />
        </span>
      </span>
    );
  }
  if (queuedScans > 0) {
    return (
      <span className="rh-queued" title="Scans waiting in the backend queue">
        <Num>{queuedScans}</Num> queued
      </span>
    );
  }
  return (
    <span
      className="flex items-center gap-1.5 text-micro text-rh-muted"
      title={lastTs === null ? "Nothing has answered yet" : `Nothing is running; last answer ${formatStamp(lastTs)}`}
    >
      <span className="rh-dot bg-rh-line-strong" aria-hidden="true" />
      {updating ? "refreshing" : lastTs === null ? "idle" : <>idle · {formatAge(now - lastTs)}</>}
      </span>
  );
}

// ---------------------------------------------------------------------------
// Evidence integrity
// ---------------------------------------------------------------------------

/** One pillar of a ledger, exactly as `ledgerSummary` reports it. */
type LedgerPillar = LedgerSummary["pillars"][number];

function EvidenceBlock({ row }: { row: TargetRow | null }) {
  const ledger = ledgerSummary(row?.finishedRun ?? row?.run ?? null);
  if (!row || !row.finishedRun) {
    return (
      <EmptyState
        title="No finished run to inspect"
        detail="Pillar scores come from the evidence ledger of the newest finished run. A pass that is still running has no ledger yet."
      />
    );
  }
  if (!ledger) {
    return (
      <EmptyState
        title="This run carried no evidence ledger"
        detail="Runs older than the ledger report raw cases only. Open the run to read them."
      />
    );
  }
  const pillars = ledger.pillars;
  if (pillars.length === 0) {
    return (
      <div className="flex flex-col gap-3">
        <UnknownMetric caption="pillars — this run evaluated none" />
        <p className="text-micro leading-relaxed text-rh-faint">
          No pillar was evaluated. {ledger.basis ?? "The backend reported no conclusive results, so it scored no pillar."}
        </p>
      </div>
    );
  }
  const tally = pillarTally(pillars);

  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span className="rh-eyebrow">Pillars of this run</span>
        <span className="flex flex-wrap gap-1.5">
          <TallyChip tone="pass" glyph="✓" count={tally.pass} label="pass" />
          <TallyChip tone="warn" glyph="!" count={tally.warn} label="warn" />
          <TallyChip tone="fail" glyph="✕" count={tally.fail} label="fail" />
          {tally.unevaluated > 0 ? (
            <TallyChip tone="neutral" glyph="—" count={tally.unevaluated} label="not evaluated" />
          ) : null}
        </span>
      </div>

      {/*
       * One ledger card per pillar, the comp's `.ledgers` grid: micro label, the score at display
       * size, the status as a word (never colour alone), and a foot line with what the pillar is
       * claiming. A pillar the run could not evaluate gets a dashed card and an em dash — the score
       * is never printed as 0, because 0 reads as "measured, and awful".
       */}
      <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {pillars.map((p) => (
          <PillarCard key={p.id} pillar={p} />
        ))}
      </div>
    </div>
  );
}

/**
 * One pillar as a ledger card. The four looks differ only in token: `pass` and `fail` take the solid
 * verdict chip and its shape (pill / square), `partial` the notched warning chip, and
 * `not_evaluated` a dashed frame with the em dash — the only state allowed to have no number.
 */
function PillarCard({ pillar }: { pillar: LedgerSummary["pillars"][number] }) {
  const unevaluated = pillar.score === null || pillar.status === "not_evaluated";
  const look = unevaluated
    ? { chip: "rh-vchip--neutral", shape: "rh-chip-shape--neutral", glyph: "—", word: "not evaluated", fill: "" }
    : pillar.status === "pass"
      ? { chip: "rh-vchip--pass", shape: "rh-chip-shape--go", glyph: "✓", word: "pass", fill: "rh-bar__fill--go" }
      : pillar.status === "fail"
        ? { chip: "rh-vchip--fail", shape: "rh-chip-shape--nogo", glyph: "✕", word: "fail", fill: "rh-bar__fill--nogo" }
        : {
            chip: "rh-vchip--warn",
            shape: "rh-chip-shape--cond",
            glyph: "!",
            word: pillar.status.replace(/_/g, " "),
            fill: "rh-bar__fill--cond",
          };

  return (
    <article
      data-testid="pillar-card"
      className={`rh-bento-card rh-specular flex min-w-0 flex-col gap-1 rounded-md border bg-rh-surface p-2.5 ${
        unevaluated ? "border-dashed border-rh-line-strong" : "border-rh-line"
      }`}
    >
      <span className="rh-eyebrow min-w-0 truncate" title={pillar.name}>
        {pillar.name}
      </span>

      {unevaluated ? (
        <span className="rh-ne max-w-full">
          <span className="rh-ne__value" aria-hidden="true">
            —
          </span>
          <span className="rh-ne__caption break-words">not evaluated</span>
        </span>
      ) : (
        <>
          <div className="flex items-baseline justify-between gap-2">
            <p
              className="text-xl font-medium leading-none tabular-nums text-rh-text"
              title={`Score ${pillar.score} of 100`}
            >
              <Num>{pillar.score}</Num>
              <span className="ms-0.5 text-micro font-medium text-rh-faint">/100</span>
            </p>
            <span className={`rh-vchip ${look.chip} ${look.shape}`}>
              <span className="g" aria-hidden="true">
                {look.glyph}
              </span>
              {look.word}
            </span>
          </div>
          <span className="rh-bar mt-0.5" role="presentation" title={`Score ${pillar.score} of 100`}>
            <span
              className={`rh-bar__fill ${look.fill}`}
              style={{ width: `${Math.max(2, Math.min(100, pillar.score ?? 0))}%` }}
            />
          </span>
        </>
      )}

      {/* Foot: what the pillar claims, in the comp's `.ledger__foot` voice, plus the arrow affordance. */}
      <p className="mt-auto flex min-w-0 items-center gap-1.5 border-t border-rh-line pt-1.5 text-micro text-rh-muted">
        <span className="min-w-0 flex-1 truncate" title={pillar.claim || undefined}>
          {pillar.claim || "The backend reported no claim for this pillar."}
        </span>
        <svg
          className="h-3 w-3 shrink-0 text-rh-faint"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={1.8}
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <path d="M5 12h13M13 6.5L18.5 12 13 17.5" />
        </svg>
      </p>
    </article>
  );
}

/**
 * One severity of the open-findings stack as a verdict chip: solid glyph square, tabular count,
 * then the words. Tone is chosen by the caller from what the number *means* (a demonstrated exploit
 * is a failure, a rule match is not), and the count itself is never recomputed here.
 */
function FindingCount({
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
  const shape =
    tone === "fail" ? "rh-chip-shape--nogo" : tone === "warn" ? "rh-chip-shape--cond" : "rh-chip-shape--neutral";
  return (
    <span className={`rh-vchip rh-vchip--${tone} ${shape}`} title={label}>
      <span className="g" aria-hidden="true">
        {glyph}
      </span>
      <span className="tnum">{count}</span>
      {/* `.rh-vchip` pins `white-space: nowrap` unlayered, so the words have to be released on a
          child or a long label pushes the chip past a 390px viewport. The label keeps the chip's
          own ink on purpose: the colour is part of what the number means. */}
      <span className="whitespace-normal break-words">{label}</span>
    </span>
  );
}

/**
 * The run-result summary: how the newest run's pillars split across pass / warn / fail.
 *
 * The buckets follow the same nullability the pillar rows below already use — a pillar with no score
 * or an explicit `not_evaluated` status is counted as unevaluated, never as a pass or a fail. That is
 * a presentation grouping only: no verdict is created here.
 */
function pillarTally(pillars: LedgerPillar[]): { pass: number; warn: number; fail: number; unevaluated: number } {
  return pillars.reduce(
    (acc, p) => {
      const bucket =
        p.score === null || p.status === "not_evaluated"
          ? "unevaluated"
          : p.status === "pass"
            ? "pass"
            : p.status === "fail"
              ? "fail"
              : "warn";
      acc[bucket] += 1;
      return acc;
    },
    { pass: 0, warn: 0, fail: 0, unevaluated: 0 }
  );
}

/** One bucket of the summary: solid glyph square, tabular count, one word. */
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
    <span className={`rh-vchip rh-vchip--${tone}`} title={`${count} pillar${count === 1 ? "" : "s"} ${label}`}>
      <span className="g" aria-hidden="true">
        {glyph}
      </span>
      <span className="tnum">{count}</span>
      <span className="rh-eyebrow">{label}</span>
    </span>
  );
}

/**
 * A metric this deployment has no measurement for. The em dash is the value; the caption is the
 * reason, and it always comes from the caller's own knowledge of the data, never a guess.
 */
function UnknownMetric({ caption }: { caption: string }) {
  return (
    // `max-w-full` and the caption's wrapping are load-bearing: `.rh-ne` is unlayered CSS, so the
    // width utilities cannot reach it, and an explanatory caption must never widen a 390px panel.
    <span className="rh-ne max-w-full">
      <span className="rh-ne__value" aria-hidden="true">
        —
      </span>
      <span className="rh-ne__caption break-words">{caption}</span>
    </span>
  );
}

// ---------------------------------------------------------------------------
// Queues & Activity
// ---------------------------------------------------------------------------

interface SectionsOverviewResponse {
  sections?: SectionSnapshot[];
  policy?: SectionPolicyStatus;
}

const QUEUE_SECTIONS: ReadonlyArray<{
  id: SectionId;
  label: string;
  view: string;
}> = [
  { id: "agent_studio", label: "Agent studio", view: "studio" },
  { id: "ui_ux", label: "UI & UX", view: "ui_ux" },
  { id: "scans", label: "Scans", view: "scans_history" },
  { id: "network_lab", label: "Network lab", view: "network_lab" },
  { id: "vulns", label: "Vulns", view: "vulns" },
];

/**
 * Live Queues Bento Panel: shows the 5 operational sections fetched from
 * `/api/agent/sections/overview`, falling back to idle when the endpoint is unavailable.
 */
function QueuesPanel({
  sections,
  onOpenView,
}: {
  sections: readonly SectionSnapshot[];
  onOpenView?: (view: string) => void;
}) {
  const byId = useMemo(() => {
    const map = new Map<SectionId, SectionSnapshot>();
    for (const s of sections) {
      map.set(s.section, s);
    }
    return map;
  }, [sections]);

  const busyCount = useMemo(
    () =>
      QUEUE_SECTIONS.reduce((acc, def) => {
        const snap = byId.get(def.id);
        return acc + ((snap?.running?.length ?? 0) > 0 ? 1 : 0);
      }, 0),
    [byId]
  );

  const queuedTotal = useMemo(
    () =>
      QUEUE_SECTIONS.reduce((acc, def) => {
        const snap = byId.get(def.id);
        return acc + (snap?.queue?.length ?? 0);
      }, 0),
    [byId]
  );

  return (
    <Panel
      title="Queues"
      flush
      className="rh-bento-card rh-specular rh-stagger-4"
      note={
        busyCount > 0 ? (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-rh-primary/40 bg-rh-primary/10 px-2 py-0.5 text-micro font-medium text-rh-primary">
            <span className="rh-dot rh-dot--running" aria-hidden="true" />
            <Num>{busyCount}</Num> busy
          </span>
        ) : queuedTotal > 0 ? (
          <span className="rh-queued border-dashed border-rh-line">
            <Num>{queuedTotal}</Num> queued
          </span>
        ) : (
          <span className={COUNT_CHIP}>5 sections</span>
        )
      }
    >
      <div
        className="grid grid-cols-1 divide-y divide-rh-line/60 sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-5"
        data-testid="queues-list"
      >
        {QUEUE_SECTIONS.map((def) => {
          const snap = byId.get(def.id);
          const running = snap?.running ?? [];
          const queue = snap?.queue ?? [];
          const paused = snap?.paused ?? false;
          const activeTask = running[0];
          const nextQueued = queue[0];
          const activeLabel = activeTask ? activeTask.title || activeTask.target : "";
          const nextLabel = nextQueued ? nextQueued.title || nextQueued.target : "";

          return (
            <div
              key={def.id}
              data-testid={`queue-row-${def.id}`}
              className="flex min-w-0 flex-col justify-between gap-1.5 p-2.5 transition-colors hover:bg-rh-raised/50"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="truncate text-xs font-semibold text-rh-text">{def.label}</span>
                {onOpenView ? (
                  <button
                    type="button"
                    className="shrink-0 cursor-pointer text-micro font-medium text-rh-muted transition-colors hover:text-rh-primary focus-visible:outline-2 focus-visible:outline-rh-primary"
                    onClick={() => onOpenView(def.view)}
                    aria-label={`Open ${def.label}`}
                  >
                    Open &rarr;
                  </button>
                ) : null}
              </div>

              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  {running.length > 0 ? (
                    <>
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-rh-primary/40 bg-rh-primary/10 px-1.5 py-px text-micro font-medium text-rh-primary">
                        <span className="rh-dot rh-dot--running" aria-hidden="true" />
                        <Num>{running.length}</Num> running
                      </span>
                      {activeLabel ? (
                        <span
                          className="min-w-0 truncate font-mono text-micro text-rh-muted"
                          title={activeLabel}
                        >
                          {activeLabel}
                        </span>
                      ) : null}
                    </>
                  ) : null}

                  {queue.length > 0 ? (
                    <>
                      <span className="rh-queued border-dashed border-rh-line">
                        <Num>{queue.length}</Num> queued
                      </span>
                      {running.length === 0 && nextLabel ? (
                        <span
                          className="min-w-0 truncate font-mono text-micro text-rh-muted"
                          title={nextLabel}
                        >
                          {nextLabel}
                        </span>
                      ) : null}
                    </>
                  ) : null}

                  {running.length === 0 && queue.length === 0 ? (
                    <span className="inline-flex items-center gap-1.5 text-micro text-rh-muted">
                      <span className="rh-dot bg-rh-line-strong" aria-hidden="true" />
                      {paused ? "paused" : "idle"}
                    </span>
                  ) : null}
                </div>

                {running.length > 0 ? (
                  <div className="rh-bar rh-progress-swept w-full" role="presentation" aria-hidden="true">
                    <span
                      className="rh-bar__fill rh-bar__fill--anim rh-bar__fill--go block"
                      style={{ width: "55%" }}
                    />
                  </div>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
    </Panel>
  );
}
