"use client";

import { useCallback, useMemo } from "react";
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
import type { VulnsResponse } from "./VulnsView";
import { RunTimeline, type TimelineRun } from "./RunTimeline";
import { KeyLegend } from "./KeyLegend";
import { AgeStamp, EmptyState, Fact, FactList, Panel, Skeleton, formatAge, useNow, useReveal } from "./ui";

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

type Focus = "gate" | "targets" | "evidence";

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
  const now = useNow();

  // Neither endpoint promises an envelope in the shared types, so both are unwrapped via asList.
  const runs = useCachedApi<unknown>(CACHE_KEYS.runs, { label: "agent runs", pollMs });
  const scans = useCachedApi<unknown>(CACHE_KEYS.scans, { label: "scans", pollMs });
  const vulns = useCachedApi<VulnsResponse>(`${CACHE_KEYS.vulns}?status=open`, {
    label: "open findings",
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
  const reveal = useReveal(!runs.loading && !scans.loading);

  const refreshAll = useCallback(
    () => void Promise.allSettled([runs.refresh(), scans.refresh(), vulns.refresh()]),
    [runs, scans, vulns]
  );

  const loading = runs.loading && !runs.data;
  const failed = !runs.data && runs.error !== null;

  return (
    /*
     * One entrance for the view. It sits on a new outer element rather than on the element `reveal`
     * drives, because both are a single `animation` shorthand and the same node can only run one:
     * the wrapper fades the view in, the inner block keeps its first-data rise.
     */
    <div className="rh-view-enter mx-auto flex w-full min-w-0 max-w-[1400px] flex-col gap-[var(--rh-gap)]">
      <div className={`flex min-w-0 flex-col gap-[var(--rh-gap)] ${reveal}`}>
      <Panel
        title="Release gate"
        note={summary.latest?.label}
        actions={
          /*
           * `Panel` puts actions in a non-wrapping flex row, which at 390px would clip this group of
           * five controls out of reach. Wrapping them here (rather than editing Panel, which every
           * other view relies on) costs nothing on a wide screen, where they still sit on one line.
           */
          <div className="flex min-w-0 flex-wrap items-center justify-end gap-1.5">
            <LiveCount activeRuns={summary.activeRuns} updating={runs.loading || scans.loading} />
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
          <Skeleton rows={5} />
        ) : failed ? (
          <EmptyState
            title="No data from the API"
            detail={runs.error ?? "The scanner did not answer the runs request."}
            action={
              <button type="button" className={BTN} onClick={refreshAll}>
                Try again
              </button>
            }
          />
        ) : summary.nothingMeasured ? (
          <EmptyState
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
        ) : (
          <GateBlock row={summary.latest} onSelectRun={onSelectRun} focus={focus} now={now} />
        )}
      </Panel>

      {/*
       * The strip only appears once the runs endpoint has answered: with no answer there is nothing
       * to plot, and an empty strip next to "no data" would read as "no runs", which is a lie.
       */}
      {!loading && !failed ? (
        <Panel
          title="Run timeline"
          note={<span className="tnum">last 8 hours</span>}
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
              <span className="tnum">{`${summary.targetsWithRuns} of ${summary.targetsTotal} with a run`}</span>
            )
          }
          flush
          className={focus === "targets" ? "ring-1 ring-rh-primary/30" : ""}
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
                  now={now}
                  showFreshness={prefs.showFreshness}
                  onSelectRun={onSelectRun}
                  onSelectScan={onSelectScan}
                />
              </div>
              <div className="hidden sm:block">
                <TargetTable
                  rows={rows}
                  now={now}
                  showFreshness={prefs.showFreshness}
                  onSelectRun={onSelectRun}
                  onSelectScan={onSelectScan}
                />
              </div>
            </>
          )}
        </Panel>

        <Panel
          title="Evidence integrity"
          note={summary.latest ? `newest run on ${summary.latest.label}` : undefined}
          className={focus === "evidence" ? "ring-1 ring-rh-primary/30" : ""}
        >
          {loading ? (
            <Skeleton rows={5} />
          ) : (
            <EvidenceBlock row={summary.latest} />
          )}
        </Panel>
      </div>

      <Panel
        title="Open findings"
        note={vulns.data ? <span className="tnum">{`${vulns.data.count} open`}</span> : undefined}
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

      {summary.awaitingSignOff.length > 0 ? (
        <Panel title="Awaiting sign-off" note="A verdict becomes a release decision when someone signs it">
          {/*
           * One key/value row per target: the verdict word is the value, so it is mono, tabular and
           * right-aligned; the micro label sits left and the divider does the separation. The row is
           * a flex column at 390px so the Review control keeps a full 44px hit area.
           */}
          <div className="flex flex-col">
            {summary.awaitingSignOff.map((row) => (
              <div key={row.key} className="rh-kv flex-wrap">
                <div className="flex min-w-0 items-center gap-2">
                  <GateDot light={gateLight(row)} />
                  <span className="min-w-0 break-words text-ui text-rh-text">{row.label}</span>
                  {prefs.showFreshness && row.runTs ? (
                    <span className="rh-eyebrow tnum shrink-0">{formatAge(now - row.runTs)}</span>
                  ) : null}
                </div>
                <div className="flex w-full min-w-0 items-center justify-between gap-3 sm:w-auto sm:justify-end">
                  {/* A row whose verdict disappeared says so in words; it never renders as blank. */}
                  <span className={row.verdict ? "rh-kv__v" : "text-xs text-rh-faint"}>
                    {row.verdict ? row.verdict.toLowerCase().replace("_", " ") : "not evaluated"}
                  </span>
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
      <div className="mx-auto hidden w-full max-w-[1400px] xl:flex">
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

function GateBlock({
  row,
  onSelectRun,
  focus,
  now,
}: {
  row: TargetRow | null;
  onSelectRun?: (id: string) => void;
  focus: Focus;
  now: number;
}) {
  if (!row) {
    return <p className="text-ui text-rh-muted">A finished run shows up here.</p>;
  }
  const light = gateLight(row);
  const gateRun = row.finishedRun ?? row.run;
  const id = gateRun ? runId(gateRun) : null;
  const ledger = ledgerSummary(gateRun);
  const blockers = ledger?.blockers ?? [];

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        {/*
         * The decision block: colour plus glyph plus the word, never colour alone, and never saffron
         * (that hue means "action" everywhere else in the product).
         */}
        <div
          className={`flex min-w-0 items-center gap-2.5 rounded-md border px-3.5 py-2 ${
            light === "go"
              ? "border-rh-go/40 bg-rh-go/10"
              : light === "conditional"
                ? "border-rh-cond/40 bg-rh-cond/10"
                : light === "no_go"
                  ? "border-rh-nogo/40 bg-rh-nogo/10"
                  : "border-rh-line bg-rh-raised"
          }`}
        >
          {light === "go" ? (
            <CheckCircle2 className="h-5 w-5 text-rh-go" aria-hidden="true" />
          ) : light === "conditional" ? (
            <ShieldAlert className="h-5 w-5 text-rh-cond" aria-hidden="true" />
          ) : light === "no_go" ? (
            <XCircle className="h-5 w-5 text-rh-nogo" aria-hidden="true" />
          ) : (
            <ShieldQuestion className="h-5 w-5 text-rh-muted" aria-hidden="true" />
          )}
          <span
            className={`min-w-0 break-words text-lg font-semibold tracking-[-0.015em] ${
              light === "go"
                ? "text-rh-go"
                : light === "conditional"
                  ? "text-rh-cond"
                  : light === "no_go"
                    ? "text-rh-nogo"
                    : "text-rh-muted"
            }`}
          >
            {gateText(row, light)}
          </span>
        </div>

        <div className="min-w-0">
          <p className="rh-eyebrow">Latest finished run</p>
          <p className="min-w-0 break-words text-ui font-semibold text-rh-text">{row.label}</p>
          <p className="tnum min-w-0 break-words text-xs text-rh-muted">
            {row.finishedRunTs
              ? `Run finished its pass ${formatAge(now - row.finishedRunTs)}`
              : "Run has no reported start time"}
            {id ? ` · ${id}` : ""}
          </p>
        </div>

        <div className="ms-auto flex gap-1" role="group" aria-label="Which section to highlight">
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
      </div>

      {ledger && !ledger.evaluated ? (
        <p className="rounded-[6px] border border-rh-line-strong bg-rh-raised px-3 py-2 text-xs text-rh-muted">
          The ledger could not evaluate this run, so there is no readiness score to show. What follows is
          what the run collected, not a verdict on the target.
        </p>
      ) : null}

      <FactList>
        <Fact
          label="Readiness score"
          value={row.score === null ? null : row.score}
          missing="not evaluated"
          tone={row.score === null ? "muted" : row.score >= 70 ? "go" : row.score >= 40 ? "cond" : "nogo"}
          hint="Backend overall_readiness. Absent when no pillar could be evaluated."
        />
        <Fact
          label="Evidence confidence"
          value={ledger?.confidence == null ? null : `${ledger.confidence}%`}
          missing="no conclusive cases"
          hint="Share of applicable cases that reached a conclusive result."
        />
        <Fact label="Defects" value={row.defects} missing="not reported" tone={row.defects ? "nogo" : "default"} />
        <Fact
          label="Sign-off"
          value={row.approval === "approved" ? "Approved" : row.approval === "rejected" ? "Rejected" : "Unsigned"}
          tone={row.approval === "approved" ? "go" : row.approval === "rejected" ? "nogo" : "muted"}
        />
        <Fact
          label="Blocking reasons"
          value={blockers.length || null}
          missing="none recorded"
          tone={blockers.length ? "cond" : "muted"}
        />
      </FactList>

      {blockers.length > 0 ? (
        <ul className="flex flex-col gap-2 border-t border-rh-line pt-3">
          {blockers.slice(0, 4).map((b, i) => (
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

      {ledger?.basis ? (
        <p className="border-t border-rh-line pt-2 text-xs leading-relaxed text-rh-muted">{ledger.basis}</p>
      ) : null}

      {id && onSelectRun ? (
        <button type="button" className={`${BTN} self-start`} onClick={() => onSelectRun(id)}>
          <Waypoints className="h-3.5 w-3.5" aria-hidden="true" />
          Open the run
        </button>
      ) : null}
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
  now,
  showFreshness,
  onSelectRun,
  onSelectScan,
}: {
  rows: TargetRow[];
  now: number;
  showFreshness: boolean;
  onSelectRun?: (id: string) => void;
  onSelectScan?: (id: string) => void;
}) {
  return (
    <div className="flex flex-col">
      {rows.slice(0, 12).map((row) => {
        const light = gateLight(row);
        const id = row.run ? runId(row.run) : null;
        return (
          // `.rh-kv` sets its own 8px vertical padding unlayered, so the row rhythm comes from the
          // design system rather than a utility; `flex-wrap` lets the metric group drop under the
          // target name when 390px cannot hold them side by side.
          <div key={row.key} className="rh-kv flex-wrap">
            <div className="flex min-w-0 items-center gap-2">
              <GateDot light={light} />
              <button
                type="button"
                className={`min-w-0 break-words text-left text-ui text-rh-text focus-visible:outline-2 focus-visible:outline-rh-primary disabled:cursor-default disabled:text-rh-muted ${TAP}`}
                disabled={!id || !onSelectRun}
                onClick={() => id && onSelectRun?.(id)}
                title={row.target}
              >
                {row.label}
              </button>
            </div>

            {/* The metric group takes the second line at 390px and joins the name's line from `sm`. */}
            <div className="flex w-full min-w-0 flex-wrap items-center gap-x-3 gap-y-1 sm:w-auto sm:justify-end">
              <span className="rh-kv__v">
                {light === "unknown" ? "no verdict" : light.replace("_", " ")}
              </span>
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
                  <span className="inline-flex items-center gap-1 text-rh-faint">
                    <Clock className="h-3 w-3" aria-hidden="true" />
                    {formatAge(now - row.lastSeen)}
                  </span>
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
  now,
  showFreshness,
  onSelectRun,
  onSelectScan,
}: {
  rows: TargetRow[];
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
            <th scope="col" className="py-1.5 pl-2 pr-[var(--rh-pad-panel)] text-right font-medium">
              Age
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.slice(0, 12).map((row) => {
            const light = gateLight(row);
            const id = row.run ? runId(row.run) : null;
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
                  <span className="flex items-center gap-1.5">
                    <GateDot light={light} />
                    <span className="text-xs text-rh-muted">
                      {light === "unknown" ? "no verdict" : light.replace("_", " ")}
                    </span>
                  </span>
                </td>
                <td className="px-2 py-1 text-right text-ui text-rh-text tabular-nums">
                  {/* An unmeasured score is an unknown, so it is drawn as one instead of "n/a". */}
                  {row.score === null ? <UnknownMetric caption="no score" /> : row.score}
                </td>
                <td className="px-2 py-1 text-right text-ui tabular-nums">
                  {row.defects === null ? (
                    <UnknownMetric caption="not reported" />
                  ) : (
                    <span className={row.defects > 0 ? "text-rh-nogo" : "text-rh-muted"}>{row.defects}</span>
                  )}
                </td>
                <td className="px-2 py-1 text-right text-ui tabular-nums">
                  {row.openVulns === 0 ? (
                    <span className="text-rh-muted">0</span>
                  ) : (
                    <span className="text-rh-text">
                      {row.openVulns}
                      {row.verifiedOpen > 0 ? <span className="text-rh-nogo"> ·{row.verifiedOpen}</span> : null}
                    </span>
                  )}
                </td>
                <td className="py-0 pl-2 pr-[var(--rh-pad-panel)] text-right">
                  {showFreshness && row.lastSeen ? (
                    <span className="inline-flex items-center gap-1 text-micro text-rh-faint tabular-nums">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {formatAge(now - row.lastSeen)}
                    </span>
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
 * Gate light as an 8px dot. The conditional dot keeps its hatch so the state survives a greyscale
 * print or a colour-blind display; "unknown" stays the neutral token, never a verdict colour.
 */
function GateDot({ light }: { light: GateLight }) {
  const tone =
    light === "go"
      ? "rh-dot--go"
      : light === "conditional"
        ? "rh-dot--cond rh-hatch"
        : light === "no_go"
          ? "rh-dot--nogo"
          : "";
  return <span className={`rh-dot ${tone}`} aria-hidden="true" />;
}

/**
 * What the machine is doing right now. Counts come from props (`activeRuns` is a rollup of the run
 * statuses); nothing here infers a queue the backend did not report.
 */
function LiveCount({ activeRuns, updating }: { activeRuns: number; updating: boolean }) {
  return (
    <span
      className="rh-queued"
      title={activeRuns ? "Agent runs the backend is executing right now" : "No agent run is executing"}
    >
      <span className={`rh-dot ${activeRuns ? "rh-dot--running" : "rh-dot--info"}`} aria-hidden="true" />
      {activeRuns ? `${activeRuns} running` : updating ? "refreshing" : "idle"}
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

      {/* Pillar per key/value row: micro label left, mono tabular score right, hairline between. */}
      <div className="min-w-0">
        {pillars.map((p) => {
          const unevaluated = p.score === null || p.status === "not_evaluated";
          const tone =
            p.status === "pass"
              ? "rh-bar__fill--go"
              : p.status === "fail"
                ? "rh-bar__fill--nogo"
                : p.status === "partial"
                  ? "rh-bar__fill--cond"
                  : "";
          return (
            <div key={p.id} className="rh-kv">
              <span className="rh-kv__k min-w-0 break-words" title={p.claim || p.name}>
                {p.name}
              </span>
              <span
                className="rh-bar mx-auto hidden min-w-[60px] flex-1 sm:mx-0 sm:block"
                role="presentation"
                title={unevaluated ? "No score, so nothing to draw" : `Score ${p.score} of 100`}
              >
                <span
                  className={`rh-bar__fill ${tone}`}
                  style={{ width: `${unevaluated ? 0 : Math.max(2, Math.min(100, p.score ?? 0))}%` }}
                />
              </span>
              {unevaluated ? (
                <span className="rh-ne max-w-full">
                  <span className="rh-ne__value" aria-hidden="true">
                    —
                  </span>
                  <span className="rh-ne__caption break-words">not evaluated</span>
                </span>
              ) : (
                <span className="rh-kv__v">{p.score}</span>
              )}
            </div>
          );
        })}
      </div>

      <p className="pt-1 text-micro leading-relaxed text-rh-faint">
        A bar is drawn only where the backend returned a score. &ldquo;Not evaluated&rdquo; means the run
        gathered nothing conclusive for that pillar, so there is nothing to draw.
      </p>
    </div>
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
  return (
    <span className={`rh-vchip rh-vchip--${tone}`} title={label}>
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
