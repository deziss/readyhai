"use client";

import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ArrowDownRight, ArrowUpRight, ChevronLeft, ChevronRight, Minus, RefreshCw, TrendingUp } from "lucide-react";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import { VerdictBadge } from "./VerdictBadge";
import { ViewSubbar } from "./ViewSubbar";
import { Panel, Skeleton } from "./ui";
import { severityTone, TONE_LETTER, type Tone } from "@/lib/tone";
import {
  asTargetList,
  asTrends,
  regressionSentence,
  scoreText,
  seenText,
  TREND_WINDOWS,
  type FleetTargetsResponse,
  type FleetTarget,
  type TargetTrends,
  type TrendPoint,
} from "@/lib/fleet";

// Shared control styles, mirroring VulnsView / SettingsView.
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
const BTN_SECONDARY = `inline-flex min-h-9 items-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
/**
 * Time-range switch, in the comp's chip idiom (app.css `.chip`): 22px pill inside a 1px
 * bordered group, selected pill tinted with the action token and `aria-pressed` stating it.
 * 44px hit height stays at phone width.
 */
const WINDOW_BTN = `inline-flex min-h-11 items-center rounded-[4px] px-3 text-xs font-semibold whitespace-nowrap tabular-nums transition-colors cursor-pointer sm:min-h-7 ${FOCUS}`;
/** The switch's segmented container: the comp's `.chip` track (bg + hairline + 4px inset). */
const WINDOW_GROUP = "flex flex-wrap items-center gap-1 rounded-[6px] border border-rh-line bg-rh-bg p-1";
const MUTED_NOTE = "text-xs text-rh-muted";
/** Table cells: horizontal rhythm comes from the panel padding token; row height from --rh-row-h. */
const CELL = "px-3 py-0 text-left align-top";
/** Header row: comp `.th` is micro caps, tracked, muted — never body-weight sentence case. */
const TH = "px-3 py-2 text-left align-middle text-micro font-semibold uppercase tracking-[0.07em] text-rh-muted";
/** Mono tabular value inside a table cell (`.rh-kv__v` right-aligns, which only suits kv rows). */
const NUM = "font-mono text-xs tabular-nums text-rh-text";
/**
 * Chart/detail frame = the panel pattern (comp `.panel` + `.panel__head`): surface, hairline,
 * no shadow, a 36px head carrying title + context + right-side control, and a flush body.
 */
const FRAME = "min-w-0 overflow-hidden rounded-md border border-rh-line bg-rh-surface";
const FRAME_HEAD =
  "flex min-h-9 flex-wrap items-center gap-x-3 gap-y-1 border-b border-rh-line px-[var(--rh-pad-panel)] py-1.5";

/** Comp 02 `.vchip` modifier for a tone. The tone always comes from `severityTone`. */
type VchipMod = "pass" | "warn" | "fail" | "neutral";

function vchipMod(tone: Tone): VchipMod {
  if (tone === "go") return "pass";
  if (tone === "cond") return "warn";
  if (tone === "nogo") return "fail";
  return "neutral";
}

/**
 * How a window's verdicts split across the shipped tone system. This is a grouping of
 * backend-reported verdicts through `severityTone` and nothing else: a verdict the tone
 * system has no colour for (null, `SCANNED`) lands in `other` — never in pass or fail.
 */
function verdictTally(points: TrendPoint[]): { pass: number; warn: number; fail: number; other: number } {
  const tally = { pass: 0, warn: 0, fail: 0, other: 0 };
  for (const p of points) {
    if (p.verdict === null) tally.other += 1;
    else {
      const tone = severityTone(p.verdict);
      if (tone === "go") tally.pass += 1;
      else if (tone === "cond") tally.warn += 1;
      else if (tone === "nogo") tally.fail += 1;
      else tally.other += 1;
    }
  }
  return tally;
}

/** One bucket of the window tally: solid glyph square, tabular count, one word. */
function TallyChip({ tone, count, label }: { tone: Tone; count: number; label: string }) {
  return (
    <span
      className={`rh-vchip rh-vchip--${vchipMod(tone)}`}
      title={`${count} verdict${count === 1 ? "" : "s"} counted as ${label}`}
    >
      <span className="g" aria-hidden="true">
        {TONE_LETTER[tone]}
      </span>
      <span className="tnum">{count}</span>
      <span className="rh-eyebrow">{label}</span>
    </span>
  );
}

/**
 * A measurement this window does not have. The em dash is the value, the caption is the
 * caller's own reason for the gap — never 0, never blank.
 */
function NotMeasured({ caption }: { caption: string }) {
  // `max-w-full` + `break-words` are load-bearing: `.rh-ne` is unlayered CSS, so a long
  // caption must not be able to widen a 390px panel.
  return (
    <span className="rh-ne max-w-full">
      <span className="rh-ne__value" aria-hidden="true">
        —
      </span>
      <span className="rh-ne__caption break-words">{caption}</span>
    </span>
  );
}

/**
 * One `.rh-kv` stat row: micro label left, and on the right either a `.rh-kv__v` mono value or a
 * NotMeasured cell — the caller picks, because "unmeasured" must never be shown inside `.rh-kv__v`.
 */
function StatRow({ k, hint, children }: { k: string; hint?: string; children: ReactNode }) {
  return (
    <div className="rh-kv flex-wrap" title={hint}>
      <span className="rh-kv__k min-w-0 break-words">{k}</span>
      {children}
    </div>
  );
}

/**
 * Fleet trends: one page that answers "which service got worse since last
 * week" across every target the server has runs or scans for.
 *
 * Honesty contract with the backend (src/serve/fleet/handlers.rs): verdicts
 * say where they came from (`verdict_basis`), scores and counts render as "—"
 * when the server did not measure them, and the regression answer can be
 * "can't compare yet, because ..." — shown as itself, never folded into
 * "holding".
 */
export function TrendsView() {
  const tokenVersion = useApiTokenVersion();
  const [targets, setTargets] = useState<FleetTarget[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [days, setDays] = useState<number>(14);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  const load = useCallback(() => {
    return apiRequest<FleetTargetsResponse>("/api/targets", { label: "Loading fleet" }).then(
      (r) => {
        if (r.ok) {
          setTargets(asTargetList(r.data));
          setLoadError(null);
        } else {
          setLoadError(r.error);
          notify(r.error);
        }
        setLoading(false);
      }
    );
  }, []);

  useEffect(() => {
    load();
  }, [load, tokenVersion]);

  // Newest-seen first: a fleet page leads with what was touched recently.
  const sorted = useMemo(
    () =>
      [...targets].sort(
        (a, b) =>
          (b.last_seen ?? "").localeCompare(a.last_seen ?? "") || a.label.localeCompare(b.label)
      ),
    [targets]
  );

  function refresh() {
    setLoading(true);
    load();
  }

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const safePage = Math.max(1, Math.min(page, totalPages));
  const pagedTargets = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return sorted.slice(start, start + pageSize);
  }, [sorted, safePage, pageSize]);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-rh-bg">
      <ViewSubbar
        icon={TrendingUp}
        title="Fleet trends"
        description="What got worse since the last run, per target"
        count={targets.length === 0 && (loading || loadError) ? undefined : sorted.length}
        countLabel={
          targets.length === 0 && (loading || loadError)
            ? undefined
            : `${sorted.length} target${sorted.length === 1 ? "" : "s"} the server has runs or scans for`
        }
        actions={
          <>
            <span className="rh-eyebrow shrink-0" aria-hidden="true">
              Window
            </span>
            <div role="group" aria-label="Trend window" className={WINDOW_GROUP}>
              {TREND_WINDOWS.map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDays(d)}
                  aria-pressed={days === d}
                  className={`${WINDOW_BTN} ${
                    days === d
                      ? "bg-rh-primary/15 text-rh-primary"
                      : "bg-transparent text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                  }`}
                >
                  {d}d
                </button>
              ))}
            </div>
            <button type="button" onClick={refresh} className={BTN_SECONDARY} disabled={loading}>
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />{" "}
              Refresh
            </button>
          </>
        }
      />

      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4 lg:p-6">
        {loadError && (
          // Error is a designed state, not floating red text: framed block, an eyebrow naming
          // the failure, then the reason the backend gave in failure ink.
          <section className="min-w-0 rounded-md border border-rh-nogo/40 bg-rh-nogo/10 px-[var(--rh-pad-panel)] py-3">
            <p className="rh-eyebrow mb-1">Fleet load failed</p>
            <p
              className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere"
              role="alert"
            >
              {loadError}
            </p>
          </section>
        )}

        {loading && targets.length === 0 ? (
          <Panel title="Fleet" note="Loading targets">
            <Skeleton rows={4} />
          </Panel>
        ) : loadError && targets.length === 0 ? (
          // A failed load is stated above and stops here: no empty table is drawn, so an
          // error can never be misread as "an empty fleet".
          null
        ) : !loadError && sorted.length === 0 ? (
          <Panel title="Fleet" note="Nothing measured yet">
            {/* .rh-empty is the system's empty state: dashed frame like .rh-ne, an honest why,
                and the next step. It is drawn here rather than via ui.tsx's EmptyState because
                that wrapper does not carry the class (snippet filed for the integrator). */}
            <div className="rh-empty">
              <p className="rh-empty__title">No target has a run or scan yet.</p>
              <p className="rh-empty__detail">
                Run an agent scan or a readiness scan and its target appears here. Until then nothing is
                listed: an empty fleet is stated, never guessed at.
              </p>
              <div className="rh-empty__actions">
                <button type="button" onClick={refresh} className={BTN_SECONDARY} disabled={loading}>
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
                    aria-hidden="true"
                  />
                  Check again
                </button>
              </div>
            </div>
          </Panel>
        ) : (
          // Wide table: it scrolls inside its own panel, so a 390px page never scrolls sideways.
          <Panel title="Fleet" note="Verdicts say where they came from" flush>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[46rem] text-xs">
                <thead>
                  {/* Header row: hairline + raised tint, the same "chrome, not data" fill the
                      panel heads and note bands use, so it reads as the table's frame. */}
                  <tr className="border-b border-rh-line bg-rh-raised/45 text-left text-rh-muted">
                    <th scope="col" className={`${TH} pl-[var(--rh-pad-panel)]`}>
                      Target
                    </th>
                    <th scope="col" className={TH}>
                      Verdict
                    </th>
                    {/* Measured numbers are right-aligned (comp `th.r`/`td.r`) so digits line up
                        in columns instead of staircasing down the page. */}
                    <th scope="col" className={`${TH} text-right`}>
                      Score
                    </th>
                    <th scope="col" className={`${TH} text-right`}>
                      Agent defects
                    </th>
                    <th scope="col" className={`${TH} text-right`}>
                      Findings
                    </th>
                    <th scope="col" className={TH}>
                      Last seen
                    </th>
                    <th scope="col" className={`${TH} sticky right-0 z-[2] bg-rh-surface/95 pr-[var(--rh-pad-panel)] text-right backdrop-blur-xs`}>
                      <span className="sr-only">Trend detail</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {pagedTargets.map((t) => (
                    <TargetRow
                      key={t.key}
                      target={t}
                      days={days}
                      expanded={selectedKey === t.key}
                      onToggle={() => setSelectedKey(selectedKey === t.key ? null : t.key)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
            {sorted.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-rh-line px-[var(--rh-pad-panel)] py-2.5 text-xs text-rh-muted">
                <div className="flex items-center gap-3 tabular-nums">
                  <span>
                    Showing{" "}
                    <span className="font-semibold text-rh-text">
                      {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, sorted.length)}
                    </span>{" "}
                    of <span className="font-semibold text-rh-text">{sorted.length}</span> targets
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
                    className={`${BTN_SECONDARY} px-2 py-1`}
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
                    className={`${BTN_SECONDARY} px-2 py-1`}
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
      </div>
    </div>
  );
}

function TargetRow({
  target,
  days,
  expanded,
  onToggle,
}: {
  target: FleetTarget;
  days: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  const basis =
    target.verdict_basis === "agent"
      ? "Agent ledger verdict"
      : target.verdict_basis === "engine"
        ? "Engine scan verdict - no agent ledger run for this target yet"
        : "No verdict: the server has no completed agent run or scan verdict for this target";

  return (
    <>
      {/* Row = 8px rhythm inside a --rh-row-h track, hairline between, hover background step
          from the system (`.rh-lift` on a <tr> is a background step only — see globals.css). */}
      <tr className="rh-density-row rh-lift border-b border-rh-line/60 last:border-b-0">
        <td className={`${CELL} pl-[var(--rh-pad-panel)]`}>
          <span className="block min-w-0 max-w-[16rem] truncate font-medium text-rh-text" title={target.target}>
            {target.label}
          </span>
          <span className="block min-w-0 max-w-[16rem] truncate font-mono text-micro text-rh-faint" title={target.target}>
            {target.target || target.key}
          </span>
        </td>
        <td className={CELL} title={basis}>
          <span className="flex flex-wrap items-center gap-1.5">
            <VerdictBadge verdict={target.verdict} />
            {target.active && (
              <span
                className="inline-flex items-center gap-1.5 text-micro text-rh-muted"
                title="A run is in flight now"
              >
                <span className="rh-dot rh-dot--running" aria-hidden="true" />
                running
              </span>
            )}
          </span>
          {/* Triage-state aggregate of the vulnerability DB: glyph + counts, never colour alone. */}
          <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
            {target.verified_open > 0 && (
              <Vchip mod="fail" glyph="✕" text={`${target.verified_open} verified open`} />
            )}
            {target.unverified_open > 0 && (
              <Vchip mod="neutral" glyph="?" text={`${target.unverified_open} unverified open`} />
            )}
          </span>
        </td>
        <td className={`${CELL} text-right`}>
          {target.readiness_score === null ? (
            <NotMeasured caption="no scored ledger run" />
          ) : (
            <span
              className={NUM}
              title="Readiness score from the agent ledger; — when there is no scored ledger run"
            >
              {scoreText(target.readiness_score)}
            </span>
          )}
        </td>
        <td className={`${CELL} text-right`}>
          {target.defects === null ? (
            <NotMeasured caption="no agent run" />
          ) : (
            <span className={NUM}>{target.defects}</span>
          )}
        </td>
        <td className={`${CELL} text-right`}>
          {target.engine_findings === null ? (
            <NotMeasured caption="no engine scan" />
          ) : (
            <span
              className={NUM}
              title={`Open findings in the vulnerability DB: ${target.open_vulns} (${target.verified_open} exploit-verified, ${target.unverified_open} not)`}
            >
              {target.engine_findings}
            </span>
          )}
        </td>
        <td className={`${CELL} whitespace-nowrap font-mono text-xs tabular-nums text-rh-muted`}>
          {seenText(target.last_seen)}
        </td>
        <td className={`${CELL} sticky right-0 z-[1] bg-rh-surface/95 pr-[var(--rh-pad-panel)] text-right backdrop-blur-xs`}>
          <button
            type="button"
            onClick={onToggle}
            className={BTN_SECONDARY}
            aria-expanded={expanded}
          >
            {expanded ? "Hide" : "Trends"}
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-rh-bg/60">
          <td colSpan={7} className="px-[var(--rh-pad-panel)] py-3">
            {/* key forces a fresh panel (loading state included) per target+window,
                which is why the effect below never has to setState synchronously. */}
            <TrendPanel key={`${target.key}|${days}`} targetKey={target.key} days={days} />
          </td>
        </tr>
      )}
    </>
  );
}

/**
 * `.rh-vchip` with a solid glyph square and one word. The modifier is chosen by the caller from
 * what the backend actually reports (a demonstrated exploit is a fail; an unverified rule match
 * is neutral) — mirroring the Dashboard's open-findings stack; nothing new is judged here.
 */
function Vchip({ mod, glyph, text }: { mod: VchipMod; glyph: string; text: string }) {
  return (
    <span className={`rh-vchip rh-vchip--${mod}`}>
      <span className="g" aria-hidden="true">
        {glyph}
      </span>
      <span className="whitespace-normal break-words">{text}</span>
    </span>
  );
}

/** One `.rh-bar` meter: a 4px track whose fill is a share the caller computed from real values. */
function Meter({
  share,
  tone,
  label,
}: {
  share: number;
  /** Omitted for a non-verdict meter (data coverage): the plain fill carries no verdict meaning. */
  tone?: "go" | "cond" | "nogo";
  label: string;
}) {
  const pct = Math.round(Math.max(0, Math.min(1, share)) * 100);
  return (
    <span
      className="rh-bar block w-16 shrink-0 sm:w-24"
      role="img"
      aria-label={`${label}: ${pct}%`}
      title={`${label}: ${pct}%`}
    >
      <span
        className={`rh-bar__fill${tone ? ` rh-bar__fill--${tone}` : ""}`}
        style={{ width: `${pct}%` }}
      />
    </span>
  );
}

/** Verdict history for one target, fetched when its row is expanded. */
function TrendPanel({ targetKey, days }: { targetKey: string; days: number }) {
  const tokenVersion = useApiTokenVersion();
  const [trends, setTrends] = useState<TargetTrends | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const qs = new URLSearchParams({ target: targetKey, days: String(days) });
    apiRequest<Partial<TargetTrends>>(`/api/targets/trends?${qs}`, {
      label: "Loading trends",
    }).then((r) => {
      if (cancelled) return;
      if (r.ok) {
        setTrends(asTrends(r.data));
        setError(null);
      } else {
        setError(r.error);
      }
      setLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [targetKey, days, tokenVersion]);

  if (loading) {
    // Loading keeps the frame of the panel the data is coming into, so the detail row does
    // not collapse and grow when the response arrives.
    return (
      <div className={FRAME}>
        <div className={FRAME_HEAD}>
          <span className="rh-skeleton h-3.5 w-36" />
          <span className="rh-skeleton ml-auto h-3.5 w-20" />
        </div>
        <div className="p-[var(--rh-pad-panel)]">
          <Skeleton rows={4} lines={1} />
        </div>
      </div>
    );
  }
  if (error) {
    return (
      <section className="min-w-0 rounded-md border border-rh-nogo/40 bg-rh-nogo/10 px-[var(--rh-pad-panel)] py-3">
        <p className="rh-eyebrow mb-1">Trend load failed</p>
        <p className="rh-rowmsg max-w-full min-w-0 overflow-wrap-anywhere" role="alert">
          {error}
        </p>
      </section>
    );
  }
  if (!trends) return null;

  const reg = regressionSentence(trends);
  const tally = verdictTally(trends.points);
  // Share of the window's events that carried a verdict the app can compare. Both numbers
  // come from the backend, so the meter is a measurement, not an invention.
  const comparableShare =
    trends.points_n > 0 ? trends.comparable_points_n / trends.points_n : null;
  const delta = scoreDelta(trends.points);

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="min-w-0">
        <p className="rh-eyebrow mb-1">Regression answer</p>
        <div className="flex min-w-0 items-start gap-2">
          {reg.tone === "bad" ? (
            <ArrowDownRight className="h-4 w-4 shrink-0 text-rh-nogo" aria-hidden="true" />
          ) : reg.tone === "ok" ? (
            <ArrowUpRight className="h-4 w-4 shrink-0 text-rh-go" aria-hidden="true" />
          ) : (
            <Minus className="h-4 w-4 shrink-0 text-rh-muted" aria-hidden="true" />
          )}
          <p
            className={`min-w-0 overflow-wrap-anywhere text-xs font-medium ${
              reg.tone === "bad"
                ? "text-rh-nogo"
                : reg.tone === "ok"
                  ? "text-rh-go"
                  : "text-rh-muted"
            }`}
          >
            {reg.text}
          </p>
        </div>

        {/* Stat rows: what this window actually measured. Unmeasured gets a dashed em-dash
            cell, never 0 and never a blank. */}
        <div className="mt-3">
          <StatRow k={`Events in ${trends.window_days} days`}>
            <span className="rh-kv__v">{trends.points_n}</span>
          </StatRow>
          <StatRow k="Comparable verdicts" hint="Events whose verdict can be compared with the one before it.">
            {comparableShare === null ? (
              <NotMeasured caption="not enough runs yet" />
            ) : (
              <span className="flex min-w-0 flex-1 items-center justify-end gap-2">
                <Meter share={comparableShare} label="comparable verdicts" />
                <span className="rh-kv__v">
                  {trends.comparable_points_n}/{trends.points_n}
                </span>
              </span>
            )}
          </StatRow>
          <StatRow
            k="Score change"
            hint="Difference between the scores of the first and last scored events in this window."
          >
            {delta === null ? (
              <NotMeasured caption="no scores in window" />
            ) : (
              <span className="flex min-w-0 flex-1 items-center justify-end gap-2">
                {/* The meter reads the delta against the 0-100 score scale; its colour marks
                    direction (up = go, down = nogo), the sign next to it states it in words.
                    The tone class sits on an INNER element: `.rh-kv__v` is unlayered CSS, so a
                    text-colour utility on it directly would lose the cascade. */}
                <Meter
                  share={Math.abs(delta) / 100}
                  tone={delta > 0 ? "go" : delta < 0 ? "nogo" : undefined}
                  label="score change"
                />
                <span className="rh-kv__v">
                  <span
                    className={
                      delta > 0 ? "text-rh-go" : delta < 0 ? "text-rh-nogo" : "text-rh-muted"
                    }
                  >
                    {scoreDeltaText(trends.points)}
                  </span>
                </span>
              </span>
            )}
          </StatRow>
          <StatRow k="Last event">
            {lastEventDate(trends.points) === null ? (
              <NotMeasured caption="nothing in window" />
            ) : (
              <span className="rh-kv__v">{lastEventDate(trends.points)}</span>
            )}
          </StatRow>
        </div>
      </div>

      {/* Chart column: same panel pattern as everything else — head with title + context chip,
          flush body, legend with words (never colour alone), mono tabular axis. */}
      <div className={FRAME}>
        <div className={FRAME_HEAD}>
          <p className="rh-eyebrow">Verdict history — oldest first</p>
          <span className="ml-auto min-w-0 whitespace-nowrap font-mono text-micro tabular-nums text-rh-muted">
            {axisLabel(trends.points, trends.window_days)}
          </span>
        </div>
        <div className="p-[var(--rh-pad-panel)]">
          {trends.points.length === 0 ? (
            <div className="flex flex-col gap-2">
              <NotMeasured
                caption={trends.regressed_reason ?? "no runs or scans in this window"}
              />
              <p className={MUTED_NOTE}>
                Widen the window (7 / 14 / 30 / 90 days) or run a scan against this target.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-1.5">
                {tally.pass > 0 && <TallyChip tone="go" count={tally.pass} label="go" />}
                {tally.warn > 0 && <TallyChip tone="cond" count={tally.warn} label="warn" />}
                {tally.fail > 0 && <TallyChip tone="nogo" count={tally.fail} label="fail" />}
                {tally.other > 0 && (
                  <TallyChip tone="neutral" count={tally.other} label="no verdict" />
                )}
              </div>
              <ol className="mt-2 flex max-h-40 flex-wrap gap-1.5 overflow-y-auto" aria-label="Verdict history, oldest first">
                {trends.points.map((p, i) => (
                  <TrendChip key={`${p.ts}-${i}`} point={p} />
                ))}
              </ol>
              {/* Legend: the words name the colours, so nothing here reads on colour alone.
                  Same .rh-dot--* vocabulary as everywhere else. */}
              <ul
                className="rh-rule mt-3 flex flex-wrap items-center gap-x-3 gap-y-1 pt-2 text-micro text-rh-muted"
                aria-label="Chart key"
              >
                <LegendItem tone="go" word="go" />
                <LegendItem tone="cond" word="warn" />
                <LegendItem tone="nogo" word="fail" />
                <LegendItem tone="info" word="scan only" />
                <li className="inline-flex min-w-0 items-center gap-1.5">
                  <span className="rh-bar inline-block h-1 w-6" aria-hidden="true">
                    <span className="rh-bar__fill block h-full w-1/2 rounded-full" />
                  </span>
                  <span>measured share</span>
                </li>
              </ul>
              <p className={`${MUTED_NOTE} mt-2`}>
                {trends.points_n} event{trends.points_n === 1 ? "" : "s"} in {trends.window_days} days
                (
                <span className="tnum">{trends.comparable_points_n}</span> with a comparable verdict).
                Absent days stayed absent — gaps below are gaps, not flatlines.
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

/** One legend entry: token dot + the word the dot stands for. Never colour alone. */
function LegendItem({ tone, word }: { tone: "go" | "cond" | "nogo" | "info"; word: string }) {
  return (
    <li className="inline-flex min-w-0 items-center gap-1.5">
      <span className={`rh-dot rh-dot--${tone}`} aria-hidden="true" />
      <span className="min-w-0 truncate">{word}</span>
    </li>
  );
}

/**
 * Chart axis as text: the window's date span and length, in mono + tabular figures. An empty
 * window says so; the component never draws an axis over data it does not have.
 */
function axisLabel(points: TrendPoint[], windowDays: number): string {
  if (points.length === 0) return `window ${windowDays}d · no events`;
  const first = points[0].ts.slice(0, 10) || "—";
  const last = lastEventDate(points) ?? "—";
  return `${first} → ${last} · ${windowDays}d`;
}

/** Date (YYYY-MM-DD) of the newest event in the window; null when the window is empty. */
function lastEventDate(points: TrendPoint[]): string | null {
  if (points.length === 0) return null;
  const ts = points[points.length - 1].ts;
  return ts ? ts.slice(0, 10) : null;
}

/** First→last score change across the window's scored points; null when nothing was scored. */
function scoreDelta(points: TrendPoint[]): number | null {
  const scored = points.filter((p) => p.score !== null);
  if (scored.length < 2) return null;
  const first = scored[0].score;
  const last = scored[scored.length - 1].score;
  if (first === null || last === null) return null;
  return Math.round(last - first);
}

/** Signed, explicit score change: "+47" / "−12" / "0". Never a bare number without a sign. */
function scoreDeltaText(points: TrendPoint[]): string {
  const d = scoreDelta(points);
  if (d === null) return "—";
  if (d > 0) return `+${d}`;
  if (d < 0) return `−${Math.abs(d)}`;
  return "0";
}

function TrendChip({ point }: { point: TrendPoint }) {
  const when = point.ts.slice(0, 10) || "—";
  const detail = [
    point.source === "agent" ? "agent" : "scan",
    point.score !== null ? `score ${scoreText(point.score)}` : null,
    point.defects !== null ? `${point.defects} defect${point.defects === 1 ? "" : "s"}` : null,
    point.findings !== null
      ? `${point.findings} finding${point.findings === 1 ? "" : "s"}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <li title={`${point.ts} · ${detail}`} className="min-w-0">
      <span
        title={`${point.ts} · ${detail}`}
        className="inline-flex max-w-full items-center gap-1.5 rounded-[6px] border border-rh-line bg-rh-bg px-2 py-1"
      >
        {/* Date and score are measurements: mono + tabular so points read as columns. The source
            is a word (.rh-type), never a colour. "no score" carries the gap in words. */}
        <span className="font-mono text-xs tabular-nums text-rh-muted">{when}</span>
        <span className={`rh-type shrink-0 ${point.source === "agent" ? "rh-type--neutral" : "rh-type--info"}`}>
          {point.source === "agent" ? "agent" : "scan"}
        </span>
        <VerdictBadge verdict={point.verdict} />
        {point.score !== null ? (
          <span className="font-mono text-xs tabular-nums text-rh-text">{scoreText(point.score)}</span>
        ) : (
          <span className="whitespace-nowrap text-xs text-rh-muted" title="This event had no score">
            no score
          </span>
        )}
      </span>
    </li>
  );
}
