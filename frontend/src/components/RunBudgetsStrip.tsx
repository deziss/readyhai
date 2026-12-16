"use client";

import { useEffect, useState } from "react";

export interface RunBudgetsStripProps {
  /** Whether the agent run is executing right now. */
  isRunning: boolean;
  /** Max agent steps, exactly as set in the composer. */
  maxSteps: number;
  /** Model tier id from the composer (low..max_pro). */
  modelTier: string;
  /** Thinking on/off and the per-call reasoning-token budget from the composer. */
  thinking: boolean;
  thinkingBudget: number;
  /** UTF-8 byte length of the directives text; the run is rejected above 32,768. */
  directivesBytes: number;
  /** Epoch ms when this console launched the current run; null when no run has started. */
  startedAt: number | null;
  /** Test cases this console has for the current run (planned + executed as they arrive). */
  caseCount: number;
}

const DIRECTIVES_LIMIT = 32768;

/** Compact meters for a budget: fill caps at 100%, colour warns from 80%, red from 100%. */
function Meter({ label, value, cap, unit }: { label: string; value: number; cap: number; unit: string }) {
  const pct = Math.min(100, Math.round((value / Math.max(1, cap)) * 100));
  const tone = value >= cap ? "bg-rh-nogo" : pct >= 80 ? "bg-rh-cond" : "bg-rh-primary";
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-xs text-rh-muted">{label}</span>
        <span className="tnum shrink-0 text-xs font-medium text-rh-text">
          {value.toLocaleString()}
          <span className="text-rh-muted">
            {" "}
            / {cap.toLocaleString()} {unit}
          </span>
        </span>
      </div>
      <div
        role="meter"
        aria-valuenow={value}
        aria-valuemin={0}
        aria-valuemax={cap}
        aria-label={label}
        className="h-1 w-full overflow-hidden rounded-full bg-rh-raised"
      >
        <div className={`h-full ${tone}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function formatElapsed(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
}

/**
 * Budgets strip: what the run is capped to and what the console observes spending.
 *
 * The backend reports no request or token counters mid-run, so this strip only shows the caps
 * the composer actually sets (steps, reasoning budget, directives size) and the console-observed
 * wall clock while a run is in flight. Nothing here is an estimate of anything else.
 */
export function RunBudgetsStrip({
  isRunning,
  maxSteps,
  modelTier,
  thinking,
  thinkingBudget,
  directivesBytes,
  startedAt,
  caseCount,
}: RunBudgetsStripProps) {
  // The clock lives in state, refreshed by the interval while a run is in flight; the render
  // itself never reads Date.now(), and the counter freezes at the last tick when the run ends.
  const [clockNow, setClockNow] = useState<number | null>(null);
  useEffect(() => {
    if (startedAt === null) return;
    const tickFn = () => setClockNow(Date.now());
    // First reading lands on the next macrotask; the rule against setState in an effect body
    // stands, and one deferred tick keeps the render path pure.
    const first = window.setTimeout(tickFn, 0);
    if (!isRunning) return () => window.clearTimeout(first);
    const t = window.setInterval(tickFn, 1000);
    return () => {
      window.clearTimeout(first);
      window.clearInterval(t);
    };
  }, [isRunning, startedAt]);

  const elapsed =
    startedAt !== null && clockNow !== null ? formatElapsed(Math.max(0, clockNow - startedAt)) : null;

  return (
    <section
      aria-label="Run budgets"
      className="grid grid-cols-2 gap-x-6 gap-y-3 rounded-md border border-rh-line bg-rh-surface px-4 py-3 lg:grid-cols-4"
    >
      <div className="flex min-w-0 flex-col gap-1">
        <span className="truncate text-xs text-rh-muted">Steps</span>
        <span className="text-ui font-medium text-rh-text">
          capped at <span className="tnum">{maxSteps}</span>
        </span>
      </div>
      <div className="flex min-w-0 flex-col gap-1">
        <span className="truncate text-xs text-rh-muted">Reasoning / call</span>
        {thinking ? (
          <span className="text-ui font-medium text-rh-text">
            <span className="tnum">{thinkingBudget.toLocaleString()}</span> tok
          </span>
        ) : (
          <span className="text-ui font-medium text-rh-muted">thinking off</span>
        )}
      </div>
      <Meter label="Directives" value={directivesBytes} cap={DIRECTIVES_LIMIT} unit="B" />
      <div className="flex min-w-0 flex-col gap-1">
        <span className="truncate text-xs text-rh-muted">Cases in ledger</span>
        <span className="tnum text-ui font-medium text-rh-text">{caseCount}</span>
      </div>
      <div className="flex min-w-0 flex-col gap-1">
        <span className="truncate text-xs text-rh-muted">Wall clock</span>
        {startedAt !== null && elapsed !== null ? (
          <span className="tnum text-ui font-medium text-rh-text">
            {elapsed}
            {isRunning ? " running" : " this run"}
          </span>
        ) : startedAt !== null ? (
          <span className="text-ui font-medium text-rh-muted">measuring…</span>
        ) : (
          <span className="text-ui font-medium text-rh-muted">no run yet</span>
        )}
      </div>
      <p className="col-span-2 text-xs text-rh-muted lg:col-span-4">
        Caps come from the composer; wall clock is measured by this console. The backend reports no live request or token
        counters, so none are shown. Tier: <span className="text-rh-text">{modelTier}</span>.
      </p>
    </section>
  );
}
