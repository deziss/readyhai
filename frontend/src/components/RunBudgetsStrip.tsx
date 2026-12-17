"use client";

import { useEffect, useId, useState, type ReactNode } from "react";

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

/** The comp's meter row: caps the run actually has. Fill colour follows the shipped thresholds:
 *  nogo at the cap, cond from 80%, and below that the primary fill — a budget meter is never
 *  dressed in the calm green of a verdict, which would read as "this run passed". */
function Meter({ label, value, cap, unit }: { label: string; value: number; cap: number; unit: string }) {
  const pct = Math.min(100, Math.round((value / Math.max(1, cap)) * 100));
  const tone = value >= cap ? "rh-bar__fill--nogo" : pct >= 80 ? "rh-bar__fill--cond" : "";
  return (
    <div className="flex flex-col gap-2 px-4 py-2.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="rh-kv__k min-w-0 truncate">{label}</span>
        <span className="rh-kv__v shrink-0">
          {value.toLocaleString()}
          <span className="text-rh-faint">{` / ${cap.toLocaleString()}`}</span> <span className="text-rh-muted">{unit}</span>
        </span>
      </div>
      <div
        role="meter"
        aria-valuenow={value}
        aria-valuemin={0}
        aria-valuemax={cap}
        aria-label={label}
        className="rh-bar"
      >
        <div className={`rh-bar__fill ${tone}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

/**
 * Quiet fact row in the comp's `.kv` voice (the shared `.rh-kv` type): the cap stated without a
 * bar. A cap nobody counts usage against gets no meter — an empty track would read as "nothing
 * spent", and that is a claim the backend never authorised.
 */
function BudgetRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="rh-kv !px-4">
      <span className="rh-kv__k min-w-0 flex-1">{label}</span>
      <span className="rh-kv__v w-[10rem] shrink-0">{children}</span>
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
 * Budget panel: what the run is capped to, and what this console observes spending against a cap.
 *
 * The composer sets three caps (steps, reasoning tokens per call, directives bytes) and this console
 * measures exactly one quantity itself: the wall clock of the run it launched. The backend reports no
 * request, token or cost counters during a run and no wall-clock limit, so the comp's Requests and
 * LLM spend meters have nothing to draw here, nothing is ever shown "approaching wall time", and a
 * cap nobody measures is stated as a fact instead of being drawn as an empty meter.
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
  const titleId = useId();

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
      aria-labelledby={titleId}
      className="rh-bento-card rh-specular flex flex-none self-stretch flex-col overflow-hidden rounded-md border border-rh-line bg-rh-surface"
    >
      {/* Panel head, the comp's `panel__head`: title, the one live chip, and who owns the numbers. */}
      <div className="flex min-h-6 flex-wrap items-center gap-x-2 gap-y-1 border-b border-rh-line px-4 py-2.5">
        <h2 id={titleId} className="shrink-0 text-sm font-semibold text-rh-text">
          Run budgets
        </h2>
        {isRunning ? (
          <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-rh-primary/50 bg-rh-primary/10 px-2 py-0.5 text-micro font-semibold text-rh-primary">
            <span className="rh-dot rh-dot--running" aria-hidden="true" />
            live
          </span>
        ) : null}
        <span className="min-w-0 flex-1" aria-hidden="true" />
        <span className="shrink-0 text-micro text-rh-faint">set in the composer</span>
      </div>

      {/* The one meter that has both sides of a ratio, then the caps and the console's own measures. */}
      <div className="divide-y divide-rh-line">
        <Meter label="Directives" value={directivesBytes} cap={DIRECTIVES_LIMIT} unit="B" />

        <BudgetRow label="Agent steps">
          capped at <span className="tnum">{maxSteps}</span>
        </BudgetRow>

        <BudgetRow label="Reasoning / call">
          {thinking ? (
            <>
              <span className="tnum">{thinkingBudget.toLocaleString()}</span> tok
            </>
          ) : (
            <span className="text-rh-muted">thinking off</span>
          )}
        </BudgetRow>

        <BudgetRow label="Wall clock">
          {startedAt !== null && elapsed !== null ? (
            <span className="text-rh-text">
              {elapsed}
              {isRunning ? " running" : " this run"}
            </span>
          ) : startedAt !== null ? (
            <span className="text-rh-muted">measuring…</span>
          ) : (
            <span className="text-rh-muted">no run yet</span>
          )}
        </BudgetRow>

        <BudgetRow label="Cases in ledger">
          <span className="tnum">{caseCount}</span>
        </BudgetRow>

        <BudgetRow label="Model tier">{modelTier}</BudgetRow>
      </div>

      <p className="border-t border-rh-line px-4 py-2 text-xs text-rh-muted">
        Caps come from the composer; wall clock is measured by this console. The backend reports no live request or token
        counters and sets no wall-clock limit, so none are shown and nothing is estimated.
      </p>
    </section>
  );
}
