"use client";

import { useId, useState, type CSSProperties } from "react";
import { VerdictBadge } from "./VerdictBadge";

export type PipelineStage = "recon" | "discovery" | "plan" | "execute" | "verify" | "gate";
export type StageStatus = "standby" | "running" | "succeeded" | "failed";

export interface StageState {
  id: PipelineStage;
  label: string;
  subtext: string;
  status: StageStatus;
  /** Epoch ms the console saw this station start running; undefined when it never ran. */
  observedStartedAt?: number;
  /** Epoch ms the console saw this station settle (succeeded/failed); undefined while unfinished. */
  observedEndedAt?: number;
}

/**
 * Apply positional status updates to the stage list and stamp observation times, all at once.
 * `at` must be the Date.now() the CALLER captured inside its callback (timer, fetch handler):
 * components must not read the clock while rendering. A stamp is written only when the status
 * actually changes, so a re-render never fakes a movement.
 */
export function applyStageStatuses(
  prev: StageState[],
  updates: Record<number, StageStatus>,
  at: number
): StageState[] {
  return prev.map((s, i) => {
    const next = updates[i];
    if (next === undefined || next === s.status) return s;
    const rec: StageState = { ...s, status: next };
    if (next === "running") rec.observedStartedAt = at;
    if (next === "succeeded" || next === "failed") rec.observedEndedAt = at;
    return rec;
  });
}

/** The six pipeline stages in run order, ending with the gate verdict. */
export const PIPELINE_STAGES: ReadonlyArray<Pick<StageState, "id" | "label" | "subtext">> = [
  {
    id: "recon",
    label: "Recon",
    subtext: "Checks the model connection and the target's health before anything else runs.",
  },
  {
    id: "discovery",
    label: "Discovery",
    subtext: "Probes the target root and maps the endpoints and routes the agent can test.",
  },
  {
    id: "plan",
    label: "Plan",
    subtext: "Writes negative, boundary and authorization test cases for what it found.",
  },
  {
    id: "execute",
    label: "Execute",
    subtext: "Runs the planned cases against the target and records every request and response.",
  },
  {
    id: "verify",
    label: "Verify",
    subtext: "Triages failures into defects, maps them to OWASP categories and builds the evidence ledger.",
  },
  {
    id: "gate",
    label: "Gate",
    subtext: "Scores the evidence and issues the release verdict: go, conditional go or no go.",
  },
];

/** Builds the full stage list; `statusAt` decides each stage's status by index (default: all on standby). */
export function buildStages(statusAt: (index: number) => StageStatus = () => "standby"): StageState[] {
  return PIPELINE_STAGES.map((s, i) => ({ ...s, status: statusAt(i) }));
}

interface ToolCallListProps {
  stages: StageState[];
  /** Gate verdict exactly as the backend reported it; null/undefined when there is none. */
  verdict?: string | null;
  /**
   * Observed per-station work, e.g. "241 routes". Shown in the lane footer only when the
   * caller actually knows it; nothing here is estimated.
   */
  stats?: Partial<Record<PipelineStage, string>>;
}

const STATUS_LABEL: Record<StageStatus, string> = {
  standby: "Queued",
  running: "Running",
  succeeded: "Done",
  failed: "Failed",
};

/**
 * Stations that report their loop kind in the name line. The backend runs station 4 as bounded
 * ReAct waves (docs-features: "ReAct execution waves"), so the suffix is a fact about the graph,
 * not about this run; the wave NUMBER is not reported and is never shown.
 */
const STATION_KIND_SUFFIX: Partial<Record<PipelineStage, string>> = { execute: "ReAct" };

const VERDICT_LABEL: Record<string, string> = {
  GO: "Go",
  CONDITIONAL_GO: "Conditional go",
  NO_GO: "No go",
  NOT_EVALUATED: "Not evaluated",
};

type Tone = "neutral" | "active" | "go" | "cond" | "nogo";

/**
 * State-chip colours. A queued station never gets one: it uses the shared `.rh-queued` dashed
 * pill, which is deliberately colourless. Saffron belongs to the live station only, and the
 * go/cond/nogo tints appear here only where the WORD is a verdict (the gate cell).
 */
const TONE_CHIP: Record<Tone, string> = {
  neutral: "border-rh-line-strong text-rh-muted",
  active: "border-rh-primary/50 bg-rh-primary/10 text-rh-primary",
  go: "border-rh-go/45 bg-rh-go/10 text-rh-go",
  cond: "border-rh-cond/45 bg-rh-cond/10 text-rh-cond",
  nogo: "border-rh-nogo/45 bg-rh-nogo/10 text-rh-nogo",
};

/** Cell modifier of the shared `.rh-station` band, one per lane state, comp 02. */
const STATION_CELL: Record<StageStatus, string> = {
  standby: "rh-station--queued",
  running: "rh-station--running",
  succeeded: "",
  failed: "rh-station--failed",
};

/** Tone and label for one stage. The gate stage reports the backend verdict once it has finished. */
function stageView(stage: StageState, verdict: string | null | undefined) {
  if (stage.id === "gate" && stage.status === "succeeded") {
    if (verdict === "GO") return { tone: "go" as Tone, text: "Verdict: go" };
    if (verdict === "CONDITIONAL_GO") return { tone: "cond" as Tone, text: "Verdict: conditional go" };
    if (verdict === "NO_GO") return { tone: "nogo" as Tone, text: "Verdict: no go" };
    if (verdict === "NOT_EVALUATED") return { tone: "neutral" as Tone, text: "Verdict: not evaluated" };
    return { tone: "neutral" as Tone, text: "No verdict reported" };
  }
  const tone: Tone =
    stage.status === "running" ? "active" : stage.status === "succeeded" ? "go" : stage.status === "failed" ? "nogo" : "neutral";
  return { tone, text: STATUS_LABEL[stage.status] };
}

/** Wall-clock "hh:mm:ss" for a station change, as this console saw it (display timezone). */
function clockOf(epochMs: number): string {
  return new Date(epochMs).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

/** Compact elapsed time "48s" / "2m 14s"; never shown for unfinished or unobserved stations. */
function durationOf(startedAt: number, endedAt: number): string {
  const s = Math.max(0, Math.round((endedAt - startedAt) / 1000));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

/** Base frame of a station state chip; `.rh-queued` replaces it for a queued station. */
const CHIP_BASE = "inline-flex w-fit items-center gap-1.5 rounded-full border px-2 py-0.5 text-micro font-semibold";

/** Selection bracket colour per tone; matches a queued cell's own muted frame, never a verdict hue. */
const SELECTED_RING: Record<Tone, string> = {
  neutral: "var(--rh-line-strong)",
  active: "var(--color-rh-primary)",
  go: "var(--color-rh-go)",
  cond: "var(--color-rh-cond)",
  nogo: "var(--color-rh-nogo)",
};

/**
 * A `.rh-station` cell is a <button>, so it needs what Tailwind's preflight cannot give it: the UA's
 * centred text pulled back to left and `appearance` cleared. The shared `.rh-station` class owns
 * padding, layout, tint and the state underline, so nothing else belongs here — and no box size is
 * ever changed, because the band must not shift when a station is opened. Selection brackets the
 * station number and raises calm cells; the running and failed cells keep their own state colours.
 * `--rh-focus-offset` pulls the global focus ring inside the cell because `.rh-stations` clips it.
 */
function cellStyle(status: StageStatus, tone: Tone, selected: boolean): CSSProperties {
  const calm = status === "standby" || status === "succeeded";
  return {
    appearance: "none",
    textAlign: "left",
    background: selected && calm ? "var(--rh-raised)" : undefined,
    outline: selected ? `2px solid ${SELECTED_RING[tone]}` : undefined,
    outlineOffset: "-2px",
    ["--rh-focus-offset" as string]: "-2px",
  };
}

/**
 * Station lanes: Recon, Discovery, Plan, Execute, Verify, Gate, in that fixed order.
 *
 * Same stepper data flow as before, drawn the way the approved comp draws the StateGraph: the
 * shared `.rh-stations` band, one cell per station, never reordered, each cell carrying its state
 * chip and a mono facts line. Three honesty rules hold it down:
 *
 * - a time appears only when THIS console measured the transition;
 * - the duration is only for a station it saw start AND finish while mounted;
 * - work facts come from the caller (`stats`) and are never estimated, so a cell that knows
 *   nothing ends with an empty facts line — never a zero, never a guess.
 *
 * Cells are fixed-content and the detail area is fixed-height, so hovering, selecting or a status
 * change cannot move the layout. `flex-none` stops the studio column (which stretches its
 * children) from stretching the band into a distorted shape.
 */
export function ToolCallList({ stages, verdict = null, stats }: ToolCallListProps) {
  const [selectedId, setSelectedId] = useState<PipelineStage | null>(null);
  const detailId = useId();
  const titleId = useId();

  const runningStage = stages.find((s) => s.status === "running");
  const failedStage = stages.find((s) => s.status === "failed");
  const doneCount = stages.filter((s) => s.status === "succeeded").length;
  const allSucceeded = stages.length > 0 && doneCount === stages.length;
  const selectedStage = stages.find((s) => s.id === selectedId) ?? null;

  const headline = runningStage
    ? `Running ${runningStage.label}`
    : failedStage
    ? `${failedStage.label} failed`
    : allSucceeded
    ? "All stations complete"
    : "Idle";
  const headlineTone = runningStage
    ? "text-rh-primary"
    : failedStage
    ? "text-rh-nogo"
    : allSucceeded
    ? verdict === "NOT_EVALUATED"
      ? "text-rh-muted"
      : "text-rh-go"
    : "text-rh-muted";

  // What the fixed-height detail area shows when no stage is selected.
  const summary = runningStage
    ? `${runningStage.label} is running. ${runningStage.subtext}`
    : failedStage
    ? `The run stopped at ${failedStage.label}. The error is shown in the notice at the top of the page.`
    : allSucceeded
    ? verdict === "NOT_EVALUATED"
      ? "The run finished without enough conclusive evidence for a verdict (not evaluated, not a failure). The Evidence ledger says what to provide next."
      : verdict && VERDICT_LABEL[verdict]
      ? `The run finished with a ${VERDICT_LABEL[verdict].toLowerCase()} verdict. Select a station to see what it did.`
      : "The run finished without a gate verdict. Select a station to see what it did."
    : "Run the agent from the command center to start the pipeline. Select a station to see what it does.";

  const selectedView = selectedStage ? stageView(selectedStage, verdict) : null;

  // Times are honest only when labelled: shown next to the first recorded movement.
  const anyTimesObserved = stages.some((s) => s.observedStartedAt !== undefined || s.observedEndedAt !== undefined);

  return (
    <section
      aria-labelledby={titleId}
      className="rh-bento-card rh-specular flex flex-none flex-col gap-2 rounded-md border border-rh-line bg-rh-surface p-2.5"
    >
      <div className="flex min-h-6 flex-wrap items-center gap-x-2 gap-y-1">
        <h2 id={titleId} className="shrink-0 text-sm font-semibold text-rh-text">
          Pipeline stations
        </h2>
        <span className="tnum shrink-0 rounded-sm bg-rh-raised px-1.5 text-xs font-medium text-rh-muted">
          {doneCount}/{stages.length} complete
        </span>
        <span className={`min-w-0 flex-1 truncate text-right text-ui font-medium ${headlineTone}`}>{headline}</span>
        <span className="shrink-0">
          {verdict ? <VerdictBadge verdict={verdict} /> : <span className="text-xs text-rh-muted">No verdict yet</span>}
        </span>
      </div>

      {/*
        The band: six cells, one per station, in the story order (the graph never reorders). Each
        cell is a button so an operator can open the same detail area as before; its accessible
        name is number + station + state chip (the facts line is read as part of it, it is short).
        `--rh-focus-offset` pulls the shared focus ring inside the cell because `.rh-stations`
        clips, and the small inline reset is needed because a <button> cell must keep the layout
        the shared class defines (flex column, 12px padding, left-aligned text).
      */}
      <div className="rh-stations">
        {stages.map((stage, i) => {
          const view = stageView(stage, verdict);
          const selected = selectedId === stage.id;
          const stat = stats?.[stage.id];
          const kind = STATION_KIND_SUFFIX[stage.id];
          // Facts line: what the console observed. Unknown stays unstated, never zero.
          const footParts: string[] = [];
          if (stage.observedStartedAt !== undefined && stage.observedEndedAt !== undefined) {
            footParts.push(`${clockOf(stage.observedEndedAt)} · ${durationOf(stage.observedStartedAt, stage.observedEndedAt)}`);
          } else if (stage.observedStartedAt !== undefined) {
            footParts.push(`since ${clockOf(stage.observedStartedAt)}`);
          } else if (stage.observedEndedAt !== undefined) {
            footParts.push(clockOf(stage.observedEndedAt));
          }
          if (stat) footParts.push(stat);
          return (
            <button
              key={stage.id}
              type="button"
              data-stage={stage.id}
              aria-expanded={selected}
              aria-controls={detailId}
              onClick={() => setSelectedId(selected ? null : stage.id)}
              style={cellStyle(stage.status, view.tone, selected)}
              className={`rh-station ${STATION_CELL[stage.status]}`}
            >
              <span className="rh-station__no">{String(i + 1).padStart(2, "0")}</span>
              <span className="rh-station__name">
                <span className="min-w-0 truncate">{stage.label}</span>
                {kind ? <span className="shrink-0 font-mono text-micro font-normal text-rh-faint">{kind}</span> : null}
              </span>
              <span className={`${CHIP_BASE} col-span-2 px-1.5 py-0 text-micro ${stage.status === "standby" ? "rh-queued" : TONE_CHIP[view.tone]}`}>
                {stage.status === "running" ? <span className="rh-dot rh-dot--running" aria-hidden="true" /> : null}
                {view.text}
              </span>
              {stage.status === "running" ? (
                /* Indeterminate: no station reports a total, so this only says "in flight". */
                <span className="rh-bar col-span-2 opacity-45" aria-hidden="true">
                  <span className="rh-bar__fill rh-bar__fill--anim block w-full" />
                </span>
              ) : null}
              <span className="rh-station__detail">{footParts.join(" · ")}</span>
            </button>
          );
        })}
      </div>

      <div
        id={detailId}
        role="region"
        aria-label="Stage details"
        aria-live="polite"
        className="h-12 overflow-y-auto rounded-sm border border-rh-line bg-rh-bg px-2.5 py-1.5 text-xs sm:h-11"
      >
        {selectedStage && selectedView ? (
          <>
            <div className="flex items-center gap-2">
              <span className="text-ui font-medium text-rh-text">{selectedStage.label}</span>
              <span className={`${CHIP_BASE} ${TONE_CHIP[selectedView.tone]}`}>{selectedView.text}</span>
            </div>
            <p className="text-ui text-rh-muted">
              {selectedStage.subtext}
              {stats?.[selectedStage.id] ? ` Work reported: ${stats[selectedStage.id]}.` : ""}
            </p>
          </>
        ) : (
          <p className="text-ui text-rh-muted">{summary}</p>
        )}
      </div>

      {anyTimesObserved ? (
        <p className="text-xs text-rh-muted">
          The times above are when this console saw each station move; the backend reports no
          per-station timings.
        </p>
      ) : null}
    </section>
  );
}
