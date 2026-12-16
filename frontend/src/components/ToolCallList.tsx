"use client";

import { useId, useState } from "react";
import { AlertTriangle, Check, HelpCircle, Loader2, X } from "lucide-react";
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
  standby: "Waiting",
  running: "Running",
  succeeded: "Done",
  failed: "Failed",
};

const VERDICT_LABEL: Record<string, string> = {
  GO: "Go",
  CONDITIONAL_GO: "Conditional go",
  NO_GO: "No go",
  NOT_EVALUATED: "Not evaluated",
};

type Tone = "neutral" | "active" | "go" | "cond" | "nogo";

const TONE_RING: Record<Tone, string> = {
  neutral: "border-rh-line text-rh-muted",
  active: "border-rh-primary bg-rh-primary/10 text-rh-primary",
  go: "border-rh-go bg-rh-go/10 text-rh-go",
  cond: "border-rh-cond bg-rh-cond/10 text-rh-cond",
  nogo: "border-rh-nogo bg-rh-nogo/10 text-rh-nogo",
};

const TONE_CHIP: Record<Tone, string> = {
  neutral: "bg-rh-raised text-rh-muted",
  active: "bg-rh-primary/15 text-rh-primary",
  go: "bg-rh-go/15 text-rh-go",
  cond: "bg-rh-cond/15 text-rh-cond",
  nogo: "bg-rh-nogo/10 text-rh-nogo",
};

const TONE_EDGE: Record<Tone, string> = {
  neutral: "border-l-rh-line",
  active: "border-l-rh-primary",
  go: "border-l-rh-go",
  cond: "border-l-rh-cond",
  nogo: "border-l-rh-nogo",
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

function StageMarker({ stage, index, verdict }: { stage: StageState; index: number; verdict?: string | null }) {
  if (stage.status === "running") return <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />;
  if (stage.status === "failed") return <X className="h-3.5 w-3.5" aria-hidden="true" />;
  if (stage.status === "succeeded") {
    if (stage.id === "gate") {
      if (verdict === "NO_GO") return <X className="h-3.5 w-3.5" aria-hidden="true" />;
      if (verdict === "CONDITIONAL_GO") return <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />;
      if (verdict !== "GO") return <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />;
    }
    return <Check className="h-3.5 w-3.5" aria-hidden="true" />;
  }
  return <span className="text-xs font-medium tabular-nums">{index + 1}</span>;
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

/**
 * Station lanes: Recon, Discovery, Plan, Execute, Verify, Gate, in that fixed order.
 *
 * The lanes are the same pipeline stepper as before, drawn the way the approved comp draws the
 * StateGraph: one row per station, never reordered, with the inline state chip and, when the
 * console actually knows, the time it saw the station move and what work the station reported.
 * Every lane is a fixed-size row with a fixed-height detail area, so nothing shifts on hover,
 * selection, or status change.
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
    <section aria-labelledby={titleId} className="flex flex-col gap-3 rounded-md border border-rh-line bg-rh-surface p-4">
      <div className="flex min-h-6 items-center justify-between gap-3">
        <div className="flex min-w-0 items-baseline gap-2">
          <h2 id={titleId} className="shrink-0 text-sm font-semibold text-rh-text">
            Pipeline stations
          </h2>
          <span className="tnum shrink-0 rounded-sm bg-rh-raised px-1.5 text-xs font-medium text-rh-muted">
            {doneCount}/{stages.length} done
          </span>
          <span className={`truncate text-ui font-medium ${headlineTone}`}>{headline}</span>
        </div>
        <div className="shrink-0">
          {verdict ? <VerdictBadge verdict={verdict} /> : <span className="text-xs text-rh-muted">No verdict yet</span>}
        </div>
      </div>

      <ol className="flex flex-col gap-1">
        {stages.map((stage, i) => {
          const view = stageView(stage, verdict);
          const selected = selectedId === stage.id;
          const stat = stats?.[stage.id];
          // Lane footer: what the console observed. Unknown stays unstated, never zero.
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
            <li key={stage.id}>
              <button
                type="button"
                aria-expanded={selected}
                aria-controls={detailId}
                onClick={() => setSelectedId(selected ? null : stage.id)}
                className={`flex w-full min-w-0 cursor-pointer items-center gap-2 rounded-sm border border-l-2 ${TONE_EDGE[view.tone]} ${
                  selected ? "border-y-rh-primary border-r-rh-primary bg-rh-raised" : "border-y-rh-line border-r-rh-line bg-rh-bg"
                } px-2 py-1.5 text-left`}
              >
                <span
                  className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full border ${TONE_RING[view.tone]}`}
                >
                  <StageMarker stage={stage} index={i} verdict={verdict} />
                </span>
                <span className="tnum shrink-0 text-xs font-medium text-rh-muted">{String(i + 1).padStart(2, "0")}</span>
                <span className={`shrink-0 text-ui font-medium ${selected ? "text-rh-text" : "text-rh-text"}`}>
                  {stage.label}
                </span>
                <span className={`shrink-0 rounded-sm px-1.5 text-xs font-medium ${TONE_CHIP[view.tone]}`}>
                  {view.text}
                </span>
                <span className="tnum min-w-0 flex-1 truncate text-right text-xs text-rh-muted">{footParts.join(" · ")}</span>
              </button>
            </li>
          );
        })}
      </ol>

      <div
        id={detailId}
        role="region"
        aria-label="Stage details"
        aria-live="polite"
        className="h-20 overflow-y-auto rounded-sm border sm:h-16 border-rh-line bg-rh-bg px-3 py-2"
      >
        {selectedStage && selectedView ? (
          <>
            <div className="flex items-center gap-2">
              <span className="text-ui font-medium text-rh-text">{selectedStage.label}</span>
              <span className={`rounded-sm px-1.5 text-xs font-medium ${TONE_CHIP[selectedView.tone]}`}>
                {selectedView.text}
              </span>
            </div>
            <p className="text-ui text-rh-muted">{selectedStage.subtext}</p>
          </>
        ) : (
          <p className="text-ui text-rh-muted">{summary}</p>
        )}
      </div>

      {anyTimesObserved && (
        <p className="text-xs text-rh-muted">
          Station times are when this console saw each station move; the backend reports no per-station timings. The order above
          is the fixed graph and never reorders.
        </p>
      )}
    </section>
  );
}
