"use client";

import { useId, useRef, useState } from "react";
import { BadgeCheck, ChevronDown, HelpCircle, ShieldAlert, ShieldQuestion } from "lucide-react";
import type { CaseVerification } from "@/types/agent";
import { ProvenancePopover, hasProvenanceDetail, type ProvenanceDetailInput } from "./ProvenancePopover";

const VERDICT_ICON = {
  confirmed: BadgeCheck,
  flaky: ShieldAlert,
  not_reproduced: HelpCircle,
} as const;

const VERDICT_TONE: Record<string, string> = {
  confirmed: "text-rh-go",
  flaky: "text-rh-cond",
  not_reproduced: "text-rh-muted",
};

/** One human-readable line: what the verifier replayed and what came back. */
export function verificationLine(v: CaseVerification): string {
  const k = typeof v.k === "number" ? v.k : null;
  const n = typeof v.reproduced === "number" ? v.reproduced : null;
  if (v.verdict === "confirmed") {
    return k !== null && n !== null ? `Replay ${n}/${k}: reproduced, kept as a defect.` : "Replay: reproduced, kept as a defect.";
  }
  if (v.verdict === "flaky") {
    return k !== null && n !== null
      ? `Replay reproduced on ${n}/${k} attempts: flaky.`
      : "Replay reproduced only on some attempts: flaky.";
  }
  if (v.verdict === "not_reproduced") {
    return k !== null ? `Replayed ${k} time(s), never reproduced: not reported as a defect.` : "Replayed but never reproduced: not reported as a defect.";
  }
  return "Not replayed by the verifier; the failure stands on its original evidence.";
}

interface ProvenanceLineProps extends ProvenanceDetailInput {
  /** The case this finding came from, e.g. "TC-012"; null when the run does not say. */
  caseId?: string | null;
  /** k-replay record from the verifier; null when the finding was not replayed. */
  verification?: CaseVerification | null;
}

/**
 * Provenance line for one finding: which probe exposed it and what the replay verifier said.
 * A finding with no replay record says so explicitly ("inconclusive" honesty) instead of going
 * silently blank.
 *
 * When the record holds more than the sentence can carry, the line doubles as a disclosure: the same
 * text becomes a button (`aria-expanded` + `aria-controls`) and the full evidence detail opens in
 * place underneath it, so dense list rows stay scannable. When nothing extra is behind the sentence
 * the line renders exactly as a sentence — no button, so no dead click target.
 *
 * Everything shown comes from props: no storage, no cache and no clock is read during render, so a
 * server render and the first client render agree. `replayedAt` is a timestamp the host passes; the
 * relative age is computed inside the panel against the deferred `useNow` state.
 */
export function ProvenanceLine({ caseId, verification, ...detail }: ProvenanceLineProps) {
  const detailId = useId();
  const hostRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);

  const verdict = verification?.verdict ?? null;
  const Icon = verdict && verdict in VERDICT_ICON ? VERDICT_ICON[verdict as keyof typeof VERDICT_ICON] : ShieldQuestion;
  const tone = verdict ? (VERDICT_TONE[verdict] ?? "text-rh-muted") : "text-rh-muted";
  const summary = verification
    ? verificationLine(verification)
    : "Not replayed by the verifier; treat as inconclusive until replayed.";
  const text = (
    <>
      {caseId ? (
        <>
          From probe <span className="font-mono text-rh-text">#{caseId}</span> ·{" "}
        </>
      ) : (
        "No probe id recorded · "
      )}
      {summary}
    </>
  );

  if (!hasProvenanceDetail({ ...detail, caseId, verification })) {
    return (
      <p className="flex items-start gap-1.5 text-xs text-rh-muted">
        <Icon className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${tone}`} aria-hidden="true" />
        <span>{text}</span>
      </p>
    );
  }

  const close = (opts?: { restoreFocus?: boolean }) => {
    setOpen(false);
    // Only take the focus back when the closing press or key left it nowhere; a press on another
    // control must not drag the operator's focus back to this row. Deferred one microtask: during
    // a pointerdown close, the browser assigns focus as the event's default action AFTER the
    // listeners run, so focusing synchronously here would lose to it and land on <body>.
    if (opts?.restoreFocus) {
      queueMicrotask(() => triggerRef.current?.focus());
    }
  };

  return (
    <div ref={hostRef} className="w-full min-w-0">
      <button
        ref={triggerRef}
        type="button"
        onClick={() => (open ? close({ restoreFocus: false }) : setOpen(true))}
        aria-expanded={open}
        aria-controls={detailId}
        title="Show verification detail"
        data-testid="provenance-trigger"
        className="flex w-full min-w-0 cursor-pointer items-start gap-1.5 rounded-sm text-left text-xs text-rh-muted transition-colors hover:text-rh-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-rh-primary"
      >
        <Icon className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${tone}`} aria-hidden="true" />
        <span className="min-w-0">{text}</span>
        <ChevronDown
          className={`mt-0.5 h-3.5 w-3.5 shrink-0 text-rh-faint transition-transform ${open ? "rotate-180" : ""}`}
          aria-hidden="true"
        />
      </button>
      {open ? (
        <ProvenancePopover
          id={detailId}
          containerRef={hostRef}
          onClose={close}
          {...detail}
          caseId={caseId}
          verification={verification}
          summary={summary}
          verdictTone={tone}
        />
      ) : null}
    </div>
  );
}
