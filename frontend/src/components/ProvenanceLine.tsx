"use client";

import { BadgeCheck, HelpCircle, ShieldAlert, ShieldQuestion } from "lucide-react";
import type { CaseVerification } from "@/types/agent";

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

interface ProvenanceLineProps {
  /** The case this finding came from, e.g. "TC-012"; null when the run does not say. */
  caseId?: string | null;
  /** k-replay record from the verifier; null when the finding was not replayed. */
  verification?: CaseVerification | null;
}

/**
 * Provenance line for one finding: which probe exposed it and what the replay verifier said.
 * A finding with no replay record says so explicitly ("inconclusive" honesty) instead of
 * going silently blank.
 */
export function ProvenanceLine({ caseId, verification }: ProvenanceLineProps) {
  const verdict = verification?.verdict ?? null;
  const Icon = verdict && verdict in VERDICT_ICON ? VERDICT_ICON[verdict as keyof typeof VERDICT_ICON] : ShieldQuestion;
  const tone = verdict ? (VERDICT_TONE[verdict] ?? "text-rh-muted") : "text-rh-muted";
  return (
    <p className="flex items-start gap-1.5 text-xs text-rh-muted">
      <Icon className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${tone}`} aria-hidden="true" />
      <span>
        {caseId ? (
          <>
            From probe <span className="font-mono text-rh-text">#{caseId}</span> ·{" "}
          </>
        ) : (
          "No probe id recorded · "
        )}
        {verification ? verificationLine(verification) : "Not replayed by the verifier; treat as inconclusive until replayed."}
      </span>
    </p>
  );
}
