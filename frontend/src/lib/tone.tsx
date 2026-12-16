"use client";

/**
 * Tone system for verdict/severity/status chips (FINALIST phase 3, mechanism adopted from
 * comp 09): every chip carries colour + a short letter mark + a shape, so it reads with
 * colour off, in greyscale, or in print.
 *
 * Shapes: go = pill, cond = notched corner, nogo = square, info/neutral = circle-ish. The
 * shapes live in globals.css (.rh-chip-shape--*).
 */
export type Tone = "go" | "cond" | "nogo" | "info" | "neutral";

/** Colour classes, the same pairs the app already used per tone. */
export const TONE_CHIP: Record<Tone, string> = {
  go: "bg-rh-go/15 text-rh-go",
  cond: "bg-rh-cond/15 text-rh-cond",
  nogo: "bg-rh-nogo/15 text-rh-nogo",
  info: "bg-rh-info/15 text-rh-info",
  neutral: "bg-rh-raised text-rh-muted",
};

/** Shape classes: colour-independent identity. */
export const TONE_SHAPE: Record<Tone, string> = {
  go: "rh-chip-shape--go",
  cond: "rh-chip-shape--cond",
  nogo: "rh-chip-shape--nogo",
  info: "rh-chip-shape--info",
  neutral: "rh-chip-shape--neutral",
};

/** Short letter mark, shown before the word (decorative for sighted greyscale reading; hidden from screen readers, which get the word). */
export const TONE_LETTER: Record<Tone, string> = {
  go: "✓",
  cond: "~",
  nogo: "×",
  info: "i",
  neutral: "–",
};

/** Map a severity string (critical/high/…) to a tone. Unknown severities are neutral. */
export function severityTone(severity: string | undefined | null): Tone {
  const s = (severity || "").toLowerCase();
  if (s === "critical" || s === "high" || s === "fail" || s === "no_go" || s === "nogo") return "nogo";
  if (s === "medium" || s === "medium_moderate" || s === "warn" || s === "conditional_go" || s === "flaky") return "cond";
  if (s === "low" || s === "info" || s === "informational") return "info";
  if (s === "pass" || s === "go" || s === "accepted" || s === "verified" || s === "fixed") return "go";
  return "neutral";
}

/** Colour + shape classes for a tone, for call sites that compose their own chip markup. */
export function toneChipClasses(tone: Tone): string {
  return `${TONE_CHIP[tone]} ${TONE_SHAPE[tone]}`;
}

interface ToneChipProps {
  tone: Tone;
  children: React.ReactNode;
  /** Hide the letter mark (when the place is too narrow or the word already carries the mark). */
  noLetter?: boolean;
  className?: string;
  title?: string;
  /** Extra style for the special CONDITIONAL_GO hatch. */
  hatch?: boolean;
}

/**
 * Word chip with colour + letter + shape. The chip always says its word; the letter and
 * shape are redundancy, never the only signal.
 */
export function ToneChip({ tone, children, noLetter = false, className = "", title, hatch = false }: ToneChipProps) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 whitespace-nowrap px-2 py-0.5 text-xs font-semibold ${TONE_CHIP[tone]} ${TONE_SHAPE[tone]} ${
        hatch ? "rh-hatch" : ""
      } ${className}`}
    >
      <span aria-hidden="true" className="font-mono">
        {noLetter ? "" : TONE_LETTER[tone]}
      </span>
      {children}
    </span>
  );
}
