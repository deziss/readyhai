import type { ReactNode } from "react";

/**
 * Comp 02 "GRAPHITE, REFINED" pattern atoms used by every Network Lab slice.
 * They wrap the `.rh-*` classes already shipped in the REVAMP PHASE 5 block of
 * `src/app/globals.css` — nothing here invents a new look, it only keeps the
 * lab's markup honest: a measured value, or a not-evaluated cell, never a
 * silent zero and never a blank.
 */

/** Horizontal rhythm: panel-padding token at phone width, 24px from `lg` up. */
export const LAB_PAD_X = "px-[var(--rh-pad-panel)] lg:px-6";

/**
 * One `.rh-kv` measurement row: micro-caps label left, value right, hairline on
 * the row above. The value slot is the caller's: `.rh-kv__v` for a real number,
 * `NotMeasured` when there is none — the two must never be conflated.
 */
export function KvRow({ k, hint, children }: { k: ReactNode; hint?: string; children: ReactNode }) {
  return (
    <div className="rh-kv flex-wrap" title={hint}>
      <span className="rh-kv__k min-w-0 break-words">{k}</span>
      {children}
    </div>
  );
}

/** A measured value inside a `KvRow`. Tone, if any, goes on an inner element: `.rh-kv__v` is unlayered. */
export function KvValue({
  children,
  title,
  className = "",
  tone,
}: {
  children: ReactNode;
  title?: string;
  className?: string;
  /** Verdict ink for this value, e.g. "text-rh-go". Applied to the inner span. */
  tone?: string;
}) {
  return (
    <span className="rh-kv__v min-w-0" title={title}>
      <span className={`inline-block min-w-0 ${[className, tone].filter(Boolean).join(" ")}`.trim()}>
        {children}
      </span>
    </span>
  );
}

/**
 * A value this probe did not measure. The em dash is the value; the caption is
 * the caller's own reason for the gap, so it can never read as a zero. `anim`
 * is for a run in flight: the caption then says "measuring", not "no data".
 */
export function NotMeasured({
  caption,
  className = "",
  anim = false,
}: {
  caption: string;
  className?: string;
  anim?: boolean;
}) {
  // `max-w-full` and `break-words` are load-bearing: `.rh-ne` is unlayered CSS,
  // so a long caption must not be able to widen a 390px panel.
  return (
    <span className={`rh-ne max-w-full ${className}`.trim()}>
      <span className="rh-ne__value" aria-hidden="true">
        —
      </span>
      <span className="flex min-w-0 items-center gap-1.5">
        {anim ? <span className="rh-dot rh-dot--running shrink-0" aria-hidden="true" /> : null}
        <span className="rh-ne__caption min-w-0 break-words">{caption}</span>
      </span>
    </span>
  );
}

/**
 * One `.rh-bar` meter. `share` must be a ratio the caller computed from values
 * the backend actually returned (0..1) — never a guess. `tone` is omitted for a
 * non-verdict meter so saffron carries no verdict meaning. `anim` is the
 * in-flight sweep: the fill covers the track because progress is not reported,
 * and the label says so instead of inventing a percentage.
 */
export function Meter({
  share = 0,
  tone,
  anim = false,
  label,
  className = "w-full",
}: {
  /** Measured ratio 0..1; ignored while `anim` is set. */
  share?: number;
  tone?: "go" | "cond" | "nogo";
  anim?: boolean;
  /** What the meter measures, e.g. "Availability". */
  label: string;
  className?: string;
}) {
  const pct = Math.round(Math.max(0, Math.min(1, share)) * 100);
  const width = anim ? 100 : Math.max(pct, 2);
  const text = anim
    ? `${label}: measuring, progress percentage not reported`
    : `${label}: ${pct}%`;
  return (
    <span
      className={`rh-bar block shrink-0 ${className}`}
      role="img"
      aria-label={text}
      title={text}
    >
      <span
        className={`rh-bar__fill${anim ? " rh-bar__fill--anim" : tone ? ` rh-bar__fill--${tone}` : ""}`}
        style={{ width: `${width}%` }}
      />
    </span>
  );
}

/** 8px status dot with the word the backend used, so colour is never the only signal. */
export function StatusDot({
  tone,
  word,
}: {
  tone: "go" | "cond" | "nogo" | "info" | "running";
  word: string;
}) {
  return (
    <span className="flex min-w-0 items-center gap-1.5 text-xs text-rh-muted">
      <span className={`rh-dot rh-dot--${tone}`} aria-hidden="true" />
      <span className="min-w-0 truncate">{word}</span>
    </span>
  );
}

/** Failure text inside a row/panel: the reason the backend gave, in failure ink. */
export function RowMessage({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="rh-rowmsg w-full max-w-full min-w-0 overflow-wrap-anywhere">
      {children}
    </p>
  );
}

/** Micro-caps section label above a group of rows; optional leading glyph. */
export function Eyebrow({
  children,
  icon,
  className = "",
}: {
  children: ReactNode;
  icon?: ReactNode;
  className?: string;
}) {
  return (
    <p className={`flex min-w-0 items-center gap-1.5 rh-eyebrow ${className}`.trim()}>
      {icon ? (
        <span className="shrink-0 text-rh-muted" aria-hidden="true">
          {icon}
        </span>
      ) : null}
      <span className="min-w-0 truncate">{children}</span>
    </p>
  );
}
