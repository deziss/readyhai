export type NetworkLabTab = "regress" | "deep_audit" | "multi_region" | "pr_gate";

export interface NetworkLabViewProps {
  initialTarget?: string;
  /** `failed` is true when the run ended in an error rather than a result. */
  onRunningChange?: (running: boolean, detail: string, failed?: boolean) => void;
  /** Score of the currently loaded agent run's evidence ledger, or null when there is no real one. */
  ledgerScore?: number | null;
}

// Badge URLs are origin-relative and go through the Next.js /api proxy.
export const badgeBase = () => (typeof window === "undefined" ? "" : window.location.origin);

export const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
/** Buttons keep a 44px tap target at phone width; the compact height returns from `sm`. */
export const BTN_PRIMARY = `inline-flex min-h-11 items-center justify-center gap-2 px-4 py-1.5 rounded-[6px] bg-rh-primary hover:bg-rh-primary-hover text-rh-on-primary text-xs font-semibold transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed sm:min-h-9 ${FOCUS}`;
export const BTN_SECONDARY = `inline-flex min-h-11 items-center justify-center gap-1.5 px-3 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed sm:min-h-9 ${FOCUS}`;
export const INPUT_CLS =
  "bg-rh-bg border border-rh-line rounded-[6px] text-xs text-rh-text placeholder:text-rh-muted focus:outline-none focus-visible:border-rh-primary focus-visible:ring-1 focus-visible:ring-rh-primary";
/** Panel rhythm comes from --rh-pad-panel so the density preference moves the lab with the rest
 *  of the app; the roomier 16px only returns from `lg`, where there is space for it. */
export const PANEL = "p-[var(--rh-pad-panel)] lg:p-4 rounded-[10px] bg-rh-surface border border-rh-line";
export const KPI_CARD =
  "p-[var(--rh-pad-panel)] lg:p-4 rounded-[10px] bg-rh-surface border border-rh-line flex flex-col justify-between min-w-0";
export const PILLAR_TITLE =
  "flex min-w-0 items-center gap-2 text-sm font-semibold text-rh-text";
/** Chips are inline-flex so a long string wraps inside the chip instead of pushing a
 *  390px column wide. */
export const CHIP = "inline-flex items-center gap-1 text-xs font-semibold px-2 py-0.5 rounded-[6px] min-w-0";

/** "CRITICAL" -> "Critical". Backend enum values are shown in sentence case. */
export const sentence = (s: string | null | undefined) =>
  s ? s.charAt(0).toUpperCase() + s.slice(1).toLowerCase() : "";

/**
 * Lab tab buttons. 44px tall at phone width (the density-aware `sm:min-h-9` returns on larger
 * screens); `whitespace-nowrap` keeps a label whole while the rail itself scrolls sideways.
 */
export function tabClass(active: boolean) {
  return `flex min-h-11 shrink-0 items-center gap-2 px-3 py-2.5 text-xs font-medium whitespace-nowrap border-b-2 -mb-px transition-colors cursor-pointer sm:min-h-0 ${FOCUS} ${
    active
      ? "border-rh-primary text-rh-text font-semibold"
      : "border-transparent text-rh-muted hover:text-rh-text hover:border-rh-line"
  }`;
}
