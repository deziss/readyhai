export interface ScanReportAvailability {
  html: boolean;
  json: boolean;
  sarif: boolean;
  junit: boolean;
}

export interface ScanCategoryStats {
  category: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  new: number;
  existing: number;
  suppressed: number;
}

export interface ScanSummary {
  id: string;
  target: string;
  kind: "repo" | "image" | "host" | "web" | string;
  profile: string;
  verdict: "PASS" | "WARN" | "FAIL" | "UNKNOWN" | string;
  state: string;
  started: string;
  finished?: string;
  reasons: string[];
  findings_count: number;
  hard_fail_count: number;
  categories: Record<string, unknown>;
  reports: ScanReportAvailability;
}

export interface ScanFinding {
  id?: string;
  rule: string;
  check: string;
  title: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  location: string;
  detail?: string;
  remediation?: string;
  fingerprint?: string;
  status?: string;
  kev?: boolean;
}

export interface ScanCheck {
  id: string;
  title: string;
  duration_ms: number;
  findings: number;
  tool?: string;
  status: {
    state: "passed" | "failed" | "skipped" | "not_applicable" | string;
    reason?: string;
  };
}

/**
 * The seven rubric dimensions a UI/UX rating is scored on, each 0–100.
 * Every key is optional: a rater that could not judge one dimension leaves it out, and the panel
 * says "not measured" for it instead of drawing an empty bar.
 */
export interface UiUxDimensions {
  visual_hierarchy?: number;
  layout_and_spacing?: number;
  typography_and_readability?: number;
  color_and_contrast?: number;
  responsiveness_and_cross_browser?: number;
  accessibility_and_clarity?: number;
  navigation_and_flow?: number;
}

/** One UI/UX observation from the rater, with what to do about it. */
export interface UiUxFinding {
  severity?: string;
  category?: string;
  title?: string;
  observation?: string;
  recommendation?: string;
}

/** Structured UI/UX rating of the scanned UI (0–100 scores plus an A–F grade). */
export interface UiUxRating {
  ui_score?: number;
  ux_score?: number;
  overall_score?: number;
  grade?: string;
  dimensions?: UiUxDimensions;
  summary?: string;
  findings?: UiUxFinding[];
}

/** Lighthouse category scores for one audited page; absent category = not audited. */
export interface LighthousePageScores {
  url?: string;
  performance?: number;
  accessibility?: number;
  best_practices?: number;
  seo?: number;
}

/**
 * Lighthouse lab audit. The per-category scores are the rollup the backend reports; `pages` is the
 * optional per-page breakdown. Each score is 0–100 and each one may be absent, which is shown as
 * "not measured" — an unaudited category is never drawn as 0.
 */
export interface LighthouseReport {
  performance?: number;
  accessibility?: number;
  best_practices?: number;
  seo?: number;
  pages?: LighthousePageScores[];
  /** True when Lighthouse could not run at all: every score is then untested. */
  untested?: boolean;
  /** Mode or scope note from the backend (throttling, emulation, page budget), shown verbatim. */
  note?: string;
}

/** One engine in the cross-browser comparison. `untested` engines never count as a pass. */
export interface CrossBrowserEngineRow {
  /** "chromium" | "firefox" | "webkit" | another engine name. */
  engine?: string;
  status?: string;
  /** Pixel difference against Chromium, in percent. Absent for Chromium itself and untested engines. */
  diff_percent?: number;
  console_errors?: number;
  page_errors?: number;
  untested?: boolean;
  pages?: number;
}

/** Per-engine comparison of the same pages driven in each browser engine. */
export interface CrossBrowserSummary {
  engines?: CrossBrowserEngineRow[];
  /** Some backends name the same list `rows`; both are accepted by the reader. */
  rows?: CrossBrowserEngineRow[];
  pages?: number;
  note?: string;
}

/**
 * The UI/UX part of the backend `qa` object (`Run.qa`, a `QaReport`, in `model.rs`). The three
 * sections are nested UNDER `qa` on the wire, never at the top level of the run, and each one is
 * absent on scans that ran no UI QA (no screenshots, no Lighthouse, a single engine). Fields not
 * modelled here (recommendation, cases, defects, coverage, ...) are ignored by this panel.
 */
export interface QaUiAudit {
  /** UI/UX rating from the VL evaluator; absent when the scan did not rate the UI. */
  ui_ux_rating?: UiUxRating;
  /** Lighthouse lab audit; absent when Lighthouse did not run. */
  lighthouse?: LighthouseReport;
  /** Cross-browser comparison; absent when only one engine was driven. */
  cross_browser?: CrossBrowserSummary;
  /** Other `QaReport` fields this UI does not render are passed through untyped. */
  [key: string]: unknown;
}

export interface ScanDetail {
  id: string;
  target: {
    kind: string;
    raw: string;
    path?: string;
  };
  verdict: string;
  profile: string;
  started: string;
  finished?: string;
  reasons: string[];
  findings: ScanFinding[];
  checks: ScanCheck[];
  categories: ScanCategoryStats[];
  errors: unknown[];
  notes?: string[];
  version?: string;
  reports?: ScanReportAvailability;
  /**
   * Senior-QA report, nested because `model.rs` serializes it as `Run.qa`. Absent on runs that were
   * not `readyhai qa` runs, so every section inside it has to be read defensively.
   */
  qa?: QaUiAudit | null;
}
