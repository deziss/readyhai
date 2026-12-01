/**
 * Fleet trends data layer: the honest readers for the backend fleet endpoints
 * (`GET /api/targets`, `GET /api/targets/trends?target=&days=`). Views call
 * `apiRequest` with these shapes, exactly like VulnsView does.
 *
 * Same doctrine as dashboard.ts, enforced here: an absent measurement is
 * reported as absent. A null score renders as "no score", never 0; a null
 * `regressed` renders as "can't tell, and here is why" — it is never folded
 * into false (which would claim "nothing got worse" when the backend
 * explicitly refused to answer).
 */

// ---------------------------------------------------------------------------
// API shapes (see src/serve/fleet/handlers.rs)
// ---------------------------------------------------------------------------

export interface FleetTarget {
  key: string;
  label: string;
  target: string;
  last_seen: string | null;
  /** Headline verdict: agent ledger when it has one, else engine, else null. */
  verdict: string | null;
  /** "agent" | "engine" | "none": where `verdict` came from. */
  verdict_basis: string;
  agent_verdict: string | null;
  readiness_score: number | null;
  defects: number | null;
  approval: string | null;
  active: boolean;
  engine_verdict: string | null;
  engine_findings: number | null;
  last_scan_id: string | null;
  open_vulns: number;
  verified_open: number;
  unverified_open: number;
}

export interface FleetTargetsResponse {
  targets: FleetTarget[];
  targets_n: number;
  note?: string;
}

export interface TrendPoint {
  ts: string;
  /** "agent" | "engine" */
  source: string;
  verdict: string | null;
  score: number | null;
  findings: number | null;
  defects: number | null;
}

export interface TargetTrends {
  target_key: string;
  /** Display label; null when the backend knows no run for this key at all. */
  label: string | null;
  window_days: number;
  /** Oldest first: a timeline reads left to right. */
  points: TrendPoint[];
  points_n: number;
  comparable_points_n: number;
  /** null = the backend declined to answer; read `regressed_reason`. */
  regressed: boolean | null;
  regressed_reason: string | null;
}

// ---------------------------------------------------------------------------
// Tolerant readers (the backend may add, omit or reorder fields)
// ---------------------------------------------------------------------------

function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function optStr(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v : null;
}

function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function bool(v: unknown): boolean | null {
  return typeof v === "boolean" ? v : null;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object";
}

export function asTargetList(data: unknown): FleetTarget[] {
  const rec = (data ?? {}) as { targets?: unknown };
  const raw: unknown[] = Array.isArray(rec.targets) ? rec.targets : [];
  return raw.filter(isRecord).map((v) => ({
    key: str(v.key),
    label: str(v.label) || str(v.target) || "unknown target",
    target: str(v.target),
    last_seen: optStr(v.last_seen),
    verdict: optStr(v.verdict),
    verdict_basis: str(v.verdict_basis, "none"),
    agent_verdict: optStr(v.agent_verdict),
    readiness_score: num(v.readiness_score),
    defects: num(v.defects),
    approval: optStr(v.approval),
    active: v.active === true,
    engine_verdict: optStr(v.engine_verdict),
    engine_findings: num(v.engine_findings),
    last_scan_id: optStr(v.last_scan_id),
    open_vulns: num(v.open_vulns) ?? 0,
    verified_open: num(v.verified_open) ?? 0,
    unverified_open: num(v.unverified_open) ?? 0,
  }));
}

export function asTrends(data: unknown): TargetTrends {
  const rec = (data ?? {}) as Record<string, unknown>;
  const points: TrendPoint[] = (Array.isArray(rec.points) ? rec.points : [])
    .filter(isRecord)
    .map((p) => ({
      ts: str(p.ts),
      source: str(p.source, "engine"),
      verdict: optStr(p.verdict),
      score: num(p.score),
      findings: num(p.findings),
      defects: num(p.defects),
    }));
  return {
    target_key: str(rec.target_key),
    label: optStr(rec.label),
    window_days: num(rec.window_days) ?? 14,
    points,
    points_n: points.length,
    comparable_points_n: num(rec.comparable_points_n) ?? 0,
    // Missing regressed means "the backend declined to answer", not "not regressed".
    regressed: bool(rec.regressed),
    regressed_reason: optStr(rec.regressed_reason),
  };
}

// ---------------------------------------------------------------------------
// Presentation helpers (pure, testable)
// ---------------------------------------------------------------------------

export const TREND_WINDOWS = [7, 14, 30, 90] as const;

/** One line under the trend header: honest answer to "did anything get worse". */
export function regressionSentence(t: TargetTrends): { tone: "bad" | "ok" | "unknown"; text: string } {
  if (t.regressed === true) {
    return { tone: "bad", text: "Regressed: the newest verdict is worse than the one before it." };
  }
  if (t.regressed === false) {
    return { tone: "ok", text: "Holding: the newest verdict is not worse than the one before it." };
  }
  return {
    tone: "unknown",
    text: t.regressed_reason
      ? `Can’t compare yet: ${t.regressed_reason}.`
      : "Can’t compare yet: the backend reported no comparable verdicts.",
  };
}

/** Score text for a cell: null is an em dash, never 0. */
export function scoreText(score: number | null): string {
  return score === null ? "—" : String(Math.round(score));
}

/** Relative time for a table cell; null stays "—". */
export function seenText(iso: string | null, now = Date.now()): string {
  const t = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(t)) return "—";
  const mins = Math.max(0, Math.round((now - t) / 60_000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.round(mins / 60);
  if (hours < 48) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}
