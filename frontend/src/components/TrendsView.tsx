"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowDownRight, ArrowUpRight, Loader2, Minus, RefreshCw, TrendingUp } from "lucide-react";
import { apiRequest, notify, useApiTokenVersion } from "@/lib/api";
import { VerdictBadge } from "./VerdictBadge";
import {
  asTargetList,
  asTrends,
  regressionSentence,
  scoreText,
  seenText,
  TREND_WINDOWS,
  type FleetTargetsResponse,
  type FleetTarget,
  type TargetTrends,
  type TrendPoint,
} from "@/lib/fleet";

// Shared control styles, mirroring VulnsView / SettingsView.
const FOCUS = "focus-visible:outline-2 focus-visible:outline-rh-primary";
const BTN_SECONDARY = `inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-[6px] bg-rh-raised hover:bg-rh-line text-rh-text text-xs font-medium transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 ${FOCUS}`;
const CHIP = "px-2 py-0.5 rounded-[6px] text-xs font-semibold whitespace-nowrap";
const MUTED_NOTE = "text-xs text-rh-muted";

/**
 * Fleet trends: one page that answers "which service got worse since last
 * week" across every target the server has runs or scans for.
 *
 * Honesty contract with the backend (src/serve/fleet/handlers.rs): verdicts
 * say where they came from (`verdict_basis`), scores and counts render as "—"
 * when the server did not measure them, and the regression answer can be
 * "can't compare yet, because ..." — shown as itself, never folded into
 * "holding".
 */
export function TrendsView() {
  const tokenVersion = useApiTokenVersion();
  const [targets, setTargets] = useState<FleetTarget[]>([]);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [days, setDays] = useState<number>(14);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const load = useCallback(() => {
    return apiRequest<FleetTargetsResponse>("/api/targets", { label: "Loading fleet" }).then(
      (r) => {
        if (r.ok) {
          setTargets(asTargetList(r.data));
          setLoadError(null);
        } else {
          setLoadError(r.error);
          notify(r.error);
        }
        setLoading(false);
      }
    );
  }, []);

  useEffect(() => {
    load();
  }, [load, tokenVersion]);

  // Newest-seen first: a fleet page leads with what was touched recently.
  const sorted = useMemo(
    () =>
      [...targets].sort(
        (a, b) =>
          (b.last_seen ?? "").localeCompare(a.last_seen ?? "") || a.label.localeCompare(b.label)
      ),
    [targets]
  );

  function refresh() {
    setLoading(true);
    load();
  }

  return (
    <div className="flex-1 min-h-0 overflow-y-auto px-6 py-4">
      <div className="flex flex-wrap items-center gap-2 mb-3">
        <TrendingUp className="w-4 h-4 text-rh-muted" aria-hidden="true" />
        <h2 className="text-sm font-semibold text-rh-text">Fleet trends</h2>
        <span className={MUTED_NOTE}>
          {sorted.length} target{sorted.length === 1 ? "" : "s"} the server has runs or scans for
        </span>
        <div className="ml-auto flex items-center gap-1.5">
          {TREND_WINDOWS.map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => setDays(d)}
              aria-pressed={days === d}
              className={`${CHIP} cursor-pointer transition-colors ${
                days === d
                  ? "bg-rh-primary/15 text-rh-primary"
                  : "bg-rh-raised text-rh-muted hover:text-rh-text"
              } ${FOCUS}`}
            >
              {d}d
            </button>
          ))}
          <button type="button" onClick={refresh} className={BTN_SECONDARY} disabled={loading}>
            <RefreshCw
              className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />{" "}
            Refresh
          </button>
        </div>
      </div>

      {loadError && (
        <p className="text-xs text-rh-nogo mb-3" role="alert">
          {loadError}
        </p>
      )}
      {loading && targets.length === 0 && (
        <p className={`${MUTED_NOTE} flex items-center gap-2`}>
          <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" /> Loading fleet…
        </p>
      )}
      {!loading && !loadError && sorted.length === 0 && (
        <p className={MUTED_NOTE}>
          No target has a run or scan yet. Run an agent scan or a readiness scan and its target
          appears here.
        </p>
      )}

      {sorted.length > 0 && (
        <div className="overflow-x-auto rounded-[8px] border border-rh-line">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-rh-muted border-b border-rh-line">
                <th className="px-3 py-2 font-medium">Target</th>
                <th className="px-3 py-2 font-medium">Verdict</th>
                <th className="px-3 py-2 font-medium">Score</th>
                <th className="px-3 py-2 font-medium">Agent defects</th>
                <th className="px-3 py-2 font-medium">Findings</th>
                <th className="px-3 py-2 font-medium">Last seen</th>
                <th className="px-3 py-2 font-medium"></th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((t) => (
                <TargetRow
                  key={t.key}
                  target={t}
                  days={days}
                  expanded={selectedKey === t.key}
                  onToggle={() => setSelectedKey(selectedKey === t.key ? null : t.key)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function TargetRow({
  target,
  days,
  expanded,
  onToggle,
}: {
  target: FleetTarget;
  days: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  const basis =
    target.verdict_basis === "agent"
      ? "Agent ledger verdict"
      : target.verdict_basis === "engine"
        ? "Engine scan verdict - no agent ledger run for this target yet"
        : "No verdict: the server has no completed agent run or scan verdict for this target";

  return (
    <>
      <tr className="border-b border-rh-line/60 last:border-b-0 hover:bg-rh-raised/50">

        <td className="px-3 py-2">
          <span className="font-medium text-rh-text" title={target.target}>
            {target.label}
          </span>
          {target.active && (
            <span
              className={`${CHIP} ml-2 bg-rh-info/15 text-rh-info`}
              title="A run is in flight now"
            >
              running
            </span>
          )}
        </td>
        <td className="px-3 py-2" title={basis}>
          <VerdictBadge verdict={target.verdict} />
        </td>
        <td
          className="px-3 py-2 text-rh-text tabular-nums"
          title="Readiness score from the agent ledger; — when there is no scored ledger run"
        >
          {scoreText(target.readiness_score)}
        </td>
        <td className="px-3 py-2 text-rh-text tabular-nums">
          {target.defects === null ? "—" : target.defects}
        </td>
        <td
          className="px-3 py-2 text-rh-text tabular-nums"
          title={`Open findings in the vulnerability DB: ${target.open_vulns} (${target.verified_open} exploit-verified, ${target.unverified_open} not)`}
        >
          {target.engine_findings === null ? "—" : target.engine_findings}
        </td>
        <td className="px-3 py-2 text-rh-muted whitespace-nowrap">{seenText(target.last_seen)}</td>
        <td className="px-3 py-2 text-right">
          <button
            type="button"
            onClick={onToggle}
            className={BTN_SECONDARY}
            aria-expanded={expanded}
          >
            {expanded ? "Hide" : "Trends"}
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-rh-bg/60">
          <td colSpan={7} className="px-3 py-3">
            {/* key forces a fresh panel (loading state included) per target+window,
                which is why the effect below never has to setState synchronously. */}
            <TrendPanel key={`${target.key}|${days}`} targetKey={target.key} days={days} />
          </td>
        </tr>
      )}
    </>
  );
}

/** Verdict history for one target, fetched when its row is expanded. */
function TrendPanel({ targetKey, days }: { targetKey: string; days: number }) {
  const tokenVersion = useApiTokenVersion();
  const [trends, setTrends] = useState<TargetTrends | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const qs = new URLSearchParams({ target: targetKey, days: String(days) });
    apiRequest<Partial<TargetTrends>>(`/api/targets/trends?${qs}`, {
      label: "Loading trends",
    }).then((r) => {
      if (cancelled) return;
      if (r.ok) {
        setTrends(asTrends(r.data));
        setError(null);
      } else {
        setError(r.error);
      }
      setLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [targetKey, days, tokenVersion]);

  if (loading) {
    return (
      <p className={`${MUTED_NOTE} flex items-center gap-2`}>
        <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" /> Loading trend…
      </p>
    );
  }
  if (error) {
    return (
      <p className="text-xs text-rh-nogo" role="alert">
        {error}
      </p>
    );
  }
  if (!trends) return null;

  const reg = regressionSentence(trends);
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        {reg.tone === "bad" ? (
          <ArrowDownRight className="w-4 h-4 text-rh-nogo shrink-0" aria-hidden="true" />
        ) : reg.tone === "ok" ? (
          <ArrowUpRight className="w-4 h-4 text-rh-go shrink-0" aria-hidden="true" />
        ) : (
          <Minus className="w-4 h-4 text-rh-muted shrink-0" aria-hidden="true" />
        )}
        <p
          className={`text-xs font-medium ${
            reg.tone === "bad"
              ? "text-rh-nogo"
              : reg.tone === "ok"
                ? "text-rh-go"
                : "text-rh-muted"
          }`}
        >
          {reg.text}
        </p>
      </div>
      <p className={MUTED_NOTE}>
        {trends.points_n} event{trends.points_n === 1 ? "" : "s"} in {trends.window_days} days (
        {trends.comparable_points_n} with a comparable verdict). Absent days stayed absent — gaps
        below are gaps, not flatlines.
      </p>
      {trends.points.length === 0 ? (
        <p className={MUTED_NOTE}>
          {trends.regressed_reason ?? "No runs or scans in this window."}
        </p>
      ) : (
        <ol className="flex flex-wrap gap-1.5" aria-label="Verdict history, oldest first">
          {trends.points.map((p, i) => (
            <TrendChip key={`${p.ts}-${i}`} point={p} />
          ))}
        </ol>
      )}
    </div>
  );
}

function TrendChip({ point }: { point: TrendPoint }) {
  const when = point.ts.slice(0, 10) || "—";
  const detail = [
    point.source === "agent" ? "agent" : "scan",
    point.score !== null ? `score ${scoreText(point.score)}` : null,
    point.defects !== null ? `${point.defects} defect${point.defects === 1 ? "" : "s"}` : null,
    point.findings !== null
      ? `${point.findings} finding${point.findings === 1 ? "" : "s"}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <li title={`${point.ts} · ${detail}`}>
      <span className="inline-flex items-center gap-1.5 px-2 py-1 rounded-[6px] bg-rh-raised">
        <span className="text-xs text-rh-muted tabular-nums">{when}</span>
        <VerdictBadge verdict={point.verdict} />
        {point.score !== null && (
          <span className="text-xs text-rh-text tabular-nums">{scoreText(point.score)}</span>
        )}
      </span>
    </li>
  );
}
