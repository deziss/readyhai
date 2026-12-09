"use client";

import { AlertTriangle, Bot, Globe, LayoutTemplate, Lighthouse, MousePointerClick } from "lucide-react";
import type { ReactNode } from "react";
import type {
  CrossBrowserEngineRow,
  CrossBrowserSummary,
  LighthouseReport,
  UiUxDimensions,
  UiUxRating,
} from "@/types/scans";
import {
  numOrNull,
  strOrNull,
  type BrowserAgentSummary,
  type InteractionsSummary,
} from "@/lib/runs";
import { Fact, FactList } from "./ui";

/**
 * The UI/UX audit panel: the vision-model rating, the Lighthouse lab scores, the cross-browser
 * comparison, interactive feature probes, and browser reasoning agent telemetry of one QA scan.
 *
 * Honesty contract with the backend (the QA UI stage): each of the sections is optional,
 * because a Quick scan rates none of them and a run without Lighthouse measures none of those
 * categories. A score the backend did not report renders as "not measured" and a section that did
 * not run says so; neither is ever drawn as a 0 or as a passing engine.
 */

interface UiUxAuditPanelProps {
  /** Structured UI/UX rating; absent when the run did not rate the UI. */
  uiUxRating?: UiUxRating | null;
  /** Lighthouse lab audit; absent when Lighthouse did not run. */
  lighthouse?: LighthouseReport | null;
  /** Per-engine comparison; absent when only one engine was driven. */
  crossBrowser?: CrossBrowserSummary | null;
  /** Interactive feature probe summary (clicks, scroll, keyboard); absent when not run. */
  interactionsSummary?: InteractionsSummary | null;
  /** Autonomous browser reasoning agent telemetry; absent when not run. */
  browserAgent?: BrowserAgentSummary | null;
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

const CHIP = "inline-flex items-center gap-1 px-2 py-0.5 rounded-[6px] text-xs font-semibold whitespace-nowrap";

/** "cross_browser" / "webkit" -> "Cross browser" / "WebKit". */
function humanize(v: string): string {
  const t = (v || "").replace(/_/g, " ").trim();
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
}

function severityTone(severity: string): string {
  const s = (severity || "").toUpperCase();
  if (s === "CRITICAL" || s === "HIGH") return "bg-rh-nogo/15 text-rh-nogo";
  if (s === "MEDIUM" || s === "WARN") return "bg-rh-cond/15 text-rh-cond";
  if (s === "LOW") return "bg-rh-info/15 text-rh-info";
  return "bg-rh-raised text-rh-muted";
}

/** One measured 0–100 score as a bar. Renders nothing when the score was not measured. */
function ScoreBar({ label, score }: { label: string; score: number | null }) {
  if (score === null) return null;
  const v = Math.max(0, Math.min(100, Math.round(score)));
  return (
    <div
      className="bg-rh-raised rounded-full h-2 overflow-hidden"
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={v}
    >
      <div className="bg-rh-primary h-full rounded-full" style={{ width: `${v}%` }} />
    </div>
  );
}

function Section({ title, icon: Icon, children }: { title: string; icon: typeof Globe; children: ReactNode }) {
  return (
    <section aria-label={title} className="bg-rh-bg border border-rh-line rounded-[10px] p-3.5 flex flex-col gap-2.5">
      <div className="flex items-center gap-2 pb-2 border-b border-rh-line">
        <Icon className="w-4 h-4 text-rh-muted shrink-0" aria-hidden="true" />
        <h4 className="text-sm font-semibold text-rh-text">{title}</h4>
      </div>
      {children}
    </section>
  );
}

/** A stage that never ran. Says which one, instead of showing an empty scorecard. */
function NotRun({ what }: { what: string }) {
  return (
    <p className="text-xs text-rh-muted leading-relaxed">
      <span>{what} did not run</span>
      <span className="text-rh-faint"> for this scan, so nothing here was measured.</span>
    </p>
  );
}

// ---------------------------------------------------------------------------
// UI & UX rating
// ---------------------------------------------------------------------------

/** Rubric dimensions in the order the rater scores them, with the label operators read. */
const DIMENSIONS: [keyof UiUxDimensions, string][] = [
  ["visual_hierarchy", "Visual hierarchy"],
  ["layout_and_spacing", "Layout and spacing"],
  ["typography_and_readability", "Typography and readability"],
  ["color_and_contrast", "Color and contrast"],
  ["responsiveness_and_cross_browser", "Responsiveness and cross browser"],
  ["accessibility_and_clarity", "Accessibility and clarity"],
  ["navigation_and_flow", "Navigation and flow"],
];

/** A–F bands of the overall score, used only when the rater reported a score but no grade. */
function gradeFor(score: number): string {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function RatingSection({ rating }: { rating: UiUxRating | null }) {
  const overall = rating ? numOrNull(rating.overall_score) : null;
  const reportedGrade = rating ? strOrNull(rating.grade) : null;
  const grade = reportedGrade ?? (overall === null ? null : gradeFor(overall));

  return (
    <Section title="UI & UX rating" icon={LayoutTemplate}>
      {!rating ? (
        <NotRun what="UI & UX rating" />
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            {grade ? (
              <span
                className={`${CHIP} bg-rh-raised text-rh-text`}
                title={
                  reportedGrade
                    ? "Grade reported by the UI/UX rater"
                    : "Grade derived from the overall score: the rater did not report one"
                }
              >
                Grade {grade}
              </span>
            ) : (
              <span className={`${CHIP} bg-rh-raised text-rh-muted`} title="The rater reported no overall score">
                Not graded
              </span>
            )}
          </div>

          <FactList>
            <Fact label="UI score" value={numOrNull(rating.ui_score)} missing="not measured" />
            <Fact label="UX score" value={numOrNull(rating.ux_score)} missing="not measured" />
            <Fact label="Overall score" value={overall} missing="not measured" />
          </FactList>

          <ul className="flex flex-col divide-y divide-rh-line/60" aria-label="UI/UX rubric dimensions">
            {DIMENSIONS.map(([key, label]) => {
              const score = numOrNull(rating.dimensions?.[key]);
              return (
                <li key={key} className="flex flex-col gap-1.5 py-1.5">
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="min-w-0 text-xs text-rh-muted">{label}</span>
                    <span
                      className={`shrink-0 text-xs font-semibold tabular-nums ${
                        score === null ? "font-normal text-rh-faint" : "text-rh-text"
                      }`}
                    >
                      {score === null ? "not measured" : Math.round(score)}
                    </span>
                  </div>
                  <ScoreBar label={label} score={score} />
                </li>
              );
            })}
          </ul>

          {strOrNull(rating.summary) && (
            <p className="text-xs text-rh-text leading-relaxed">{rating.summary}</p>
          )}

          {(rating.findings ?? []).length > 0 && (
            <ul className="flex flex-col gap-2" aria-label="UI/UX findings">
              {(rating.findings ?? []).map((f, i) => {
                const severity = strOrNull(f.severity);
                return (
                  <li key={i} className="bg-rh-surface border border-rh-line rounded-[6px] p-2.5 flex flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {severity && (
                        <span className={`${CHIP} ${severityTone(severity)}`}>{humanize(severity)}</span>
                      )}
                      {strOrNull(f.category) && (
                        <span className="text-xs text-rh-muted bg-rh-raised px-1.5 py-0.5 rounded-[6px]">
                          {f.category}
                        </span>
                      )}
                      {strOrNull(f.title) && <span className="text-xs font-semibold text-rh-text">{f.title}</span>}
                    </div>
                    {strOrNull(f.observation) && (
                      <p className="text-xs text-rh-muted leading-relaxed">{f.observation}</p>
                    )}
                    {strOrNull(f.recommendation) && (
                      <p className="flex items-start gap-1.5 text-xs text-rh-text leading-relaxed">
                        <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0 text-rh-primary" aria-hidden="true" />
                        <span>{f.recommendation}</span>
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </Section>
  );
}

// ---------------------------------------------------------------------------
// Lighthouse
// ---------------------------------------------------------------------------

const LH_CATEGORIES: [keyof Pick<LighthouseReport, "performance" | "accessibility" | "best_practices" | "seo">, string][] =
  [
    ["performance", "Performance"],
    ["accessibility", "Accessibility"],
    ["best_practices", "Best practices"],
    ["seo", "SEO"],
  ];

function LighthouseSection({ report }: { report: LighthouseReport | null }) {
  return (
    <Section title="Lighthouse" icon={Lighthouse}>
      {!report ? (
        <NotRun what="Lighthouse" />
      ) : (
        <>
          <ul className="flex flex-col divide-y divide-rh-line/60" aria-label="Lighthouse category scores">
            {LH_CATEGORIES.map(([key, label]) => {
              const score = numOrNull(report[key]);
              return (
                <li key={key} className="flex flex-col gap-1.5 py-1.5">
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="min-w-0 text-xs text-rh-muted">{label}</span>
                    <span
                      className={`shrink-0 text-xs font-semibold tabular-nums ${
                        score === null ? "font-normal text-rh-faint" : "text-rh-text"
                      }`}
                    >
                      {score === null ? "not measured" : Math.round(score)}
                    </span>
                  </div>
                  <ScoreBar label={`Lighthouse ${label}`} score={score} />
                </li>
              );
            })}
          </ul>

          {strOrNull(report.note) && <p className="text-xs text-rh-muted leading-relaxed">{report.note}</p>}

          {(report.pages ?? []).length > 0 && (
            <ul className="flex flex-col gap-1" aria-label="Lighthouse score per page">
              {(report.pages ?? []).map((p, i) => (
                <li key={p.url ?? i} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-xs">
                  <span className="font-mono text-micro text-rh-text break-all">
                    {strOrNull(p.url) ?? `page ${i + 1}`}
                  </span>
                  <span className="text-rh-muted tabular-nums">
                    {LH_CATEGORIES.map(([, label]) => label).join(" / ")}:{" "}
                    {[
                      numOrNull(p.performance),
                      numOrNull(p.accessibility),
                      numOrNull(p.best_practices),
                      numOrNull(p.seo),
                    ]
                      .map((v) => (v === null ? "—" : Math.round(v)))
                      .join(" / ")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Section>
  );
}

// ---------------------------------------------------------------------------
// Cross-browser comparison
// ---------------------------------------------------------------------------

const ENGINE_LABEL: Record<string, string> = {
  chromium: "Chromium",
  firefox: "Firefox",
  webkit: "WebKit",
};

function engineLabel(engine: string): string {
  const key = (engine || "").toLowerCase();
  return ENGINE_LABEL[key] ?? humanize(engine) ?? "Unknown engine";
}

function statusTone(status: string): string {
  const s = (status || "").toUpperCase();
  if (s === "PASS" || s === "OK") return "bg-rh-go/15 text-rh-go";
  if (s === "FAIL" || s === "ERROR") return "bg-rh-nogo/15 text-rh-nogo";
  if (s === "WARN" || s === "PARTIAL" || s === "REGRESSION") return "bg-rh-cond/15 text-rh-cond";
  return "bg-rh-raised text-rh-muted";
}

/** Count or em dash: an engine that never started has no error count, and 0 would be a lie. */
function countText(v: number | null): string {
  return v === null ? "—" : String(Math.max(0, Math.round(v)));
}

function CrossBrowserSection({ summary }: { summary: CrossBrowserSummary | null }) {
  const engines = (summary?.engines ?? summary?.rows ?? []).filter((r): r is CrossBrowserEngineRow => !!r);

  return (
    <Section title="Cross-browser comparison" icon={Globe}>
      {engines.length === 0 ? (
        <NotRun what="Cross-browser comparison" />
      ) : (
        <>
          <div className="overflow-x-auto rounded-[8px] border border-rh-line">
            <table aria-label="Cross-browser comparison" className="w-full text-xs">
              <thead>
                <tr className="text-left text-rh-muted border-b border-rh-line">
                  <th className="px-3 py-2 font-medium">Engine</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">Diff vs Chromium</th>
                  <th className="px-3 py-2 font-medium">Console errors</th>
                  <th className="px-3 py-2 font-medium">Page errors</th>
                </tr>
              </thead>
              <tbody>
                {engines.map((row, i) => {
                  const engine = strOrNull(row.engine);
                  const untested = row.untested === true;
                  const baseline = (engine ?? "").toLowerCase() === "chromium" && !untested;
                  const diff = untested || baseline ? null : numOrNull(row.diff_percent);
                  const status = untested ? "untested" : strOrNull(row.status);
                  return (
                    <tr key={`${engine ?? "engine"}-${i}`} className="border-b border-rh-line/60 last:border-b-0">
                      <td className="px-3 py-2 font-medium text-rh-text whitespace-nowrap">
                        {engine ? engineLabel(engine) : "—"}
                      </td>
                      <td className="px-3 py-2">
                        <span className={`${CHIP} ${statusTone(status ?? "")}`}>
                          {status ? humanize(status) : "Not reported"}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-rh-text tabular-nums whitespace-nowrap">
                        {baseline ? (
                          "baseline"
                        ) : diff === null ? (
                          <span className="text-rh-faint">—</span>
                        ) : (
                          `${diff.toFixed(1)}%`
                        )}
                      </td>
                      <td className="px-3 py-2 text-rh-text tabular-nums">
                        {untested ? <span className="text-rh-faint">—</span> : countText(numOrNull(row.console_errors))}
                      </td>
                      <td className="px-3 py-2 text-rh-text tabular-nums">
                        {untested ? <span className="text-rh-faint">—</span> : countText(numOrNull(row.page_errors))}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {numOrNull(summary?.pages) !== null && (
            <p className="text-xs text-rh-muted">
              {summary?.pages} page{summary?.pages === 1 ? "" : "s"} driven in every engine listed above.
            </p>
          )}
        </>
      )}
      {strOrNull(summary?.note) && <p className="text-xs text-rh-muted leading-relaxed">{summary?.note}</p>}
    </Section>
  );
}

// ---------------------------------------------------------------------------
// Interactive Features & Browser Reasoning Agent
// ---------------------------------------------------------------------------

function InteractionsSection({ summary }: { summary: InteractionsSummary | null }) {
  const clicksTested = summary ? numOrNull(summary.clicks_tested) : null;
  const clicksFailed = summary ? numOrNull(summary.clicks_failed) : null;
  const scrollChecks = summary ? numOrNull(summary.scroll_checks) : null;
  const rawOverflow = summary?.overflow_detected;
  const overflowDetected =
    typeof rawOverflow === "boolean" ? rawOverflow : summary ? numOrNull(rawOverflow) : null;
  const overflowDisplay =
    typeof overflowDetected === "boolean" ? (overflowDetected ? "Yes" : "No") : overflowDetected;
  const overflowWarn =
    typeof overflowDetected === "boolean"
      ? overflowDetected
      : overflowDetected !== null && overflowDetected > 0;
  const keySteps = summary ? numOrNull(summary.key_steps) : null;
  const focusTraps = summary ? numOrNull(summary.focus_traps) : null;
  const hasAny = [clicksTested, clicksFailed, scrollChecks, overflowDetected, keySteps, focusTraps].some(
    (v) => v !== null
  );

  return (
    <Section title="Interactive Features (Clicks · Scroll · Keys)" icon={MousePointerClick}>
      {!hasAny ? (
        <NotRun what="Interactive Features (Clicks · Scroll · Keys)" />
      ) : (
        <FactList>
          <Fact label="Clicks tested" value={clicksTested} missing="not measured" />
          <Fact
            label="Clicks failed"
            value={clicksFailed}
            missing="not measured"
            tone={clicksFailed !== null && clicksFailed > 0 ? "nogo" : "default"}
          />
          <Fact label="Scroll checks" value={scrollChecks} missing="not measured" />
          <Fact
            label="Overflow detected"
            value={overflowDisplay}
            missing="not measured"
            tone={overflowWarn ? "cond" : "default"}
          />
          <Fact label="Key steps" value={keySteps} missing="not measured" />
          <Fact
            label="Focus traps"
            value={focusTraps}
            missing="not measured"
            tone={focusTraps !== null && focusTraps > 0 ? "nogo" : "default"}
          />
        </FactList>
      )}
    </Section>
  );
}

function BrowserAgentSection({ agent }: { agent: BrowserAgentSummary | null }) {
  const model = agent ? strOrNull(agent.model) : null;
  const engineMode = agent ? strOrNull(agent.engine_mode) : null;
  const stepsExecuted = agent ? numOrNull(agent.steps_executed) : null;
  const summary = agent ? strOrNull(agent.summary) : null;
  const status = agent ? strOrNull(agent.status) : null;
  const hasAny = [model, engineMode, stepsExecuted, summary, status].some((v) => v !== null);

  return (
    <Section title="Browser Reasoning Agent" icon={Bot}>
      {!hasAny ? (
        <NotRun what="Browser Reasoning Agent" />
      ) : (
        <>
          <FactList>
            <Fact label="Model" value={model} missing="not measured" />
            <Fact label="Engine mode" value={engineMode} missing="not measured" />
            <Fact label="Steps executed" value={stepsExecuted} missing="not measured" />
            <Fact
              label="Status"
              value={
                status ? (
                  <span className={`${CHIP} ${statusTone(status)}`}>{humanize(status)}</span>
                ) : null
              }
              missing="not measured"
            />
          </FactList>

          {summary && <p className="text-xs text-rh-text leading-relaxed">{summary}</p>}
        </>
      )}
    </Section>
  );
}

// ---------------------------------------------------------------------------
// Panel
// ---------------------------------------------------------------------------

export function UiUxAuditPanel({
  uiUxRating,
  lighthouse,
  crossBrowser,
  interactionsSummary,
  browserAgent,
}: UiUxAuditPanelProps) {
  return (
    <div className="flex flex-col gap-3">
      <RatingSection rating={uiUxRating ?? null} />
      <LighthouseSection report={lighthouse ?? null} />
      <CrossBrowserSection summary={crossBrowser ?? null} />
      <InteractionsSection summary={interactionsSummary ?? null} />
      <BrowserAgentSection agent={browserAgent ?? null} />
    </div>
  );
}
