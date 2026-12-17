"use client";

import { useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  Bot,
  Download,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  Rocket,
  Square,
  X,
} from "lucide-react";
import { downloadSectionReport, useAgentAllSections } from "@/lib/sectionQueue";
import { apiRequest, notify } from "@/lib/api";
import type { SectionId } from "@/types/sectionQueue";

interface AgentAllSectionsPanelProps {
  defaultTarget?: string;
}

const SECTION_ORDER: SectionId[] = ["agent_studio", "ui_ux", "scans", "network_lab", "vulns"];

/** Wall-clock "hh:mm" of a task record's own timestamp; unknown stays unstated, never invented. */
function hhmmOf(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function AgentAllSectionsPanel({ defaultTarget = "https://example.com" }: AgentAllSectionsPanelProps) {
  const { sections, policy, loading, refresh, control } = useAgentAllSections();
  const [target, setTarget] = useState(defaultTarget);
  const [orchestrating, setOrchestrating] = useState(false);

  async function handleOrchestrateAll() {
    const clean = target.trim();
    if (!clean) {
      notify("Enter a target URL or path for Agent orchestration", "error");
      return;
    }
    setOrchestrating(true);
    const res = await apiRequest<{ dispatched?: unknown[] }>("/api/agent/orchestrate-sections", {
      method: "POST",
      json: {
        target: clean,
        sections: SECTION_ORDER,
        profile: "quick",
      },
      label: "Agent orchestrate all sections",
    });
    setOrchestrating(false);
    if (!res.ok) {
      notify(res.error, "error");
      return;
    }
    notify(`Agent dispatched simultaneous tasks across ${res.data?.dispatched?.length ?? 5} sections`, "info");
    void refresh();
  }

  return (
    <section
      aria-label="Agent Master Control across all sections"
      className="rh-bento-card rh-specular flex flex-col gap-2.5 rounded-md border border-rh-primary/40 bg-rh-surface p-3"
    >
      <div className="flex items-start justify-between gap-2 border-b border-rh-line pb-2">
        <div className="flex min-w-0 flex-1 items-start gap-2">
          <Bot className="mt-0.5 h-4 w-4 shrink-0 text-rh-primary" aria-hidden="true" />
          <div className="min-w-0">
            <h3 className="truncate text-xs font-semibold text-rh-text">
              Agent All-Sections Control Center
            </h3>
            <p className="truncate text-micro text-rh-muted" title="Only Agents have full simultaneous control across Agent studio, UI & UX, Scans, Network lab, and Vulns.">
              Only Agents have full simultaneous control across Agent studio, UI &amp; UX, Scans, Network lab, and Vulns.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="inline-flex h-7 w-7 shrink-0 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text"
          title="Refresh all sections"
          aria-label="Refresh all sections"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
        </button>
      </div>

      {/* Agent simultaneous batch dispatch */}
      <div className="flex flex-nowrap items-center gap-2">
        <input
          id="agent-master-target"
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://example.com"
          aria-label="Target for Agent simultaneous orchestration"
          className="min-w-0 flex-1 rounded-[6px] border border-rh-line bg-rh-bg px-2.5 py-1.5 font-mono text-xs text-rh-text"
        />
        <button
          id="btn-agent-master-orchestrate"
          type="button"
          disabled={orchestrating}
          onClick={() => void handleOrchestrateAll()}
          title="Run All 5 Sections Simultaneously"
          className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 whitespace-nowrap rounded-[6px] bg-rh-primary px-3 py-1.5 text-xs font-semibold text-rh-on-primary hover:bg-rh-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
        >
          {orchestrating ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Rocket className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          Run All
        </button>
      </div>

      {policy && (
        <div className="flex flex-wrap items-center gap-2 text-micro text-rh-muted">
          <span>
            Active agent lanes:{" "}
            <strong className="text-rh-text">
              {policy.active_agent_sections.length > 0
                ? policy.active_agent_sections.join(", ")
                : "idle"}
            </strong>
          </span>
          {policy.paused_sections && policy.paused_sections.length > 0 && (
            <span className="text-rh-cond">
              · Paused: {policy.paused_sections.join(", ")}
            </span>
          )}
        </div>
      )}

      {/* All 5 section cards */}
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {sections.map((sec) => {
          const paused = !!sec.paused;
          const latestHistory = sec.history[0];
          return (
            <div
              key={sec.section}
              data-testid={`agent-section-card-${sec.section}`}
              className="rh-bento-card rh-specular flex flex-col gap-2 rounded-[6px] border border-rh-line bg-rh-bg p-2.5 text-xs transition-colors hover:border-rh-line-strong"
            >
              <div className="flex items-center justify-between gap-2 border-b border-rh-line/70 pb-1.5">
                <div className="flex min-w-0 items-center gap-1.5">
                  {sec.running.length > 0 && (
                    <span className="rh-dot rh-dot--running shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate font-semibold text-rh-text">{sec.label}</span>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {sec.running.length > 0 && (
                    <span className="inline-flex items-center rounded-full border border-rh-primary/40 bg-rh-primary/10 px-1.5 py-px font-mono text-micro font-semibold tabular-nums text-rh-primary">
                      {sec.running.length} run
                    </span>
                  )}
                  <span className="rh-queued font-mono tabular-nums">
                    {sec.queue.length} q
                  </span>
                  <button
                    type="button"
                    aria-label={paused ? `Agent resume ${sec.label}` : `Agent pause ${sec.label}`}
                    onClick={() =>
                      void control({
                        action: paused ? "resume" : "pause",
                        section: sec.section,
                      })
                    }
                    className={`inline-flex h-6 cursor-pointer items-center gap-1 rounded-sm border px-1.5 text-micro font-medium transition-all duration-150 active:scale-95 ${
                      paused
                        ? "border-rh-cond/50 bg-rh-cond/10 text-rh-cond hover:bg-rh-cond/15"
                        : "border-rh-line text-rh-muted hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text"
                    }`}
                  >
                    {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                    {paused ? "Resume" : "Pause"}
                  </button>
                  {(sec.running.length > 0 || sec.queue.length > 0) && (
                    <button
                      type="button"
                      aria-label={`Agent stop all ${sec.section}`}
                      onClick={() =>
                        void control({
                          action: "stop_all",
                          section: sec.section,
                        })
                      }
                      className="inline-flex h-6 cursor-pointer items-center gap-1 rounded-sm border border-rh-nogo/40 px-1.5 text-micro font-medium text-rh-nogo transition-all duration-150 hover:bg-rh-nogo/10 active:scale-95"
                    >
                      <Square className="h-2.5 w-2.5 fill-current" />
                      Stop all
                    </button>
                  )}
                </div>
              </div>

              {sec.running.map((t) => (
                <div
                  key={t.id}
                  className="flex flex-col gap-1.5 rounded-sm border border-rh-primary/35 bg-rh-primary/[0.06] px-2 py-1.5 text-micro"
                >
                  <div className="flex items-center justify-between gap-1">
                    <div className="flex min-w-0 items-center gap-1.5">
                      <span className="rh-dot rh-dot--running shrink-0" aria-hidden="true" />
                      <span className="truncate font-medium text-rh-text">{t.title}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className="font-mono font-semibold text-rh-primary">RUNNING</span>
                      <button
                        type="button"
                        aria-label={`Agent stop ${t.id}`}
                        onClick={() =>
                          void control({
                            action: "stop",
                            section: sec.section,
                            task_id: t.id,
                          })
                        }
                        className="inline-flex h-5 cursor-pointer items-center gap-1 rounded-sm border border-rh-nogo/40 bg-rh-surface px-1.5 text-micro font-medium text-rh-nogo transition-all duration-150 hover:bg-rh-nogo/10 active:scale-95"
                      >
                        <Square className="h-2.5 w-2.5 fill-current" />
                        Stop
                      </button>
                    </div>
                  </div>
                  <div className="h-[2px] w-full overflow-hidden rounded-full bg-rh-line/50" aria-hidden="true">
                    <div className="rh-progress-swept h-full w-full rounded-full bg-rh-primary" />
                  </div>
                </div>
              ))}

              {sec.queue.length === 0 && sec.running.length === 0 ? (
                <p className="text-micro text-rh-muted">No queued tasks.</p>
              ) : (
                <div className="flex flex-col gap-1">
                  {sec.queue.slice(0, 4).map((t, idx) => (
                    <div
                      key={t.id}
                      className="flex items-center justify-between gap-1 rounded-sm border border-rh-line/70 bg-rh-surface px-2 py-1 text-micro transition-colors hover:border-rh-line-strong hover:bg-rh-raised/60"
                    >
                      <span className="flex min-w-0 items-center gap-1.5 truncate text-rh-text">
                        <span className="inline-flex shrink-0 items-center rounded-full border border-dashed border-rh-line-strong px-1.5 py-px font-mono text-micro tabular-nums text-rh-muted">
                          #{idx + 1}
                        </span>
                        <span className="truncate font-mono">{t.target}</span>
                      </span>
                      <div className="flex shrink-0 items-center gap-0.5">
                        <button
                          type="button"
                          disabled={idx === 0}
                          aria-label={`Agent move up ${t.id}`}
                          onClick={() =>
                            void control({
                              action: "reorder",
                              section: sec.section,
                              task_id: t.id,
                              direction: "up",
                            })
                          }
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:opacity-40"
                        >
                          <ArrowUp className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          disabled={idx === sec.queue.length - 1}
                          aria-label={`Agent move down ${t.id}`}
                          onClick={() =>
                            void control({
                              action: "reorder",
                              section: sec.section,
                              task_id: t.id,
                              direction: "down",
                            })
                          }
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:opacity-40"
                        >
                          <ArrowDown className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          aria-label={`Agent cancel ${t.id}`}
                          onClick={() =>
                            void control({
                              action: "cancel",
                              section: sec.section,
                              task_id: t.id,
                            })
                          }
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-nogo/50 hover:bg-rh-nogo/10 hover:text-rh-nogo active:scale-95"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {latestHistory && (
                <div className="mt-auto flex items-center justify-between gap-1 border-t border-rh-line/50 pt-1.5 text-micro">
                  <span
                    className="flex min-w-0 items-center gap-1.5 text-rh-muted"
                    title={latestHistory.summary || latestHistory.target}
                  >
                    {/* Word pill, coloured only because the word IS the last task's state. */}
                    <span
                      className={`rh-type shrink-0 ${
                        latestHistory.status === "failed"
                          ? "border-rh-nogo/45 bg-rh-nogo/10 text-rh-nogo"
                          : latestHistory.status === "done"
                            ? "border-rh-go/45 bg-rh-go/10 text-rh-go"
                            : ""
                      }`}
                    >
                      {latestHistory.verdict || latestHistory.status}
                    </span>
                    <span className="truncate">
                      Last: {hhmmOf(latestHistory.finished_at) ?? "—"}
                    </span>
                  </span>
                  <div className="flex shrink-0 items-center gap-1">
                    {(["json", "html"] as const).map((fmt) => (
                      <button
                        key={fmt}
                        type="button"
                        onClick={() => void downloadSectionReport(sec.section, latestHistory.id, fmt)}
                        className="inline-flex cursor-pointer items-center gap-0.5 rounded-sm border border-rh-line px-1 py-px text-micro uppercase text-rh-muted hover:text-rh-text"
                      >
                        <Download className="h-2.5 w-2.5" />
                        {fmt}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
