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
      className="flex flex-col gap-3 rounded-md border border-rh-primary/40 bg-rh-surface p-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line pb-2.5">
        <div className="flex items-center gap-2">
          <Bot className="h-4 w-4 text-rh-primary" aria-hidden="true" />
          <div>
            <h3 className="text-xs font-semibold text-rh-text">
              Agent All-Sections Control Center
            </h3>
            <p className="text-micro text-rh-muted">
              Only Agents have full simultaneous control across Agent studio, UI &amp; UX, Scans, Network lab, and Vulns.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text"
          title="Refresh all sections"
          aria-label="Refresh all sections"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
        </button>
      </div>

      {/* Agent simultaneous batch dispatch */}
      <div className="flex flex-wrap items-center gap-2">
        <input
          id="agent-master-target"
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://example.com"
          aria-label="Target for Agent simultaneous orchestration"
          className="min-w-[200px] flex-1 rounded-[6px] border border-rh-line bg-rh-bg px-2.5 py-1.5 font-mono text-xs text-rh-text"
        />
        <button
          id="btn-agent-master-orchestrate"
          type="button"
          disabled={orchestrating}
          onClick={() => void handleOrchestrateAll()}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] bg-rh-primary px-3 py-1.5 text-xs font-semibold text-rh-on-primary hover:bg-rh-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
        >
          {orchestrating ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Rocket className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          Run All 5 Sections Simultaneously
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
      <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2 xl:grid-cols-3">
        {sections.map((sec) => {
          const paused = !!sec.paused;
          const latestHistory = sec.history[0];
          return (
            <div
              key={sec.section}
              data-testid={`agent-section-card-${sec.section}`}
              className="flex flex-col gap-2 rounded-[6px] border border-rh-line bg-rh-bg p-2.5 text-xs"
            >
              <div className="flex items-center justify-between gap-2 border-b border-rh-line/70 pb-1.5">
                <div className="font-semibold text-rh-text">{sec.label}</div>
                <div className="flex items-center gap-1.5">
                  <span className="rounded-sm bg-rh-raised px-1.5 py-px text-micro tabular-nums text-rh-muted">
                    {sec.running.length} run / {sec.queue.length} q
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
                    className={`inline-flex h-6 cursor-pointer items-center gap-1 rounded-sm border px-1.5 text-micro font-medium ${
                      paused
                        ? "border-rh-cond/50 bg-rh-cond/10 text-rh-cond"
                        : "border-rh-line text-rh-muted hover:text-rh-text"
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
                      className="inline-flex h-6 cursor-pointer items-center gap-1 rounded-sm border border-rh-nogo/40 px-1.5 text-micro font-medium text-rh-nogo hover:bg-rh-nogo/10"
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
                  className="flex items-center justify-between gap-1 rounded-sm border border-rh-info/30 bg-rh-info/10 px-2 py-1 text-micro"
                >
                  <span className="truncate font-medium text-rh-text">{t.title}</span>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <span className="font-semibold text-rh-info">RUNNING</span>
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
                      className="inline-flex h-5 cursor-pointer items-center gap-1 rounded-sm border border-rh-nogo/40 bg-rh-surface px-1.5 text-micro font-medium text-rh-nogo hover:bg-rh-nogo/10"
                    >
                      <Square className="h-2.5 w-2.5 fill-current" />
                      Stop
                    </button>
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
                      className="flex items-center justify-between gap-1 rounded-sm border border-rh-line/70 bg-rh-surface px-2 py-1 text-micro"
                    >
                      <span className="min-w-0 truncate text-rh-text">
                        <span className="mr-1 font-mono text-rh-primary">#{idx + 1}</span>
                        {t.target}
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
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:text-rh-text disabled:opacity-40"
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
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:text-rh-text disabled:opacity-40"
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
                          className="inline-flex h-5 w-5 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:text-rh-nogo"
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
                  <span className="truncate text-rh-muted" title={latestHistory.summary || latestHistory.target}>
                    Last: {latestHistory.verdict || latestHistory.status}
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
