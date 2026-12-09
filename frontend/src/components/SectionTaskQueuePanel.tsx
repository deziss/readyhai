"use client";

import { useState, type KeyboardEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  Bot,
  ChevronsUp,
  Clock,
  Download,
  ExternalLink,
  History,
  ListOrdered,
  Loader2,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import { downloadSectionReport } from "@/lib/sectionQueue";
import type {
  ReorderDirection,
  SectionId,
  SectionPolicyStatus,
  SectionTask,
} from "@/types/sectionQueue";

interface SectionTaskQueuePanelProps {
  section: SectionId;
  sectionLabel: string;
  queue: SectionTask[];
  running: SectionTask[];
  history: SectionTask[];
  policy: SectionPolicyStatus | null;
  onReorder: (taskId: string, direction: ReorderDirection) => void | Promise<void>;
  onRemove: (taskId: string) => void | Promise<void>;
  onRefresh?: () => void;
  onOpenTask?: (task: SectionTask) => void;
  compact?: boolean;
}

const VERDICT_TONE: Record<string, string> = {
  PASS: "bg-rh-go/15 text-rh-go border-rh-go/30",
  GO: "bg-rh-go/15 text-rh-go border-rh-go/30",
  WARN: "bg-rh-cond/15 text-rh-cond border-rh-cond/30",
  CONDITIONAL_GO: "bg-rh-cond/15 text-rh-cond border-rh-cond/30",
  FAIL: "bg-rh-nogo/15 text-rh-nogo border-rh-nogo/30",
  NO_GO: "bg-rh-nogo/15 text-rh-nogo border-rh-nogo/30",
};

export function SectionTaskQueuePanel({
  section,
  sectionLabel,
  queue,
  running,
  history,
  policy,
  onReorder,
  onRemove,
  onRefresh,
  onOpenTask,
  compact = false,
}: SectionTaskQueuePanelProps) {
  const [tab, setTab] = useState<"queue" | "history">("queue");

  const waitingForOtherSection =
    policy?.active_user_section && policy.active_user_section !== section
      ? policy.active_user_section
      : null;

  function onRowKeyDown(e: KeyboardEvent<HTMLDivElement>, task: SectionTask) {
    if (e.key === "ArrowUp") {
      e.preventDefault();
      void onReorder(task.id, "up");
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      void onReorder(task.id, "down");
    }
  }

  return (
    <section
      aria-label={`${sectionLabel} queue and history`}
      className="flex flex-col rounded-md border border-rh-line bg-rh-surface"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line px-3 py-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            id={`section-tab-queue-${section}`}
            onClick={() => setTab("queue")}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] px-2.5 py-1 text-xs font-medium transition-colors ${
              tab === "queue"
                ? "bg-rh-primary/15 text-rh-text"
                : "text-rh-muted hover:bg-rh-raised hover:text-rh-text"
            }`}
          >
            <ListOrdered className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Queue</span>
            <span className="rounded-sm bg-rh-raised px-1.5 py-px text-micro tabular-nums text-rh-text">
              {running.length + queue.length}
            </span>
          </button>

          <button
            type="button"
            id={`section-tab-history-${section}`}
            onClick={() => setTab("history")}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] px-2.5 py-1 text-xs font-medium transition-colors ${
              tab === "history"
                ? "bg-rh-primary/15 text-rh-text"
                : "text-rh-muted hover:bg-rh-raised hover:text-rh-text"
            }`}
          >
            <History className="h-3.5 w-3.5" aria-hidden="true" />
            <span>History &amp; Reports</span>
            <span className="rounded-sm bg-rh-raised px-1.5 py-px text-micro tabular-nums text-rh-text">
              {history.length}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          {policy && policy.active_agent_sections.length > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-sm border border-rh-primary/40 bg-rh-primary/10 px-2 py-0.5 text-micro font-medium text-rh-primary"
              title={`Agents running simultaneously across: ${policy.active_agent_sections.join(", ")}`}
            >
              <Bot className="h-3 w-3" aria-hidden="true" />
              Agent parallel ({policy.active_agent_sections.length})
            </span>
          )}
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text"
              title={`Refresh ${sectionLabel} queue and history`}
              aria-label={`Refresh ${sectionLabel} queue`}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      {/* Policy Banner */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line/60 bg-rh-raised/40 px-3 py-1.5 text-micro text-rh-muted">
        <span>
          {sectionLabel} queue · User tasks execute sequentially in your chosen order;{" "}
          <strong className="font-medium text-rh-text">
            Only Agents run all sections simultaneously
          </strong>
          .
        </span>
        {waitingForOtherSection && queue.length > 0 && (
          <span className="inline-flex items-center gap-1 text-rh-cond">
            <Clock className="h-3 w-3" aria-hidden="true" />
            Waiting for active user task in {waitingForOtherSection}
          </span>
        )}
      </div>

      {tab === "queue" ? (
        <div className={`flex flex-col gap-1.5 p-2.5 ${compact ? "max-h-60" : "max-h-80"} overflow-y-auto`}>
          {running.map((task) => (
            <div
              key={task.id}
              className="flex items-center justify-between gap-2 rounded-[6px] border border-rh-info/40 bg-rh-info/10 px-2.5 py-2 text-xs"
            >
              <div className="flex min-w-0 items-center gap-2">
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-rh-info" aria-hidden="true" />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate font-medium text-rh-text">{task.title}</span>
                    {task.actor === "agent" && (
                      <span className="rounded-sm bg-rh-primary/15 px-1 text-micro font-medium text-rh-primary">
                        Agent
                      </span>
                    )}
                  </div>
                  <div className="truncate font-mono text-micro text-rh-muted">{task.target}</div>
                </div>
              </div>
              <span className="shrink-0 rounded-sm bg-rh-info/20 px-1.5 py-0.5 text-micro font-semibold text-rh-info">
                RUNNING
              </span>
            </div>
          ))}

          {queue.length === 0 && running.length === 0 ? (
            <p className="py-3 text-center text-xs text-rh-muted">
              No queued tasks in {sectionLabel}. Add multiple tasks to build an ordered sequence.
            </p>
          ) : (
            queue.map((task, idx) => (
              <div
                key={task.id}
                tabIndex={0}
                onKeyDown={(e) => onRowKeyDown(e, task)}
                aria-label={`Queued task #${idx + 1}: ${task.title}`}
                className="flex items-center justify-between gap-2 rounded-[6px] border border-rh-line bg-rh-bg px-2.5 py-1.5 text-xs focus-visible:outline-2 focus-visible:outline-rh-primary"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <span className="shrink-0 rounded-sm bg-rh-raised px-1.5 py-0.5 font-mono text-micro font-semibold tabular-nums text-rh-primary">
                    #{idx + 1}
                  </span>
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-rh-text">{task.title}</span>
                      {task.actor === "agent" && (
                        <span className="rounded-sm bg-rh-primary/15 px-1 text-micro font-medium text-rh-primary">
                          Agent
                        </span>
                      )}
                    </div>
                    <div className="truncate font-mono text-micro text-rh-muted">{task.target}</div>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => void onReorder(task.id, "top")}
                    title="Move to top of queue"
                    aria-label="Move task to top"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ChevronsUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => void onReorder(task.id, "up")}
                    title="Move up"
                    aria-label="Move task up"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === queue.length - 1}
                    onClick={() => void onReorder(task.id, "down")}
                    title="Move down"
                    aria-label="Move task down"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:bg-rh-raised hover:text-rh-text disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={() => void onRemove(task.id)}
                    title="Cancel and remove from queue"
                    aria-label="Cancel queued task"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:border-rh-nogo/50 hover:bg-rh-nogo/10 hover:text-rh-nogo"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      ) : (
        <div className={`flex flex-col gap-1.5 p-2.5 ${compact ? "max-h-60" : "max-h-80"} overflow-y-auto`}>
          {history.length === 0 ? (
            <p className="py-3 text-center text-xs text-rh-muted">
              No completed task history in {sectionLabel} yet.
            </p>
          ) : (
            history.map((task) => {
              const badgeClass =
                VERDICT_TONE[(task.verdict || "").toUpperCase()] ||
                "bg-rh-raised text-rh-muted border-rh-line";
              return (
                <div
                  key={task.id}
                  className="flex flex-col gap-1.5 rounded-[6px] border border-rh-line bg-rh-bg px-2.5 py-2 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-medium text-rh-text">{task.title}</span>
                        <span className={`rounded-sm border px-1.5 py-px text-micro font-semibold ${badgeClass}`}>
                          {task.verdict || task.status.toUpperCase()}
                        </span>
                      </div>
                      <div className="truncate font-mono text-micro text-rh-muted">
                        {task.summary || task.error || task.target}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1">
                      {onOpenTask && (
                        <button
                          type="button"
                          onClick={() => onOpenTask(task)}
                          className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-sm border border-rh-line px-2 text-micro font-medium text-rh-text hover:bg-rh-raised"
                          title="Open result in this section"
                        >
                          <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          Open
                        </button>
                      )}
                      {(["json", "html", "md"] as const).map((fmt) => (
                        <button
                          key={fmt}
                          type="button"
                          onClick={() => void downloadSectionReport(section, task.id, fmt)}
                          aria-label={`Download ${fmt.toUpperCase()} report`}
                          title={`Download ${fmt.toUpperCase()} report`}
                          className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-sm border border-rh-line px-1.5 text-micro font-medium uppercase text-rh-muted hover:bg-rh-raised hover:text-rh-text"
                        >
                          <Download className="h-3 w-3" aria-hidden="true" />
                          {fmt}
                        </button>
                      ))}
                      <button
                        type="button"
                        onClick={() => void onRemove(task.id)}
                        aria-label="Delete history item"
                        title="Delete from history"
                        className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted hover:border-rh-nogo/50 hover:text-rh-nogo"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      )}
    </section>
  );
}
