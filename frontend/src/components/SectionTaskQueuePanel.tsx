"use client";

import { useState, type DragEvent, type KeyboardEvent } from "react";
import {
  ArrowDown,
  ArrowUp,
  Bot,
  ChevronsDown,
  ChevronsUp,
  Clock,
  Download,
  ExternalLink,
  GripVertical,
  History,
  ListOrdered,
  ListPlus,
  Loader2,
  OctagonX,
  Pause,
  Play,
  RefreshCw,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { apiRequest, notify } from "@/lib/api";
import { downloadSectionReport } from "@/lib/sectionQueue";
import type {
  EnqueueSectionTaskInput,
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
  paused?: boolean;
  onReorder: (taskId: string, direction: ReorderDirection) => void | Promise<void>;
  onSetPosition?: (taskId: string, position: number) => void | Promise<void>;
  onTogglePause?: (paused: boolean) => void | Promise<void>;
  onBatchEnqueue?: (tasks: EnqueueSectionTaskInput[]) => unknown | Promise<unknown>;
  onStop?: (taskId: string) => void | Promise<void>;
  onCancelAll?: () => void | Promise<void>;
  onRemove: (taskId: string) => void | Promise<void>;
  onRefresh?: () => void;
  onOpenTask?: (task: SectionTask) => void;
  defaultKind?: string;
  defaultPayload?: Record<string, unknown>;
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
  paused = false,
  onReorder,
  onSetPosition,
  onTogglePause,
  onBatchEnqueue,
  onStop,
  onCancelAll,
  onRemove,
  onRefresh,
  onOpenTask,
  defaultKind,
  defaultPayload,
  compact = false,
}: SectionTaskQueuePanelProps) {
  const [tab, setTab] = useState<"queue" | "history">("queue");
  const [showBatch, setShowBatch] = useState(false);
  const [batchText, setBatchText] = useState("");
  const [batchBusy, setBatchBusy] = useState(false);
  const [dragTaskId, setDragTaskId] = useState<string | null>(null);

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

  function handleDragStart(e: DragEvent<HTMLDivElement>, taskId: string) {
    setDragTaskId(taskId);
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", taskId);
  }

  function handleDrop(e: DragEvent<HTMLDivElement>, targetIdx: number) {
    e.preventDefault();
    const id = dragTaskId || e.dataTransfer.getData("text/plain");
    setDragTaskId(null);
    if (!id) return;
    const currentIdx = queue.findIndex((t) => t.id === id);
    if (currentIdx === -1 || currentIdx === targetIdx) return;
    if (onSetPosition) {
      void onSetPosition(id, targetIdx + 1);
    } else if (targetIdx < currentIdx) {
      void onReorder(id, "up");
    } else {
      void onReorder(id, "down");
    }
  }

  async function handleCancelAll() {
    if (onCancelAll) {
      await onCancelAll();
      return;
    }
    const res = await apiRequest<{ cancelled_count?: number }>(
      `/api/sections/${encodeURIComponent(section)}/cancel-all`,
      {
        method: "POST",
        headers: { "X-ReadyHai-Section": section },
        json: { include_running: true },
        label: `Stop and cancel all ${sectionLabel} tasks`,
      }
    );
    if (!res.ok) {
      notify(res.error, "error");
      return;
    }
    onRefresh?.();
  }

  async function handleBatchSubmit() {
    if (!onBatchEnqueue) return;
    const targets = batchText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (targets.length === 0) return;
    setBatchBusy(true);
    try {
      const items: EnqueueSectionTaskInput[] = targets.map((target) => ({
        title: `${sectionLabel} · ${target}`,
        target,
        kind: defaultKind,
        payload: defaultPayload ?? {},
      }));
      await onBatchEnqueue(items);
      setBatchText("");
      setShowBatch(false);
    } finally {
      setBatchBusy(false);
    }
  }

  return (
    <section
      aria-label={`${sectionLabel} queue and history`}
      className="rh-bento-card rh-specular flex flex-col overflow-hidden rounded-md border border-rh-line bg-rh-surface"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rh-line px-3 py-2">
        <div
          role="tablist"
          aria-label={`${sectionLabel} queue views`}
          className="inline-flex items-center gap-0.5 rounded-full border border-rh-line bg-rh-bg/80 p-0.5"
        >
          <button
            type="button"
            id={`section-tab-queue-${section}`}
            onClick={() => setTab("queue")}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition-all duration-150 ${
              tab === "queue"
                ? "border border-rh-line-strong/70 bg-rh-raised text-rh-text shadow-xs"
                : "border border-transparent text-rh-muted hover:text-rh-text"
            }`}
          >
            <ListOrdered className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Queue</span>
            <span className="rounded-full bg-rh-surface/90 px-1.5 py-px font-mono text-micro tabular-nums text-rh-text">
              {running.length + queue.length}
            </span>
          </button>

          <button
            type="button"
            id={`section-tab-history-${section}`}
            onClick={() => setTab("history")}
            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition-all duration-150 ${
              tab === "history"
                ? "border border-rh-line-strong/70 bg-rh-raised text-rh-text shadow-xs"
                : "border border-transparent text-rh-muted hover:text-rh-text"
            }`}
          >
            <History className="h-3.5 w-3.5" aria-hidden="true" />
            <span>History &amp; Reports</span>
            <span className="rounded-full bg-rh-surface/90 px-1.5 py-px font-mono text-micro tabular-nums text-rh-text">
              {history.length}
            </span>
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          {policy && policy.active_agent_sections.length > 0 && (
            <span
              className="inline-flex items-center gap-1 rounded-sm border border-rh-primary/40 bg-rh-primary/10 px-2 py-0.5 text-micro font-medium text-rh-primary"
              title={`Agents running simultaneously across: ${policy.active_agent_sections.join(", ")}`}
            >
              <Bot className="h-3 w-3" aria-hidden="true" />
              Agent parallel ({policy.active_agent_sections.length})
            </span>
          )}
          {onBatchEnqueue && (
            <button
              type="button"
              id={`section-btn-batch-${section}`}
              onClick={() => setShowBatch((v) => !v)}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[6px] border border-rh-line px-2 text-micro font-medium text-rh-text transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised active:scale-95"
              title={`Add multiple tasks to ${sectionLabel} queue`}
            >
              <ListPlus className="h-3.5 w-3.5 text-rh-primary" aria-hidden="true" />
              <span>Add multiple</span>
            </button>
          )}
          {onTogglePause && (
            <button
              type="button"
              id={`section-btn-pause-${section}`}
              onClick={() => void onTogglePause(!paused)}
              className={`inline-flex h-7 cursor-pointer items-center gap-1 rounded-[6px] border px-2 text-micro font-medium transition-all duration-150 active:scale-95 ${
                paused
                  ? "border-rh-cond/50 bg-rh-cond/10 text-rh-cond hover:bg-rh-cond/15"
                  : "border-rh-line text-rh-muted hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text"
              }`}
              title={paused ? `Resume ${sectionLabel} queue` : `Pause ${sectionLabel} queue`}
              aria-label={paused ? `Resume ${sectionLabel} queue` : `Pause ${sectionLabel} queue`}
            >
              {paused ? (
                <>
                  <Play className="h-3 w-3" aria-hidden="true" />
                  <span>Resume</span>
                </>
              ) : (
                <>
                  <Pause className="h-3 w-3" aria-hidden="true" />
                  <span>Pause</span>
                </>
              )}
            </button>
          )}
          {(running.length > 0 || queue.length > 0) && (
            <button
              type="button"
              onClick={() => void handleCancelAll()}
              className="inline-flex h-7 cursor-pointer items-center gap-1 rounded-[6px] border border-rh-nogo/40 px-2 text-micro font-medium text-rh-nogo transition-all duration-150 hover:bg-rh-nogo/10 active:scale-95"
              title={`Stop running and cancel all queued tasks in ${sectionLabel}`}
              aria-label={`Stop and cancel all ${sectionLabel} tasks`}
            >
              <OctagonX className="h-3 w-3" aria-hidden="true" />
              <span>Stop all</span>
            </button>
          )}
          {onRefresh && (
            <button
              type="button"
              onClick={onRefresh}
              className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-[6px] border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95"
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
          {sectionLabel} queue · You control only this section here;{" "}
          <strong className="font-medium text-rh-text">
            Only Agents run all sections simultaneously
          </strong>
          .
        </span>
        {paused ? (
          <span className="inline-flex items-center gap-1 font-medium text-rh-cond">
            <Pause className="h-3 w-3" aria-hidden="true" />
            Queue paused
          </span>
        ) : waitingForOtherSection && queue.length > 0 ? (
          <span className="inline-flex items-center gap-1 text-rh-cond">
            <Clock className="h-3 w-3" aria-hidden="true" />
            Waiting for active user task in {waitingForOtherSection}
          </span>
        ) : null}
      </div>

      {/* Multi-task batch enqueue drawer */}
      {showBatch && onBatchEnqueue && (
        <div className="flex flex-col gap-2 border-b border-rh-line bg-rh-bg/60 p-3">
          <label
            htmlFor={`section-batch-input-${section}`}
            className="text-xs font-medium text-rh-text"
          >
            Add multiple targets to {sectionLabel} queue (one per line or comma-separated)
          </label>
          <textarea
            id={`section-batch-input-${section}`}
            rows={3}
            value={batchText}
            onChange={(e) => setBatchText(e.target.value)}
            placeholder={"https://example.com\nhttps://example.org"}
            spellCheck={false}
            className="w-full rounded-[6px] border border-rh-line bg-rh-bg px-2.5 py-1.5 font-mono text-xs text-rh-text placeholder:text-rh-muted"
          />
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowBatch(false)}
              className="cursor-pointer rounded-[6px] border border-rh-line px-2.5 py-1 text-xs text-rh-muted hover:text-rh-text"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={batchBusy || !batchText.trim()}
              onClick={() => void handleBatchSubmit()}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-[6px] bg-rh-primary px-3 py-1 text-xs font-semibold text-rh-on-primary hover:bg-rh-primary-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              {batchBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <ListPlus className="h-3 w-3" />}
              Queue batch
            </button>
          </div>
        </div>
      )}

      {tab === "queue" ? (
        <div className={`flex flex-col gap-1.5 p-2.5 ${compact ? "max-h-60" : "max-h-80"} overflow-y-auto`}>
          {running.map((task) => {
            const startedAt = task.started_at || task.created_at;
            const parsedStart = startedAt ? Date.parse(startedAt) : NaN;
            const hhmm = Number.isNaN(parsedStart)
              ? null
              : new Date(parsedStart).toLocaleTimeString([], {
                  hour: "2-digit",
                  minute: "2-digit",
                  hour12: false,
                });
            return (
              <div
                key={task.id}
                className="flex flex-col gap-2 rounded-[6px] border border-rh-primary/35 bg-rh-primary/[0.06] px-2.5 py-2 text-xs transition-colors"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="rh-dot rh-dot--running shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate font-medium text-rh-text">{task.title}</span>
                        {task.actor === "agent" && (
                          <span className="rounded-sm bg-rh-primary/15 px-1 text-micro font-medium text-rh-primary">
                            Agent
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2 truncate font-mono text-micro tabular-nums text-rh-muted">
                        <span className="truncate">{task.target}</span>
                        {hhmm && <span className="shrink-0 text-rh-faint">{hhmm}</span>}
                      </div>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <span className="rounded-full border border-rh-primary/40 bg-rh-primary/10 px-2 py-0.5 font-mono text-micro font-semibold text-rh-primary">
                      RUNNING
                    </span>
                    <button
                      type="button"
                      onClick={() => void (onStop ? onStop(task.id) : onRemove(task.id))}
                      title="Stop running task"
                      aria-label="Stop running task"
                      className="inline-flex h-6 cursor-pointer items-center gap-1 rounded-sm border border-rh-nogo/50 bg-rh-surface px-1.5 text-micro font-medium text-rh-nogo transition-all duration-150 hover:bg-rh-nogo/10 active:scale-95"
                    >
                      <Square className="h-2.5 w-2.5 fill-current" aria-hidden="true" />
                      <span>Stop</span>
                    </button>
                  </div>
                </div>
                <div className="h-[2px] w-full overflow-hidden rounded-full bg-rh-line/50" aria-hidden="true">
                  <div className="rh-progress-swept h-full w-full rounded-full bg-rh-primary" />
                </div>
              </div>
            );
          })}

          {queue.length === 0 && running.length === 0 ? (
            <p className="py-3 text-center text-xs text-rh-muted">
              No queued tasks in {sectionLabel}. Add multiple tasks to build an ordered sequence.
            </p>
          ) : (
            queue.map((task, idx) => (
              <div
                key={task.id}
                tabIndex={0}
                draggable
                onDragStart={(e) => handleDragStart(e, task.id)}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => handleDrop(e, idx)}
                onKeyDown={(e) => onRowKeyDown(e, task)}
                aria-label={`Queued task #${idx + 1}: ${task.title}`}
                className={`flex items-center justify-between gap-2 rounded-[6px] border bg-rh-bg px-2.5 py-1.5 text-xs transition-colors hover:border-rh-line-strong hover:bg-rh-raised/60 focus-visible:outline-2 focus-visible:outline-rh-primary ${
                  dragTaskId === task.id ? "border-rh-primary opacity-70" : "border-rh-line"
                }`}
              >
                <div className="flex min-w-0 items-center gap-2">
                  <GripVertical className="h-3.5 w-3.5 shrink-0 cursor-grab text-rh-muted" aria-hidden="true" />
                  <span className="inline-flex shrink-0 items-center justify-center rounded-full border border-dashed border-rh-line-strong px-2 py-0.5 font-mono text-micro font-semibold tabular-nums text-rh-muted">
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
                    <div className="truncate font-mono text-micro tabular-nums text-rh-muted">{task.target}</div>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => void onReorder(task.id, "top")}
                    title="Move to top of queue"
                    aria-label="Move task to top"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ChevronsUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => void onReorder(task.id, "up")}
                    title="Move up"
                    aria-label="Move task up"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === queue.length - 1}
                    onClick={() => void onReorder(task.id, "down")}
                    title="Move down"
                    aria-label="Move task down"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === queue.length - 1}
                    onClick={() => void onReorder(task.id, "bottom")}
                    title="Move to bottom of queue"
                    aria-label="Move task to bottom"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-line-strong hover:bg-rh-raised hover:text-rh-text active:scale-95 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ChevronsDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={() => void onRemove(task.id)}
                    title="Cancel and remove from queue"
                    aria-label="Cancel queued task"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-sm border border-rh-line text-rh-muted transition-all duration-150 hover:border-rh-nogo/50 hover:bg-rh-nogo/10 hover:text-rh-nogo active:scale-95"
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
