"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, getApiToken, notify } from "./api";
import { pollIntervalMs, usePrefs } from "./prefs";
import type {
  AgentSectionControlPayload,
  EnqueueSectionTaskInput,
  ReorderDirection,
  SectionId,
  SectionPolicyStatus,
  SectionSnapshot,
  SectionTask,
} from "@/types/sectionQueue";

export function sectionReportUrl(
  section: SectionId,
  taskId: string,
  fmt: "json" | "html" | "md"
): string {
  return `/api/sections/${encodeURIComponent(section)}/tasks/${encodeURIComponent(taskId)}/report/${fmt}`;
}

export async function downloadSectionReport(
  section: SectionId,
  taskId: string,
  fmt: "json" | "html" | "md"
): Promise<void> {
  const url = sectionReportUrl(section, taskId, fmt);
  const token = getApiToken();
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const res = await fetch(url, { headers });
  if (!res.ok) {
    notify(`Report download failed (HTTP ${res.status})`, "error");
    return;
  }
  const blob = await res.blob();
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = `readyhai-${section}-${taskId}.${fmt}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 5000);
}

export function useSectionQueue(
  section: SectionId,
  onTaskCompleted?: (task: SectionTask) => void
) {
  const prefs = usePrefs();
  const [snapshot, setSnapshot] = useState<SectionSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const seenDoneRef = useRef<Set<string> | null>(null);
  const onDoneRef = useRef(onTaskCompleted);

  useEffect(() => {
    onDoneRef.current = onTaskCompleted;
  }, [onTaskCompleted]);

  const sectionHeaders = useCallback(
    (): Record<string, string> => ({ "X-ReadyHai-Section": section }),
    [section]
  );

  // Every state write lands in a promise continuation, so the effect below stays free of a
  // synchronous setState (the same shape toolbox.ts's `load` uses). Nothing is skipped or
  // reordered: one request, the same writes, all of them once the response is back.
  const refresh = useCallback(
    (): Promise<void> =>
      apiRequest<SectionSnapshot>(`/api/sections/${encodeURIComponent(section)}/tasks`, {
        headers: sectionHeaders(),
        label: `Load ${section} queue`,
      }).then((res) => {
        if (
          res.ok &&
          res.data &&
          Array.isArray(res.data.queue) &&
          Array.isArray(res.data.history)
        ) {
          setSnapshot(res.data);
          setError(null);
          const historyIds = new Set(res.data.history.map((t) => t.id));
          if (seenDoneRef.current === null) {
            seenDoneRef.current = historyIds;
          } else {
            for (const task of res.data.history) {
              if (!seenDoneRef.current.has(task.id)) {
                seenDoneRef.current.add(task.id);
                onDoneRef.current?.(task);
              }
            }
          }
        } else if (!res.ok) {
          setError(res.error);
        }
        setLoading(false);
      }),
    [section, sectionHeaders]
  );

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const hasActive = Boolean(
    (snapshot?.queue?.length ?? 0) > 0 ||
      (snapshot?.running?.length ?? 0) > 0 ||
      (snapshot?.policy?.active_user_section ?? null) !== null
  );

  useEffect(() => {
    const ms = hasActive ? 1500 : pollIntervalMs(prefs);
    if (!ms) return;
    const id = window.setInterval(() => {
      void refresh();
    }, ms);
    return () => window.clearInterval(id);
  }, [hasActive, prefs, refresh]);

  const enqueue = useCallback(
    async (tasks: EnqueueSectionTaskInput | EnqueueSectionTaskInput[]) => {
      const list = Array.isArray(tasks) ? tasks : [tasks];
      const body = list.length === 1 ? list[0] : { tasks: list };
      const res = await apiRequest<{ enqueued?: SectionTask[]; queue?: SectionTask[] }>(
        `/api/sections/${encodeURIComponent(section)}/tasks`,
        {
          method: "POST",
          headers: sectionHeaders(),
          json: body,
          label: `Queue ${section} task`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return null;
      }
      await refresh();
      return res.data?.enqueued ?? [];
    },
    [section, sectionHeaders, refresh]
  );

  const reorder = useCallback(
    async (taskId: string, direction: ReorderDirection) => {
      const res = await apiRequest<{ queue?: SectionTask[] }>(
        `/api/sections/${encodeURIComponent(section)}/queue/reorder`,
        {
          method: "POST",
          headers: sectionHeaders(),
          json: { task_id: taskId, direction },
          label: `Reorder ${section} queue`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return;
      }
      await refresh();
    },
    [section, sectionHeaders, refresh]
  );

  const setPosition = useCallback(
    async (taskId: string, position: number) => {
      const res = await apiRequest<{ queue?: SectionTask[] }>(
        `/api/sections/${encodeURIComponent(section)}/queue/reorder`,
        {
          method: "POST",
          headers: sectionHeaders(),
          json: { task_id: taskId, position },
          label: `Set ${section} task position`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return;
      }
      await refresh();
    },
    [section, sectionHeaders, refresh]
  );

  const togglePause = useCallback(
    async (paused: boolean) => {
      const action = paused ? "pause" : "resume";
      const res = await apiRequest<SectionSnapshot>(
        `/api/sections/${encodeURIComponent(section)}/${action}`,
        {
          method: "POST",
          headers: sectionHeaders(),
          label: `${paused ? "Pause" : "Resume"} ${section} queue`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return;
      }
      await refresh();
    },
    [section, sectionHeaders, refresh]
  );

  const stopTask = useCallback(
    async (taskId: string) => {
      const res = await apiRequest<{ id?: string }>(
        `/api/sections/${encodeURIComponent(section)}/tasks/${encodeURIComponent(taskId)}/stop`,
        {
          method: "POST",
          headers: sectionHeaders(),
          label: `Stop ${section} task`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return false;
      }
      await refresh();
      return true;
    },
    [section, sectionHeaders, refresh]
  );

  const cancelAll = useCallback(
    async (includeRunning = true) => {
      const res = await apiRequest<{ cancelled_count?: number }>(
        `/api/sections/${encodeURIComponent(section)}/cancel-all`,
        {
          method: "POST",
          headers: sectionHeaders(),
          json: { include_running: includeRunning },
          label: `Cancel all ${section} tasks`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return false;
      }
      await refresh();
      return true;
    },
    [section, sectionHeaders, refresh]
  );

  const remove = useCallback(
    async (taskId: string) => {
      const res = await apiRequest<{ id?: string }>(
        `/api/sections/${encodeURIComponent(section)}/tasks/${encodeURIComponent(taskId)}`,
        {
          method: "DELETE",
          headers: sectionHeaders(),
          label: `Remove ${section} task`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return;
      }
      await refresh();
    },
    [section, sectionHeaders, refresh]
  );

  return {
    snapshot,
    paused: snapshot?.paused ?? false,
    queue: snapshot?.queue ?? [],
    running: snapshot?.running ?? [],
    history: snapshot?.history ?? [],
    policy: snapshot?.policy ?? null,
    loading,
    error,
    refresh,
    enqueue,
    reorder,
    setPosition,
    togglePause,
    stopTask,
    cancelAll,
    remove,
  };
}

export function useAgentAllSections() {
  const prefs = usePrefs();
  const [sections, setSections] = useState<SectionSnapshot[]>([]);
  const [policy, setPolicy] = useState<SectionPolicyStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Same contract as useSectionQueue's refresh: the state writes run in the response's
  // continuation, never synchronously inside the effect that kicks the first fetch off.
  const refresh = useCallback(
    (): Promise<void> =>
      apiRequest<{
        sections?: SectionSnapshot[];
        policy?: SectionPolicyStatus;
      }>("/api/agent/sections/overview", {
        label: "Load all sections (Agent)",
      }).then((res) => {
        if (res.ok && res.data) {
          setSections(Array.isArray(res.data.sections) ? res.data.sections : []);
          setPolicy(res.data.policy ?? null);
          setError(null);
        } else if (!res.ok) {
          setError(res.error);
        }
        setLoading(false);
      }),
    []
  );

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const anyActive = sections.some(
    (s) => (s.queue?.length ?? 0) > 0 || (s.running?.length ?? 0) > 0
  );

  useEffect(() => {
    const ms = anyActive ? 1500 : pollIntervalMs(prefs);
    if (!ms) return;
    const id = window.setInterval(() => {
      void refresh();
    }, ms);
    return () => window.clearInterval(id);
  }, [anyActive, prefs, refresh]);

  const control = useCallback(
    async (payload: AgentSectionControlPayload) => {
      const res = await apiRequest<unknown>("/api/agent/sections/control", {
        method: "POST",
        json: payload,
        label: `Agent control (${payload.action})`,
      });
      if (!res.ok) {
        notify(res.error, "error");
        return false;
      }
      await refresh();
      return true;
    },
    [refresh]
  );

  return {
    sections,
    policy,
    loading,
    error,
    refresh,
    control,
  };
}
