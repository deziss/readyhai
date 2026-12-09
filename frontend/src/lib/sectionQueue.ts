"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest, getApiToken, notify } from "./api";
import { pollIntervalMs, usePrefs } from "./prefs";
import type {
  EnqueueSectionTaskInput,
  ReorderDirection,
  SectionId,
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

  const refresh = useCallback(async () => {
    const res = await apiRequest<SectionSnapshot>(
      `/api/sections/${encodeURIComponent(section)}/tasks`,
      { label: `Load ${section} queue` }
    );
    if (res.ok && res.data && Array.isArray(res.data.queue) && Array.isArray(res.data.history)) {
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
  }, [section]);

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
    [section, refresh]
  );

  const reorder = useCallback(
    async (taskId: string, direction: ReorderDirection) => {
      const res = await apiRequest<{ queue?: SectionTask[] }>(
        `/api/sections/${encodeURIComponent(section)}/queue/reorder`,
        {
          method: "POST",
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
    [section, refresh]
  );

  const remove = useCallback(
    async (taskId: string) => {
      const res = await apiRequest<{ id?: string }>(
        `/api/sections/${encodeURIComponent(section)}/tasks/${encodeURIComponent(taskId)}`,
        {
          method: "DELETE",
          label: `Remove ${section} task`,
        }
      );
      if (!res.ok) {
        notify(res.error, "error");
        return;
      }
      await refresh();
    },
    [section, refresh]
  );

  return {
    snapshot,
    queue: snapshot?.queue ?? [],
    running: snapshot?.running ?? [],
    history: snapshot?.history ?? [],
    policy: snapshot?.policy ?? null,
    loading,
    error,
    refresh,
    enqueue,
    reorder,
    remove,
  };
}
