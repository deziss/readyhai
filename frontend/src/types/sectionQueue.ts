export type SectionId = "agent_studio" | "ui_ux" | "scans" | "network_lab" | "vulns";

export type ActorKind = "user" | "agent";

export type SectionTaskStatus = "queued" | "running" | "done" | "failed" | "cancelled";

export type ReorderDirection = "up" | "down" | "top" | "bottom";

export interface SectionTask {
  id: string;
  section: SectionId;
  title: string;
  target: string;
  kind: string;
  actor: ActorKind;
  sequence: number;
  status: SectionTaskStatus;
  created_at: string;
  started_at?: string | null;
  finished_at?: string | null;
  linked_run_id?: string | null;
  payload?: Record<string, unknown>;
  summary?: string | null;
  verdict?: string | null;
  error?: string | null;
}

export interface SectionPolicyStatus {
  user_concurrent_sections: number;
  agent_simultaneous_sections: boolean;
  active_user_section: SectionId | null;
  active_user_task_id: string | null;
  active_agent_sections: SectionId[];
  paused_sections?: SectionId[];
}

export interface SectionSnapshot {
  section: SectionId;
  label: string;
  paused?: boolean;
  queue: SectionTask[];
  running: SectionTask[];
  history: SectionTask[];
  policy: SectionPolicyStatus;
}

export interface EnqueueSectionTaskInput {
  title?: string;
  target: string;
  kind?: string;
  payload?: Record<string, unknown>;
}

export type AgentSectionControlPayload =
  | { action: "pause"; section: SectionId }
  | { action: "resume"; section: SectionId }
  | { action: "reorder"; section: SectionId; task_id: string; direction: ReorderDirection }
  | { action: "reorder"; section: SectionId; task_id: string; position: number }
  | { action: "cancel"; section: SectionId; task_id: string }
  | { action: "cancel"; section: SectionId; task_id: string }
  | { action: "stop"; section: SectionId; task_id: string }
  | { action: "stop_all"; section: SectionId }
  | { action: "enqueue"; section: SectionId; tasks: EnqueueSectionTaskInput[] };
