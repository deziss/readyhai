//! Persistent per-section task queues, sequence reordering, section-isolated history & reports,
//! and execution policy (users serialize via one interactive slot across sections; only Agents
//! access and execute across all sections simultaneously).

use crate::engine;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

pub const MAX_SECTION_HISTORY: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionId {
    AgentStudio,
    UiUx,
    Scans,
    NetworkLab,
    Vulns,
}

impl SectionId {
    pub const ALL: [SectionId; 5] = [
        SectionId::AgentStudio,
        SectionId::UiUx,
        SectionId::Scans,
        SectionId::NetworkLab,
        SectionId::Vulns,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "agent_studio" | "studio" | "agent" => Some(Self::AgentStudio),
            "ui_ux" | "ui-ux" | "uiux" => Some(Self::UiUx),
            "scans" | "scans_history" => Some(Self::Scans),
            "network_lab" | "network-lab" | "network" => Some(Self::NetworkLab),
            "vulns" | "exploits" => Some(Self::Vulns),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AgentStudio => "agent_studio",
            Self::UiUx => "ui_ux",
            Self::Scans => "scans",
            Self::NetworkLab => "network_lab",
            Self::Vulns => "vulns",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::AgentStudio => "Agent studio",
            Self::UiUx => "UI & UX",
            Self::Scans => "Scans",
            Self::NetworkLab => "Network lab",
            Self::Vulns => "Vulns",
        }
    }
}

impl fmt::Display for SectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionTask {
    pub id: String,
    pub section: SectionId,
    pub title: String,
    pub target: String,
    pub kind: String,
    pub actor: ActorKind,
    pub sequence: usize,
    pub status: TaskStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_run_id: Option<String>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnqueueTaskInput {
    pub title: Option<String>,
    pub target: String,
    pub kind: Option<String>,
    #[serde(default)]
    pub payload: Value,
    #[serde(default)]
    pub simultaneous: bool,
    pub actor: Option<ActorKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReorderDirection {
    Up,
    Down,
    Top,
    Bottom,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ReorderRequest {
    Order {
        order: Vec<String>,
    },
    SetPosition {
        task_id: String,
        position: usize,
    },
    Move {
        task_id: String,
        direction: ReorderDirection,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyStatus {
    pub user_concurrent_sections: usize,
    pub agent_simultaneous_sections: bool,
    pub active_user_section: Option<SectionId>,
    pub active_user_task_id: Option<String>,
    pub active_agent_sections: Vec<SectionId>,
    pub paused_sections: Vec<SectionId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionSnapshot {
    pub section: SectionId,
    pub label: &'static str,
    pub paused: bool,
    pub queue: Vec<SectionTask>,
    pub running: Vec<SectionTask>,
    pub history: Vec<SectionTask>,
    pub policy: PolicyStatus,
}

#[derive(Debug)]
pub enum QueueError {
    BadRequest(String),
    Forbidden(String),
    NotFound(String),
    Internal(String),
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(s) | Self::Forbidden(s) | Self::NotFound(s) | Self::Internal(s) => {
                f.write_str(s)
            }
        }
    }
}

pub struct SectionQueueManager {
    data_dir: PathBuf,
    tasks: Mutex<HashMap<SectionId, Vec<SectionTask>>>,
    paused: Mutex<HashSet<SectionId>>,
    /// Single interactive slot shared by all user-actor tasks across every section.
    user_lock: Arc<AsyncMutex<()>>,
    active_user: Mutex<Option<(SectionId, String)>>,
    active_agent: Mutex<HashMap<SectionId, HashSet<String>>>,
    running_cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
    notify: Notify,
}

impl SectionQueueManager {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let mut initial = HashMap::new();
        for s in SectionId::ALL {
            let loaded = load_section_file(&data_dir, s);
            initial.insert(s, loaded);
        }
        Arc::new(Self {
            data_dir,
            tasks: Mutex::new(initial),
            paused: Mutex::new(HashSet::new()),
            user_lock: Arc::new(AsyncMutex::new(())),
            active_user: Mutex::new(None),
            active_agent: Mutex::new(HashMap::new()),
            running_cancels: Mutex::new(HashMap::new()),
            notify: Notify::new(),
        })
    }

    pub fn register_running_cancel(&self, task_id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        self.running_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(task_id.to_string(), tx);
        rx
    }

    fn trigger_running_cancel(&self, task_id: &str) {
        if let Some(tx) = self
            .running_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(task_id)
        {
            let _ = tx.send(true);
        }
    }

    fn clear_running_cancel(&self, task_id: &str) {
        self.running_cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(task_id);
    }

    pub fn user_gate(&self) -> &Arc<AsyncMutex<()>> {
        &self.user_lock
    }

    pub async fn wait_for_work(&self) {
        self.notify.notified().await;
    }

    /// Marks any stale `running` tasks left over from a crash/restart as `failed` and wakes
    /// dispatchers if `queued` items remain.
    pub fn recover_on_startup(&self) -> usize {
        let mut resumed = 0;
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_iso();
        for &sec in &SectionId::ALL {
            let Some(list) = g.get_mut(&sec) else {
                continue;
            };
            let mut changed = false;
            for t in list.iter_mut() {
                if t.status == TaskStatus::Running {
                    t.status = TaskStatus::Failed;
                    t.finished_at = Some(now.clone());
                    t.error = Some("server restarted before task finished".into());
                    changed = true;
                } else if t.status == TaskStatus::Queued {
                    resumed += 1;
                }
            }
            if changed {
                let _ = save_section_file(&self.data_dir, sec, list);
            }
        }
        if resumed > 0 {
            self.notify.notify_waiters();
        }
        resumed
    }

    pub fn set_paused(&self, section: SectionId, paused: bool) -> bool {
        let mut g = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        if paused {
            g.insert(section);
        } else {
            g.remove(&section);
        }
        drop(g);
        if !paused {
            self.notify.notify_waiters();
        }
        paused
    }

    pub fn is_paused(&self, section: SectionId) -> bool {
        self.paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&section)
    }

    pub fn policy_status(&self) -> PolicyStatus {
        let active_user = self.active_user.lock().unwrap_or_else(|e| e.into_inner());
        let active_agent = self.active_agent.lock().unwrap_or_else(|e| e.into_inner());
        let paused = self.paused.lock().unwrap_or_else(|e| e.into_inner());
        let mut agent_secs: Vec<SectionId> = active_agent
            .iter()
            .filter_map(|(k, ids)| (!ids.is_empty()).then_some(*k))
            .collect();
        agent_secs.sort_by_key(|s| s.as_str());
        let mut paused_secs: Vec<SectionId> = paused.iter().copied().collect();
        paused_secs.sort_by_key(|s| s.as_str());
        PolicyStatus {
            user_concurrent_sections: 1,
            agent_simultaneous_sections: true,
            active_user_section: active_user.as_ref().map(|(s, _)| *s),
            active_user_task_id: active_user.as_ref().map(|(_, id)| id.clone()),
            active_agent_sections: agent_secs,
            paused_sections: paused_secs,
        }
    }

    pub fn enqueue(
        &self,
        section: SectionId,
        input: EnqueueTaskInput,
        caller_actor: ActorKind,
    ) -> Result<SectionTask, QueueError> {
        let requested_actor = input.actor.unwrap_or(caller_actor);
        if caller_actor == ActorKind::User
            && (input.simultaneous || requested_actor == ActorKind::Agent)
        {
            return Err(QueueError::Forbidden(
                "Only agents can access and execute across all sections simultaneously".into(),
            ));
        }
        let target = input.target.trim().to_string();
        if target.is_empty() {
            return Err(QueueError::BadRequest("target cannot be empty".into()));
        }
        let kind = input
            .kind
            .filter(|k| !k.trim().is_empty())
            .unwrap_or_else(|| default_kind_for(section).into());
        let title = input
            .title
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| format!("{} · {}", section.label(), target));

        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let list = g.entry(section).or_default();
        let next_seq = list
            .iter()
            .filter(|t| t.status == TaskStatus::Queued)
            .map(|t| t.sequence)
            .max()
            .unwrap_or(0)
            + 1;

        let task = SectionTask {
            id: new_task_id(section),
            section,
            title,
            target,
            kind,
            actor: requested_actor,
            sequence: next_seq,
            status: TaskStatus::Queued,
            created_at: now_iso(),
            started_at: None,
            finished_at: None,
            linked_run_id: None,
            payload: input.payload,
            summary: None,
            verdict: None,
            error: None,
        };
        list.push(task.clone());
        prune_history(list);
        save_section_file(&self.data_dir, section, list)
            .map_err(|e| QueueError::Internal(format!("persist section queue: {e}")))?;
        drop(g);

        self.notify.notify_waiters();
        Ok(task)
    }

    pub fn reorder(
        &self,
        section: SectionId,
        req: ReorderRequest,
    ) -> Result<Vec<SectionTask>, QueueError> {
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let list = g.entry(section).or_default();

        let mut queued: Vec<SectionTask> = list
            .iter()
            .filter(|t| t.status == TaskStatus::Queued)
            .cloned()
            .collect();
        queued.sort_by_key(|t| (t.sequence, t.created_at.clone()));

        match req {
            ReorderRequest::Order { order } => {
                let mut rank: HashMap<String, usize> = HashMap::new();
                for (i, id) in order.into_iter().enumerate() {
                    rank.entry(id).or_insert(i);
                }
                let fallback_base = rank.len() + 10;
                queued.sort_by_key(|t| {
                    rank.get(&t.id)
                        .copied()
                        .unwrap_or(fallback_base + t.sequence)
                });
            }
            ReorderRequest::SetPosition { task_id, position } => {
                let pos = queued
                    .iter()
                    .position(|t| t.id == task_id)
                    .ok_or_else(|| QueueError::NotFound("queued task not found".into()))?;
                let target_idx = position
                    .saturating_sub(1)
                    .min(queued.len().saturating_sub(1));
                if pos != target_idx {
                    let item = queued.remove(pos);
                    queued.insert(target_idx, item);
                }
            }
            ReorderRequest::Move { task_id, direction } => {
                let pos = queued
                    .iter()
                    .position(|t| t.id == task_id)
                    .ok_or_else(|| QueueError::NotFound("queued task not found".into()))?;
                let len = queued.len();
                match direction {
                    ReorderDirection::Up if pos > 0 => queued.swap(pos, pos - 1),
                    ReorderDirection::Down if pos + 1 < len => queued.swap(pos, pos + 1),
                    ReorderDirection::Top if pos > 0 => {
                        let item = queued.remove(pos);
                        queued.insert(0, item);
                    }
                    ReorderDirection::Bottom if pos + 1 < len => {
                        let item = queued.remove(pos);
                        queued.push(item);
                    }
                    _ => {}
                }
            }
        }

        let seq_map: HashMap<String, usize> = queued
            .iter()
            .enumerate()
            .map(|(idx, t)| (t.id.clone(), idx + 1))
            .collect();
        for t in list.iter_mut() {
            if let Some(&new_seq) = seq_map.get(&t.id) {
                t.sequence = new_seq;
            }
        }
        for (idx, t) in queued.iter_mut().enumerate() {
            t.sequence = idx + 1;
        }
        save_section_file(&self.data_dir, section, list)
            .map_err(|e| QueueError::Internal(format!("persist section queue: {e}")))?;
        Ok(queued)
    }

    /// Stops a running task (signaling its cancellation token), cancels a queued task,
    /// or deletes a finished history item.
    pub fn stop_or_cancel(
        &self,
        section: SectionId,
        task_id: &str,
    ) -> Result<TaskStatus, QueueError> {
        let mut active_actor_to_clear: Option<ActorKind> = None;
        let outcome = {
            let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            let list = g.entry(section).or_default();
            let idx = list
                .iter()
                .position(|t| t.id == task_id)
                .ok_or_else(|| QueueError::NotFound("task not found".into()))?;

            let out = if list[idx].status == TaskStatus::Running {
                active_actor_to_clear = Some(list[idx].actor);
                list[idx].status = TaskStatus::Cancelled;
                list[idx].sequence = 0;
                list[idx].finished_at = Some(now_iso());
                list[idx].verdict = Some("CANCELLED".into());
                list[idx].summary = Some("Stopped by operator".into());
                list[idx].error = Some("Stopped by operator".into());
                self.trigger_running_cancel(task_id);
                TaskStatus::Cancelled
            } else if list[idx].status == TaskStatus::Queued {
                list[idx].status = TaskStatus::Cancelled;
                list[idx].sequence = 0;
                list[idx].finished_at = Some(now_iso());
                list[idx].verdict = Some("CANCELLED".into());
                list[idx].summary = Some("Cancelled from queue".into());
                renumber_queued(list);
                TaskStatus::Cancelled
            } else {
                list.remove(idx);
                let _ = std::fs::remove_file(section_report_json_path(
                    &self.data_dir,
                    section,
                    task_id,
                ));
                TaskStatus::Done
            };
            save_section_file(&self.data_dir, section, list)
                .map_err(|e| QueueError::Internal(format!("persist section queue: {e}")))?;
            out
        };
        if let Some(actor) = active_actor_to_clear {
            self.set_active(actor, section, task_id, false);
            self.notify.notify_waiters();
        }
        Ok(outcome)
    }

    /// Cancels all queued tasks in `section` and, when `include_running` is true, stops any running tasks.
    pub fn cancel_all(
        &self,
        section: SectionId,
        include_running: bool,
    ) -> Result<usize, QueueError> {
        let mut clear_active: Vec<(ActorKind, String)> = Vec::new();
        let count = {
            let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            let list = g.entry(section).or_default();
            let mut affected = 0usize;
            let ts = now_iso();
            for t in list.iter_mut() {
                if t.status == TaskStatus::Queued {
                    t.status = TaskStatus::Cancelled;
                    t.sequence = 0;
                    t.finished_at = Some(ts.clone());
                    t.verdict = Some("CANCELLED".into());
                    t.summary = Some("Cancelled from queue".into());
                    affected += 1;
                } else if include_running && t.status == TaskStatus::Running {
                    t.status = TaskStatus::Cancelled;
                    t.sequence = 0;
                    t.finished_at = Some(ts.clone());
                    t.verdict = Some("CANCELLED".into());
                    t.summary = Some("Stopped by operator".into());
                    t.error = Some("Stopped by operator".into());
                    self.trigger_running_cancel(&t.id);
                    clear_active.push((t.actor, t.id.clone()));
                    affected += 1;
                }
            }
            if affected > 0 {
                save_section_file(&self.data_dir, section, list)
                    .map_err(|e| QueueError::Internal(format!("persist section queue: {e}")))?;
            }
            affected
        };
        for (actor, id) in clear_active {
            self.set_active(actor, section, &id, false);
        }
        if count > 0 {
            self.notify.notify_waiters();
        }
        Ok(count)
    }

    pub fn snapshot(&self, section: SectionId) -> SectionSnapshot {
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let list = g.get(&section).cloned().unwrap_or_default();
        let mut queue: Vec<SectionTask> = list
            .iter()
            .filter(|t| t.status == TaskStatus::Queued)
            .cloned()
            .collect();
        queue.sort_by_key(|t| (t.sequence, t.created_at.clone()));

        let running: Vec<SectionTask> = list
            .iter()
            .filter(|t| t.status == TaskStatus::Running)
            .cloned()
            .collect();

        let mut history: Vec<SectionTask> = list
            .iter()
            .filter(|t| t.status.is_terminal())
            .cloned()
            .collect();
        history.sort_by(|a, b| {
            b.finished_at
                .as_deref()
                .unwrap_or(&b.created_at)
                .cmp(a.finished_at.as_deref().unwrap_or(&a.created_at))
        });

        SectionSnapshot {
            section,
            label: section.label(),
            paused: self.is_paused(section),
            queue,
            running,
            history,
            policy: self.policy_status(),
        }
    }

    pub fn all_snapshots(&self) -> Vec<SectionSnapshot> {
        SectionId::ALL.iter().map(|&s| self.snapshot(s)).collect()
    }

    pub fn get_task(&self, section: SectionId, task_id: &str) -> Option<SectionTask> {
        let g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&section)?.iter().find(|t| t.id == task_id).cloned()
    }

    /// Pops the next queued task matching `actor` (if `section_filter` is Some, restricted to that section).
    /// Honors reordered `sequence` ascending, then earliest `created_at`.
    pub fn claim_next_queued(
        &self,
        actor: ActorKind,
        section_filter: Option<SectionId>,
    ) -> Option<SectionTask> {
        let paused_snapshot: HashSet<SectionId> = self
            .paused
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let mut best: Option<(SectionId, usize, usize, String)> = None;
        for &sec in &SectionId::ALL {
            if paused_snapshot.contains(&sec) {
                continue;
            }
            if let Some(only) = section_filter
                && sec != only
            {
                continue;
            }
            let Some(list) = g.get(&sec) else {
                continue;
            };
            for (idx, t) in list.iter().enumerate() {
                if t.status == TaskStatus::Queued && t.actor == actor {
                    let replace = match &best {
                        None => true,
                        Some((_, _, b_seq, b_created)) => {
                            (t.sequence, &t.created_at) < (*b_seq, b_created)
                        }
                    };
                    if replace {
                        best = Some((sec, idx, t.sequence, t.created_at.clone()));
                    }
                }
            }
        }
        let (sec, idx, _, _) = best?;
        {
            let list = g.get_mut(&sec)?;
            let task = &mut list[idx];
            task.status = TaskStatus::Running;
            task.sequence = 0;
            task.started_at = Some(now_iso());
            let cloned = task.clone();
            renumber_queued(list);
            let _ = save_section_file(&self.data_dir, sec, list);
            drop(g);
            self.set_active(actor, sec, &cloned.id, true);
            Some(cloned)
        }
    }

    pub fn finish_task(
        &self,
        section: SectionId,
        task_id: &str,
        status: TaskStatus,
        linked_run_id: Option<String>,
        verdict: Option<String>,
        summary: Option<String>,
        error: Option<String>,
        report_payload: Option<Value>,
    ) {
        self.clear_running_cancel(task_id);
        let mut actor = ActorKind::User;
        let mut task_copy = None;
        {
            let mut g = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            let list = g.entry(section).or_default();
            if let Some(t) = list.iter_mut().find(|t| t.id == task_id) {
                actor = t.actor;
                if t.status == TaskStatus::Cancelled && status != TaskStatus::Cancelled {
                    // Already stopped/cancelled by operator; preserve Cancelled status.
                    task_copy = Some(t.clone());
                } else {
                    t.status = status;
                    t.finished_at = Some(now_iso());
                    if let Some(rid) = linked_run_id {
                        t.linked_run_id = Some(rid);
                    }
                    if let Some(v) = verdict {
                        t.verdict = Some(v);
                    }
                    if let Some(s) = summary {
                        t.summary = Some(s);
                    }
                    t.error = error;
                    task_copy = Some(t.clone());
                }
            }
            prune_history(list);
            let _ = save_section_file(&self.data_dir, section, list);
        }
        self.set_active(actor, section, task_id, false);
        if let Some(t) = task_copy {
            let body = json!({
                "task": t,
                "result": report_payload.unwrap_or(Value::Null),
            });
            let path = section_report_json_path(&self.data_dir, section, task_id);
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(text) = serde_json::to_string_pretty(&body) {
                let _ = engine::write_atomic(&path, text.as_bytes());
            }
        }
        self.notify.notify_waiters();
    }

    fn set_active(&self, actor: ActorKind, section: SectionId, task_id: &str, on: bool) {
        match actor {
            ActorKind::User => {
                let mut g = self.active_user.lock().unwrap_or_else(|e| e.into_inner());
                if on {
                    *g = Some((section, task_id.to_string()));
                } else if g.as_ref().is_some_and(|(_, id)| id == task_id) {
                    *g = None;
                }
            }
            ActorKind::Agent => {
                let mut g = self.active_agent.lock().unwrap_or_else(|e| e.into_inner());
                if on {
                    g.entry(section).or_default().insert(task_id.to_string());
                } else if let Some(set) = g.get_mut(&section) {
                    set.remove(task_id);
                }
            }
        }
    }

    /// Renders a section-scoped task report in `json`, `html`, or `md`.
    pub fn render_report(
        &self,
        section: SectionId,
        task_id: &str,
        fmt: &str,
    ) -> Result<(&'static str, Vec<u8>), QueueError> {
        let task = self
            .get_task(section, task_id)
            .ok_or_else(|| QueueError::NotFound("section task not found".into()))?;

        // Check if linked scan or agent run already has a native report file for html/json.
        if let Some(rid) = &task.linked_run_id
            && matches!(section, SectionId::Scans | SectionId::UiUx)
            && let Some(bytes) = read_scan_report(&self.data_dir, rid, fmt)
        {
            return Ok((content_type_for(fmt), bytes));
        }
        if let Some(rid) = &task.linked_run_id
            && section == SectionId::AgentStudio
            && matches!(fmt, "json" | "html")
            && let Some(bytes) = read_agent_report(&self.data_dir, rid, fmt)
        {
            return Ok((content_type_for(fmt), bytes));
        }

        let report_path = section_report_json_path(&self.data_dir, section, task_id);
        let saved: Value = std::fs::read_to_string(&report_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| json!({"task": task, "result": Value::Null}));

        match fmt {
            "json" => Ok((
                "application/json",
                serde_json::to_vec_pretty(&saved).unwrap_or_default(),
            )),
            "md" | "markdown" => Ok((
                "text/markdown; charset=utf-8",
                render_markdown_report(&task, &saved).into_bytes(),
            )),
            "html" => Ok((
                "text/html; charset=utf-8",
                render_html_report(&task, &saved).into_bytes(),
            )),
            _ => Err(QueueError::BadRequest(
                "format must be json, html, or md".into(),
            )),
        }
    }
}

fn content_type_for(fmt: &str) -> &'static str {
    match fmt {
        "json" => "application/json",
        "html" => "text/html; charset=utf-8",
        "md" | "markdown" => "text/markdown; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn read_scan_report(data_dir: &Path, run_id: &str, fmt: &str) -> Option<Vec<u8>> {
    let file = match fmt {
        "html" => "readyhai-report.html",
        "json" => "readyhai-report.json",
        _ => return None,
    };
    let p = data_dir.join("runs").join(run_id).join("report").join(file);
    std::fs::read(p).ok()
}

fn read_agent_report(data_dir: &Path, run_id: &str, fmt: &str) -> Option<Vec<u8>> {
    let file = match fmt {
        "html" => "report.html",
        "json" => "report.json",
        _ => return None,
    };
    let p = data_dir.join("agent-runs").join(run_id).join(file);
    std::fs::read(p).ok()
}

fn render_markdown_report(task: &SectionTask, saved: &Value) -> String {
    let pretty = serde_json::to_string_pretty(&saved["result"]).unwrap_or_else(|_| "null".into());
    format!(
        "# ReadyHai {} Report\n\n- **Task ID:** `{}`\n- **Title:** {}\n- **Target:** `{}`\n- **Actor:** {:?}\n- **Status:** {:?}\n- **Verdict:** {}\n- **Started:** {}\n- **Finished:** {}\n- **Summary:** {}\n\n## Payload / Result\n\n```json\n{}\n```\n",
        task.section.label(),
        task.id,
        task.title,
        task.target,
        task.actor,
        task.status,
        task.verdict.as_deref().unwrap_or("N/A"),
        task.started_at.as_deref().unwrap_or("-"),
        task.finished_at.as_deref().unwrap_or("-"),
        task.summary.as_deref().unwrap_or("-"),
        pretty
    )
}

fn render_html_report(task: &SectionTask, saved: &Value) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let pretty = serde_json::to_string_pretty(&saved["result"]).unwrap_or_else(|_| "null".into());
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>ReadyHai {sec} Report — {id}</title>
<style>
  body {{ font-family: system-ui, sans-serif; background:#14161a; color:#e9e7e1; margin:24px; line-height:1.5; }}
  .card {{ background:#1a1d22; border:1px solid #32373f; border-radius:8px; padding:16px; max-width:960px; }}
  h1 {{ margin:0 0 12px; font-size:20px; }}
  dl {{ display:grid; grid-template-columns:160px 1fr; gap:6px 12px; font-size:13px; }}
  dt {{ color:#9d9a92; }}
  dd {{ margin:0; font-family:ui-monospace, monospace; }}
  pre {{ background:#111317; border:1px solid #32373f; padding:12px; border-radius:6px; overflow:auto; font-size:12px; }}
</style>
</head>
<body>
<div class="card">
  <h1>ReadyHai · {sec} Task Report</h1>
  <dl>
    <dt>Task ID</dt><dd>{id}</dd>
    <dt>Title</dt><dd>{title}</dd>
    <dt>Target</dt><dd>{target}</dd>
    <dt>Actor</dt><dd>{actor:?}</dd>
    <dt>Status</dt><dd>{status:?}</dd>
    <dt>Verdict</dt><dd>{verdict}</dd>
    <dt>Summary</dt><dd>{summary}</dd>
    <dt>Created</dt><dd>{created}</dd>
    <dt>Finished</dt><dd>{finished}</dd>
  </dl>
  <h2>Result Data</h2>
  <pre>{json_body}</pre>
</div>
</body>
</html>"#,
        sec = esc(task.section.label()),
        id = esc(&task.id),
        title = esc(&task.title),
        target = esc(&task.target),
        actor = task.actor,
        status = task.status,
        verdict = esc(task.verdict.as_deref().unwrap_or("N/A")),
        summary = esc(task.summary.as_deref().unwrap_or("-")),
        created = esc(&task.created_at),
        finished = esc(task.finished_at.as_deref().unwrap_or("-")),
        json_body = esc(&pretty),
    )
}

fn default_kind_for(section: SectionId) -> &'static str {
    match section {
        SectionId::AgentStudio => "agent_run",
        SectionId::UiUx => "ui_ux_audit",
        SectionId::Scans => "scan",
        SectionId::NetworkLab => "network_regress",
        SectionId::Vulns => "exploit_verify",
    }
}

fn new_task_id(section: SectionId) -> String {
    format!("{}-{}", section.as_str(), engine::new_run_id())
}

fn now_iso() -> String {
    engine::now()
}

fn renumber_queued(list: &mut [SectionTask]) {
    let mut queued_indices: Vec<(usize, usize, String)> = list
        .iter()
        .enumerate()
        .filter(|(_, t)| t.status == TaskStatus::Queued)
        .map(|(i, t)| (i, t.sequence, t.created_at.clone()))
        .collect();
    queued_indices.sort_by(|a, b| (a.1, &a.2).cmp(&(b.1, &b.2)));
    for (rank, (idx, _, _)) in queued_indices.into_iter().enumerate() {
        list[idx].sequence = rank + 1;
    }
}

fn prune_history(list: &mut Vec<SectionTask>) {
    let terminal_count = list.iter().filter(|t| t.status.is_terminal()).count();
    if terminal_count <= MAX_SECTION_HISTORY {
        return;
    }
    let mut to_drop = terminal_count - MAX_SECTION_HISTORY;
    list.retain(|t| {
        if to_drop > 0 && t.status.is_terminal() {
            to_drop -= 1;
            false
        } else {
            true
        }
    });
}

fn section_queue_file(data_dir: &Path, section: SectionId) -> PathBuf {
    data_dir
        .join("section_queues")
        .join(format!("{}.json", section.as_str()))
}

fn section_report_json_path(data_dir: &Path, section: SectionId, task_id: &str) -> PathBuf {
    data_dir
        .join("section_queues")
        .join(section.as_str())
        .join("reports")
        .join(format!("{task_id}.json"))
}

fn load_section_file(data_dir: &Path, section: SectionId) -> Vec<SectionTask> {
    let p = section_queue_file(data_dir, section);
    std::fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_section_file(data_dir: &Path, section: SectionId, tasks: &[SectionTask]) -> Result<()> {
    let p = section_queue_file(data_dir, section);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(tasks)?;
    engine::write_atomic(&p, body.as_bytes())?;
    Ok(())
}
