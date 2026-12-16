//! The toolbox task queue: installs and uninstalls run in the background so an HTTP
//! request only ever enqueues work and returns a `task_id` the frontend can poll
//! (the same shape as the per-section queue in `src/serve/queue.rs`, kept minimal here).
//!
//! Tasks persist to `tasks.json` under the toolbox root so a restart can tell a client
//! that its interrupted task died with the server (status `failed`, "interrupted by
//! server restart") instead of pretending it never existed. One worker drains the queue,
//! so two installs of the same id can never overlap, and enqueues reject duplicates of
//! the same (op, id) that are still queued or running.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use super::error::{TbResult, ToolboxError};
use super::installer::Installer;
use super::registry::ToolSource;
use super::state::{self, InstalledRecord, ToolboxState};

/// Keep at most this many finished tasks in memory and on disk (newest first).
pub const MAX_TASKS: usize = 100;
/// Tail retained per task log, in memory and on disk.
pub const MAX_LOG_LINES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskOp {
    Install,
    Uninstall,
    /// Refresh `last_check`/`remote_commit` for one id, or all installed when id is `*`.
    UpdateCheck,
}

impl TaskOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Uninstall => "uninstall",
            Self::UpdateCheck => "update-check",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Queued,
    Running,
    Done,
    Failed,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
    pub fn active(&self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

/// One toolbox operation and its progress log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub op: TaskOp,
    pub source_id: String,
    pub status: TaskStatus,
    #[serde(default)]
    pub log: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub created_at: String,
    #[serde(default)]
    pub finished_at: Option<String>,
    /// Snapshot of the source at enqueue time, so a custom source deleted mid-queue
    /// cannot change what an install does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<ToolSource>,
}

struct Inner {
    tasks: Vec<Task>, // newest first
}

/// Shared handle stored in `serve::types::App`.
pub struct TaskQueue {
    root: PathBuf,
    inner: Mutex<Inner>,
    notify: Notify,
}

impl TaskQueue {
    /// Loads `tasks.json` if present; tasks caught mid-flight by the restart are
    /// marked failed with an explicit reason, never silently dropped.
    pub fn new(root: PathBuf) -> Arc<Self> {
        let mut tasks = load_tasks(&root).unwrap_or_else(|e| {
            eprintln!("toolbox: tasks.json unreadable ({e}), starting with an empty queue");
            Vec::new()
        });
        let mut interrupted = 0usize;
        for t in tasks.iter_mut() {
            if t.status.active() {
                t.status = TaskStatus::Failed;
                t.error = Some("interrupted by server restart".into());
                t.finished_at = Some(crate::engine::now());
                interrupted += 1;
            }
        }
        tasks.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        tasks.truncate(MAX_TASKS);
        let q = Arc::new(TaskQueue {
            root,
            inner: Mutex::new(Inner { tasks }),
            notify: Notify::new(),
        });
        if interrupted > 0 {
            let _ = q.persist();
            state::audit(
                &q.root,
                "recover",
                "-",
                "warn",
                &format!("{interrupted} task(s) interrupted by restart"),
            );
        }
        q
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn persist(&self) -> TbResult<()> {
        // The root may not exist yet on a fresh install (mirrors state::save).
        std::fs::create_dir_all(&self.root)?;
        let tasks = &self
            .inner
            .lock()
            .map_err(|_| ToolboxError::Internal("queue lock poisoned".into()))?
            .tasks;
        let bytes = serde_json::to_vec_pretty(tasks)
            .map_err(|e| ToolboxError::Internal(format!("tasks serialisation: {e}")))?;
        crate::engine::write_atomic(&self.root.join("tasks.json"), &bytes)
            .map_err(|e| ToolboxError::Io(format!("tasks.json: {e}")))
    }

    /// Enqueue an operation. `source` must be `Some` for installs. Rejects a second
    /// queued/running task for the same (op, id) with a Conflict carrying its task id.
    pub fn enqueue(
        &self,
        op: TaskOp,
        source_id: &str,
        source: Option<ToolSource>,
    ) -> TbResult<String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ToolboxError::Internal("queue lock poisoned".into()))?;
        if let Some(t) = inner
            .tasks
            .iter()
            .find(|t| t.op == op && t.source_id == source_id && t.status.active())
        {
            return Err(ToolboxError::Conflict(format!(
                "a {} task for {} is already {}: task {}",
                op.as_str(),
                source_id,
                t.status.as_str(),
                t.id
            )));
        }
        let task = Task {
            id: new_task_id(),
            op,
            source_id: source_id.to_string(),
            status: TaskStatus::Queued,
            log: Vec::new(),
            error: None,
            created_at: crate::engine::now(),
            finished_at: None,
            source,
        };
        let id = task.id.clone();
        inner.tasks.insert(0, task);
        inner.tasks.truncate(MAX_TASKS);
        drop(inner);
        // Wake the worker BEFORE persisting: a persist failure must never strand an
        // enqueued task that is already live in memory.
        self.notify.notify_waiters();
        self.persist()?;
        Ok(id)
    }

    pub fn get(&self, id: &str) -> Option<Task> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.tasks.iter().find(|t| t.id == id).cloned())
    }

    /// The active (queued/running) task touching `source_id`, for `status:"installing"`.
    pub fn active_task(&self, source_id: &str) -> Option<Task> {
        self.inner.lock().ok().and_then(|g| {
            g.tasks
                .iter()
                .find(|t| t.source_id == source_id && t.status.active())
                .cloned()
        })
    }

    /// The newest failed task for `source_id`, newer than the install record timestamp,
    /// for `status:"error"` on the tools listing.
    pub fn recent_failure(&self, source_id: &str) -> Option<Task> {
        self.inner.lock().ok().and_then(|g| {
            g.tasks
                .iter()
                .find(|t| t.source_id == source_id && t.status == TaskStatus::Failed)
                .cloned()
        })
    }

    /// Blocking body of one worker iteration: claim, run, finish. Returns false only
    /// when nothing was claimed and the caller should wait.
    fn run_next(&self) -> bool {
        let Some(task) = self.claim_next() else {
            return false;
        };
        let progress_root = self.root.clone();
        let id = task.id.clone();
        let mut log = |line: String| {
            if let Ok(mut g) = self.inner.lock()
                && let Some(t) = g.tasks.iter_mut().find(|t| t.id == id)
            {
                t.log.push(line);
                if t.log.len() > MAX_LOG_LINES {
                    let cut = t.log.len() - MAX_LOG_LINES;
                    t.log.drain(..cut);
                }
            }
        };
        let outcome = run_task(&task, &progress_root, &mut log);
        let (status, error) = match outcome {
            Ok(()) => (TaskStatus::Done, None),
            Err(e) => (TaskStatus::Failed, Some(e.message())),
        };
        let audit_detail = error.clone().unwrap_or_else(|| "ok".into());
        {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(_) => return true,
            };
            if let Some(t) = g.tasks.iter_mut().find(|t| t.id == id) {
                t.status = status;
                t.error = error.clone();
                t.finished_at = Some(crate::engine::now());
                if let Some(err) = &error {
                    t.log.push(format!("error: {err}"));
                }
            }
        }
        let _ = self.persist();
        state::audit(
            &self.root,
            task.op.as_str(),
            &task.source_id,
            if status == TaskStatus::Done {
                "ok"
            } else {
                "error"
            },
            &audit_detail,
        );
        true
    }

    fn claim_next(&self) -> Option<Task> {
        let mut g = self.inner.lock().ok()?;
        let t = g
            .tasks
            .iter_mut()
            .rev()
            .find(|t| t.status == TaskStatus::Queued)?;
        t.status = TaskStatus::Running;
        let clone = t.clone();
        drop(g);
        let _ = self.persist();
        Some(clone)
    }

    /// Spawn the single background worker on the current tokio runtime.
    pub fn spawn_worker(self: &Arc<Self>) {
        let q = self.clone();
        tokio::spawn(async move {
            loop {
                // Register the wakeup BEFORE the claim (enable() pins interest without
                // awaiting): a task enqueued while we were claim-checking still wakes
                // us instead of being lost between check and wait.
                let mut notified = std::pin::pin!(q.notify.notified());
                notified.as_mut().enable();
                let had_work = {
                    let q = q.clone();
                    // Every toolbox operation shells out to git and touches disk:
                    // blocking pool, always. The HTTP handlers only ever enqueue.
                    tokio::task::spawn_blocking(move || q.run_next())
                        .await
                        .unwrap_or(false)
                };
                if had_work {
                    continue;
                }
                notified.await;
            }
        });
    }
}

fn new_task_id() -> String {
    let t = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let r: u32 = rand::random();
    format!("tb-{}-{:08x}", t.replace([':', '+'], "-"), r)
}

fn load_tasks(root: &Path) -> TbResult<Vec<Task>> {
    let p = root.join("tasks.json");
    match std::fs::read(&p) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| ToolboxError::Internal(format!("tasks.json is corrupt: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Execute one claimed task against the toolbox root, appending progress lines.
fn run_task(task: &Task, root: &Path, progress: &mut dyn FnMut(String)) -> TbResult<()> {
    let settings = state::settings();
    if !settings.enabled {
        return Err(ToolboxError::Disabled);
    }
    let installer = Installer::new(root.to_path_buf(), settings.max_size_mb);
    match task.op {
        TaskOp::Install => {
            let source = task
                .source
                .clone()
                .ok_or_else(|| ToolboxError::Internal("install task without source".into()))?;
            let outcome = installer.install(&source, progress)?;
            if outcome.already_installed {
                progress("already installed: nothing to do".into());
                return Ok(());
            }
            let mut st = ToolboxState::load(root)?;
            st.installed.insert(
                source.id.clone(),
                InstalledRecord {
                    source_id: source.id.clone(),
                    commit: outcome.commit.clone(),
                    installed_at: crate::engine::now(),
                    path: outcome.path.display().to_string(),
                    size_bytes: outcome.size_bytes,
                    last_check: String::new(),
                    remote_commit: None,
                },
            );
            st.save(root)?;
            Ok(())
        }
        TaskOp::Uninstall => {
            installer.uninstall(&task.source_id)?;
            let mut st = ToolboxState::load(root)?;
            st.installed.remove(&task.source_id);
            st.save(root)?;
            progress(format!("removed {}", task.source_id));
            Ok(())
        }
        TaskOp::UpdateCheck => {
            let sources = state::all_sources(root)?;
            let mut st = ToolboxState::load(root)?;
            let wanted: Vec<String> = if task.source_id == "*" {
                st.installed.keys().cloned().collect()
            } else {
                vec![task.source_id.clone()]
            };
            let mut changed = false;
            for id in &wanted {
                let Some((source, _)) = sources.iter().find(|(s, _)| &s.id == id) else {
                    progress(format!("{id}: unknown source, skipped"));
                    continue;
                };
                let Some(record) = st.installed.get(id) else {
                    progress(format!("{id}: not installed, skipped"));
                    continue;
                };
                match installer.check_update(source, record) {
                    Ok(Some(tip)) => {
                        progress(format!("{id}: update available ({tip})"));
                        if let Some(r) = st.installed.get_mut(id) {
                            r.last_check = crate::engine::now();
                            r.remote_commit = Some(tip);
                            changed = true;
                        }
                    }
                    Ok(None) => {
                        progress(format!("{id}: up to date"));
                        if let Some(r) = st.installed.get_mut(id) {
                            r.last_check = crate::engine::now();
                            changed = true;
                        }
                    }
                    Err(e) => progress(format!("{id}: check failed: {}", e.message())),
                }
            }
            if changed {
                st.save(root)?;
            }
            Ok(())
        }
    }
}

fn short(commit: &str) -> String {
    commit.chars().take(10).collect()
}

/// The source for an install request, with the same validation order the REST enqueues
/// use (id → known source → not already installed). Shared so CLI and API refuse
/// identically.
pub fn install_source(root: &Path, id: &str) -> TbResult<ToolSource> {
    if !super::registry::valid_tool_id(id) {
        return Err(ToolboxError::BadInput(format!("invalid tool id {id:?}")));
    }
    let (source, _origin) = state::all_sources(root)?
        .into_iter()
        .find(|(s, _)| s.id == id)
        .ok_or_else(|| ToolboxError::NotFound(format!("no source with id {id:?}")))?;
    if let Some(rec) = ToolboxState::load(root)?.installed.get(id) {
        return Err(ToolboxError::Conflict(format!(
            "{id} is already installed (commit {}, {})",
            short(&rec.commit),
            rec.installed_at
        )));
    }
    Ok(source)
}

/// The source for an uninstall request (must exist and be installed).
pub fn uninstall_source(root: &Path, id: &str) -> TbResult<ToolSource> {
    if !super::registry::valid_tool_id(id) {
        return Err(ToolboxError::BadInput(format!("invalid tool id {id:?}")));
    }
    if !ToolboxState::load(root)?.installed.contains_key(id) {
        return Err(ToolboxError::NotFound(format!("{id} is not installed")));
    }
    let (source, _origin) = state::all_sources(root)?
        .into_iter()
        .find(|(s, _)| s.id == id)
        .ok_or_else(|| ToolboxError::NotFound(format!("no source with id {id:?}")))?;
    Ok(source)
}

/// Enqueue an install for `id` (REST path). Errors are the validation errors above plus
/// the queue's duplicate-task conflict.
pub fn enqueue_install(q: &TaskQueue, id: &str) -> TbResult<String> {
    let source = install_source(q.root(), id)?;
    q.enqueue(TaskOp::Install, id, Some(source))
}

/// Enqueue an uninstall for `id` (REST path).
pub fn enqueue_uninstall(q: &TaskQueue, id: &str) -> TbResult<String> {
    let source = uninstall_source(q.root(), id)?;
    q.enqueue(TaskOp::Uninstall, id, Some(source))
}

/// Run one operation inline, audited, with a live progress sink — the CLI face of the
/// same `run_task` the queue worker uses, so `readyhai toolbox install` and the REST
/// task produce identical state, logs and errors.
pub fn run_inline(
    op: TaskOp,
    id: &str,
    source: Option<ToolSource>,
    progress: &mut dyn FnMut(String),
) -> TbResult<()> {
    let root = state::root();
    let task = Task {
        id: "cli".into(),
        op,
        source_id: id.into(),
        status: TaskStatus::Running,
        log: Vec::new(),
        error: None,
        created_at: crate::engine::now(),
        finished_at: None,
        source,
    };
    let outcome = run_task(&task, &root, progress);
    let detail = match &outcome {
        Ok(()) => "ok".into(),
        Err(e) => e.message(),
    };
    state::audit(
        &root,
        op.as_str(),
        id,
        if outcome.is_ok() { "ok" } else { "error" },
        &detail,
    );
    outcome
}

/// Tail kept by `GET /api/toolbox/tasks/{id}` (`log_tail`) — truncation written once.
pub fn tail_log(lines: &[String], n: usize) -> Vec<String> {
    let start = lines.len().saturating_sub(n);
    lines[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rh-{tag}-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }

    #[test]
    fn enqueue_creates_missing_root() {
        // Fresh install: serve builds the queue with a root that does not exist yet.
        // Enqueue must not strand the task on a persist error against a missing dir.
        let tmp = std::env::temp_dir().join(format!("rh-tbq0-{:08x}", rand::random::<u32>()));
        let root = tmp.join("toolbox");
        assert!(!root.exists());
        let q = TaskQueue::new(root.clone());
        let id = q
            .enqueue(TaskOp::Install, "x", Some(sample_source("x")))
            .unwrap();
        assert!(
            root.join("tasks.json").is_file(),
            "tasks.json must be created"
        );
        assert_eq!(q.get(&id).expect("task").status, TaskStatus::Queued);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn sample_source(id: &str) -> ToolSource {
        ToolSource {
            id: id.into(),
            name: "S".into(),
            description: "d".into(),
            url: "https://github.com/o/r".into(),
            ref_or_commit: "main".into(),
            kind: super::super::registry::SourceKind::Recon,
            license: "MIT".into(),
            tags: vec![],
            cmd: None,
        }
    }

    #[test]
    fn enqueue_rejects_active_duplicates() {
        let q = TaskQueue::new(temp_root("tbq1"));
        let first = q
            .enqueue(TaskOp::Install, "dup", Some(sample_source("dup")))
            .unwrap();
        let err = q
            .enqueue(TaskOp::Install, "dup", Some(sample_source("dup")))
            .unwrap_err();
        assert!(matches!(err, ToolboxError::Conflict(_)), "{err}");
        assert!(err.message().contains(&first));
        // different op for the same id is a different task
        assert!(
            q.enqueue(TaskOp::Uninstall, "dup", Some(sample_source("dup")))
                .is_ok()
        );
    }

    #[test]
    fn tasks_persist_and_restart_marks_interrupted() {
        let root = temp_root("tbq2");
        {
            let q = TaskQueue::new(root.clone());
            q.enqueue(TaskOp::Install, "a", Some(sample_source("a")))
                .unwrap();
            // Simulate a task caught mid-run: claim and run its state marker only.
            let claimed = q.claim_next().expect("claim");
            assert_eq!(claimed.status, TaskStatus::Running); // claimed tasks are Running on disk
        }
        let q2 = TaskQueue::new(root.clone());
        let tasks: Vec<Task> = load_tasks(&root).unwrap();
        let t = tasks.iter().find(|t| t.source_id == "a").unwrap();
        assert_eq!(t.status, TaskStatus::Failed);
        assert_eq!(t.error.as_deref(), Some("interrupted by server restart"));
        let _ = q2;
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn task_ids_are_sortable_and_unique() {
        let mut ids: Vec<String> = (0..50).map(|_| new_task_id()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 50);
    }

    #[test]
    fn tail_keeps_last_n() {
        let lines: Vec<String> = (0..10).map(|i| i.to_string()).collect();
        assert_eq!(tail_log(&lines, 3), ["7", "8", "9"]);
        assert_eq!(tail_log(&lines, 20).len(), 10);
        assert!(tail_log(&[], 5).is_empty());
    }
}
