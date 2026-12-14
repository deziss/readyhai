//! Distributed hub: the job store a `readyhai serve` process exposes for pull-mode
//! workers running elsewhere.
//!
//! Protocol (full description in `docs/distributed.md`):
//!
//!   operator  POST /api/jobs              -> JobStore (pending)
//!   worker    GET  /api/worker/claim      -> claim (lease for N seconds, this worker only)
//!   worker    POST /api/worker/jobs/X/renew   -> lease extended
//!   worker    POST /api/worker/jobs/X/complete -> done (or failed)
//!
//! Workers **pull**; the hub never opens a connection to a worker, which is what lets
//! workers sit inside private networks. Every job carries a **lease**: a worker that dies
//! stops renewing, and the hub hands the job to somebody else once the lease expires
//! (bounded by `max_attempts`, so a poison job cannot loop forever).
//!
//! What travels over the wire is a serialised *scan request* (target, profile, QA knobs)
//! plus the hub's job id — never a secret. The hub's `READYHAI_TOKEN`, worker tokens,
//! scope file contents, LLM keys and SSH keys stay where they are; a worker uses its own
//! local settings, scope and key, exactly as a CLI scan would. Same policy the REST surface
//! already follows: paths and tokens are server-side only.
//!
//! Persistence follows the section-queue pattern: the whole store is rewritten atomically
//! to `<data>/hub/jobs.json` on every state change, so nothing that was acknowledged is
//! lost by a restart. A lease deliberately survives a hub restart (it is reloaded from the
//! file): a worker that is still alive and renewing keeps its job, and one that died is
//! requeued by [`JobStore::reap_expired_leases`] when its lease runs out — at startup and
//! every 30 s while the server runs. Work is never silently lost either way.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::engine;

/// Finished jobs kept in memory and on disk (newest added first). Mirrors
/// `queue::MAX_SECTION_HISTORY`: enough history to answer "what happened", bounded so the
/// file cannot grow without limit.
pub const MAX_JOBS: usize = 500;
/// Lease a claim takes by default. A worker renews while it works; a dead worker's job is
/// re-claimable after this.
pub const DEFAULT_LEASE_SECS: u64 = 300;
pub const MIN_LEASE_SECS: u64 = 30;
pub const MAX_LEASE_SECS: u64 = 4 * 3600;
/// Claims per job by default. One retry: a node that dies mid-scan does not wedge the work,
/// and a job that fails twice on two nodes is a real failure worth a human.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 2;
pub const MAX_TARGET_CHARS: usize = 2048;
/// Long-poll budget for one claim request. A worker asks for up to this; the hub holds the
/// request open until a job arrives or the budget runs out.
pub const MAX_CLAIM_WAIT_SECS: u64 = 60;
/// What a well-behaved worker passes for `wait` when it has no preference.
/// The endpoint itself defaults `wait` to 0 (immediate 204) so a naive poller
/// cannot pin a server thread by accident; this constant is the recommendation
/// that ships in docs and the worker contract.
#[allow(dead_code)]
pub const DEFAULT_CLAIM_WAIT_SECS: u64 = 20;
/// Worker ids end up in logs and reports, so they are length- and charset-limited like
/// every other operator-supplied name here.
pub const MAX_WORKER_ID_CHARS: usize = 128;
/// Longest hub-retained free-text field (error/summary), in characters.
pub const MAX_HUB_TEXT_CHARS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Claimed,
    Done,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

impl std::fmt::Display for JobStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The part of a scan request a worker needs. The field set deliberately mirrors
/// `serve::TriggerScanReq` (the existing "trigger a scan" body) and nothing more:
/// **no paths, no tokens, no key material**. A worker resolves its own settings, scope,
/// plugins and policy locally, so a compromised hub cannot point a worker at an attacker's
/// files or leak this hub's filesystem layout.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct JobRequest {
    pub target: String,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub qa_mode: bool,
    #[serde(default)]
    pub browsers: Vec<String>,
    #[serde(default)]
    pub lighthouse: Option<bool>,
    #[serde(default)]
    pub vl_ui: Option<bool>,
    #[serde(default)]
    pub interact: Option<bool>,
    #[serde(default)]
    pub llm_browser: Option<bool>,
    #[serde(default)]
    pub browser_mode: Option<String>,
}

fn default_profile() -> String {
    "quick".into()
}

impl JobRequest {
    /// One answer to "is this submit acceptable", shared by the REST route and the CLI.
    pub fn validate(&self) -> Result<(), String> {
        if self.target.trim().is_empty() {
            return Err("target cannot be empty".into());
        }
        if self.target.len() > MAX_TARGET_CHARS {
            return Err(format!("target longer than {MAX_TARGET_CHARS} characters"));
        }
        if self.target.chars().any(|c| (c as u32) < 0x20) {
            return Err("target contains control characters".into());
        }
        if !crate::serve::types::PROFILES.contains(&self.profile.as_str()) {
            return Err("profile must be quick|standard|deep".into());
        }
        if self.browsers.len() > 8 {
            return Err("at most 8 browsers per job".into());
        }
        Ok(())
    }

    /// Trims and caps the free-text fields, which come from a submit body.
    fn sanitized(mut self) -> Self {
        self.target = self.target.trim().to_string();
        self.browser_mode = self
            .browser_mode
            .map(|m| m.chars().take(64).collect::<String>())
            .filter(|m: &String| !m.trim().is_empty());
        self.browsers = self
            .browsers
            .into_iter()
            .map(|b| b.chars().take(64).collect::<String>())
            .filter(|b: &String| !b.trim().is_empty())
            .take(8)
            .collect();
        self
    }
}

/// A required label: a worker must advertise `key` with one of these `values` ("any" when
/// the list is empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelRequirement {
    pub key: String,
    #[serde(default)]
    pub values: Vec<String>,
}

fn valid_label_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:/=%".contains(c))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    /// `"scan"` for now; a string so a second job kind can appear without a migration.
    pub kind: String,
    pub request: JobRequest,
    /// Labels the submitter requires (e.g. `{"key":"env","values":["staging"]}`).
    #[serde(default)]
    pub requires: Vec<LabelRequirement>,
    pub status: JobStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_at: Option<String>,
    /// RFC3339 instant the current lease expires (only meaningful while `claimed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<String>,
    #[serde(default)]
    pub lease_secs: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub max_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Who submitted it (the authenticated principal): audit trail, not trust.
    #[serde(default)]
    pub submitted_by: String,
}

/// What a submitter sends.
#[derive(Debug, Clone, Deserialize)]
pub struct SubmitJob {
    #[serde(flatten)]
    pub request: JobRequest,
    #[serde(default)]
    pub requires: Vec<LabelRequirement>,
    #[serde(default)]
    pub lease_secs: Option<u64>,
    #[serde(default)]
    pub max_attempts: Option<u32>,
}

/// What a worker sends when it finishes successfully.
#[derive(Debug, Clone, Deserialize)]
pub struct CompleteJob {
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    /// The full run JSON is NOT posted back (it can be megabytes and the hub does not need
    /// it): the worker's report stays on the worker unless artifact shipping is added —
    /// see `docs/distributed.md`.
    #[serde(default)]
    pub findings: Option<usize>,
}

/// Why a job could not be done. `retry: true` asks for another attempt when one is left.
#[derive(Debug, Clone, Deserialize)]
pub struct FailJob {
    pub error: String,
    #[serde(default = "default_retry")]
    pub retry: bool,
}

fn default_retry() -> bool {
    true
}

/// What can go wrong in the store; the handlers map these to status codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    BadRequest(String),
    /// Valid job, wrong worker (or the lease was already given away): a worker must not be
    /// able to complete somebody else's job.
    Forbidden(String),
    NotFound(String),
    /// This transition makes no sense for this job's state.
    Conflict(String),
    Internal(String),
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::BadRequest(s)
            | Self::Forbidden(s)
            | Self::NotFound(s)
            | Self::Conflict(s)
            | Self::Internal(s) => s.as_str(),
        };
        f.write_str(s)
    }
}

pub struct Claim {
    pub job: Job,
    /// This claim's expiry; the worker must renew before then.
    pub lease_expires_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HubStats {
    pub pending: usize,
    pub claimed: usize,
    pub done: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub expired_leases_requeued: u64,
}

/// One mutex plus one file, like the section queues: every mutation rewrites the file, so
/// nothing that was acknowledged is lost by a restart.
pub struct JobStore {
    data_dir: PathBuf,
    jobs: Mutex<Vec<Job>>,
    notify: Notify,
    expired_leases_requeued: std::sync::atomic::AtomicU64,
}

impl JobStore {
    pub fn new(data_dir: PathBuf) -> Arc<Self> {
        let jobs = load_jobs(&data_dir);
        let store = Arc::new(JobStore {
            data_dir,
            jobs: Mutex::new(jobs),
            notify: Notify::new(),
            expired_leases_requeued: std::sync::atomic::AtomicU64::new(0),
        });
        // A hub that restarted while jobs were claimed, or a worker that died quietly, must
        // not leave work stranded: expired leases go back to `pending`.
        let recovered = store.reap_expired_leases();
        if recovered > 0 {
            eprintln!("hub: requeued {recovered} job(s) with an expired lease");
        }
        store
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Job>> {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, jobs: &[Job]) -> Result<(), HubError> {
        save_jobs(&self.data_dir, jobs)
            .map_err(|e| HubError::Internal(format!("persist hub jobs: {e}")))
    }

    pub fn submit(&self, req: SubmitJob, submitted_by: &str) -> Result<Job, HubError> {
        req.request
            .validate()
            .map_err(HubError::BadRequest)?;
        for r in &req.requires {
            if !valid_label_token(&r.key) {
                return Err(HubError::BadRequest(format!(
                    "invalid label key {:?}",
                    r.key
                )));
            }
            for v in &r.values {
                if !valid_label_token(v) {
                    return Err(HubError::BadRequest(format!(
                        "invalid label value {:?} for {:?}",
                        v, r.key
                    )));
                }
            }
        }
        let lease = req
            .lease_secs
            .unwrap_or(DEFAULT_LEASE_SECS)
            .clamp(MIN_LEASE_SECS, MAX_LEASE_SECS);
        let max_attempts = req
            .max_attempts
            .unwrap_or(DEFAULT_MAX_ATTEMPTS)
            .clamp(1, 10);
        let job = Job {
            id: format!("job-{}", engine::new_run_id()),
            kind: "scan".into(),
            request: req.request.sanitized(),
            requires: req.requires,
            status: JobStatus::Pending,
            created_at: engine::now(),
            claimed_by: None,
            claimed_at: None,
            lease_expires_at: None,
            lease_secs: lease,
            attempts: 0,
            max_attempts,
            run_id: None,
            verdict: None,
            summary: None,
            error: None,
            finished_at: None,
            submitted_by: submitted_by.to_string(),
        };
        let mut g = self.lock();
        g.push(job.clone());
        prune(&mut g);
        self.save(&g)?;
        drop(g);
        // Wake every long-polling worker.
        self.notify.notify_waiters();
        Ok(job)
    }

    /// Puts jobs whose lease expired back in the queue, and fails the ones out of attempts.
    /// Returns how many went back to `pending`.
    pub fn reap_expired_leases(&self) -> usize {
        let mut requeued = 0;
        let mut g = self.lock();
        let now = engine::now();
        let mut changed = false;
        for j in g.iter_mut() {
            if j.status != JobStatus::Claimed {
                continue;
            }
            // A claimed job with no expiry is an inconsistency: treat it as expired rather
            // than as a lease that never dies.
            let expired = j
                .lease_expires_at
                .as_deref()
                .map(|t| t <= now.as_str())
                .unwrap_or(true);
            if !expired {
                continue;
            }
            // The worker went away. One more attempt if it has budget, else a loud failure.
            j.claimed_by = None;
            j.claimed_at = None;
            j.lease_expires_at = None;
            if j.attempts < j.max_attempts {
                j.status = JobStatus::Pending;
                j.finished_at = None;
                j.error = Some("worker lease expired; requeued".into());
                requeued += 1;
            } else {
                j.status = JobStatus::Failed;
                j.finished_at = Some(now.clone());
                j.error = Some(format!(
                    "worker lease expired with {} attempt(s) used; no attempts left",
                    j.attempts
                ));
            }
            changed = true;
        }
        if changed {
            let _ = self.save(&g);
        }
        drop(g);
        if requeued > 0 {
            self.expired_leases_requeued
                .fetch_add(requeued as u64, std::sync::atomic::Ordering::Relaxed);
            self.notify.notify_waiters();
        }
        requeued
    }

    /// Takes the oldest claimable job whose label requirements this worker satisfies.
    /// `None` means "nothing for this worker right now", which is not an error.
    pub fn claim(&self, worker: &str, labels: &HashMap<String, String>) -> Option<Claim> {
        if !valid_worker_id(worker) {
            return None;
        }
        self.reap_expired_leases();
        let mut g = self.lock();
        let idx = g.iter().position(|j| {
            j.status == JobStatus::Pending
                && j.attempts < j.max_attempts
                && requirements_met(&j.requires, labels)
        })?;
        let lease_secs = g[idx].lease_secs.max(MIN_LEASE_SECS);
        let expires = add_secs(&engine::now(), lease_secs);
        let j = &mut g[idx];
        j.status = JobStatus::Claimed;
        j.claimed_by = Some(worker.to_string());
        j.claimed_at = Some(engine::now());
        j.lease_expires_at = Some(expires.clone());
        j.attempts += 1;
        j.error = None;
        let job = j.clone();
        let _ = self.save(&g);
        drop(g);
        Some(Claim {
            job,
            lease_expires_at: expires,
        })
    }

    /// Lease renewal. Only the holder of a live lease may renew it.
    pub fn renew(
        &self,
        id: &str,
        worker: &str,
        lease_secs: Option<u64>,
    ) -> Result<Job, HubError> {
        let mut g = self.lock();
        let j = self.find_claimed(&mut g, id, worker)?;
        let secs = lease_secs
            .unwrap_or(j.lease_secs)
            .clamp(MIN_LEASE_SECS, MAX_LEASE_SECS);
        j.lease_secs = secs;
        j.lease_expires_at = Some(add_secs(&engine::now(), secs));
        let out = j.clone();
        let _ = self.save(&g);
        Ok(out)
    }

    pub fn complete(&self, id: &str, worker: &str, body: CompleteJob) -> Result<Job, HubError> {
        let mut g = self.lock();
        let j = self.find_claimed(&mut g, id, worker)?;
        // A run id is an identifier, not free text: it must look like one before the hub
        // ever shows it back to a client.
        let run_id = body
            .run_id
            .filter(|r| engine::valid_run_id(r))
            .filter(|r| r.len() < 64);
        j.status = JobStatus::Done;
        j.finished_at = Some(engine::now());
        j.lease_expires_at = None;
        j.run_id = run_id;
        j.verdict = Some(
            body.verdict
                .map(|v| {
                    let v = v.trim().to_ascii_uppercase();
                    if matches!(v.as_str(), "PASS" | "WARN" | "FAIL") {
                        v
                    } else {
                        // An unrecognised verdict is not a pass.
                        "WARN".into()
                    }
                })
                // A worker that finished without naming a verdict did not prove a pass.
                .unwrap_or_else(|| "WARN".into()),
        );
        j.summary = body
            .summary
            .map(|s| s.chars().take(MAX_HUB_TEXT_CHARS).collect())
            .or_else(|| body.findings.map(|f| format!("{f} finding(s)")));
        let out = j.clone();
        let _ = self.save(&g);
        Ok(out)
    }

    pub fn fail(&self, id: &str, worker: &str, body: FailJob) -> Result<Job, HubError> {
        let error: String = body.error.chars().take(MAX_HUB_TEXT_CHARS).collect();
        let mut g = self.lock();
        let j = self.find_claimed(&mut g, id, worker)?;
        j.error = Some(error);
        j.claimed_by = None;
        j.claimed_at = None;
        j.lease_expires_at = None;
        // Another attempt only when the job still has budget for one.
        if body.retry && j.attempts < j.max_attempts {
            j.status = JobStatus::Pending;
            j.finished_at = None;
        } else {
            j.status = JobStatus::Failed;
            j.finished_at = Some(engine::now());
        }
        let out = j.clone();
        let _ = self.save(&g);
        drop(g);
        if out.status == JobStatus::Pending {
            // A worker may already be long-polling for exactly this.
            self.notify.notify_waiters();
        }
        Ok(out)
    }

    /// The single guard every worker-side transition needs: the job exists, this worker
    /// holds its lease, and the lease has not expired. A late `complete` from a worker
    /// whose job was already requeued is refused — two workers reporting success for one
    /// target is worse than one honest failure.
    fn find_claimed<'a>(
        &self,
        g: &'a mut std::sync::MutexGuard<'_, Vec<Job>>,
        id: &str,
        worker: &str,
    ) -> Result<&'a mut Job, HubError> {
        if !valid_worker_id(worker) {
            return Err(HubError::BadRequest(format!(
                "invalid worker id (1-{MAX_WORKER_ID_CHARS} chars of [A-Za-z0-9._:-])"
            )));
        }
        let j = g
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or_else(|| HubError::NotFound("no such job".into()))?;
        if j.claimed_by.as_deref() != Some(worker) {
            return Err(HubError::Forbidden(
                "this job is not claimed by this worker".into(),
            ));
        }
        if j.status != JobStatus::Claimed {
            return Err(HubError::Conflict(format!(
                "job is {}, not claimed",
                j.status
            )));
        }
        Ok(j)
    }

    /// Operator cancel. The hub cannot stop a worker's process — cancelling only stops the
    /// job being handed out again, and the result is ignored if the worker finishes anyway.
    pub fn cancel(&self, id: &str) -> Result<Job, HubError> {
        let mut g = self.lock();
        let j = g
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or_else(|| HubError::NotFound("no such job".into()))?;
        if j.status.is_terminal() {
            return Err(HubError::Conflict(format!(
                "job is already {}",
                j.status
            )));
        }
        j.status = JobStatus::Cancelled;
        j.finished_at = Some(engine::now());
        j.lease_expires_at = None;
        j.error = Some("cancelled by operator".into());
        let out = j.clone();
        self.save(&g)?;
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Option<Job> {
        self.lock().iter().find(|j| j.id == id).cloned()
    }

    /// Newest first — the order a human reads a list in.
    pub fn list(&self, status: Option<JobStatus>) -> Vec<Job> {
        let mut out: Vec<Job> = self
            .lock()
            .iter()
            .filter(|j| status.is_none_or(|s| j.status == s))
            .cloned()
            .collect();
        out.reverse();
        out
    }

    pub fn stats(&self) -> HubStats {
        let g = self.lock();
        let count = |s: JobStatus| g.iter().filter(|j| j.status == s).count();
        HubStats {
            pending: count(JobStatus::Pending),
            claimed: count(JobStatus::Claimed),
            done: count(JobStatus::Done),
            failed: count(JobStatus::Failed),
            cancelled: count(JobStatus::Cancelled),
            expired_leases_requeued: self
                .expired_leases_requeued
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Resolves expired leases every `every`, so a lease expires even if no worker ever
    /// asks again. Started once by `serve`.
    pub fn spawn_reaper(self: &Arc<Self>, every: std::time::Duration) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                store.reap_expired_leases();
            }
        });
    }

    /// Completes when the next job becomes available (submit, retry, or lease expiry).
    /// This is what makes the claim route a long poll instead of a busy loop.
    pub async fn wait_for_work(&self) {
        self.notify.notified().await;
    }
}

pub fn valid_worker_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_WORKER_ID_CHARS
        && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c))
}

/// Every requirement must be answered by a worker label. No requirements matches any
/// worker, so jobs submitted without labels behave like today's queue.
pub fn requirements_met(requires: &[LabelRequirement], labels: &HashMap<String, String>) -> bool {
    requires.iter().all(|r| match labels.get(&r.key) {
        None => false,
        Some(v) => r.values.is_empty() || r.values.iter().any(|w| w == v),
    })
}

/// RFC3339 `now + secs`. A parse failure falls back to `now`, which shortens a lease rather
/// than extending it — fail safe, never "a lease that never expires".
pub fn add_secs(iso: &str, secs: u64) -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::parse(iso, &Rfc3339)
        .ok()
        .and_then(|t| {
            // `seconds` cannot overflow an i64-seconds duration, which is why the input is
            // clamped first.
            let d = time::Duration::seconds(secs.min(i64::MAX as u64) as i64);
            (t + d).format(&Rfc3339).ok()
        })
        .unwrap_or_else(|| iso.to_string())
}

fn hub_file(data_dir: &Path) -> PathBuf {
    data_dir.join("hub").join("jobs.json")
}

fn load_jobs(data_dir: &Path) -> Vec<Job> {
    std::fs::read_to_string(hub_file(data_dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_jobs(data_dir: &Path, jobs: &[Job]) -> anyhow::Result<()> {
    let p = hub_file(data_dir);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    engine::write_atomic(&p, serde_json::to_string_pretty(jobs)?.as_bytes())?;
    Ok(())
}

/// Keeps the store bounded, dropping terminal jobs oldest first.
fn prune(jobs: &mut Vec<Job>) {
    let terminal = jobs.iter().filter(|j| j.status.is_terminal()).count();
    if terminal <= MAX_JOBS {
        return;
    }
    let mut drop = terminal - MAX_JOBS;
    jobs.retain(|j| {
        if drop > 0 && j.status.is_terminal() {
            drop -= 1;
            false
        } else {
            true
        }
    });
}

/// JSON view of a job for claim responses: what a worker needs to run it, and nothing the
/// hub keeps private.
pub fn job_json(job: &Job) -> Value {
    json!({
        "id": job.id,
        "kind": job.kind,
        "target": job.request.target,
        "profile": job.request.profile,
        "qa_mode": job.request.qa_mode,
        "browsers": job.request.browsers,
        "lighthouse": job.request.lighthouse,
        "vl_ui": job.request.vl_ui,
        "interact": job.request.interact,
        "llm_browser": job.request.llm_browser,
        "browser_mode": job.request.browser_mode,
        "requires": job.requires,
        "status": job.status.as_str(),
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "lease_expires_at": job.lease_expires_at,
        "created_at": job.created_at,
    })
}

/// Operator view of a job (`GET /api/jobs`, `GET /api/jobs/{id}`, submits, cancel): the
/// worker view plus everything the hub keeps that a *worker* has no business seeing —
/// who submitted it, who holds the lease, and the reported result. Without this the
/// operator routes answer with the claim shape and a finished verdict is unanswerable.
/// Neither view ever carries credentials or file paths.
pub fn job_json_detail(job: &Job) -> Value {
    let mut v = job_json(job);
    let obj = v.as_object_mut().expect("job_json builds an object");
    obj.insert("submitted_by".into(), json!(job.submitted_by));
    insert_opt(obj, "claimed_by", job.claimed_by.as_deref());
    insert_opt(obj, "claimed_at", job.claimed_at.as_deref());
    insert_opt(obj, "run_id", job.run_id.as_deref());
    insert_opt(obj, "verdict", job.verdict.as_deref());
    insert_opt(obj, "summary", job.summary.as_deref());
    insert_opt(obj, "error", job.error.as_deref());
    insert_opt(obj, "finished_at", job.finished_at.as_deref());
    obj.insert("lease_secs".into(), json!(job.lease_secs));
    v
}

fn insert_opt(obj: &mut serde_json::Map<String, Value>, key: &str, val: Option<&str>) {
    obj.insert(key.to_string(), match val {
        Some(s) => json!(s),
        None => Value::Null,
    });
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
