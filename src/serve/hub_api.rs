//! HTTP handlers for the distributed hub: job submission for operators, plus the claim /
//! renew / complete / fail contract for pull-mode workers.
//!
//! Authorization lives entirely in the RBAC middleware (`rbac::action_for` +
//! `rbac::WORKER_PATHS`): the `/api/worker/*` routes are `Action::Work`, which only the
//! scoped `worker` role (or break-glass Admin) satisfies. These handlers therefore never
//! inspect credentials — they only ever see the *worker id* a caller claims, which the
//! store uses to check lease ownership.

use super::guards::{err, offload};
use super::hub::{self, CompleteJob, FailJob, HubError, JobStatus, JobStore, MAX_CLAIM_WAIT_SECS};
use super::types::{App, Principal};
use axum::Extension;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

pub fn map_hub_err(e: HubError) -> Response {
    let code = match e {
        HubError::BadRequest(_) => StatusCode::BAD_REQUEST,
        HubError::Forbidden(_) => StatusCode::FORBIDDEN,
        HubError::NotFound(_) => StatusCode::NOT_FOUND,
        HubError::Conflict(_) => StatusCode::CONFLICT,
        HubError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.to_string())
}

fn parse_status(raw: Option<&str>) -> Result<Option<JobStatus>, Response> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    // `JobStatus` is `snake_case` in serde, so the same spelling the API emits is the
    // spelling it accepts — no second mapping to keep in sync.
    let v: JobStatus = serde_json::from_value(Value::String(raw.to_string())).map_err(|_| {
        err(
            StatusCode::BAD_REQUEST,
            "status must be pending|claimed|done|failed|cancelled",
        )
    })?;
    Ok(Some(v))
}

/// `POST /api/jobs` — submit one scan job for any suitably-labelled worker to run.
///
/// The hub does NOT run the scope precheck: it cannot know which worker will take the job,
/// and every worker applies its OWN scope file. The hub validates the request's *shape*
/// only (`hub::JobRequest::validate`) — see `docs/distributed.md` for why that is the
/// correct trust boundary rather than a gap.
pub async fn api_jobs_create(
    State(app): State<Arc<App>>,
    Extension(who): Extension<Principal>,
    Json(body): Json<hub::SubmitJob>,
) -> Response {
    let store: Arc<JobStore> = app.jobs.clone();
    let name = who.name.clone();
    match offload(move || store.submit(body, &name)).await {
        Ok(Ok(job)) => {
            let state = job.status.as_str().to_string();
            (
                StatusCode::ACCEPTED,
                Json(json!({"job": hub::job_json_detail(&job), "state": state})),
            )
                .into_response()
        }
        Ok(Err(e)) => map_hub_err(e),
        Err(r) => r,
    }
}

/// `POST /api/jobs/batch` — submit many jobs at once (the hub-side twin of
/// `readyhai scan --batch`). Partial by design: each row answers on its own, so one bad
/// target never loses the other submissions.
#[derive(Deserialize)]
pub struct BatchJobsBody {
    pub jobs: Vec<hub::SubmitJob>,
}

pub async fn api_jobs_batch(
    State(app): State<Arc<App>>,
    Extension(who): Extension<Principal>,
    Json(body): Json<BatchJobsBody>,
) -> Response {
    if body.jobs.is_empty() {
        return err(StatusCode::BAD_REQUEST, "jobs must not be empty");
    }
    if body.jobs.len() > 200 {
        return err(StatusCode::BAD_REQUEST, "at most 200 jobs per batch");
    }
    let store: Arc<JobStore> = app.jobs.clone();
    let name = who.name.clone();
    match offload(move || {
        let rows: Vec<Value> = body
            .jobs
            .into_iter()
            .map(|j| match store.submit(j, &name) {
                Ok(job) => json!({"job": hub::job_json_detail(&job), "state": job.status.as_str()}),
                Err(e) => json!({"error": e.to_string(), "state": "rejected"}),
            })
            .collect();
        rows
    })
    .await
    {
        Ok(rows) => {
            let accepted = rows.iter().filter(|r| r["error"].is_null()).count();
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "accepted": accepted,
                    "rejected": rows.len() - accepted,
                    "jobs": rows,
                })),
            )
                .into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct JobListQuery {
    #[serde(default)]
    pub status: Option<String>,
}

/// `GET /api/jobs` — the hub's job list (newest first) plus its counters.
pub async fn api_jobs_list(State(app): State<Arc<App>>, Query(q): Query<JobListQuery>) -> Response {
    let status = match parse_status(q.status.as_deref()) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let store = app.jobs.clone();
    match offload(move || {
        let jobs: Vec<Value> = store
            .list(status)
            .iter()
            .map(hub::job_json_detail)
            .collect();
        json!({"jobs": jobs, "stats": store.stats()})
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// `GET /api/jobs/{id}` — one job, including its error and lease state.
pub async fn api_job_get(State(app): State<Arc<App>>, Path(id): Path<String>) -> Response {
    let store = app.jobs.clone();
    match offload(move || store.get(&id)).await {
        Ok(Some(job)) => Json(hub::job_json_detail(&job)).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "no such job"),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct CancelJobBody {
    pub id: String,
}

/// `POST /api/jobs/cancel` — operator override. The hub cannot stop a worker's process; it
/// marks the job cancelled so it stops being handed out and a late result is refused.
pub async fn api_jobs_cancel(
    State(app): State<Arc<App>>,
    Json(body): Json<CancelJobBody>,
) -> Response {
    let store = app.jobs.clone();
    match offload(move || store.cancel(&body.id)).await {
        Ok(Ok(job)) => Json(hub::job_json_detail(&job)).into_response(),
        Ok(Err(e)) => map_hub_err(e),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------- worker contract

/// Worker identity and advertised labels. Accepted as query parameters (the long-poll
/// claim) and as a JSON body (the transitions, and a claim variant that keeps the worker id
/// out of access logs).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct WorkerIdentity {
    pub worker: String,
    /// `k=v,k=v` — capabilities this worker offers, matched against a job's `requires`.
    #[serde(default)]
    pub labels: Option<String>,
}

/// `env=staging,arch=x86` -> map. Malformed or oversize pairs are dropped rather than
/// rejected, because one bad label must not stop a worker from claiming anything.
pub fn parse_labels(raw: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.unwrap_or_default().split(',') {
        if let Some((k, v)) = pair.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if !k.is_empty() && !v.is_empty() && k.len() <= 128 && v.len() <= 256 {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

#[derive(Deserialize)]
pub struct ClaimQuery {
    #[serde(flatten)]
    pub identity: WorkerIdentity,
    /// Seconds to hold the request open waiting for a job. Absent/0 answers immediately, so
    /// a human probing the endpoint is not left hanging.
    #[serde(default)]
    pub wait: Option<u64>,
    /// Jobs the worker may hold at once (its `--concurrency`). Advertised only: the hub
    /// claims FIFO regardless today; 1..=16 clamped, absent = unknown (older workers).
    #[serde(default)]
    pub capacity: Option<u32>,
}

/// `GET /api/worker/claim?worker=w1&labels=env=staging&wait=20` — `204` when there is
/// nothing for this worker, `200` with the job and its lease otherwise.
pub async fn api_worker_claim(
    State(app): State<Arc<App>>,
    Query(q): Query<ClaimQuery>,
) -> Response {
    claim_now(&app, &q.identity, q.wait.unwrap_or(0), q.capacity).await
}

/// `POST /api/worker/jobs/claim` — the same contract with the identity in the body.
pub async fn api_worker_claim_post(
    State(app): State<Arc<App>>,
    Json(q): Json<ClaimQuery>,
) -> Response {
    claim_now(&app, &q.identity, q.wait.unwrap_or(0), q.capacity).await
}

async fn claim_now(
    app: &Arc<App>,
    identity: &WorkerIdentity,
    wait: u64,
    capacity: Option<u32>,
) -> Response {
    if !hub::valid_worker_id(&identity.worker) {
        return err(
            StatusCode::BAD_REQUEST,
            "worker must be 1-128 characters of [A-Za-z0-9._:-]",
        );
    }
    // Capacity is honesty, not scheduling: the claim path stays FIFO, but the hub says once
    // (per change) what each worker advertises, so operators can see --concurrency in effect.
    if let Some(c) = capacity {
        note_capacity(&identity.worker, c.min(16));
    }
    let wait = wait.min(MAX_CLAIM_WAIT_SECS);
    let store = app.jobs.clone();
    let worker = identity.worker.clone();
    let labels = parse_labels(identity.labels.as_deref());

    // One immediate attempt: the common case must not pay for a timer.
    let first = {
        let store = store.clone();
        let worker = worker.clone();
        let labels = labels.clone();
        tokio::task::spawn_blocking(move || store.claim(&worker, &labels)).await
    };
    if let Ok(Some(claim)) = first {
        return claim_response(claim);
    }
    if wait == 0 {
        return StatusCode::NO_CONTENT.into_response();
    }

    // Long poll: sleep until the store signals new work, bounded by `wait` overall. The
    // signal wakes a burst of workers; only one gets the job, so the loop re-checks.
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(wait);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return StatusCode::NO_CONTENT.into_response();
        }
        let _ = tokio::time::timeout(remaining, store.wait_for_work()).await;
        let s2 = store.clone();
        let w2 = worker.clone();
        let l2 = labels.clone();
        match tokio::task::spawn_blocking(move || s2.claim(&w2, &l2)).await {
            Ok(Some(claim)) => return claim_response(claim),
            Ok(None) => continue,
            Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "hub internal error"),
        }
    }
}

fn claim_response(claim: hub::Claim) -> Response {
    let mut job = hub::job_json(&claim.job);
    // The worker needs to know when to renew; without this it cannot tell a 5-minute lease
    // from a 4-hour one and would either spam renewals or lose the job mid-scan.
    job["lease_expires_at"] = json!(claim.lease_expires_at);
    job["renew_after_secs"] = json!((claim.job.lease_secs / 2).max(15));
    (StatusCode::OK, Json(job)).into_response()
}

#[derive(Debug, Clone, Deserialize)]
pub struct RenewBody {
    #[serde(flatten)]
    pub identity: WorkerIdentity,
    pub job_id: String,
    #[serde(default)]
    pub lease_secs: Option<u64>,
}

/// `POST /api/worker/jobs/renew`
pub async fn api_worker_renew(
    State(app): State<Arc<App>>,
    Json(body): Json<RenewBody>,
) -> Response {
    let store = app.jobs.clone();
    match offload(move || store.renew(&body.job_id, &body.identity.worker, body.lease_secs)).await {
        Ok(Ok(job)) => Json(json!({
            "id": job.id,
            "status": job.status.as_str(),
            "lease_expires_at": job.lease_expires_at,
        }))
        .into_response(),
        Ok(Err(e)) => map_hub_err(e),
        Err(r) => r,
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CompleteBody {
    #[serde(flatten)]
    pub identity: WorkerIdentity,
    pub job_id: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub findings: Option<usize>,
}

/// `POST /api/worker/jobs/complete` — the worker finished and has a verdict.
pub async fn api_worker_complete(
    State(app): State<Arc<App>>,
    Json(body): Json<CompleteBody>,
) -> Response {
    let store = app.jobs.clone();
    let payload = CompleteJob {
        run_id: body.run_id,
        verdict: body.verdict,
        summary: body.summary,
        findings: body.findings,
    };
    match offload(move || store.complete(&body.job_id, &body.identity.worker, payload)).await {
        Ok(Ok(job)) => Json(hub::job_json(&job)).into_response(),
        Ok(Err(e)) => map_hub_err(e),
        Err(r) => r,
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct FailBody {
    #[serde(flatten)]
    pub identity: WorkerIdentity,
    pub job_id: String,
    pub error: String,
    #[serde(default = "default_true")]
    pub retry: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /api/worker/jobs/fail` — the worker could not do it. `retry: true` puts the job
/// back for another worker when it has attempts left.
pub async fn api_worker_fail(State(app): State<Arc<App>>, Json(body): Json<FailBody>) -> Response {
    let store = app.jobs.clone();
    let payload = FailJob {
        error: body.error,
        retry: body.retry,
    };
    match offload(move || store.fail(&body.job_id, &body.identity.worker, payload)).await {
        Ok(Ok(job)) => Json(hub::job_json(&job)).into_response(),
        Ok(Err(e)) => map_hub_err(e),
        Err(r) => r,
    }
}

/// `GET /api/worker/status` — queued work plus governor state: what a worker logs and what
/// answers "why is my worker idle?". Read (not Work), so operators can see it too.
pub async fn api_worker_status(State(app): State<Arc<App>>) -> Response {
    let jobs = app.jobs.clone();
    let gov = app.governor.clone();
    match offload(move || json!({"jobs": jobs.stats(), "governor": gov.stats()})).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// Log each worker's advertised capacity only when it CHANGES (or is first seen): claim is a
/// long-poll loop, and per-claim lines would bury the log without adding information.
fn note_capacity(worker: &str, capacity: u32) {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    static SEEN: Mutex<Option<BTreeMap<String, u32>>> = Mutex::new(None);
    if let Ok(mut guard) = SEEN.lock() {
        let map = guard.get_or_insert_with(BTreeMap::new);
        if map.get(worker) != Some(&capacity) {
            map.insert(worker.to_string(), capacity);
            eprintln!("hub: worker {worker} advertised capacity {capacity}");
        }
    }
}
