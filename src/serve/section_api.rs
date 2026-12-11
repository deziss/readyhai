//! HTTP handlers & background dispatchers for per-section task queues, sequence reordering,
//! section-isolated history & reports, and agent-only simultaneous multi-section orchestration.

use super::agent_api::clamp_agent_request;
use super::guards::{err, guard, guard_repo, guard_spec, offload};
use super::queue::{
    ActorKind, EnqueueTaskInput, QueueError, ReorderRequest, SectionId, SectionTask, TaskStatus,
};
use super::settings_api::scan_settings_path;
use super::types::App;
use super::worker::{prepare_scan, run_timeout, write_queued, write_status};
use crate::engine::{self, ScanOpts};
use crate::exploits;
use crate::model::Profile;
use crate::network;
use crate::settings::Settings;
use crate::vulndb::{self, VulnRecord};
use anyhow::{Result, anyhow};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(untagged)]
pub enum EnqueuePayload {
    Batch {
        tasks: Vec<EnqueueTaskInput>,
        #[serde(default)]
        simultaneous: bool,
        actor: Option<ActorKind>,
    },
    Single(EnqueueTaskInput),
}

#[derive(Deserialize)]
pub struct OrchestrateSectionsReq {
    pub target: String,
    #[serde(default)]
    pub sections: Vec<SectionId>,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub directives: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

fn default_profile() -> String {
    "quick".into()
}

fn map_queue_err(e: QueueError) -> Response {
    let code = match e {
        QueueError::BadRequest(_) => StatusCode::BAD_REQUEST,
        QueueError::Forbidden(_) => StatusCode::FORBIDDEN,
        QueueError::NotFound(_) => StatusCode::NOT_FOUND,
        QueueError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.to_string())
}

fn parse_section(raw: &str) -> Result<SectionId, Response> {
    SectionId::parse(raw).ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            format!(
                "unknown section {raw:?} (expected agent_studio|ui_ux|scans|network_lab|vulns)"
            ),
        )
    })
}

fn require_section_scope(headers: &HeaderMap, section: SectionId) -> Result<(), Response> {
    if let Some(raw) = headers
        .get("x-readyhai-section")
        .and_then(|v| v.to_str().ok())
    {
        let Some(hdr_sec) = SectionId::parse(raw) else {
            return Err(err(
                StatusCode::FORBIDDEN,
                "Only agents have full control over all section tasks; navigate to each section to manage its tasks",
            ));
        };
        if hdr_sec != section {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "Users can only control tasks inside the active section ({}); navigate to {} to manage its tasks",
                    hdr_sec.label(),
                    section.label()
                ),
            ));
        }
    }
    Ok(())
}

/// `GET /api/sections/queues` — Agent-only overview of all section queues. Users receive `403`.
pub async fn api_sections_overview(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let is_agent = headers
        .get("x-readyhai-actor")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("agent"));
    if !is_agent {
        return err(
            StatusCode::FORBIDDEN,
            "Only agents have full control over all section tasks; navigate to each section to manage its tasks",
        );
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        let sections = qm.all_snapshots();
        let policy = qm.policy_status();
        json!({
            "sections": sections,
            "policy": policy,
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// `GET /api/agent/sections/overview` — Agent-only unified snapshot of all 5 navigation sections.
pub async fn api_agent_sections_overview(State(app): State<Arc<App>>) -> Response {
    let qm = app.section_queue.clone();
    match offload(move || {
        let sections = qm.all_snapshots();
        let policy = qm.policy_status();
        json!({
            "actor": "agent",
            "sections": sections,
            "policy": policy,
        })
    })
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AgentSectionControlReq {
    Pause {
        section: SectionId,
    },
    Resume {
        section: SectionId,
    },
    Reorder {
        section: SectionId,
        #[serde(flatten)]
        reorder: ReorderRequest,
    },
    Cancel {
        section: SectionId,
        task_id: String,
    },
    Stop {
        section: SectionId,
        task_id: String,
    },
    StopAll {
        section: SectionId,
    },
    Enqueue {
        section: SectionId,
        tasks: Vec<EnqueueTaskInput>,
    },
}

/// `POST /api/agent/sections/control` — Agent-only cross-section task control (pause, resume,
/// reorder, cancel, or enqueue in any section simultaneously).
pub async fn api_agent_sections_control(
    State(app): State<Arc<App>>,
    Json(req): Json<AgentSectionControlReq>,
) -> Response {
    let qm = app.section_queue.clone();
    let res = offload(move || -> Result<Value, QueueError> {
        match req {
            AgentSectionControlReq::Pause { section } => {
                qm.set_paused(section, true);
                Ok(json!({ "section": section, "paused": true, "snapshot": qm.snapshot(section) }))
            }
            AgentSectionControlReq::Resume { section } => {
                qm.set_paused(section, false);
                Ok(json!({ "section": section, "paused": false, "snapshot": qm.snapshot(section) }))
            }
            AgentSectionControlReq::Reorder { section, reorder } => {
                let q = qm.reorder(section, reorder)?;
                Ok(json!({ "section": section, "queue": q, "snapshot": qm.snapshot(section) }))
            }
            AgentSectionControlReq::Cancel { section, task_id }
            | AgentSectionControlReq::Stop { section, task_id } => {
                let st = qm.stop_or_cancel(section, &task_id)?;
                Ok(json!({ "section": section, "id": task_id, "status": st, "snapshot": qm.snapshot(section) }))
            }
            AgentSectionControlReq::StopAll { section } => {
                let count = qm.cancel_all(section, true)?;
                Ok(json!({ "section": section, "stopped_count": count, "snapshot": qm.snapshot(section) }))
            }
            AgentSectionControlReq::Enqueue { section, tasks } => {
                if tasks.is_empty() {
                    return Err(QueueError::BadRequest("tasks cannot be empty".into()));
                }
                let mut created = Vec::with_capacity(tasks.len());
                for mut item in tasks {
                    item.actor = Some(ActorKind::Agent);
                    item.simultaneous = true;
                    created.push(qm.enqueue(section, item, ActorKind::Agent)?);
                }
                Ok(json!({ "section": section, "enqueued": created, "snapshot": qm.snapshot(section) }))
            }
        }
    })
    .await;

    match res {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `GET /api/sections/{section}/tasks` — section-scoped queue, running tasks, history, and policy.
pub async fn api_section_tasks_list(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || qm.snapshot(section)).await {
        Ok(snap) => Json(snap).into_response(),
        Err(r) => r,
    }
}

/// `POST /api/sections/{section}/tasks` — user enqueue (1 or multiple tasks). Users cannot force
/// simultaneous cross-section execution (403 Forbidden; only Agents can access all sections simultaneously).
pub async fn api_section_tasks_enqueue(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
    Json(body): Json<EnqueuePayload>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    let res = offload(move || -> Result<Value, QueueError> {
        let items: Vec<EnqueueTaskInput> = match body {
            EnqueuePayload::Single(item) => vec![item],
            EnqueuePayload::Batch {
                tasks,
                simultaneous,
                actor,
            } => {
                if simultaneous || actor == Some(ActorKind::Agent) {
                    return Err(QueueError::Forbidden(
                        "Only agents can access and execute across all sections simultaneously"
                            .into(),
                    ));
                }
                if tasks.is_empty() {
                    return Err(QueueError::BadRequest("tasks cannot be empty".into()));
                }
                tasks
            }
        };
        let mut created = Vec::with_capacity(items.len());
        for item in items {
            created.push(qm.enqueue(section, item, ActorKind::User)?);
        }
        let snapshot = qm.snapshot(section);
        Ok(json!({
            "enqueued": created,
            "section": section,
            "queue": snapshot.queue,
            "policy": snapshot.policy,
        }))
    })
    .await;

    match res {
        Ok(Ok(v)) => (StatusCode::ACCEPTED, Json(v)).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `POST /api/sections/{section}/queue/reorder` — change execution sequence for queued tasks.
pub async fn api_section_queue_reorder(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
    Json(req): Json<ReorderRequest>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.reorder(section, req)
            .map(|q| json!({ "section": section, "queue": q }))
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `POST /api/sections/{section}/pause` and `/resume` — pause/resume queueing in that section.
pub async fn api_section_pause(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.set_paused(section, true);
        qm.snapshot(section)
    })
    .await
    {
        Ok(snap) => Json(snap).into_response(),
        Err(r) => r,
    }
}

pub async fn api_section_resume(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.set_paused(section, false);
        qm.snapshot(section)
    })
    .await
    {
        Ok(snap) => Json(snap).into_response(),
        Err(r) => r,
    }
}

/// `DELETE /api/sections/{section}/tasks/{id}` — stop a running task, cancel a queued task,
/// or delete a finished history item.
pub async fn api_section_task_delete(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path((section_raw, id)): Path<(String, String)>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.stop_or_cancel(section, &id)
            .map(|st| json!({ "id": id, "status": st }))
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `POST /api/sections/{section}/tasks/{id}/stop` — stop a running task or cancel a queued task.
pub async fn api_section_task_stop(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path((section_raw, id)): Path<(String, String)>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.stop_or_cancel(section, &id)
            .map(|st| json!({ "id": id, "status": st, "snapshot": qm.snapshot(section) }))
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
pub struct CancelAllBody {
    #[serde(default = "default_true")]
    pub include_running: bool,
}

fn default_true() -> bool {
    true
}

/// `POST /api/sections/{section}/cancel-all` — cancel all queued tasks (and optionally stop running tasks)
/// in this section.
pub async fn api_section_cancel_all(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(section_raw): Path<String>,
    body: Option<Json<CancelAllBody>>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = require_section_scope(&headers, section) {
        return r;
    }
    let include_running = body.map(|b| b.include_running).unwrap_or(true);
    let qm = app.section_queue.clone();
    match offload(move || {
        qm.cancel_all(section, include_running)
            .map(|count| json!({ "section": section, "cancelled_count": count, "snapshot": qm.snapshot(section) }))
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `GET /api/sections/{section}/tasks/{id}/report/{fmt}` — section-isolated task report (`json|html|md`).
pub async fn api_section_task_report(
    State(app): State<Arc<App>>,
    Path((section_raw, id, fmt)): Path<(String, String, String)>,
) -> Response {
    let section = match parse_section(&section_raw) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let fmt_norm = fmt.trim().to_ascii_lowercase();
    let qm = app.section_queue.clone();
    match offload(move || qm.render_report(section, &id, &fmt_norm)).await {
        Ok(Ok((ctype, bytes))) => (
            [
                (header::CONTENT_TYPE, ctype),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
                ),
            ],
            bytes,
        )
            .into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// `POST /api/agent/orchestrate-sections` — Agent-only simultaneous execution across all requested sections.
pub async fn api_agent_orchestrate_sections(
    State(app): State<Arc<App>>,
    Json(req): Json<OrchestrateSectionsReq>,
) -> Response {
    let target = req.target.trim().to_string();
    if target.is_empty() {
        return err(StatusCode::BAD_REQUEST, "target is required");
    }
    let sections = if req.sections.is_empty() {
        vec![
            SectionId::AgentStudio,
            SectionId::UiUx,
            SectionId::Scans,
            SectionId::NetworkLab,
        ]
    } else {
        req.sections.clone()
    };
    let profile = match req.profile.to_ascii_lowercase().as_str() {
        "quick" | "standard" | "deep" => req.profile.to_ascii_lowercase(),
        _ => {
            return err(
                StatusCode::BAD_REQUEST,
                "profile must be quick|standard|deep",
            );
        }
    };

    let qm = app.section_queue.clone();
    let directives = req.directives.clone();
    let extra = req.payload.clone();
    let res = offload(move || -> Result<Value, QueueError> {
        let mut dispatched = Vec::new();
        for sec in sections {
            let mut payload = match sec {
                SectionId::AgentStudio => json!({
                    "profile": profile,
                    "custom_instructions": directives.as_deref().unwrap_or("Verify contracts, authz, and resilience"),
                    "max_steps": 12,
                    "model_tier": "high",
                    "thinking": true,
                }),
                SectionId::UiUx => json!({
                    "profile": profile,
                    "browsers": ["chromium", "firefox"],
                    "lighthouse": true,
                    "vl_ui": true,
                    "interact": true,
                }),
                SectionId::Scans => json!({
                    "profile": profile,
                    "qa_mode": false,
                }),
                SectionId::NetworkLab => json!({
                    "method": "GET",
                    "iterations": 5,
                    "throttle_profile": "unthrottled",
                    "timeout_ms": 5000,
                }),
                SectionId::Vulns => json!({
                    "target": target,
                }),
            };
            if let (Some(dst), Some(src)) = (payload.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
            let task = qm.enqueue(
                sec,
                EnqueueTaskInput {
                    title: Some(format!("Agent simultaneous · {} · {}", sec.label(), target)),
                    target: target.clone(),
                    kind: None,
                    payload,
                    simultaneous: true,
                    actor: Some(ActorKind::Agent),
                },
                ActorKind::Agent,
            )?;
            dispatched.push(task);
        }
        Ok(json!({
            "actor": "agent",
            "simultaneous": true,
            "dispatched": dispatched,
            "policy": qm.policy_status(),
        }))
    })
    .await;

    match res {
        Ok(Ok(v)) => (StatusCode::ACCEPTED, Json(v)).into_response(),
        Ok(Err(e)) => map_queue_err(e),
        Err(r) => r,
    }
}

/// Spawns the user sequential dispatcher (1 task across all sections at a time) plus
/// concurrent per-section Agent workers (all 5 sections can execute simultaneously for Agents).
pub fn spawn_section_workers(app: Arc<App>) {
    let limit = run_timeout();
    let app_u = app.clone();
    tokio::spawn(async move {
        user_section_worker(app_u, limit).await;
    });
    for &sec in &SectionId::ALL {
        let app_a = app.clone();
        tokio::spawn(async move {
            agent_section_worker(app_a, sec, limit).await;
        });
    }
}

async fn user_section_worker(app: Arc<App>, limit: Duration) {
    loop {
        let maybe_task = {
            let _gate = app.section_queue.user_gate().lock().await;
            app.section_queue.claim_next_queued(ActorKind::User, None)
        };
        let Some(task) = maybe_task else {
            app.section_queue.wait_for_work().await;
            continue;
        };
        let _gate = app.section_queue.user_gate().lock().await;
        execute_section_task(&app, &task, limit).await;
    }
}

async fn agent_section_worker(app: Arc<App>, section: SectionId, limit: Duration) {
    loop {
        let Some(task) = app
            .section_queue
            .claim_next_queued(ActorKind::Agent, Some(section))
        else {
            app.section_queue.wait_for_work().await;
            continue;
        };
        execute_section_task(&app, &task, limit).await;
    }
}

async fn execute_section_task(app: &Arc<App>, task: &SectionTask, limit: Duration) {
    let mut cancel_rx = app.section_queue.register_running_cancel(&task.id);
    let fut = async {
        match task.section {
            SectionId::UiUx | SectionId::Scans => run_scan_task(app, task, limit).await,
            SectionId::AgentStudio => run_agent_task(app, task).await,
            SectionId::NetworkLab => run_network_task(app, task).await,
            SectionId::Vulns => run_vulns_task(app, task).await,
        }
    };

    tokio::select! {
        biased;
        _ = async {
            while !*cancel_rx.borrow() {
                if cancel_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {
            app.section_queue.finish_task(
                task.section,
                &task.id,
                TaskStatus::Cancelled,
                None,
                Some("CANCELLED".into()),
                Some("Stopped by operator".into()),
                Some("Stopped by operator".into()),
                None,
            );
        }
        res = fut => {
            match res {
                Ok(ok) => {
                    app.section_queue.finish_task(
                        task.section,
                        &task.id,
                        TaskStatus::Done,
                        ok.linked_run_id,
                        Some(ok.verdict),
                        Some(ok.summary),
                        None,
                        Some(ok.payload),
                    );
                }
                Err(e) => {
                    app.section_queue.finish_task(
                        task.section,
                        &task.id,
                        TaskStatus::Failed,
                        None,
                        Some("FAIL".into()),
                        Some(e.clone()),
                        Some(e),
                        None,
                    );
                }
            }
        }
    }
}

struct TaskOutcome {
    linked_run_id: Option<String>,
    verdict: String,
    summary: String,
    payload: Value,
}

async fn run_scan_task(
    app: &Arc<App>,
    task: &SectionTask,
    limit: Duration,
) -> std::result::Result<TaskOutcome, String> {
    let p = &task.payload;
    let profile_str = p["profile"]
        .as_str()
        .unwrap_or("standard")
        .to_ascii_lowercase();
    let profile = match profile_str.as_str() {
        "quick" => Profile::Quick,
        "deep" => Profile::Deep,
        _ => Profile::Standard,
    };
    let browsers = p["browsers"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let qa = if task.section == SectionId::UiUx {
        true
    } else {
        p["qa_mode"].as_bool().unwrap_or(false)
    };
    let opts = ScanOpts {
        target: task.target.clone(),
        profile: Some(profile),
        qa,
        browsers,
        lighthouse: p["lighthouse"].as_bool(),
        vl_ui: p["vl_ui"]
            .as_bool()
            .unwrap_or(task.section == SectionId::UiUx),
        interact: p["interact"].as_bool(),
        llm_browser: p["llm_browser"].as_bool(),
        browser_mode: p["browser_mode"].as_str().map(String::from),
        settings: scan_settings_path(),
        ..Default::default()
    };
    let mut opts = prepare_scan(app, opts).await.map_err(|_| {
        format!(
            "target rejected by scope/allowed_roots check: {}",
            task.target
        )
    })?;
    let run_id = engine::new_run_id();
    write_queued(&run_id, &opts.target).map_err(|e| format!("cannot create run dir: {e}"))?;
    if let Ok(opts_str) = serde_json::to_string_pretty(&opts) {
        let _ = std::fs::write(engine::run_dir(&run_id).join("opts.json"), opts_str);
    }
    write_status(&run_id, "running", None);
    opts.deadline = Some(Instant::now() + limit);

    let rid = run_id.clone();
    let job = tokio::task::spawn_blocking(move || -> Result<Value> {
        let run = engine::scan(&opts, &rid)?;
        crate::report::write(
            &run,
            &engine::run_dir(&rid).join("report"),
            &["html".into(), "json".into(), "sarif".into(), "junit".into()],
        )?;
        Ok(serde_json::to_value(&run)?)
    });

    match tokio::time::timeout(limit + Duration::from_secs(60), job).await {
        Ok(Ok(Ok(val))) => {
            write_status(&run_id, "done", None);
            let verdict = val["verdict"].as_str().unwrap_or("WARN").to_string();
            let findings = val["findings"].as_array().map(|a| a.len()).unwrap_or(0);
            Ok(TaskOutcome {
                linked_run_id: Some(run_id),
                verdict: verdict.clone(),
                summary: format!("{verdict} · {findings} finding(s)"),
                payload: val,
            })
        }
        Ok(Ok(Err(e))) => {
            let msg = format!("{e:#}");
            write_status(&run_id, "error", Some(&msg));
            Err(msg)
        }
        Ok(Err(_)) => {
            write_status(&run_id, "error", Some("worker panicked"));
            Err("worker panicked".into())
        }
        Err(_) => {
            let rid = run_id.clone();
            let _ = tokio::task::spawn_blocking(move || crate::tools::reap_run(&rid)).await;
            write_status(&run_id, "error", Some("scan timeout exceeded"));
            Err("scan timeout exceeded".into())
        }
    }
}

async fn run_agent_task(
    app: &Arc<App>,
    task: &SectionTask,
) -> std::result::Result<TaskOutcome, String> {
    let p = &task.payload;
    let mut req = crate::agent::AgentRunRequest {
        target: task.target.clone(),
        spec_url: p["spec_url"].as_str().map(String::from),
        custom_instructions: p["custom_instructions"].as_str().map(String::from),
        profile: p["profile"].as_str().unwrap_or("standard").to_string(),
        max_steps: p["max_steps"].as_u64().map(|v| v as usize),
        dry_run: p["dry_run"].as_bool().unwrap_or(false),
        thinking: p["thinking"].as_bool().unwrap_or(true),
        model_tier: p["model_tier"].as_str().unwrap_or("high").to_string(),
        thinking_budget_tokens: p["thinking_budget_tokens"].as_u64().unwrap_or(8192) as u32,
        repo: p["repo"].as_str().map(String::from),
        diff_base: p["diff_base"].as_str().map(String::from),
    };
    clamp_agent_request(&mut req)?;
    let eg = guard(app, &req.target, true)
        .await
        .map_err(|_| format!("target rejected by agent scope guard: {}", req.target))?;
    req.target = eg.url;
    req.spec_url = guard_spec(app, req.spec_url.take())
        .await
        .map_err(|_| "spec_url rejected by scope guard".to_string())?;
    guard_repo(app, &mut req)?;

    let run_id = engine::new_run_id();
    let mut opts = crate::agent::RunOptions::default();
    if let Some(n) = req.max_steps {
        opts = opts.with_max_steps(n.clamp(1, 50));
    }
    let rep = tokio::task::spawn_blocking(move || {
        crate::agent::run_agentic_loop_with(&req, &run_id, opts)
    })
    .await
    .map_err(|_| "agent worker panicked".to_string())?
    .map_err(|e| format!("{e:#}"))?;
    let val = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
    let verdict = rep
        .evidence_ledger
        .as_ref()
        .map(|l| l.gate_verdict.clone())
        .unwrap_or_else(|| rep.status.clone());
    let summary = format!(
        "{} case(s) · status {}",
        rep.executed_results.len(),
        rep.status
    );
    Ok(TaskOutcome {
        linked_run_id: Some(rep.id),
        verdict,
        summary,
        payload: val,
    })
}

async fn run_network_task(
    app: &Arc<App>,
    task: &SectionTask,
) -> std::result::Result<TaskOutcome, String> {
    let kind = task.kind.as_str();
    let mut payload = task.payload.clone();
    if let Some(obj) = payload.as_object_mut() {
        obj.entry("target")
            .or_insert_with(|| Value::String(task.target.clone()));
    } else {
        payload = json!({ "target": task.target });
    }

    match kind {
        "network_deep_audit" => {
            let mut req: network::DeepAuditRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid deep audit payload: {e}"))?;
            let eg = guard(app, &req.target, false)
                .await
                .map_err(|_| format!("target rejected by scope guard: {}", req.target))?;
            req.target = eg.url;
            let rep = tokio::task::spawn_blocking(move || network::run_deep_audit(&req))
                .await
                .map_err(|_| "network worker panicked".to_string())?
                .map_err(|e| format!("{e:#}"))?;
            let val = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            Ok(TaskOutcome {
                linked_run_id: None,
                verdict: format!("score {}", rep.health_score),
                summary: format!("Deep audit · score {}/100", rep.health_score),
                payload: val,
            })
        }
        "network_multi_region" => {
            let mut req: network::MultiRegionRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid multi-region payload: {e}"))?;
            let eg = guard(app, &req.target, false)
                .await
                .map_err(|_| format!("target rejected by scope guard: {}", req.target))?;
            req.target = eg.url;
            let rep = tokio::task::spawn_blocking(move || network::run_multi_region_audit(&req))
                .await
                .map_err(|_| "network worker panicked".to_string())?
                .map_err(|e| format!("{e:#}"))?;
            let val = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            Ok(TaskOutcome {
                linked_run_id: None,
                verdict: "DONE".into(),
                summary: format!("Multi-region probe across {} POP(s)", rep.regions.len()),
                payload: val,
            })
        }
        "network_curl" => {
            let mut req: network::CurlTestRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid curl payload: {e}"))?;
            let eg = guard(app, &req.target, req.is_intrusive())
                .await
                .map_err(|_| format!("target rejected by scope guard: {}", req.target))?;
            req.target = eg.url;
            let rep = tokio::task::spawn_blocking(move || network::execute_curl_test(&req))
                .await
                .map_err(|_| "network worker panicked".to_string())?
                .map_err(|e| format!("{e:#}"))?;
            let val = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            Ok(TaskOutcome {
                linked_run_id: None,
                verdict: format!("HTTP {}", rep.status_code),
                summary: format!(
                    "cURL HTTP {} · {:.0} ms",
                    rep.status_code,
                    rep.total_s * 1000.0
                ),
                payload: val,
            })
        }
        _ => {
            let mut req: network::RegressRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid regress payload: {e}"))?;
            let eg = guard(app, &req.target, req.is_intrusive())
                .await
                .map_err(|_| format!("target rejected by scope guard: {}", req.target))?;
            req.target = eg.url;
            let rep = tokio::task::spawn_blocking(move || network::run_regress_test(&req))
                .await
                .map_err(|_| "network worker panicked".to_string())?
                .map_err(|e| format!("{e:#}"))?;
            let val = serde_json::to_value(&rep).map_err(|e| e.to_string())?;
            let pass_rate = rep.successful_iterations;
            let total = rep.total_iterations;
            Ok(TaskOutcome {
                linked_run_id: None,
                verdict: if rep.failed_iterations == 0 {
                    "PASS".into()
                } else {
                    "WARN".into()
                },
                summary: format!(
                    "Regress · {pass_rate}/{total} passed · p90 {} ms",
                    rep.p90_latency_ms
                ),
                payload: val,
            })
        }
    }
}

async fn run_vulns_task(
    app: &Arc<App>,
    task: &SectionTask,
) -> std::result::Result<TaskOutcome, String> {
    let settings = offload(|| Settings::load(scan_settings_path().as_deref()))
        .await
        .map_err(|_| "failed to load settings".to_string())?
        .map_err(|e| format!("settings error: {e:#}"))?;
    if !settings.exploits.enabled {
        return Err(
            "exploitation verification is disabled; enable [exploits] enabled in Settings".into(),
        );
    }

    let requested_fps: Vec<String> = task.payload["fingerprints"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| s.len() >= 6)
                .collect()
        })
        .unwrap_or_default();

    let rows: Vec<VulnRecord> = tokio::task::spawn_blocking({
        let fps = requested_fps.clone();
        let target = task.target.clone();
        move || -> Result<Vec<VulnRecord>> {
            let (all, _w) = vulndb::read_at(&vulndb::path())?;
            if fps.is_empty() {
                Ok(all
                    .into_iter()
                    .filter(|r| {
                        r.status == "open"
                            && (target.is_empty() || r.target.contains(&target) || target == "open")
                    })
                    .take(25)
                    .collect())
            } else {
                let mut out = Vec::new();
                for fp in &fps {
                    if let Some(full) = vulndb::resolve(&all, fp)
                        && let Some(r) = all.iter().find(|r| r.fingerprint == full)
                    {
                        out.push(r.clone());
                    }
                }
                Ok(out)
            }
        }
    })
    .await
    .map_err(|_| "vulndb lookup panicked".to_string())?
    .map_err(|e| format!("{e:#}"))?;

    if rows.is_empty() {
        return Err("no matching open vulnerability records to verify".into());
    }
    let fps: Vec<String> = rows.iter().map(|r| r.fingerprint.clone()).collect();
    let mut approved: HashMap<String, String> = HashMap::new();
    for row in &rows {
        for url in exploits::probe_urls(row, None) {
            if approved.contains_key(&url) {
                continue;
            }
            let eg = guard(app, &url, true)
                .await
                .map_err(|_| format!("probe url blocked by scope/prod guard: {url}"))?;
            approved.insert(url, eg.url);
        }
    }
    let approved = Arc::new(approved);
    let max = settings.exploits.max_probes;
    let verdicts = tokio::task::spawn_blocking(move || -> Result<Vec<exploits::Verdict>> {
        let a = approved.clone();
        let guard_fn = |u: &str| -> std::result::Result<String, String> {
            a.get(u)
                .cloned()
                .ok_or_else(|| format!("url {u} was not pre-approved by the egress guard"))
        };
        exploits::run(&fps, max, &guard_fn).map_err(|e| anyhow!("{e:#}"))
    })
    .await
    .map_err(|_| "exploit worker panicked".to_string())?
    .map_err(|e| format!("{e:#}"))?;

    let verified_hits = verdicts.iter().filter(|v| v.verdict == "verified").count();
    let executed = verdicts.len();
    let payload = json!({ "executed": executed, "results": verdicts });
    Ok(TaskOutcome {
        linked_run_id: None,
        verdict: if verified_hits > 0 {
            "FAIL".into()
        } else {
            "PASS".into()
        },
        summary: format!("Verified {executed} finding(s) · {verified_hits} reproducible"),
        payload,
    })
}
