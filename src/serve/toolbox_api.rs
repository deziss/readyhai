//! The toolbox over REST: the frontend's Toolbox panel and the `readyhai toolbox` CLI
//! are two faces of the same module (`src/toolbox`).
//!
//! Contract (exact field names; the UI polls `tasks/{task_id}` after enqueueing):
//! - `GET  /api/toolbox/tools`  → `{"state":"ok","tools":[source… + installed,
//!   installed_commit?, update_available?, status:"installed|available|installing|error"]}`
//! - `GET  /api/toolbox/sources` → `{"sources":[source… + origin:"builtin|custom"]}`
//! - `POST /api/toolbox/install` `{id}` → `{"task_id"}`; 409 when already installed
//! - `POST /api/toolbox/uninstall` `{id}` → `{"task_id"}`; 404 when not installed
//! - `POST /api/toolbox/sources/add` `{id?, name, url, ref, kind, license?, description?}`
//!   → 201 + the created source
//! - `DELETE /api/toolbox/sources/{id}` → `{"state":"ok"}`; built-ins answer 403
//! - `GET  /api/toolbox/tasks/{task_id}` → `{status, log_tail}`
//! - `POST /api/toolbox/update-check` `{id?}` → `{"task_id"}` (all installed when no id)
//!
//! Reads are ordinary Read-class traffic. Every write here stays outside the RBAC
//! route matrix on purpose, so the middleware's fail-closed rule makes it admin-only,
//! exactly like `PUT /api/settings`: installing third-party code is a governing action.
//! With `[toolbox] enabled = false` all routes answer 409 like the disabled sections do.

use super::guards::{err, offload};
use super::types::App;
use crate::toolbox;
use crate::toolbox::ToolSource;
use axum::Json;
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{json, value::Value};
use std::sync::Arc;

/// Body of `POST /api/toolbox/install` and `uninstall` (same shape, one field).
#[derive(Debug, Deserialize)]
pub struct ToolboxIdBody {
    pub id: String,
}

/// Body of `POST /api/toolbox/update-check` — id optional, `*`/absent = all installed.
#[derive(Debug, Deserialize)]
pub struct ToolboxUpdateBody {
    #[serde(default)]
    pub id: Option<String>,
}

/// Body of `POST /api/toolbox/sources/add`. `id` defaults to the repo name lowercased.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolboxSourceAdd {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    pub url: String,
    /// Serde keyword collision: the wire name is `ref`, matching the catalog files.
    #[serde(rename = "ref", alias = "ref_or_commit", default)]
    pub ref_or_commit: String,
    pub kind: String,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

/// The 409 every toolbox route answers while the feature is switched off.
fn disabled() -> Response {
    err(
        StatusCode::CONFLICT,
        "the toolbox is disabled ([toolbox] enabled = false)",
    )
}

fn bad(e: toolbox::ToolboxError) -> Response {
    let code = match e {
        toolbox::ToolboxError::Disabled => return disabled(),
        toolbox::ToolboxError::BadInput(_) => StatusCode::BAD_REQUEST,
        toolbox::ToolboxError::NotFound(_) => StatusCode::NOT_FOUND,
        toolbox::ToolboxError::Conflict(_) => StatusCode::CONFLICT,
        toolbox::ToolboxError::Forbidden(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err(code, e.message())
}

/// One entry of `GET /api/toolbox/tools`: the source serialised whole, plus the four
/// state fields. `error` is only surfaced while nothing newer succeeded for that id.
fn tool_json(
    source: &ToolSource,
    record: Option<&toolbox::InstalledRecord>,
    task: Option<&toolbox::Task>,
) -> Value {
    let mut v = serde_json::to_value(source).unwrap_or_else(|_| json!({}));
    let installed = record.is_some();
    v["installed"] = json!(installed);
    if let Some(r) = record {
        v["installed_commit"] = json!(r.commit);
        v["installed_at"] = json!(r.installed_at);
        v["size_bytes"] = json!(r.size_bytes);
        v["last_check"] = json!(r.last_check);
        let update = r
            .remote_commit
            .as_deref()
            .is_some_and(|tip| tip != r.commit);
        v["update_available"] = json!(update);
        if let Some(tip) = &r.remote_commit {
            v["remote_commit"] = json!(tip);
        }
    } else {
        v["update_available"] = json!(false);
    }
    let status = if task.map(|t| t.status.active()).unwrap_or(false) {
        "installing"
    } else if installed {
        "installed"
    } else if task
        .map(|t| t.status == toolbox::TaskStatus::Failed)
        .unwrap_or(false)
    {
        // the newest task for this id failed and nothing is installed: a failed install
        "error"
    } else {
        "available"
    };
    v["status"] = json!(status);
    v
}

/// `GET /api/toolbox/tools` — the catalog with per-tool state, catalog order first,
/// custom sources after.
pub async fn api_toolbox_tools(State(app): State<Arc<App>>) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let job = move || {
        let root = q.root().to_path_buf();
        let sources = match toolbox::state::all_sources(&root) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
        let st = match toolbox::ToolboxState::load(&root) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
        let tools: Vec<Value> = sources
            .iter()
            .map(|(s, _)| {
                let rec = st.installed.get(&s.id);
                let task = q.active_task(&s.id).or_else(|| q.recent_failure(&s.id));
                tool_json(s, rec, task.as_ref())
            })
            .collect();
        Json(json!({"state": "ok", "tools": tools})).into_response()
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// `GET /api/toolbox/sources` — every source with its `origin`.
pub async fn api_toolbox_sources(State(app): State<Arc<App>>) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let job = move || {
        let root = q.root().to_path_buf();
        let sources = match toolbox::state::all_sources(&root) {
            Ok(s) => s,
            Err(e) => return bad(e),
        };
        let out: Vec<Value> = sources
            .iter()
            .map(|(s, origin)| {
                let mut v = serde_json::to_value(s).unwrap_or_else(|_| json!({}));
                v["origin"] = json!(match origin {
                    toolbox::SourceOrigin::Builtin => "builtin",
                    toolbox::SourceOrigin::Custom => "custom",
                });
                v
            })
            .collect();
        Json(json!({"sources": out})).into_response()
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// Shared enqueue face for install/uninstall/update-check: same JSON shape, `{task_id}`.
fn enqueue_response(r: toolbox::TbResult<String>) -> Response {
    match r {
        Ok(task_id) => (StatusCode::ACCEPTED, Json(json!({"task_id": task_id}))).into_response(),
        Err(e) => bad(e),
    }
}

/// `POST /api/toolbox/install` `{id}` — 409 (idempotent) when already installed.
pub async fn api_toolbox_install(
    State(app): State<Arc<App>>,
    Json(body): Json<ToolboxIdBody>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let id = body.id.trim().to_string();
    let job = move || enqueue_response(toolbox::queue::enqueue_install(&q, &id));
    offload(job).await.unwrap_or_else(|r| r)
}

/// `POST /api/toolbox/uninstall` `{id}`.
pub async fn api_toolbox_uninstall(
    State(app): State<Arc<App>>,
    Json(body): Json<ToolboxIdBody>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let id = body.id.trim().to_string();
    let job = move || enqueue_response(toolbox::queue::enqueue_uninstall(&q, &id));
    offload(job).await.unwrap_or_else(|r| r)
}

/// `POST /api/toolbox/update-check` `{id?}` — compares installed checkouts against the
/// remote tip of their pins; results land in the records (`update_available`).
pub async fn api_toolbox_update_check(
    State(app): State<Arc<App>>,
    Json(body): Json<ToolboxUpdateBody>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let id = body
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "*".into());
    if id != "*" && !toolbox::registry::valid_tool_id(&id) {
        return bad(toolbox::ToolboxError::BadInput(format!(
            "invalid tool id {id:?}"
        )));
    }
    let job = move || enqueue_response(q.enqueue(toolbox::TaskOp::UpdateCheck, &id, None));
    offload(job).await.unwrap_or_else(|r| r)
}

/// `POST /api/toolbox/sources/add` — validate, reject duplicates, 201 + created source.
pub async fn api_toolbox_source_add(
    State(app): State<Arc<App>>,
    Json(body): Json<ToolboxSourceAdd>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let settings = toolbox::state::settings();
    let kind = match toolbox::SourceKind::parse(&body.kind) {
        Some(k) => k,
        None => {
            return err(
                StatusCode::BAD_REQUEST,
                format!(
                    "kind must be one of {}",
                    toolbox::SourceKind::ALL
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join("|")
                ),
            );
        }
    };
    let url = body.url.trim().to_string();
    // Default id: last path segment of the repo URL, lowercased, dots → dashes.
    let id = body
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            url.trim_end_matches('/')
                .trim_end_matches(".git")
                .rsplit('/')
                .next()
                .unwrap_or("source")
                .to_ascii_lowercase()
                .replace('.', "-")
        });
    let src = ToolSource {
        id,
        name: body.name.trim().to_string(),
        description: body.description.unwrap_or_default().trim().to_string(),
        url,
        ref_or_commit: body.ref_or_commit.trim().to_string(),
        kind,
        license: body
            .license
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| "unknown".into()),
        tags: vec![],
        cmd: None,
    };
    if let Err(e) = toolbox::validate_custom_source(&src, settings.allow_custom_sources) {
        return bad(e);
    }
    let root = app.toolbox.root().to_path_buf();
    let job = move || match toolbox::add_custom_source(&root, src) {
        Ok(created) => serde_json::to_value(&created)
            .map(|mut v| {
                v["origin"] = json!("custom");
                (StatusCode::CREATED, Json(v)).into_response()
            })
            .unwrap_or_else(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "source serialisation")),
        Err(e) => bad(e),
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// `DELETE /api/toolbox/sources/{id}` — custom sources only; built-ins answer 403.
pub async fn api_toolbox_source_delete(
    State(app): State<Arc<App>>,
    AxPath(id): AxPath<String>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let id = id.trim().to_string();
    if !toolbox::registry::valid_tool_id(&id) {
        return bad(toolbox::ToolboxError::BadInput(format!(
            "invalid source id {id:?}"
        )));
    }
    let root = app.toolbox.root().to_path_buf();
    let job = move || match toolbox::remove_custom_source(&root, &id) {
        Ok(()) => Json(json!({"state": "ok", "removed": id})).into_response(),
        Err(e) => bad(e),
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// `GET /api/toolbox/tasks/{task_id}` — `{status, log_tail}`; `log_tail` is the last 50
/// progress lines. Unknown ids are 404 (tasks are kept newest-first up to a cap).
pub async fn api_toolbox_task(
    State(app): State<Arc<App>>,
    AxPath(task_id): AxPath<String>,
) -> Response {
    if !toolbox::enabled() {
        return disabled();
    }
    let q = app.toolbox.clone();
    let id = task_id.trim().to_string();
    let job = move || match q.get(&id) {
        Some(t) => {
            let mut v = serde_json::to_value(&t).unwrap_or_else(|_| json!({}));
            // log_tail per contract; keep the full object fields too for richer clients.
            v["log_tail"] = json!(toolbox::queue::tail_log(&t.log, 50));
            v["status"] = json!(t.status.as_str());
            v.as_object_mut().map(|o| o.remove("log"));
            Json(v).into_response()
        }
        None => err(
            StatusCode::NOT_FOUND,
            format!(
                "no such task (tasks are pruned to the newest {})",
                toolbox::queue::MAX_TASKS
            ),
        ),
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// `GET /api/agents/extensions` — `*.agent.md` files from `[agents] extra_dirs`.
/// Registry only: the files are listed, never executed or sent anywhere.
pub async fn api_agents_extensions() -> Response {
    let job = || {
        let items: Vec<Value> = crate::agent::extensions::discover()
            .iter()
            .map(|e| serde_json::to_value(e).unwrap_or_else(|_| json!({})))
            .collect();
        Json(json!({"extensions": items})).into_response()
    };
    offload(job).await.unwrap_or_else(|r| r)
}

/// `GET /api/tools/readiness` — last-measured tool readiness (the TTL memo, no probing on
/// the request path). A background re-probe is kicked off per read (one thread, answers land
/// in the memo), so the next call shows fresh numbers; the first call may answer `{"tools":[]}`
/// honestly rather than block for a full toolset probe.
pub async fn api_tools_readiness() -> Response {
    crate::tools::readiness::spawn_refresh_all();
    let job = || {
        Json(crate::tools::readiness::status_json(
            &crate::tools::readiness::snapshot_statuses(),
        ))
        .into_response()
    };
    offload(job).await.unwrap_or_else(|r| r)
}
