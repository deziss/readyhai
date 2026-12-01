//! Axum handlers for the fleet endpoints. Both do their store I/O inside `guards::offload` so a
//! cold index or a large runs dir never blocks the async runtime, and both shed 503 under load.

use super::{model, trends};
use crate::serve::guards::offload;
use axum::Json;
use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Default, Deserialize)]
pub(crate) struct TrendsQuery {
    /// Normalised or raw target string; matched after the same normalisation the rows use.
    #[serde(default)]
    pub(crate) target: Option<String>,
    /// Window in days; oversize values snap to the cap, unparseable or non-positive use the default.
    #[serde(default)]
    pub(crate) days: Option<i64>,
}

pub(crate) fn targets_blocking() -> Response {
    let rows = model::build_targets(
        &model::agent_reports(),
        &model::collect_scans(),
        &model::collect_index(),
        &model::vuln_briefs(),
    );
    let targets: Vec<serde_json::Value> = rows.iter().map(target_json).collect();
    Json(json!({
        "targets": targets,
        "targets_n": targets.len(),
        // Honest note whenever the headline verdict does not come from a full agent run.
        "note": "verdict_basis says where each verdict came from: agent ledger, engine scan, or none",
    }))
    .into_response()
}

fn target_json(t: &model::Target) -> serde_json::Value {
    json!({
        "key": t.key,
        "label": t.label,
        "target": t.target,
        "last_seen": if t.last_seen.is_empty() { serde_json::Value::Null } else { json!(t.last_seen) },
        "verdict": t.agent_verdict.or(t.engine_verdict),
        "verdict_basis": t.verdict_basis,
        "agent_verdict": t.agent_verdict,
        "readiness_score": t.readiness,
        "defects": t.defects,
        "approval": t.approval,
        "active": t.active,
        "engine_verdict": t.engine_verdict,
        "engine_findings": t.engine_findings,
        "last_scan_id": t.last_scan_id,
        "open_vulns": t.open_vulns,
        "verified_open": t.verified_open,
        "unverified_open": t.unverified_open,
    })
}

pub(crate) fn trends_blocking(query: TrendsQuery) -> Response {
    let days = trends::clamp_days(query.days);
    let Some(raw) = query
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "query parameter `target` is required"})),
        )
            .into_response();
    };
    let key = model::norm_key(raw);
    let reports = model::agent_reports();
    let scans = model::collect_scans();
    let index = model::collect_index();

    let all = trends::target_events(&key, &reports, &scans, &index);
    if all.is_empty() {
        return Json(trends::empty_trends(&key, days)).into_response();
    }
    let label = model::target_label(&all_label_source(&key, &reports, &scans, &index));
    let in_window = trends::windowed(all, days);
    Json(trends::trends_json(&key, &label, &in_window, days)).into_response()
}

/// Raw string for the display label: prefer any record that carries one.
fn all_label_source(
    key: &str,
    reports: &[crate::agent::AgentRunReport],
    scans: &[model::ScanRow],
    index: &[crate::dashboard::IndexLine],
) -> String {
    reports
        .iter()
        .find(|r| model::norm_key(&r.target) == key && !r.target.trim().is_empty())
        .map(|r| r.target.clone())
        .or_else(|| {
            scans
                .iter()
                .find(|s| s.key == key)
                .map(|s| s.target_raw.clone())
        })
        .or_else(|| {
            index
                .iter()
                .find(|l| model::norm_key(&l.target) == key)
                .map(|l| l.target.clone())
        })
        .unwrap_or_default()
}

pub async fn api_targets() -> Response {
    match offload(targets_blocking).await {
        Ok(r) => r,
        Err(r) => r,
    }
}

/// Note: the `Query` extractor answered 400 (bad `days`) before this body ran, so a malformed
/// query never occupies an offload permit.
pub async fn api_target_trends(Query(q): Query<TrendsQuery>) -> Response {
    match offload(move || trends_blocking(q)).await {
        Ok(r) => r,
        Err(r) => r,
    }
}
