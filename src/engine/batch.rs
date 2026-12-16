//! Batch scanning: many targets from one file or one HTTP call, bounded by
//! the shared [`crate::engine::governor`] concurrency gate.
//!
//! A **batch** is a list of `{target, scope?, profile?, settings?}` entries.
//! Both callers share this module:
//!
//! - CLI `readyhai scan --batch targets.toml` parses a TOML file and runs the
//!   batch here; its exit code is the worst per-target verdict.
//! - REST `POST /api/scans/batch` (`crate::serve::scans`) parses the same
//!   entry shape from JSON and runs the batch in a background thread, so a
//!   hub worker or dashboard can watch progress via `GET /api/scans/batch/{id}`.
//!
//! Partial failure is by design: one target failing (bad scope, engine
//! crash) produces a FAIL row but never cancels its siblings. The aggregate
//! exit code / verdict is the worst over all finished rows; a target whose
//! scan errored counts as FAIL.

use crate::engine::governor;
use crate::engine::{ScanOpts, valid_run_id};
use crate::model::{Profile, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Upper bound on targets in one batch (a safety rail against a typo'd file
/// or a runaway POST turning into thousands of concurrent scans).
pub const MAX_BATCH_TARGETS: usize = 100;
/// Upper bound on a single target string inside a batch entry.
pub const MAX_BATCH_TARGET_CHARS: usize = 2048;

/// One entry of a batch: a target plus optional per-target overrides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchEntry {
    pub target: String,
    /// rules-of-engagement scope file (`--scope`); inherits the caller's when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<PathBuf>,
    /// scan profile; inherits the caller's when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// per-target scope config file (`--config`); inherits the caller's when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<PathBuf>,
    /// per-target settings file; inherits the caller's when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<PathBuf>,
}

/// The batch file / request body: entries plus optional batch-wide settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchSpec {
    #[serde(default)]
    pub targets: Vec<BatchEntry>,
    /// batch-wide scope file; an entry's own `scope` overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<PathBuf>,
    /// batch-wide profile; an entry's own `profile` overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// batch-wide settings file; an entry's own `settings` overrides it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<PathBuf>,
}

/// One parsed & validated batch entry with its scan options pre-built.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchRow {
    pub index: usize,
    pub target: String,
    pub profile: Profile,
    pub run_id: String,
    pub report_dir: String,
    pub state: BatchRowState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u128>,
}

/// Lifecycle of one batch row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchRowState {
    Pending,
    Running,
    Done,
    /// The scan itself errored (bad scope, engine error) — counts as FAIL
    /// for the aggregate verdict.
    Error,
}

/// What a batch run produces: the rows, the worst verdict, and counts.
#[derive(Debug, Clone, Serialize)]
pub struct BatchSummary {
    pub batch_id: String,
    pub rows: Vec<BatchRow>,
    /// worst verdict over finished rows, Error rows included as FAIL. `None`
    /// while any row is still pending/running.
    pub worst: Option<Verdict>,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub error: usize,
    pub pending: usize,
    pub total: usize,
    pub finished: bool,
}

/// One-line error text without a backtrace or environment leak.
fn safe_err(e: &impl std::fmt::Display) -> String {
    let s = e.to_string();
    let first = s.lines().next().unwrap_or("").trim();
    let clipped: String = first.chars().take(300).collect();
    if clipped.is_empty() {
        "unknown error".to_string()
    } else {
        clipped
    }
}

/// Validation problem found while loading a batch file / body.
#[derive(Debug)]
pub struct BatchError(pub String);

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BatchError {}

/// Parse a batch file (TOML or JSON — both use the same field names).
///
/// Errors (rejecting the whole file, so a typo cannot silently scan half the
/// list): unparsable content, zero targets, more than [`MAX_BATCH_TARGETS`]
/// targets, an empty/blank target, or a duplicate target.
pub fn load_batch_file(path: &Path) -> Result<BatchSpec, BatchError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        BatchError(format!(
            "read {}: {} — fix or remove the file and retry",
            path.display(),
            safe_err(&e)
        ))
    })?;
    parse_batch_spec(&raw, "toml").map_err(|e| {
        BatchError(format!(
            "parse {}: {} — want `[[targets]] target = \"https://…\"` entries (TOML or JSON)",
            path.display(),
            e
        ))
    })
}

/// Parse batch entries from a string. `format` is `"toml"` or `"json"`.
/// JSON bodies may also be a bare array of entries (`[{...}, {...}]`).
pub fn parse_batch_spec(raw: &str, format: &str) -> Result<BatchSpec, BatchError> {
    let mut spec = match format {
        "json" => {
            let v: serde_json::Value =
                serde_json::from_str(raw).map_err(|e| BatchError(safe_err(&e)))?;
            if v.is_array() {
                BatchSpec {
                    targets: serde_json::from_value(v).map_err(|e| BatchError(safe_err(&e)))?,
                    scope: None,
                    profile: None,
                    settings: None,
                }
            } else {
                serde_json::from_value(v).map_err(|e| BatchError(safe_err(&e)))?
            }
        }
        _ => toml::from_str(raw).map_err(|e| BatchError(safe_err(&e)))?,
    };
    if spec.targets.is_empty() {
        return Err(BatchError(
            "batch has no targets — add [[targets]] entries".to_string(),
        ));
    }
    if spec.targets.len() > MAX_BATCH_TARGETS {
        return Err(BatchError(format!(
            "batch has {} targets, more than the {MAX_BATCH_TARGETS} limit — split the file",
            spec.targets.len()
        )));
    }
    for (n, t) in spec.targets.iter_mut().enumerate() {
        t.target = t.target.trim().to_string();
        if t.target.is_empty() {
            return Err(BatchError(format!("target #{} is empty", n + 1)));
        }
        if t.target.len() > MAX_BATCH_TARGET_CHARS {
            return Err(BatchError(format!(
                "target #{} is longer than {MAX_BATCH_TARGET_CHARS} characters",
                n + 1
            )));
        }
    }
    let mut seen: Vec<&str> = Vec::with_capacity(spec.targets.len());
    for t in &spec.targets {
        if seen.contains(&t.target.as_str()) {
            return Err(BatchError(format!("duplicate target {:?}", t.target)));
        }
        seen.push(&t.target);
    }
    Ok(spec)
}

/// Apply batch-wide defaults to one entry, returning the scan options to run
/// it with. `base` carries the caller's shared flags (no_tools, plugins,
/// output settings, …); per-target fields override it.
pub fn entry_opts(entry: &BatchEntry, spec: &BatchSpec, base: &ScanOpts) -> ScanOpts {
    ScanOpts {
        target: entry.target.clone(),
        profile: Some(
            entry
                .profile
                .or(spec.profile)
                .or(base.profile)
                .unwrap_or(Profile::Standard),
        ),
        scope: entry
            .scope
            .clone()
            .or_else(|| spec.scope.clone())
            .or_else(|| base.scope.clone()),
        config: entry.config.clone().or_else(|| base.config.clone()),
        settings: entry
            .settings
            .clone()
            .or_else(|| spec.settings.clone())
            .or_else(|| base.settings.clone()),
        ..base.clone()
    }
}

/// Worst verdict over rows: FAIL beats WARN beats PASS. Rows that errored
/// count as FAIL; unfinished rows make the result `None` (unknown yet).
pub fn worst_verdict(rows: &[BatchRow]) -> Option<Verdict> {
    if rows.is_empty() {
        return None;
    }
    if rows.iter().any(|r| r.state == BatchRowState::Error) {
        return Some(Verdict::Fail);
    }
    let mut worst = Verdict::Pass;
    for r in rows {
        match r.state {
            BatchRowState::Pending | BatchRowState::Running => return None,
            BatchRowState::Done => {
                let v = r.verdict.unwrap_or(Verdict::Fail);
                if v.exit_code() > worst.exit_code() {
                    worst = v;
                }
            }
            BatchRowState::Error => return Some(Verdict::Fail),
        }
    }
    Some(worst)
}

/// Count rows per state for the summary / aggregate JSON.
pub fn count_states(rows: &[BatchRow]) -> BTreeMap<String, usize> {
    use BatchRowState::*;
    let mut m = BTreeMap::new();
    m.insert(
        "pending".to_string(),
        rows.iter().filter(|r| r.state == Pending).count(),
    );
    m.insert(
        "running".to_string(),
        rows.iter().filter(|r| r.state == Running).count(),
    );
    m.insert(
        "error".to_string(),
        rows.iter().filter(|r| r.state == Error).count(),
    );
    for (name, v) in [
        ("pass", Verdict::Pass),
        ("warn", Verdict::Warn),
        ("fail", Verdict::Fail),
    ] {
        m.insert(
            name.to_string(),
            rows.iter()
                .filter(|r| r.state == Done && r.verdict == Some(v))
                .count(),
        );
    }
    m.insert(
        "finished".to_string(),
        usize::from(
            rows.iter()
                .all(|r| matches!(r.state, BatchRowState::Done | BatchRowState::Error)),
        ),
    );
    m
}

/// Uppercase verdict word for tables / aggregate JSON.
pub fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Pass => "PASS",
        Verdict::Warn => "WARN",
        Verdict::Fail => "FAIL",
    }
}

/// Stable aggregate document for `readyhai-batch.json` / REST responses.
pub fn json(batch_id: &str, rows: &[BatchRow]) -> serde_json::Value {
    let c = count_states(rows);
    let finished = c.get("finished").copied().unwrap_or(0) == 1;
    json!({
        "batch_id": batch_id,
        "total": rows.len(),
        "pass": c.get("pass").copied().unwrap_or(0),
        "warn": c.get("warn").copied().unwrap_or(0),
        "fail": c.get("fail").copied().unwrap_or(0),
        "error": c.get("error").copied().unwrap_or(0),
        "pending": c.get("pending").copied().unwrap_or(0),
        "running": c.get("running").copied().unwrap_or(0),
        "finished": finished,
        "worst_verdict": worst_verdict(rows).map(verdict_word),
        "exit_code": worst_verdict(rows).map(|v| v.exit_code()),
        "rows": rows,
    })
}

/// Markdown summary table (stable column order, verdict badge text).
pub fn markdown_table(batch_id: &str, rows: &[BatchRow]) -> String {
    let c = count_states(rows);
    let mut s = String::new();
    s.push_str(&format!("# ReadyHai batch {batch_id}\n\n"));
    s.push_str(&format!(
        "{} target(s): {} pass · {} warn · {} fail · {} error · {} pending · {} running\n\n",
        rows.len(),
        c.get("pass").copied().unwrap_or(0),
        c.get("warn").copied().unwrap_or(0),
        c.get("fail").copied().unwrap_or(0),
        c.get("error").copied().unwrap_or(0),
        c.get("pending").copied().unwrap_or(0),
        c.get("running").copied().unwrap_or(0),
    ));
    s.push_str("| # | Target | Verdict | Run | Report | Notes |\n");
    s.push_str("|---|--------|---------|-----|--------|-------|\n");
    for r in rows {
        let verdict = match r.state {
            BatchRowState::Pending => "PENDING",
            BatchRowState::Running => "RUNNING",
            BatchRowState::Error => "ERROR",
            BatchRowState::Done => r.verdict.map(verdict_word).unwrap_or("WARN"),
        };
        let notes = r.error.as_deref().unwrap_or("");
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            r.index + 1,
            r.target,
            verdict,
            r.run_id,
            r.report_dir,
            notes
        ));
    }
    s
}

/// Persist `readyhai-batch.json` + `readyhai-batch.md` in `out_dir`
/// (best-effort; returns Err text for the caller to log, never fatal).
pub fn write_summary_files(out_dir: &Path, batch_id: &str, rows: &[BatchRow]) -> Vec<PathBuf> {
    let mut written = Vec::new();
    let _ = std::fs::create_dir_all(out_dir);
    let doc = json(batch_id, rows);
    let p = out_dir.join("readyhai-batch.json");
    if std::fs::write(&p, serde_json::to_vec_pretty(&doc).unwrap_or_default()).is_ok() {
        written.push(p);
    }
    let m = out_dir.join("readyhai-batch.md");
    if std::fs::write(&m, markdown_table(batch_id, rows)).is_ok() {
        written.push(m);
    }
    written
}

/// Run a batch with bounded concurrency.
///
/// Each row runs `scan_fn` (which executes the actual scan and writes its
/// reports) on its own thread while holding one
/// [`governor`](crate::engine::governor) scan permit, so the process-wide
/// ceiling in `[runtime] max_concurrent_scans` is respected no matter how
/// many targets the batch lists. When the governor is disabled permits are
/// free and `allow_parallel` alone bounds the thread count.
///
/// `scan_fn` returns `Ok(verdict)` or `Err(reason)` — an Err row is state
/// `Error`, which counts as FAIL for the batch verdict. It receives the row
/// (with `run_id` and `report_dir` filled in) plus the resolved `ScanOpts`
/// for that target, and must write its own reports into `row.report_dir`. `progress`, when given, is called after each row
/// finishes with the current row snapshot and the finished count, so a CLI
/// can print progress and the REST registry can persist it.
///
/// Panicking scans are caught and recorded as `Error` rows; the batch always
/// returns a summary over every row.
pub fn run_batch<F>(
    batch_id: &str,
    spec: &BatchSpec,
    out_dir: &Path,
    base: &ScanOpts,
    allow_parallel: bool,
    progress: Option<Arc<dyn Fn(Vec<BatchRow>, i64) + Send + Sync>>,
    scan_fn: F,
) -> BatchSummary
where
    F: Fn(&mut BatchRow, &ScanOpts) -> Result<Verdict, String> + Send + Sync + 'static,
{
    let scan_fn = Arc::new(scan_fn);
    let gov = governor::shared();
    // The scans gate's configured cap bounds the thread count (it applies even
    // when the governor is disabled: the cap is also the resource guard).
    let parallel = if allow_parallel {
        gov.stats()
            .get("scans")
            .and_then(|g| g.get("cap"))
            .and_then(|c| c.as_u64())
            .unwrap_or(1)
            .clamp(1, MAX_BATCH_TARGETS as u64) as usize
    } else {
        1
    };

    let run_prefix = if valid_run_id(&format!("{batch_id}-1")) {
        format!("{batch_id}-")
    } else {
        "batch-".to_string()
    };
    let rows: Arc<Mutex<Vec<BatchRow>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let mut rs = rows.lock().unwrap_or_else(|e| e.into_inner());
        for (index, entry) in spec.targets.iter().enumerate() {
            let profile = entry_opts(entry, spec, base)
                .profile
                .unwrap_or(Profile::Standard);
            let run_id = format!("{run_prefix}{}", index + 1);
            rs.push(BatchRow {
                index,
                target: entry.target.clone(),
                profile,
                run_id: run_id.clone(),
                report_dir: String::new(),
                state: BatchRowState::Pending,
                verdict: None,
                error: None,
                elapsed_ms: None,
            });
        }
    }

    let done = Arc::new(std::sync::atomic::AtomicI64::new(0));

    // Workers take row indexes from a shared counter; each holds one scan
    // permit for the whole scan.
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut threads = Vec::new();
    for _ in 0..parallel {
        let rows = rows.clone();
        let gov = gov.clone();
        let next = next.clone();
        let scan_fn = scan_fn.clone();
        let done = done.clone();
        let progress = progress.clone();
        let out_dir = out_dir.to_path_buf();
        let spec = spec.clone();
        let base = base.clone();
        let t = std::thread::spawn(move || {
            loop {
                let idx = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut row = {
                    let mut rs = rows.lock().unwrap_or_else(|e| e.into_inner());
                    if idx >= rs.len() {
                        break;
                    }
                    rs[idx].report_dir = out_dir.join(&rs[idx].run_id).display().to_string();
                    rs[idx].state = BatchRowState::Running;
                    rs[idx].clone()
                };
                let opts = spec
                    .targets
                    .get(idx)
                    .map(|e| entry_opts(e, &spec, &base))
                    .unwrap_or_else(|| base.clone());
                let gate = gov.acquire_scan();
                let t0 = Instant::now();
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    scan_fn(&mut row, &opts)
                }));
                drop(gate);
                row.elapsed_ms = Some(t0.elapsed().as_millis());
                match res {
                    Ok(Ok(verdict)) => {
                        row.state = BatchRowState::Done;
                        row.verdict = Some(verdict);
                    }
                    Ok(Err(err)) => {
                        row.state = BatchRowState::Error;
                        row.error = Some(err);
                    }
                    Err(_) => {
                        row.state = BatchRowState::Error;
                        row.error = Some("scan panicked; batch continues".to_string());
                    }
                }
                let n = done.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let snapshot = {
                    let mut rs = rows.lock().unwrap_or_else(|e| e.into_inner());
                    if idx < rs.len() {
                        rs[idx] = row.clone();
                    }
                    rs.clone()
                };
                if let Some(p) = &progress {
                    p(snapshot, n);
                }
            }
        });
        threads.push(t);
    }
    for t in threads {
        let _ = t.join();
    }

    let rows_final = {
        let rs = rows.lock().unwrap_or_else(|e| e.into_inner());
        rs.clone()
    };
    let c = count_states(&rows_final);
    let finished = c.get("finished").copied().unwrap_or(0) == 1;
    BatchSummary {
        batch_id: batch_id.to_string(),
        pass: c.get("pass").copied().unwrap_or(0),
        warn: c.get("warn").copied().unwrap_or(0),
        fail: c.get("fail").copied().unwrap_or(0),
        error: c.get("error").copied().unwrap_or(0),
        pending: c.get("pending").copied().unwrap_or(0),
        total: rows_final.len(),
        worst: worst_verdict(&rows_final),
        finished,
        rows: rows_final,
    }
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;
