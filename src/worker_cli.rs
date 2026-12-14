//! `readyhai worker`: a pull-mode scan worker for a hub (`readyhai serve`).
//!
//! The worker talks ONLY the documented hub contract (`docs/distributed.md`):
//! claim → run locally → renew while running → complete/fail. It never
//! receives paths, settings or tokens beyond its own hub bearer token; the
//! job carries just a scan request, and the worker resolves its OWN scope,
//! settings and plugin files locally — so a compromised hub cannot point it
//! at attacker-controlled files. Reports stay on the worker (the hub only
//! gets the verdict summary); `--out` says where they go.
//!
//! The scan itself goes through `engine::scan` after taking one permit from
//! the local [`governor`](crate::engine::governor), so a worker box runs at
//! most `[runtime] max_concurrent_scans` … except this build runs one job at
//! a time per worker process (honest and simple; N workers = N processes).

use crate::engine::governor;
use crate::engine::ScanOpts;
use crate::model::Profile;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Everything `readyhai worker` was asked to do.
pub struct WorkerConf {
    pub hub: String,
    /// Service token (worker role). Read from the env, never argv.
    pub token: String,
    pub name: String,
    pub labels: Vec<(String, String)>,
    /// Long-poll budget per claim, seconds.
    pub wait: u64,
    /// Stop after this many jobs (0 = run forever).
    pub max_jobs: u32,
    pub out: PathBuf,
    /// The worker's own local policy files — the trust boundary.
    pub scope: Option<PathBuf>,
    pub settings: Option<PathBuf>,
    pub plugins: Option<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
    pub formats: Vec<String>,
}

/// One claimed job, as the hub shipped it (`serve::hub::job_json`).
#[derive(Debug, Clone)]
pub struct ClaimedJob {
    pub id: String,
    pub body: Value,
    pub lease_expires_at: String,
    pub renew_after_secs: u64,
}

pub fn rest_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(75))
        .build()
        .context("build http client")
}

fn labels_param(labels: &[(String, String)]) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Claim one job. `None` = nothing for this worker right now (204/empty body).
pub fn claim(
    http: &reqwest::blocking::Client,
    conf: &WorkerConf,
) -> Result<Option<ClaimedJob>> {
    let url = join_hub(&conf.hub, "/api/worker/claim");
    let r = http
        .get(url)
        .query(&[
            ("worker", conf.name.as_str()),
            ("labels", &labels_param(&conf.labels)),
            ("wait", &conf.wait.to_string()),
        ])
        .bearer_auth(&conf.token)
        .send()
        .context("claim request to hub failed")?;
    match r.status().as_u16() {
        204 => Ok(None),
        200 => {
            let body: Value = r.json().context("claim response was not JSON")?;
            let id = body["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("claim response missing job id")?
                .to_string();
            Ok(Some(ClaimedJob {
                id,
                renew_after_secs: body["renew_after_secs"].as_u64().unwrap_or(120).max(15),
                lease_expires_at: body["lease_expires_at"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                body,
            }))
        }
        code => {
            let t = r.text().unwrap_or_default();
            bail!("hub claim answered {code}: {}", t.chars().take(200).collect::<String>())
        }
    }
}

fn join_hub(hub: &str, path: &str) -> String {
    format!("{}{}", hub.trim_end_matches('/'), path)
}

/// Map the hub's job JSON onto THIS worker's local scan options: the job
/// chooses what to scan and how hard; the worker decides where it may go.
pub fn job_to_opts(job: &Value, conf: &WorkerConf) -> Result<ScanOpts> {
    let target = job["target"]
        .as_str()
        .filter(|t| !t.trim().is_empty())
        .context("job has no target")?;
    let profile: Profile = serde_json::from_value(Value::String(
        job["profile"].as_str().unwrap_or("quick").to_string(),
    ))
    .unwrap_or(Profile::Quick);
    let opt = |key: &str| job.get(key).and_then(|v| v.as_bool());
    Ok(ScanOpts {
        target: target.to_string(),
        profile: Some(profile),
        qa: opt("qa_mode").unwrap_or(false),
        browsers: job["browsers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|b| b.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        lighthouse: job["lighthouse"].as_bool(),
        vl_ui: opt("vl_ui").unwrap_or(false),
        interact: job["interact"].as_bool(),
        // Worker-owned policy, never the hub's:
        server: true,
        scope: conf.scope.clone(),
        settings: conf.settings.clone(),
        plugins: conf.plugins.clone(),
        allowed_roots: conf.allowed_roots.clone(),
        ..Default::default()
    })
}

/// POST /api/worker/jobs/complete (or fail). Errors here are returned to the
/// caller, which logs them: a lost report is honest noise, not a lost scan.
pub fn report_done(
    http: &reqwest::blocking::Client,
    conf: &WorkerConf,
    job_id: &str,
    outcome: DoneOutcome,
) -> Result<()> {
    let path = match outcome {
        DoneOutcome::Complete { .. } => "/api/worker/jobs/complete",
        DoneOutcome::Fail { .. } => "/api/worker/jobs/fail",
    };
    let body = match &outcome {
        DoneOutcome::Complete { run_id, verdict, summary } => json!({
            "worker": conf.name,
            "job_id": job_id,
            "run_id": run_id,
            "verdict": verdict,
            "summary": summary,
        }),
        DoneOutcome::Fail { error } => json!({
            "worker": conf.name,
            "job_id": job_id,
            "error": error,
            "retry": true,
        }),
    };
    let r = http
        .post(join_hub(&conf.hub, path))
        .bearer_auth(&conf.token)
        .json(&body)
        .send()
        .context("report request to hub failed")?;
    let code = r.status().as_u16();
    if !(200..299).contains(&code) {
        let t = r.text().unwrap_or_default();
        bail!("hub refused the report with {code}: {}", t.chars().take(200).collect::<String>());
    }
    Ok(())
}

pub enum DoneOutcome {
    Complete { run_id: Option<String>, verdict: String, summary: String },
    Fail { error: String },
}

/// Renew the lease until told to stop. Dies quietly when asked; a renewal the
/// hub refuses (job requeued elsewhere) is logged once and also stops — the
/// in-flight scan continues and its eventual report may be refused, which is
/// the hub's decision to make, not this thread's.
fn spawn_renewer(
    http: reqwest::blocking::Client,
    conf: Arc<WorkerConf>,
    job_id: String,
    every: Duration,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(every);
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let r = http
                .post(join_hub(&conf.hub, "/api/worker/jobs/renew"))
                .bearer_auth(&conf.token)
                .json(&json!({"worker": conf.name, "job_id": job_id}))
                .send();
            match r {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    if (200..299).contains(&code) {
                        continue;
                    }
                    eprintln!("worker: renewal refused with {code}; the hub may have requeued the job");
                    break;
                }
                Err(e) => eprintln!("worker: renewal failed ({e}), retrying"),
            }
        }
    })
}

fn short_err(e: &anyhow::Error) -> String {
    let s = format!("{e:#}");
    s.lines().next().unwrap_or("").chars().take(160).collect()
}

/// Run the pull loop. Returns the number of jobs processed.
pub fn run(conf: WorkerConf) -> Result<u32> {
    let conf = Arc::new(conf);
    let http = rest_client()?;
    // Validate local policy early: a worker that cannot read its own scope
    // file should say so at startup, not after the first claim.
    if let Some(p) = &conf.scope {
        crate::scope::Scope::load(p).with_context(|| format!("worker scope file {}", p.display()))?;
    }
    eprintln!(
        "readyhai worker {} · hub {} · name {} · labels [{}] · out {}",
        crate::engine::VERSION,
        conf.hub,
        conf.name,
        labels_param(&conf.labels),
        conf.out.display()
    );
    let mut processed = 0u32;
    loop {
        let Some(job) = claim(&http, &conf)? else {
            if conf.wait == 0 {
                std::thread::sleep(Duration::from_secs(2));
            }
            continue; // the hub long-polled and answered 204; ask again
        };
        processed += 1;
        eprintln!("worker: claimed {} ({}), lease until {}", job.id, job.body["target"].as_str().unwrap_or("?"), job.lease_expires_at);
        let outcome = match job_to_opts(&job.body, &conf) {
            Ok(opts) => run_one(&conf, &job, opts, &http),
            Err(e) => DoneOutcome::Fail { error: format!("cannot start this job: {e:#}") },
        };
        let summary_line = match &outcome {
            DoneOutcome::Complete { verdict, summary, .. } => {
                format!("{verdict} — {}", summary.chars().take(120).collect::<String>())
            }
            DoneOutcome::Fail { error } => format!("FAILED — {}", error.chars().take(160).collect::<String>()),
        };
        if let Err(e) = report_done(&http, &conf, &job.id, outcome) {
            eprintln!("worker: {summary_line}, but the hub rejected the report: {e:#}");
        } else {
            eprintln!("worker: {summary_line}, reported to hub");
        }
        if conf.max_jobs > 0 && processed >= conf.max_jobs {
            return Ok(processed);
        }
    }
}

/// Uppercase verdict word (model::Verdict serializes uppercase; the hub
/// contract uses the same three words).
fn verdict_str(v: crate::model::Verdict) -> &'static str {
    match v {
        crate::model::Verdict::Pass => "PASS",
        crate::model::Verdict::Warn => "WARN",
        crate::model::Verdict::Fail => "FAIL",
    }
}

/// One claimed job, locally: governor permit, scan, reports to --out.
fn run_one(conf: &Arc<WorkerConf>, job: &ClaimedJob, opts: ScanOpts, http: &reqwest::blocking::Client) -> DoneOutcome {
    let stop = Arc::new(AtomicBool::new(false));
    let renewer = spawn_renewer(
        http.clone(),
        conf.clone(),
        job.id.clone(),
        Duration::from_secs(job.renew_after_secs),
        stop.clone(),
    );
    // One concurrent scan per worker process: hold the shared permit for the
    // whole job so a second entry point on this box (serve, CLI) respects it.
    let _permit = governor::shared().acquire_scan();
    let run_id = crate::engine::new_run_id();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = crate::engine::scan(&opts, &run_id)?;
        let out = conf.out.join(&run_id);
        let files = crate::report::write(&run, &out, &conf.formats)
            .with_context(|| format!("write reports to {}", out.display()))?;
        anyhow::Ok((verdict_str(run.verdict).to_string(), run, files.len()))
    }));
    stop.store(true, Ordering::Relaxed);
    let _ = renewer.join();
    match result {
        Err(_) => DoneOutcome::Fail { error: "the scan panicked on this worker".to_string() },
        Ok(Err(e)) => {
            eprintln!("worker: scan {} errored: {e:#}", job.id);
            DoneOutcome::Fail { error: short_err(&e) }
        }
        Ok(Ok((verdict, run, _nfiles))) => DoneOutcome::Complete {
            run_id: Some(run_id),
            verdict,
            summary: format!(
                "{} finding(s), {} check(s)",
                run.findings.len(),
                run.checks.len()
            ),
        },
    }
}

// Tests for the pure pieces: option mapping, labels, URL joining.
#[cfg(test)]
mod tests {
    use super::*;

    fn conf(hub: &str) -> WorkerConf {
        WorkerConf {
            hub: hub.to_string(),
            token: "t".into(),
            name: "w1".into(),
            labels: vec![("env".into(), "staging".into())],
            wait: 20,
            max_jobs: 1,
            out: PathBuf::from("out"),
            scope: Some(PathBuf::from("scope.toml")),
            settings: None,
            plugins: None,
            allowed_roots: vec![],
            formats: vec!["html".into(), "json".into()],
        }
    }

    #[test]
    fn hub_urls_join_without_double_slashes() {
        assert_eq!(join_hub("http://h:8787/", "/api/worker/claim"), "http://h:8787/api/worker/claim");
        assert_eq!(join_hub("http://h:8787", "/x"), "http://h:8787/x");
    }

    #[test]
    fn labels_serialise_back_to_the_wire_format() {
        assert_eq!(
            labels_param(&[("env".into(), "staging".into()), ("arch".into(), "x86".into())]),
            "env=staging,arch=x86"
        );
        assert_eq!(labels_param(&[]), "");
    }

    #[test]
    fn job_maps_to_local_opts_and_never_imports_hub_paths() {
        let c = conf("http://h:1");
        let job = json!({
            "id": "job-1",
            "target": "https://app.test",
            "profile": "standard",
            "qa_mode": true,
            "browsers": ["chrome"],
            "lighthouse": null,
            "vl_ui": true,
            // Hostile hub fields: not part of the contract, must be ignored.
            "scope": "/etc/passwd",
            "settings": "/tmp/evil.toml"
        });
        let o = job_to_opts(&job, &c).unwrap();
        assert_eq!(o.target, "https://app.test");
        assert_eq!(o.profile, Some(Profile::Standard));
        assert!(o.qa);
        assert_eq!(o.browsers, vec!["chrome"]);
        assert!(o.vl_ui);
        assert!(o.lighthouse.is_none());
        // Worker-owned policy wins; nothing from the job body leaks in.
        assert!(o.server);
        assert_eq!(o.scope.as_deref(), Some(std::path::Path::new("scope.toml")));
        assert_eq!(o.settings, None);
    }

    #[test]
    fn job_without_target_fails_instead_of_scanning_nothing() {
        let c = conf("http://h:1");
        assert!(job_to_opts(&json!({"id": "job-1"}), &c).is_err());
        assert!(job_to_opts(&json!({"target": "  "}), &c).is_err());
        // Unknown profile degrades to quick rather than failing the claim.
        let o = job_to_opts(&json!({"target": "https://a.test", "profile": "insane"}), &c).unwrap();
        assert_eq!(o.profile, Some(Profile::Quick));
    }
}
