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
//! most `[runtime] max_concurrent_scans` scans however it is started.
//!
//! # Jobs per process
//!
//! `--concurrency K` (`run_with_capacity`, 1..=16, default 1) lets ONE worker
//! process hold up to K jobs at a time instead of one. K = 1 is the historic
//! shape and runs the same code path with the same log lines. Each job lives on
//! its own OS thread and its own [`governor`](crate::engine::governor) scan
//! permit, with its own lease renewal; the local governor cap (and its pressure
//! gate) is what actually bounds the box, so `--concurrency 8` against
//! `max_concurrent_scans = 2` claims 8 jobs and runs 2 at a time — which is the
//! honest reading of "this box is the limit", not a bug to work around.
//!
//! Jobs are threads and not `tokio::spawn` tasks on purpose: `engine::scan` is
//! synchronous, blocking-HTTP, and builds its own current-thread runtimes in
//! places (OAST), so a job must never run inside a runtime context.
//!
//! # Shutdown
//!
//! Ctrl-C (and SIGTERM) means *stop claiming, finish what is running*: the
//! supervisor logs `draining N in-flight job(s)`, waits for every job thread to
//! report its job to the hub, and exits. Lease renewal keeps running while a
//! job drains, so a graceful drain does not cost an attempt. A second Ctrl-C
//! does not abandon a scan — interrupt the process (SIGKILL) if that is really
//! what you want.

use crate::engine::ScanOpts;
use crate::engine::governor;
use crate::model::Profile;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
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
    /// Stop after this many jobs (0 = run forever). This is a *finish line*,
    /// not a concurrency setting — see [`MAX_CONCURRENCY`] for that.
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

/// Hard ceiling on jobs one worker process may hold at once. It is a *process*
/// ceiling only; the local governor still decides how many of those may SCAN at
/// a time, which is the difference between a queue and an OOM.
pub const MAX_CONCURRENCY: usize = 16;

/// Claim/heartbeat capacity as the hub should see it: what this worker advertises
/// (`max_concurrency`) and what it is holding right now (`running`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub max: usize,
    pub running: usize,
}

impl Capacity {
    /// True while the worker still has room to take another job.
    pub fn can_claim(self) -> bool {
        self.running < self.max
    }

    /// `capacity=4 running=2` — the honest single line the loop logs and the
    /// hub-facing view should agree with.
    pub fn log_wording(self) -> String {
        format!("capacity={} running={}", self.max, self.running)
    }
}

/// Validate a `--concurrency` value. Kept as a free function so the CLI arg
/// parser and tests share one message.
pub fn parse_concurrency(raw: u32) -> Result<usize> {
    if raw == 0 || raw as usize > MAX_CONCURRENCY {
        bail!(
            "--concurrency must be 1..={MAX_CONCURRENCY} (got {raw}); \
             1 = one job at a time, the historic behaviour"
        );
    }
    Ok(raw as usize)
}

/// The bookkeeping the pull loop needs. Deliberately no I/O and no threads: the
/// whole "may I claim / must I stop" decision is testable as plain data.
#[derive(Debug, Clone, Copy)]
pub struct LoopState {
    // total == finished + running: the invariant the `finished` counter protects.
    started: usize,
    finished: usize,
    /// Jobs whose thread is still running the scan.
    pub running: usize,
    /// `true` once shutdown was requested.
    pub draining: bool,
}

impl LoopState {
    /// Fresh state; `running` is only non-zero when a supervisor is joining
    /// in-flight jobs from an earlier run.
    fn new(running: usize) -> Self {
        Self {
            started: 0,
            finished: 0,
            running,
            draining: false,
        }
    }

    /// The worker's advertised capacity right now.
    pub fn capacity(&self, max: usize) -> Capacity {
        Capacity {
            max,
            running: self.running,
        }
    }

    /// Claim only while below capacity — never more than a job slot freed for,
    /// and never once shutdown has begun.
    pub fn can_claim(&self, max: usize) -> bool {
        !self.draining && self.capacity(max).can_claim()
    }

    /// How many more jobs this process is still allowed to start (None = forever).
    pub fn budget_left(&self, max_jobs: u32) -> Option<usize> {
        if max_jobs == 0 {
            return None;
        }
        Some((max_jobs as usize).saturating_sub(self.started))
    }

    /// Claimed one job.
    fn started_one(&mut self) {
        self.started += 1;
        self.running += 1;
    }

    /// A job thread reported its job to the hub and is gone.
    fn finished_one(&mut self) {
        self.finished += 1;
        self.running = self.running.saturating_sub(1);
    }

    /// Stop claiming, keep waiting: shutdown is never "abandon the scan".
    fn begin_drain(&mut self) {
        self.draining = true;
    }

    /// The loop's only four exits, named so the supervisor and the tests agree.
    pub fn decision(&self, max: usize, max_jobs: u32) -> LoopDecision {
        if self.draining {
            return LoopDecision::Drain;
        }
        if self.budget_left(max_jobs) == Some(0) {
            return LoopDecision::Stop;
        }
        if self.can_claim(max) {
            LoopDecision::Claim
        } else {
            LoopDecision::WaitForSlot
        }
    }
}

/// What the supervisor does next. `Drain` and `Stop` differ only in why: a drain
/// was asked for from outside, a stop was the worker's own finish line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopDecision {
    /// Room below capacity and budget left: try one claim.
    Claim,
    /// At capacity: wait for a job to finish (no busy spin, no extra claim).
    WaitForSlot,
    /// Shutdown requested: stop claiming, join every in-flight job.
    Drain,
    /// `max_jobs` reached: stop claiming, join every in-flight job.
    Stop,
}

/// Ctrl-C / SIGTERM as a flag the loop can poll, so shutdown stays inside the
/// one thread-counting code path (no async runtime needed on the worker side).
/// `signal_hook` is not a dependency, so SIGTERM is handled by best effort: if
/// the handler cannot be installed (no signal support, or another handler owns
/// it) the worker says so once and relies on Ctrl-C.
fn spawn_shutdown_flag() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag1 = stop.clone();
    std::thread::spawn(move || {
        // `ctrl_c` is async-only; the cheap way to reuse its installation is a
        // tiny current-thread runtime on a thread devoted to waiting.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        match rt {
            Ok(rt) => {
                rt.block_on(async {
                    let _ = tokio::signal::ctrl_c().await;
                });
                flag1.store(true, Ordering::Relaxed);
            }
            Err(e) => {
                eprintln!("worker: cannot watch Ctrl-C ({e}); Ctrl-C still works between jobs")
            }
        }
    });
    #[cfg(unix)]
    {
        let flag2 = stop.clone();
        std::thread::spawn(move || {
            use tokio::signal::unix::{SignalKind, signal};
            // signal() must be created INSIDE a runtime: its registration rides the
            // reactor that built it, and a runtime dropped without either would leak.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match rt {
                Ok(rt) => {
                    let got = rt.block_on(async {
                        match signal(SignalKind::terminate()) {
                            Ok(mut s) => Ok(s.recv().await),
                            Err(e) => Err(e),
                        }
                    });
                    match got {
                        Ok(Some(())) => flag2.store(true, Ordering::Relaxed),
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!("worker: cannot watch SIGTERM ({e}); relying on Ctrl-C")
                        }
                    }
                }
                Err(e) => eprintln!("worker: cannot watch SIGTERM ({e}); relying on Ctrl-C"),
            }
        });
    }
    stop
}

/// Sends the job id when the job thread ends — `panic` included — so a dying
/// thread can never leave the supervisor waiting on capacity that is gone.
struct JobDone {
    id: String,
    tx: mpsc::Sender<String>,
}

impl Drop for JobDone {
    fn drop(&mut self) {
        let _ = self.tx.send(self.id.clone());
    }
}

/// `readyhai worker`: run the pull loop with `max` jobs in flight at once.
/// Kept as the 1-job entry point so existing callers (and the hub contract test)
/// are untouched.
#[allow(dead_code)] // stable API for library callers; the CLI now calls run_with_capacity
pub fn run(conf: WorkerConf) -> Result<u32> {
    run_with_capacity(conf, 1)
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

/// Claim one job with the historic single-slot advertisement (`capacity=1`).
/// Kept as the stable entry point the hub-contract test and any script use;
/// the supervisor uses [`claim_with_capacity`] so the hub sees the real number.
#[allow(dead_code)] // stable API: the in-tree hub contract test is a cfg(test) caller
pub fn claim(http: &reqwest::blocking::Client, conf: &WorkerConf) -> Result<Option<ClaimedJob>> {
    claim_with_capacity(http, conf, Capacity { max: 1, running: 0 })
}

/// Claim one job, advertising this process's job capacity to the hub.
/// `None` = nothing for this worker right now (204/empty body).
///
/// `capacity.max` is what this process MAY hold at once; it is honest even
/// though the local governor decides how many of those may scan. The hub's
/// `ClaimQuery` has no `deny_unknown_fields`, so an extra query param is
/// ignored by today's hub — advertising costs nothing now and becomes visible
/// the moment the hub starts reading it.
pub fn claim_with_capacity(
    http: &reqwest::blocking::Client,
    conf: &WorkerConf,
    capacity: Capacity,
) -> Result<Option<ClaimedJob>> {
    let url = join_hub(&conf.hub, "/api/worker/claim");
    let cap = capacity.max.to_string();
    let r = http
        .get(url)
        .query(&[
            ("worker", conf.name.as_str()),
            ("labels", &labels_param(&conf.labels)),
            ("wait", &conf.wait.to_string()),
            ("capacity", cap.as_str()),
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
                lease_expires_at: body["lease_expires_at"].as_str().unwrap_or("").to_string(),
                body,
            }))
        }
        code => {
            let t = r.text().unwrap_or_default();
            bail!(
                "hub claim answered {code}: {}",
                t.chars().take(200).collect::<String>()
            )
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
        DoneOutcome::Complete {
            run_id,
            verdict,
            summary,
        } => json!({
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
        bail!(
            "hub refused the report with {code}: {}",
            t.chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

pub enum DoneOutcome {
    Complete {
        run_id: Option<String>,
        verdict: String,
        summary: String,
    },
    Fail {
        error: String,
    },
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
                    eprintln!(
                        "worker: renewal refused with {code}; the hub may have requeued the job"
                    );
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

/// Join every in-flight job: block on the done-channel until `running` hits 0.
/// Blocking (no timeout) is safe here — the supervisor still holds a sender, so
/// `recv` cannot lie about the channel being exhausted, and every job thread
/// guarantees one send through [`JobDone`], panic included.
fn drain_in_flight(state: &mut LoopState, rx: &mpsc::Receiver<String>) {
    while state.running > 0 {
        match rx.recv() {
            Ok(_id) => state.finished_one(),
            // Cannot happen while this thread holds a `tx`; breaking keeps a
            // hypothetical future refactor from hanging the worker forever.
            Err(_) => break,
        }
    }
}

/// The supervisor: claim up to `max` jobs at a time, one OS thread each, and
/// keep the hub reported about every one of them.
///
/// Returns the number of jobs STARTED, which is also the number of jobs whose
/// thread reported to the hub before this returned (`Stop`/`Drain` both join
/// every in-flight job first), so `--max-jobs N` still means "N jobs happened".
///
/// A `claim()` transport/protocol error aborts with `?` exactly as the serial
/// loop did: an unreachable or badly-behaving hub is not something a worker
/// should paper over by looping. Jobs already in flight then lose their report
/// (the hub's lease reaper requeues them) — loud failure beats a stuck worker.
pub fn run_with_capacity(conf: WorkerConf, max: usize) -> Result<u32> {
    // One gate for every caller: the CLI's u32, the literal 1 from `run()`, and
    // anything a library caller passes. A too-wide `usize` cannot wrap into a
    // legal value on the cast.
    let max = parse_concurrency(u32::try_from(max).unwrap_or(u32::MAX))?;
    let conf = Arc::new(conf);
    let http = rest_client()?;
    // Validate local policy early: a worker that cannot read its own scope
    // file should say so at startup, not after the first claim.
    if let Some(p) = &conf.scope {
        crate::scope::Scope::load(p)
            .with_context(|| format!("worker scope file {}", p.display()))?;
    }
    let mut state = LoopState::new(0);
    eprintln!(
        "readyhai worker {} · hub {} · name {} · labels [{}] · out {} · {}",
        crate::engine::VERSION,
        conf.hub,
        conf.name,
        labels_param(&conf.labels),
        conf.out.display(),
        state.capacity(max).log_wording(),
    );
    let stop = spawn_shutdown_flag();
    let (tx, rx) = mpsc::channel::<String>();
    loop {
        // Shutdown is polled here, once, before deciding: the flag may have
        // flipped while this thread blocked in a claim or in `recv_timeout`.
        if stop.load(Ordering::Relaxed) && !state.draining {
            state.begin_drain();
            if state.running > 0 {
                eprintln!("worker: draining {} in-flight job(s)", state.running);
            }
        }
        match state.decision(max, conf.max_jobs) {
            LoopDecision::Claim => {
                let cap = state.capacity(max);
                let Some(job) = claim_with_capacity(&http, &conf, cap)? else {
                    if conf.wait == 0 {
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    continue; // the hub long-polled and answered 204; ask again
                };
                state.started_one();
                // Claimed here, logged here: the supervisor owns the ordering,
                // so K = 1 keeps the serial log order exactly.
                eprintln!(
                    "worker: claimed {} ({}), lease until {}",
                    job.id,
                    job.body["target"].as_str().unwrap_or("?"),
                    job.lease_expires_at
                );
                let (tconf, thttp, ttx) = (conf.clone(), http.clone(), tx.clone());
                std::thread::spawn(move || {
                    // FIRST, before any work: freeing the slot is this thread's
                    // one job the supervisor cannot survive without, and a
                    // panic anywhere below still runs this drop.
                    let _done = JobDone {
                        id: job.id.clone(),
                        tx: ttx,
                    };
                    let outcome = match job_to_opts(&job.body, &tconf) {
                        Ok(opts) => run_one(&tconf, &job, opts, &thttp),
                        Err(e) => DoneOutcome::Fail {
                            error: format!("cannot start this job: {e:#}"),
                        },
                    };
                    let summary_line = match &outcome {
                        DoneOutcome::Complete {
                            verdict, summary, ..
                        } => format!(
                            "{verdict} — {}",
                            summary.chars().take(120).collect::<String>()
                        ),
                        DoneOutcome::Fail { error } => {
                            format!("FAILED — {}", error.chars().take(160).collect::<String>())
                        }
                    };
                    if let Err(e) = report_done(&thttp, &tconf, &job.id, outcome) {
                        eprintln!("worker: {summary_line}, but the hub rejected the report: {e:#}");
                    } else {
                        eprintln!("worker: {summary_line}, reported to hub");
                    }
                });
            }
            LoopDecision::WaitForSlot => {
                // Sleep on the channel, not on the clock: a finishing job wakes
                // the next claim immediately, and the short timeout only exists
                // so a shutdown request is noticed between jobs.
                match rx.recv_timeout(Duration::from_millis(250)) {
                    Ok(_id) => state.finished_one(),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    // Unreachable while `tx` lives here; treat it as shutdown
                    // rather than spinning on a dead channel.
                    Err(mpsc::RecvTimeoutError::Disconnected) => state.begin_drain(),
                }
            }
            LoopDecision::Drain => {
                drain_in_flight(&mut state, &rx);
                return Ok(state.started as u32);
            }
            LoopDecision::Stop => {
                if state.running > 0 {
                    // Same shape as the shutdown line, with the reason named:
                    // the budget is spent, but these jobs still get reported.
                    eprintln!(
                        "worker: budget reached, draining {} in-flight job(s)",
                        state.running
                    );
                    drain_in_flight(&mut state, &rx);
                }
                return Ok(state.started as u32);
            }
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
fn run_one(
    conf: &Arc<WorkerConf>,
    job: &ClaimedJob,
    opts: ScanOpts,
    http: &reqwest::blocking::Client,
) -> DoneOutcome {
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
        Err(_) => DoneOutcome::Fail {
            error: "the scan panicked on this worker".to_string(),
        },
        Ok(Err(e)) => {
            eprintln!("worker: scan {} errored: {e:#}", job.id);
            DoneOutcome::Fail {
                error: short_err(&e),
            }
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

// Tests for the pure pieces: option mapping, labels, URL joining, and the
// loop bookkeeping the supervisor is built on (no I/O, so no hub needed).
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
        assert_eq!(
            join_hub("http://h:8787/", "/api/worker/claim"),
            "http://h:8787/api/worker/claim"
        );
        assert_eq!(join_hub("http://h:8787", "/x"), "http://h:8787/x");
    }

    #[test]
    fn labels_serialise_back_to_the_wire_format() {
        assert_eq!(
            labels_param(&[
                ("env".into(), "staging".into()),
                ("arch".into(), "x86".into())
            ]),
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
        let o = job_to_opts(
            &json!({"target": "https://a.test", "profile": "insane"}),
            &c,
        )
        .unwrap();
        assert_eq!(o.profile, Some(Profile::Quick));
    }

    #[test]
    fn concurrency_is_bounded_to_the_documented_range() {
        for k in [0, 17, 1000, u32::MAX] {
            let e = parse_concurrency(k).unwrap_err().to_string();
            assert!(e.contains("1..=16"), "message for {k} lost the range: {e}");
        }
        for k in 1..=MAX_CONCURRENCY as u32 {
            assert_eq!(parse_concurrency(k).unwrap(), k as usize);
        }
    }

    #[test]
    fn capacity_log_wording_is_the_hub_facing_line() {
        assert_eq!(
            Capacity { max: 4, running: 2 }.log_wording(),
            "capacity=4 running=2"
        );
        assert_eq!(
            Capacity { max: 1, running: 1 }.log_wording(),
            "capacity=1 running=1"
        );
        assert!(Capacity { max: 2, running: 1 }.can_claim());
        assert!(!Capacity { max: 2, running: 2 }.can_claim());
    }

    #[test]
    fn loop_holds_capacity_then_waits_for_a_slot() {
        let mut s = LoopState::new(0);
        // Fills up to max claiming, and only then waits — never a 3rd job at 2.
        for _ in 0..2 {
            assert_eq!(s.decision(2, 0), LoopDecision::Claim);
            s.started_one();
        }
        assert_eq!(s.decision(2, 0), LoopDecision::WaitForSlot);
        assert_eq!(s.capacity(2), Capacity { max: 2, running: 2 });
        s.finished_one();
        assert_eq!(s.decision(2, 0), LoopDecision::Claim);
        // A double-free cannot push `running` negative into over-claiming.
        s.finished_one();
        s.finished_one();
        assert_eq!(s.running, 0);
    }

    #[test]
    fn max_jobs_counts_starts_and_stops_the_loop() {
        let mut s = LoopState::new(0);
        assert_eq!(s.budget_left(0), None); // 0 = forever, no budget arithmetic
        assert_eq!(s.decision(4, 0), LoopDecision::Claim);
        assert_eq!(s.budget_left(2), Some(2));
        s.started_one();
        s.finished_one();
        assert_eq!(s.budget_left(2), Some(1));
        s.started_one();
        // Budget spent: Stop even though 0 jobs are running and slots are free.
        assert_eq!(s.budget_left(2), Some(0));
        assert_eq!(s.decision(4, 2), LoopDecision::Stop);
    }

    #[test]
    fn draining_wins_over_claims_and_budget() {
        let mut s = LoopState::new(0);
        s.started_one();
        s.begin_drain();
        // Shutdown with room, budget and a job running: still Drain, forever.
        assert_eq!(s.decision(8, 0), LoopDecision::Drain);
        assert!(!s.can_claim(8));
        s.finished_one();
        assert_eq!(s.decision(8, 0), LoopDecision::Drain);
        // Budget spent while draining stays Drain: Stop would skip the join.
        let mut t = LoopState::new(0);
        t.started_one();
        t.begin_drain();
        assert_eq!(t.decision(1, 1), LoopDecision::Drain);
    }

    #[test]
    fn job_done_guard_reports_the_id_even_when_the_thread_panics() {
        let (tx, rx) = mpsc::channel::<String>();
        let h = std::thread::spawn(move || {
            let _done = JobDone {
                id: "job-x".into(),
                tx,
            };
            panic!("the scan died");
        });
        // Unwinding runs Drop, so the supervisor's slot always comes back —
        // no sleeps, recv() returns as soon as the thread unwinds.
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(500)).unwrap(),
            "job-x"
        );
        assert!(h.join().is_err());
    }
}
