//! Adaptive concurrency governor: the one place that decides how much work this process
//! may start right now.
//!
//! Two counting caps, both configurable under `[runtime]` in the operator settings file:
//!
//! * **checks** — how many individual checks may execute at once, process-wide.
//! * **scans** — how many scan sections may be *admitted* at once. Today this gate bounds
//!   `readyhai scan --batch` and the pull-mode worker CLI. The serve-side queues keep
//!   their own serialisation (the bounded `/runs` channel, one user task at a time across
//!   sections, one task per agent section), so they do not take a scan permit — wiring
//!   them would silently change their concurrency at the default cap of 1. Raising
//!   `max_concurrent_scans` therefore parallelises batch/worker scans; the API queues
//!   remain bounded by their own design.
//!
//! On top of the caps there is a **pressure gate**: when the machine is loaded past
//! `pressure_threshold` (1-minute load average per CPU) or has less than
//! `min_available_mem_fraction` of RAM free, admission of new sections is **delayed**.
//! Nothing is rejected, cancelled or dropped: the queue keeps the work and it starts as
//! soon as the pressure lifts. A busy scanner should slow down, not fail.
//!
//! Samples come from `/proc/loadavg` and `/proc/meminfo` — no new dependencies — through
//! the injectable [`LoadSource`] trait, so tests can drive the gate to a deterministic
//! state instead of racing the host's real load. Where `/proc` is unavailable the source
//! reports "no reading": the caps still work and pressure gating is inert, which is the
//! honest fallback (refusing work because a metric is unreadable is how governors cause
//! outages).
//!
//! Logging is exactly one line per *transition* into or out of pressure, never one per poll.
//!
//! ## The rule that keeps this deadlock-free
//! A scan permit is taken by the **entry point** that starts a scan (batch runner, worker
//! CLI) and held for the scan's whole life. `crate::engine::scan` itself never takes one —
//! it takes only check permits — so no caller can hold a scan permit and then block waiting
//! for a second one. Never acquire a scan permit above a call that already takes one.

// The gate API surface is wider than the two call sites in-tree today (the
// orchestrator's check permits, the batch runner's scan permits): the accessors
// and the test double are exercised by this module's own tests, the runtime
// stats endpoint shape, and follow-up callers, so an unused here is not dead.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::settings::Runtime;

/// How long a pressure sample stays fresh. Reading `/proc` is cheap but not free, and a
/// status endpoint must not re-read it once per concurrent caller.
pub const SAMPLE_FRESH_MS: u64 = 500;
/// How many samples the status endpoint exposes. Bounded so it can never grow.
pub const RECENT_SAMPLES: usize = 12;

/// One reading of how busy the machine is.
///
/// `load_ratio` is the 1-minute load average divided by usable CPUs, so 1.0 means "exactly
/// fully used" on any machine shape. `avail_mem_fraction` is `None` when the source cannot
/// tell; unknown is never treated as pressure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoadSample {
    pub load_ratio: f64,
    pub avail_mem_fraction: Option<f64>,
    pub taken_at: Instant,
}

impl Default for LoadSample {
    fn default() -> Self {
        LoadSample {
            load_ratio: 0.0,
            avail_mem_fraction: None,
            taken_at: Instant::now(),
        }
    }
}

impl LoadSample {
    /// Idle machine: no pressure under any positive threshold.
    pub fn idle() -> Self {
        Self::default()
    }

    /// A machine at `ratio` times its CPU count, with memory healthy.
    pub fn loaded(ratio: f64) -> Self {
        LoadSample {
            load_ratio: ratio,
            avail_mem_fraction: Some(1.0),
            taken_at: Instant::now(),
        }
    }

    /// A machine with only `avail` (fraction of total RAM) free, load healthy.
    pub fn low_memory(avail: f64) -> Self {
        LoadSample {
            load_ratio: 0.0,
            avail_mem_fraction: Some(avail),
            taken_at: Instant::now(),
        }
    }

    /// True when either signal is past its threshold. A threshold of 0 disables that signal.
    pub fn under_pressure(&self, load_threshold: f64, min_mem_fraction: f64) -> bool {
        if load_threshold > 0.0 && self.load_ratio > load_threshold {
            return true;
        }
        if min_mem_fraction > 0.0
            && let Some(avail) = self.avail_mem_fraction
            && avail < min_mem_fraction
        {
            return true;
        }
        false
    }

    pub fn age_ms(&self) -> u64 {
        self.taken_at.elapsed().as_millis() as u64
    }

    fn json(&self) -> Value {
        json!({
            "load_ratio": round3(self.load_ratio),
            "avail_mem_fraction": self.avail_mem_fraction.map(round3),
            "age_ms": self.age_ms(),
        })
    }
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Where the governor reads machine load. Implement it to drive pressure behaviour
/// deterministically in tests ([`FixedLoadSource`]) or to feed a non-Linux source.
pub trait LoadSource: Send + Sync + 'static {
    fn sample(&self) -> LoadSample;
    /// Short name for status output and log lines.
    fn name(&self) -> &'static str;
    /// Bumped whenever the reading changes underneath the governor. The governor caches a
    /// sample for [`SAMPLE_FRESH_MS`] so a burst of callers does one read; a source whose
    /// value can change on demand (a test fixture, an emergency override) reports a new
    /// generation here so the cache is skipped and the decision is immediate.
    fn generation(&self) -> u64 {
        0
    }
}

/// `/proc/loadavg` + `/proc/meminfo`, no new dependencies.
pub struct ProcLoadSource;

impl LoadSource for ProcLoadSource {
    fn sample(&self) -> LoadSample {
        LoadSample {
            load_ratio: proc_load_ratio().unwrap_or(0.0),
            avail_mem_fraction: proc_available_mem_fraction(),
            taken_at: Instant::now(),
        }
    }
    fn name(&self) -> &'static str {
        "proc"
    }
}

/// A reading an operator (or a test) sets. Every `set` bumps the generation, so the
/// governor's freshness cache is skipped and a change of load takes effect immediately
/// rather than up to [`SAMPLE_FRESH_MS`] later — which is what makes the pressure tests
/// deterministic instead of timing-dependent.
pub struct FixedLoadSource {
    sample: Mutex<LoadSample>,
    generation: AtomicU64,
}

impl FixedLoadSource {
    pub fn new(sample: LoadSample) -> Self {
        FixedLoadSource {
            sample: Mutex::new(sample),
            generation: AtomicU64::new(1),
        }
    }
    pub fn set(&self, sample: LoadSample) {
        *self.sample.lock().unwrap_or_else(|e| e.into_inner()) = sample;
        self.generation.fetch_add(1, Ordering::Relaxed);
    }
}

impl LoadSource for FixedLoadSource {
    fn sample(&self) -> LoadSample {
        // Refreshed timestamp: a stale fixture must not pass for a fresh reading.
        let mut s = *self.sample.lock().unwrap_or_else(|e| e.into_inner());
        s.taken_at = Instant::now();
        s
    }
    fn name(&self) -> &'static str {
        "fixed"
    }
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }
}

pub fn cpu_count() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1)
    })
}

/// The 1-minute load average per CPU. `/proc/loadavg` looks like
/// `0.52 0.48 0.33 1/234 5678`; anything unparseable is `None` (unknown), never zero.
pub fn parse_loadavg(text: &str, cpus: usize) -> Option<f64> {
    let first = text.split_whitespace().next()?;
    let load1: f64 = first.trim().parse().ok()?;
    if !load1.is_finite() {
        return None;
    }
    Some(load1 / cpus.max(1) as f64)
}

/// `MemAvailable / MemTotal` as a fraction in `0..=1`. `/proc/meminfo` values are in kB. A
/// zero total or a missing `MemAvailable` (very old kernels) is `None`, never a fabricated
/// reading.
pub fn parse_meminfo(text: &str) -> Option<f64> {
    let mut available: Option<f64> = None;
    let mut total: Option<f64> = None;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok());
        match key.trim() {
            "MemAvailable" => available = value,
            "MemTotal" => total = value,
            _ => {}
        }
    }
    let (available, total) = (available?, total?);
    if total <= 0.0 || !available.is_finite() || !total.is_finite() {
        return None;
    }
    Some((available / total).clamp(0.0, 1.0))
}

#[cfg(unix)]
fn read_proc(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

#[cfg(not(unix))]
fn read_proc(_path: &str) -> Option<String> {
    None
}

pub fn proc_load_ratio() -> Option<f64> {
    parse_loadavg(&read_proc("/proc/loadavg")?, cpu_count())
}

pub fn proc_available_mem_fraction() -> Option<f64> {
    parse_meminfo(&read_proc("/proc/meminfo")?)
}

struct GateState {
    enabled: bool,
    cap: usize,
    in_flight: usize,
    /// Callers blocked on this gate — the gate's own queue depth.
    waiting: usize,
    admitted_total: u64,
    /// Admissions that had to wait for a free slot or for pressure to lift.
    delayed_total: u64,
    /// Attempts turned away by pressure (a subset of `delayed_total`).
    pressured_total: u64,
}

struct GateCore {
    name: &'static str,
    state: Mutex<GateState>,
    cv: std::sync::Condvar,
    /// Lets async waiters wake on release instead of only on their poll timeout.
    wake: tokio::sync::Notify,
}

/// One counting gate. `Gate` is a cheap handle over a shared core, so a [`Permit`] can hold
/// a reference to its gate with no self-referential `Arc` trickery.
#[derive(Clone)]
pub struct Gate {
    core: std::sync::Arc<GateCore>,
}

impl Gate {
    fn new(name: &'static str, enabled: bool, cap: usize) -> Gate {
        Gate {
            core: std::sync::Arc::new(GateCore {
                name,
                state: Mutex::new(GateState {
                    enabled,
                    cap: cap.max(1),
                    in_flight: 0,
                    waiting: 0,
                    admitted_total: 0,
                    delayed_total: 0,
                    pressured_total: 0,
                }),
                cv: std::sync::Condvar::new(),
                wake: tokio::sync::Notify::new(),
            }),
        }
    }

    pub fn name(&self) -> &'static str {
        self.core.name
    }

    pub fn in_flight(&self) -> usize {
        self.lock().in_flight
    }

    pub fn waiting(&self) -> usize {
        self.lock().waiting
    }

    pub fn cap(&self) -> usize {
        self.lock().cap
    }

    pub fn is_enabled(&self) -> bool {
        self.lock().enabled
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        // A panic while the lock was held must not take the scanner down: this state is two
        // counters and a cap — losing a count is survivable, deadlocking is not.
        self.core.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Re-applies the configured limits. A lowered cap does not preempt work that is
    /// already running (killing a live scan would be worse than briefly overshooting); the
    /// over-cap state drains as those permits drop.
    pub fn set_limits(&self, enabled: bool, cap: usize) {
        {
            let mut g = self.lock();
            if g.enabled != enabled || g.cap != cap.max(1) {
                eprintln!(
                    "governor: {} gate → {} (cap {})",
                    self.core.name,
                    if enabled { "on" } else { "off" },
                    cap.max(1)
                );
            }
            g.enabled = enabled;
            g.cap = cap.max(1);
        }
        // A raised cap or a disabled gate may unblock waiters right now.
        self.core.cv.notify_all();
        self.core.wake.notify_waiters();
    }

    /// Non-blocking admission, cap only (the caller decides whether pressure applies).
    fn try_admit(&self) -> Option<Permit> {
        let mut g = self.lock();
        if !g.enabled || g.in_flight < g.cap {
            g.in_flight += 1;
            g.admitted_total += 1;
            drop(g);
            return Some(Permit { gate: self.clone() });
        }
        None
    }

    fn bump(&self, which: Bump) {
        let mut g = self.lock();
        match which {
            Bump::Delayed => g.delayed_total += 1,
            Bump::Pressure => {
                g.pressured_total += 1;
                g.delayed_total += 1;
            }
        }
    }

    fn set_waiting(&self, delta: i64) {
        let mut g = self.lock();
        if delta > 0 {
            g.waiting += delta as usize;
        } else {
            g.waiting = g.waiting.saturating_sub(delta.unsigned_abs() as usize);
        }
    }

    /// Blocks until admitted. Waits at most `poll` per round so pressure is re-evaluated
    /// even when nothing else releases a slot. For use on a blocking thread.
    pub fn acquire_blocking(&self, poll: Duration, mut pressure: impl FnMut() -> bool) -> Permit {
        let mut waited = false;
        self.set_waiting(1);
        let mut g = self.lock();
        loop {
            if !g.enabled || g.in_flight < g.cap {
                g.in_flight += 1;
                g.admitted_total += 1;
                drop(g);
                self.set_waiting(-1);
                if waited {
                    self.bump(Bump::Delayed);
                }
                return Permit { gate: self.clone() };
            }
            let pressured = pressure();
            if pressured {
                drop(g);
                self.bump(Bump::Pressure);
                g = self.lock();
            }
            waited = true;
            let (guard, _) = self
                .core
                .cv
                .wait_timeout(g, poll)
                .unwrap_or_else(|e| e.into_inner());
            g = guard;
        }
    }

    /// Async twin of [`Gate::acquire_blocking`]: wakes on release, or re-checks every
    /// `poll`. Uses only `try_admit`, so it is safe on a current-thread runtime (it never
    /// calls `block_in_place`, which panics there).
    pub async fn acquire_async(
        &self,
        poll: Duration,
        mut pressure: impl FnMut() -> bool,
    ) -> Permit {
        let mut waited = false;
        loop {
            if let Some(p) = self.try_admit() {
                if waited {
                    self.bump(Bump::Delayed);
                }
                return p;
            }
            self.set_waiting(1);
            if pressure() {
                self.bump(Bump::Pressure);
            }
            waited = true;
            tokio::select! {
                _ = self.core.wake.notified() => {}
                _ = tokio::time::sleep(poll) => {}
            }
            self.set_waiting(-1);
        }
    }

    fn release(&self) {
        {
            let mut g = self.lock();
            g.in_flight = g.in_flight.saturating_sub(1);
        }
        self.core.cv.notify_all();
        self.core.wake.notify_waiters();
    }

    pub fn stats(&self) -> Value {
        let g = self.lock();
        json!({
            "enabled": g.enabled,
            "cap": g.cap,
            "in_flight": g.in_flight,
            "waiting": g.waiting,
            "available": g.cap.saturating_sub(g.in_flight),
            "admitted_total": g.admitted_total,
            "delayed_total": g.delayed_total,
            "pressured_total": g.pressured_total,
        })
    }
}

enum Bump {
    Delayed,
    Pressure,
}

/// RAII admission ticket. Releasing on drop is what makes a leaked slot structurally
/// impossible: a panic in a check or an early `?` in a scan must never permanently shrink
/// the governor's capacity.
pub struct Permit {
    gate: Gate,
}

impl Permit {
    pub fn gate_name(&self) -> &'static str {
        self.gate.name()
    }
    /// Kept for callers that need the live gate (metrics exporters); no in-tree
    /// caller yet.
    #[allow(dead_code)]
    pub fn gate(&self) -> &Gate {
        &self.gate
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.gate.release();
    }
}

/// Why a section is not admitted yet. `AtCap` and `Pressure` both mean "keep it queued and
/// try again" — there is deliberately no `Rejected` variant, because the governor never
/// rejects work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    AtCap,
    Pressure,
}

/// One logged pressure transition, retained for the status endpoints and asserted by tests
/// (the count is the "no log spam" guarantee made checkable).
#[derive(Debug, Clone)]
pub struct PressureEvent {
    pub going_active: bool,
    pub at: String,
    pub load_ratio: f64,
    pub avail_mem_fraction: Option<f64>,
}

impl PressureEvent {
    fn json(&self) -> Value {
        json!({
            "event": if self.going_active { "pressure_on" } else { "pressure_off" },
            "at": self.at,
            "load_ratio": round3(self.load_ratio),
            "avail_mem_fraction": self.avail_mem_fraction.map(round3),
        })
    }
}

struct PressureState {
    active: bool,
    /// Transitions seen since boot (each one logged exactly once).
    events: u64,
    active_since: Option<String>,
    last: LoadSample,
    /// Generation of the source the cached `last` came from.
    last_generation: u64,
    recent: VecDeque<LoadSample>,
    recent_events: VecDeque<PressureEvent>,
}

/// The process-wide adaptive governor. Share it through `Arc`; all state is shared.
pub struct Governor {
    scans: Gate,
    checks: Gate,
    source: Box<dyn LoadSource>,
    load_threshold: Mutex<f64>,
    mem_threshold: Mutex<f64>,
    poll: Mutex<Duration>,
    pressure: Mutex<PressureState>,
    samples: AtomicU64,
}

impl Governor {
    /// Governor over an arbitrary load source — the shape tests and non-Linux hosts use.
    pub fn with_source(cfg: &Runtime, source: Box<dyn LoadSource>) -> std::sync::Arc<Governor> {
        std::sync::Arc::new(Governor {
            scans: Gate::new("scans", cfg.enabled, cfg.max_concurrent_scans),
            checks: Gate::new("checks", cfg.enabled, cfg.max_concurrent_checks),
            source,
            load_threshold: Mutex::new(cfg.pressure_threshold),
            mem_threshold: Mutex::new(cfg.min_available_mem_fraction),
            poll: Mutex::new(Duration::from_millis(cfg.pressure_poll_ms.max(1))),
            pressure: Mutex::new(PressureState {
                active: false,
                events: 0,
                active_since: None,
                last: LoadSample::idle(),
                last_generation: 0,
                recent: VecDeque::new(),
                recent_events: VecDeque::new(),
            }),
            samples: AtomicU64::new(0),
        })
    }

    pub fn new(cfg: &Runtime) -> std::sync::Arc<Governor> {
        Governor::with_source(cfg, Box::new(ProcLoadSource))
    }

    pub fn scans(&self) -> &Gate {
        &self.scans
    }

    pub fn checks(&self) -> &Gate {
        &self.checks
    }

    pub fn source_name(&self) -> &'static str {
        self.source.name()
    }

    pub fn thresholds(&self) -> (f64, f64) {
        (
            *self
                .load_threshold
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            *self.mem_threshold.lock().unwrap_or_else(|e| e.into_inner()),
        )
    }

    pub fn poll_interval(&self) -> Duration {
        *self.poll.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Applies a `[runtime]` section live: the next admission sees it, so an edit to the
    /// settings file needs no restart (same "re-read every run" behaviour as the toggles).
    pub fn apply(&self, cfg: &Runtime) {
        self.scans.set_limits(cfg.enabled, cfg.max_concurrent_scans);
        self.checks
            .set_limits(cfg.enabled, cfg.max_concurrent_checks);
        *self
            .load_threshold
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = cfg.pressure_threshold;
        *self.mem_threshold.lock().unwrap_or_else(|e| e.into_inner()) =
            cfg.min_available_mem_fraction;
        *self.poll.lock().unwrap_or_else(|e| e.into_inner()) =
            Duration::from_millis(cfg.pressure_poll_ms.max(1));
    }

    /// Reads the machine, respecting [`SAMPLE_FRESH_MS`] so a burst of callers does one
    /// read. A source that reports a new generation (see [`LoadSource::generation`]) always
    /// re-reads, so a changed reading takes effect on the very next decision.
    fn sample(&self, force: bool) -> LoadSample {
        let generation = self.source.generation();
        {
            let p = self.pressure.lock().unwrap_or_else(|e| e.into_inner());
            if !force && generation == p.last_generation && p.last.age_ms() < SAMPLE_FRESH_MS {
                return p.last;
            }
        }
        let s = self.source.sample();
        self.samples.fetch_add(1, Ordering::Relaxed);
        let mut p = self.pressure.lock().unwrap_or_else(|e| e.into_inner());
        p.last = s;
        p.last_generation = self.source.generation();
        if p.recent.len() >= RECENT_SAMPLES {
            p.recent.pop_front();
        }
        p.recent.push_back(s);
        s
    }

    /// Reads the machine and flips the pressure flag, logging (and recording) exactly one
    /// entry per transition. This is the deterministic seam: tests drive it with
    /// [`Governor::with_source`] plus [`FixedLoadSource`].
    pub fn pressure_active(&self) -> bool {
        let (lt, mt) = self.thresholds();
        if lt <= 0.0 && mt <= 0.0 {
            // Pressure gating switched off: do not even read /proc.
            return false;
        }
        let sample = self.sample(false);
        let under = sample.under_pressure(lt, mt);
        let msg = {
            let mut p = self.pressure.lock().unwrap_or_else(|e| e.into_inner());
            if under == p.active {
                return under;
            }
            p.active = under;
            p.events += 1;
            let at = crate::engine::now();
            p.active_since = under.then(|| at.clone());
            if p.recent_events.len() >= RECENT_SAMPLES {
                p.recent_events.pop_front();
            }
            p.recent_events.push_back(PressureEvent {
                going_active: under,
                at,
                load_ratio: sample.load_ratio,
                avail_mem_fraction: sample.avail_mem_fraction,
            });
            let mem = sample
                .avail_mem_fraction
                .map(|f| format!("{:.0}% free", f * 100.0))
                .unwrap_or_else(|| "unknown".into());
            Some(if under {
                format!(
                    "governor: PRESSURE on ({}): load {:.2}/cpu, memory {} — new scan sections wait in their queue",
                    self.source.name(),
                    sample.load_ratio,
                    mem
                )
            } else {
                format!(
                    "governor: pressure off ({}): load {:.2}/cpu, memory {} — admitting again",
                    self.source.name(),
                    sample.load_ratio,
                    mem
                )
            })
        };
        if let Some(msg) = msg {
            eprintln!("{msg}");
        }
        under
    }

    /// Pressure transitions observed so far (bounded). Tests assert on this count to prove
    /// the one-line-per-transition rule.
    pub fn pressure_events(&self) -> Vec<PressureEvent> {
        self.pressure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recent_events
            .iter()
            .cloned()
            .collect()
    }

    /// Non-blocking: take a scan slot if one is free and the machine is not in pressure.
    /// Both non-`Admitted` answers mean "keep it queued and try again".
    pub fn try_scan_admission(&self) -> (Admission, Option<Permit>) {
        if self.scans.is_enabled() && self.pressure_active() {
            self.scans.bump(Bump::Pressure);
            return (Admission::Pressure, None);
        }
        match self.scans.try_admit() {
            Some(p) => (Admission::Admitted, Some(p)),
            None => {
                self.scans.bump(Bump::Delayed);
                (Admission::AtCap, None)
            }
        }
    }

    /// Blocks until the scan is admitted (cap and pressure). For blocking threads.
    pub fn acquire_scan(&self) -> Permit {
        let poll = self.poll_interval();
        self.scans.acquire_blocking(poll, || self.pressure_active())
    }

    /// Async twin of [`Governor::acquire_scan`] for the `serve` workers.
    pub async fn acquire_scan_async(&self) -> Permit {
        let poll = self.poll_interval();
        self.scans
            .acquire_async(poll, || self.pressure_active())
            .await
    }

    /// Blocks until a check slot is free. Never consults pressure: a scan that was already
    /// admitted must be able to run its checks, or a mid-scan stall would look like a hang.
    pub fn acquire_check(&self) -> Permit {
        let poll = self.poll_interval();
        self.checks.acquire_blocking(poll, || false)
    }

    /// Full picture for `/health`, `/api/sections/queues` and `--json` output: caps,
    /// in-flight, queue depth and the pressure history.
    pub fn stats(&self) -> Value {
        let (lt, mt) = self.thresholds();
        let (active, events, since, last, recent, recent_events) = {
            let p = self.pressure.lock().unwrap_or_else(|e| e.into_inner());
            (
                p.active,
                p.events,
                p.active_since.clone(),
                p.last.json(),
                p.recent.iter().map(|s| s.json()).collect::<Vec<Value>>(),
                p.recent_events
                    .iter()
                    .map(|e| e.json())
                    .collect::<Vec<Value>>(),
            )
        };
        json!({
            "enabled": self.scans.is_enabled(),
            "source": self.source_name(),
            "cpus": cpu_count(),
            "scans": self.scans.stats(),
            "checks": self.checks.stats(),
            "pressure": {
                "active": active,
                "transitions": events,
                "active_since": since,
                "load_threshold": lt,
                "min_available_mem_fraction": mt,
                "last_sample": last,
                "recent_samples": recent,
                "events": recent_events,
                "samples_taken": self.samples.load(Ordering::Relaxed),
            }
        })
    }
}

/// The process-wide governor, created on first use from the `[runtime]` section of the
/// effective settings file and re-applied by [`configure`] whenever a run re-reads settings
/// (or the settings API writes a new file).
static SHARED: std::sync::OnceLock<std::sync::Arc<Governor>> = std::sync::OnceLock::new();

/// Escape hatch independent of the settings file, for "the governor is making my scans
/// wait": `READYHAI_GOVERNOR=off`.
pub fn governor_disabled_by_env() -> bool {
    std::env::var("READYHAI_GOVERNOR")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "0" | "false"
            )
        })
        .unwrap_or(false)
}

/// The `[runtime]` section with the env kill switch applied.
pub fn runtime_from_settings(settings: &crate::settings::Settings) -> Runtime {
    let mut rt = settings.runtime.clone();
    if governor_disabled_by_env() {
        rt.enabled = false;
    }
    rt
}

pub fn shared() -> std::sync::Arc<Governor> {
    SHARED
        .get_or_init(|| {
            let settings = crate::settings::Settings::load(
                crate::settings::settings_path_from_env().as_deref(),
            )
            .unwrap_or_default();
            Governor::new(&runtime_from_settings(&settings))
        })
        .clone()
}

/// Re-applies `[runtime]` limits to the shared governor. Best-effort by design: the caller
/// passes an already-loaded `Settings`, so a file that turned unparseable cannot silently
/// change the limits a running server is already enforcing.
pub fn configure(settings: &crate::settings::Settings) {
    shared().apply(&runtime_from_settings(settings));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn cfg(scans: usize, checks: usize) -> Runtime {
        Runtime {
            max_concurrent_scans: scans,
            max_concurrent_checks: checks,
            enabled: true,
            // Fixed positive load threshold: pressure is decided by the fixture. Memory
            // gating is off here so a fixture reporting "memory unknown" cannot gate by
            // accident; the memory path has its own test below.
            pressure_threshold: 2.0,
            min_available_mem_fraction: 0.0,
            pressure_poll_ms: 20,
        }
    }

    fn gov(
        scans: usize,
        checks: usize,
        sample: LoadSample,
    ) -> (Arc<Governor>, Arc<FixedLoadSource>) {
        let src = Arc::new(FixedLoadSource::new(sample));
        let g = Governor::with_source(&cfg(scans, checks), Box::new(SrcHandle(src.clone())));
        (g, src)
    }

    /// `LoadSource` is object-safe but `Arc<FixedLoadSource>` is not a
    /// `Box<dyn LoadSource>`; this adapter lets a test keep a handle on the source it put in.
    struct SrcHandle(Arc<FixedLoadSource>);
    impl LoadSource for SrcHandle {
        fn sample(&self) -> LoadSample {
            self.0.sample()
        }
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn generation(&self) -> u64 {
            self.0.generation()
        }
    }

    #[test]
    fn admits_below_cap_and_queues_at_cap() {
        let (g, _src) = gov(2, 1, LoadSample::idle());
        // Bind the permits: dropping one would put the slot back immediately.
        let (_a1, _p1) = g.try_scan_admission();
        assert_eq!(_a1, Admission::Admitted);
        assert_eq!(g.scans().in_flight(), 1);
        let (_a2, _p2) = g.try_scan_admission();
        assert_eq!(_a2, Admission::Admitted);
        assert_eq!(g.scans().in_flight(), 2);
        // At the cap: not admitted, and nothing was started.
        let (admission, permit) = g.try_scan_admission();
        assert_eq!(admission, Admission::AtCap);
        assert!(permit.is_none());
        assert_eq!(g.scans().in_flight(), 2);
        assert_eq!(g.scans().stats()["delayed_total"], 1);
    }

    #[test]
    fn a_dropped_permit_frees_exactly_one_slot() {
        let (g, _src) = gov(1, 1, LoadSample::idle());
        let p1 = g.try_scan_admission().1.expect("first admits");
        assert_eq!(g.try_scan_admission().0, Admission::AtCap);
        drop(p1);
        assert_eq!(g.scans().in_flight(), 0);
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn a_panicking_worker_leaks_no_slot() {
        // The property that matters operationally: a permit dropped by unwinding still releases.
        let (g, _src) = gov(1, 1, LoadSample::idle());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _p = g.acquire_scan();
            panic!("check panicked");
        }));
        assert!(result.is_err());
        assert_eq!(g.scans().in_flight(), 0, "the slot must come back");
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn blocking_acquire_wakes_when_a_slot_frees() {
        let (g, _src) = gov(1, 1, LoadSample::idle());
        let held = g.acquire_scan();
        assert_eq!(held.gate_name(), "scans");
        assert_eq!(g.scans().waiting(), 0);

        let g2 = g.clone();
        let waiter = std::thread::spawn(move || {
            // The second caller blocks until the first drops its permit.
            let _p = g2.acquire_scan();
            assert_eq!(g2.scans().stats()["delayed_total"].as_u64(), Some(1));
            g2.scans().in_flight()
        });
        // Give the waiter a moment to register, then release.
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(g.scans().waiting(), 1, "the waiter is in the gate's queue");
        drop(held);
        assert_eq!(
            waiter.join().unwrap(),
            1,
            "the second caller holds the only slot"
        );
        assert_eq!(g.scans().waiting(), 0);
    }

    #[tokio::test]
    async fn async_acquire_admits_up_to_cap_then_wakes_on_release() {
        let (g, _src) = gov(2, 1, LoadSample::idle());
        let a = g.acquire_scan_async().await;
        let b = g.acquire_scan_async().await;
        assert_eq!(g.scans().in_flight(), 2);
        // A third caller cannot proceed until a permit drops.
        let g3 = g.clone();
        let slow = tokio::spawn(async move {
            let _p = g3.acquire_scan_async().await;
            g3.scans().in_flight()
        });
        // Let it reach the wait (either wake path counts: notify or poll timeout).
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(g.scans().waiting(), 1);
        drop(a);
        let in_flight = tokio::time::timeout(Duration::from_secs(5), slow)
            .await
            .expect("woken by the released permit")
            .unwrap();
        assert!(in_flight >= 2, "the woken caller took the slot");
        drop(b);
    }

    #[test]
    fn pressure_gating_toggles_deterministically() {
        let (g, src) = gov(4, 1, LoadSample::idle());
        assert!(!g.pressure_active());
        let (_a0, _held0) = g.try_scan_admission();
        assert_eq!(_a0, Admission::Admitted);

        src.set(LoadSample::loaded(3.0)); // 3x per cpu > threshold 2.0
        assert!(g.pressure_active(), "load past the threshold is pressure");
        let (admission, permit) = g.try_scan_admission();
        assert_eq!(
            admission,
            Admission::Pressure,
            "pressure holds new work back even with free slots"
        );
        assert!(permit.is_none());
        assert_eq!(
            g.scans().in_flight(),
            1,
            "already-admitted work is untouched"
        );

        src.set(LoadSample::loaded(2.0)); // exactly at the threshold: not over it
        assert!(!g.pressure_active(), "the threshold is exclusive");
        let (_a3, _p3) = g.try_scan_admission();
        assert_eq!(_a3, Admission::Admitted);
    }

    #[test]
    fn low_memory_also_gates_admission() {
        let mut rt = cfg(4, 1);
        rt.min_available_mem_fraction = 0.10;
        let src = Arc::new(FixedLoadSource::new(LoadSample::idle()));
        let g = Governor::with_source(&rt, Box::new(SrcHandle(src.clone())));
        assert!(!g.pressure_active());
        src.set(LoadSample::low_memory(0.05));
        assert!(g.pressure_active(), "5% free is under a 10% floor");
        assert_eq!(g.try_scan_admission().0, Admission::Pressure);
        src.set(LoadSample::low_memory(0.50));
        assert!(!g.pressure_active());
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn an_unreadable_memory_metric_is_never_pressure() {
        // `/proc/meminfo` missing => `None`. Treating "unknown" as pressure would stop
        // admits on hosts that simply do not expose the file.
        let mut rt = cfg(4, 1);
        rt.min_available_mem_fraction = 0.20;
        let src = Arc::new(FixedLoadSource::new(LoadSample {
            load_ratio: 0.0,
            avail_mem_fraction: None,
            taken_at: Instant::now(),
        }));
        let g = Governor::with_source(&rt, Box::new(SrcHandle(src)));
        assert!(!g.pressure_active());
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn pressure_gating_off_never_gates_and_never_samples() {
        let mut rt = cfg(4, 1);
        rt.pressure_threshold = 0.0;
        rt.min_available_mem_fraction = 0.0;
        let src = Arc::new(FixedLoadSource::new(LoadSample::loaded(9999.0)));
        let g = Governor::with_source(&rt, Box::new(SrcHandle(src)));
        assert!(!g.pressure_active());
        assert_eq!(g.stats()["pressure"]["samples_taken"], 0, "/proc not read");
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn pressure_is_logged_once_per_transition_not_per_poll() {
        let (g, src) = gov(4, 1, LoadSample::idle());
        for _ in 0..50 {
            assert!(!g.pressure_active());
        }
        src.set(LoadSample::loaded(5.0));
        for _ in 0..50 {
            assert!(g.pressure_active());
        }
        src.set(LoadSample::idle());
        for _ in 0..50 {
            assert!(!g.pressure_active());
        }
        // Two edges only: idle->pressure and pressure->idle.
        let events = g.pressure_events();
        assert_eq!(events.len(), 2, "one entry per transition, none per poll");
        assert!(events[0].going_active);
        assert!(!events[1].going_active);
        assert_eq!(g.stats()["pressure"]["transitions"], 2);
    }

    #[test]
    fn admission_waits_through_pressure_then_proceeds_when_it_lifts() {
        let (g, src) = gov(1, 1, LoadSample::loaded(9.0));
        let first = g.acquire_scan(); // cap 1, so the second has to wait regardless
        let g2 = g.clone();
        let waiter = std::thread::spawn(move || {
            let p = g2.acquire_scan();
            (
                p.gate_name().to_string(),
                g2.scans().stats()["pressured_total"].as_u64(),
            )
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !waiter.is_finished(),
            "still waiting: cap and pressure both hold it"
        );
        assert!(g.scans().stats()["pressured_total"].as_u64().unwrap_or(0) >= 1);
        src.set(LoadSample::idle());
        drop(first);
        let (name, pressured) = waiter.join().unwrap();
        assert_eq!(name, "scans");
        assert!(
            pressured.unwrap() >= 1,
            "the delay counted as pressure, not as a rejection"
        );
    }

    #[test]
    fn checks_do_not_consult_pressure() {
        // A section that was admitted must always be able to run its checks; otherwise an
        // admitted scan would stall mid-run and look hung.
        let (g, src) = gov(4, 2, LoadSample::idle());
        src.set(LoadSample::loaded(99.0));
        assert!(g.pressure_active());
        let a = g.acquire_check();
        let b = g.acquire_check();
        assert_eq!(g.checks().in_flight(), 2);
        drop((a, b));
        assert_eq!(g.checks().in_flight(), 0);
    }

    #[test]
    fn check_cap_serialises_a_scan_by_default() {
        // Default `[runtime]` keeps checks serial (cap 1) and counts the queuing.
        let rt = Runtime::default();
        assert_eq!(rt.max_concurrent_checks, 1);
        let g = Governor::with_source(&rt, Box::new(ProcLoadSource));
        let held = g.acquire_check();
        let g2 = g.clone();
        let t = std::thread::spawn(move || {
            let _p = g2.acquire_check();
            g2.checks().in_flight()
        });
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(g.checks().waiting(), 1);
        drop(held);
        assert_eq!(t.join().unwrap(), 1);
    }

    #[test]
    fn parallel_checks_actually_run_concurrently() {
        // The cap is not decoration: with cap 4, four checks are in flight at once.
        let (g, _src) = gov(4, 4, LoadSample::idle());
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut hs = vec![];
        for _ in 0..4 {
            let g2 = g.clone();
            let running = running.clone();
            let peak = peak.clone();
            hs.push(std::thread::spawn(move || {
                let _p = g2.acquire_check();
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(80));
                running.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in hs {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) > 1, "checks overlapped");
    }

    #[test]
    fn disabled_governor_admits_anything_and_ignores_load() {
        let mut rt = cfg(1, 1);
        rt.enabled = false;
        let src = Arc::new(FixedLoadSource::new(LoadSample::loaded(50.0)));
        let g = Governor::with_source(&rt, Box::new(SrcHandle(src)));
        let mut held = vec![];
        for _ in 0..10 {
            let (admission, permit) = g.try_scan_admission();
            assert_eq!(admission, Admission::Admitted, "off means off");
            held.push(permit.unwrap());
        }
        assert_eq!(g.scans().in_flight(), 10, "way past the cap, by design");
        assert_eq!(g.stats()["enabled"], false);
    }

    #[test]
    fn apply_updates_limits_live_and_wakes_waiters() {
        let (g, _src) = gov(1, 1, LoadSample::idle());
        let held = g.acquire_scan();
        let g2 = g.clone();
        // The waiter sends its permit back instead of dropping it, so the
        // in_flight assertion below sees both permits still live.
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let p = g2.acquire_scan();
            let name = p.gate_name().to_string();
            let _ = tx.send((name, p));
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(!t.is_finished());
        // Raising the cap mid-flight must admit the waiter without touching the first permit.
        g.apply(&cfg(2, 1));
        let (name, woken) = rx.recv().expect("the waiter is admitted and reports back");
        assert_eq!(name, "scans");
        assert_eq!(
            g.scans().in_flight(),
            2,
            "both are live; the cap was not retroactive"
        );
        drop(woken);
        t.join().unwrap();
        drop(held);
        assert_eq!(g.scans().cap(), 2);
    }

    #[test]
    fn lowered_cap_drains_instead_of_killing_running_work() {
        let (g, _src) = gov(4, 1, LoadSample::idle());
        let held: Vec<_> = (0..3).map(|_| g.acquire_scan()).collect();
        assert_eq!(g.scans().in_flight(), 3);
        g.apply(&cfg(1, 1));
        assert_eq!(g.scans().cap(), 1);
        assert_eq!(
            g.scans().in_flight(),
            3,
            "running scans are never interrupted by a config edit"
        );
        assert_eq!(g.try_scan_admission().0, Admission::AtCap, "no new admits");
        drop(held);
        assert_eq!(g.scans().in_flight(), 0);
        assert_eq!(g.try_scan_admission().0, Admission::Admitted);
    }

    #[test]
    fn stats_expose_in_flight_queue_depth_and_pressure() {
        let (g, src) = gov(2, 3, LoadSample::idle());
        src.set(LoadSample::loaded(7.0));
        let (_admission, permit) = g.try_scan_admission();
        drop(permit);
        let s = g.stats();
        assert_eq!(s["scans"]["cap"], 2);
        assert_eq!(s["scans"]["in_flight"], 0);
        assert_eq!(s["scans"]["available"], 2);
        assert_eq!(s["checks"]["cap"], 3);
        assert_eq!(s["pressure"]["load_threshold"], 2.0);
        assert!(s["pressure"]["last_sample"]["load_ratio"].as_f64().unwrap() > 2.0);
        assert!(
            !s["pressure"]["recent_samples"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(s["cpus"].as_u64().unwrap() >= 1);
        assert_eq!(s["source"], "fixed");
    }

    // -------------------------------------------------------- /proc parsing

    #[test]
    fn loadavg_parses_to_a_per_cpu_ratio() {
        assert_eq!(parse_loadavg("8.00 4.00 2.00 1/234 5678", 4), Some(2.0));
        assert_eq!(parse_loadavg("0.50 0.48 0.33 1/2 3", 2), Some(0.25));
        assert_eq!(parse_loadavg("1.5", 1), Some(1.5));
        // Unparseable or empty is "unknown", reported as no reading — never 0.0, because a
        // fabricated 0.0 would mean "idle" and disable gating silently.
        assert_eq!(parse_loadavg("", 4), None);
        assert_eq!(parse_loadavg("not-a-number 1 2", 4), None);
        assert_eq!(
            parse_loadavg("8.0", 0),
            Some(8.0),
            "cpu count 0 is clamped to 1"
        );
    }

    #[test]
    fn meminfo_ratio_uses_memavailable_over_memtotal() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    4096000 kB\nBuffers:          512000 kB\n";
        assert_eq!(parse_meminfo(text), Some(0.25));
        // Missing MemAvailable (very old kernel) or a zero total is unknown, not 0%.
        assert_eq!(parse_meminfo("MemTotal: 100 kB\n"), None);
        assert_eq!(parse_meminfo("MemAvailable: 100 kB\n"), None);
        assert_eq!(parse_meminfo("MemTotal: 0 kB\nMemAvailable: 0 kB\n"), None);
        // Garbage values are rejected rather than compared against a threshold.
        assert_eq!(
            parse_meminfo("MemTotal: abc kB\nMemAvailable: 1 kB\n"),
            None
        );
        // Swapped order still works, and a nonsense >1 ratio is clamped.
        assert_eq!(
            parse_meminfo("MemAvailable: 300 kB\nMemTotal: 100 kB\n"),
            Some(1.0)
        );
    }

    #[test]
    fn real_proc_readings_are_sane_where_proc_exists() {
        // On Linux this reads the real /proc: it must parse and be in range. Where /proc is
        // absent the functions return None and the test still passes — the governor then
        // treats the machine as unreadable, which is the documented fallback.
        if let Some(r) = proc_load_ratio() {
            assert!(r.is_finite() && r >= 0.0, "load ratio {r}");
        }
        if let Some(m) = proc_available_mem_fraction() {
            assert!((0.0..=1.0).contains(&m), "mem fraction {m}");
        }
    }

    #[test]
    fn defaults_keep_todays_serial_behaviour() {
        let rt = Runtime::default();
        assert!(rt.enabled, "governing is on; the caps stay conservative");
        assert_eq!(rt.max_concurrent_checks, 1);
        assert_eq!(rt.max_concurrent_scans, 1);
        assert!(
            rt.pressure_threshold > 1.0,
            "a busy box must tolerate a full CPU"
        );
    }

    #[test]
    fn env_kill_switch_disables_the_governor() {
        let _g = crate::engine::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rt = Runtime::default();
        let settings = crate::settings::Settings {
            runtime: rt,
            ..Default::default()
        };
        unsafe { std::env::set_var("READYHAI_GOVERNOR", "off") };
        assert!(!runtime_from_settings(&settings).enabled);
        unsafe { std::env::set_var("READYHAI_GOVERNOR", "on") };
        assert!(
            runtime_from_settings(&settings).enabled,
            "only off/0/false switch it off"
        );
        unsafe { std::env::remove_var("READYHAI_GOVERNOR") };
        assert!(runtime_from_settings(&settings).enabled);
    }

    #[test]
    fn shared_governor_is_one_object_and_reapplies_settings() {
        let a = shared();
        let b = shared();
        assert!(Arc::ptr_eq(&a, &b), "one governor per process");
        let mut settings = crate::settings::Settings::default();
        settings.runtime.max_concurrent_checks = 3;
        configure(&settings);
        let want = if governor_disabled_by_env() { 1 } else { 3 };
        assert_eq!(a.checks().cap(), want);
        // Restore the defaults so other tests see the default cap.
        configure(&crate::settings::Settings::default());
    }
}
