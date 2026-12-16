//! Unit tests for the hub job store (`JobStore`) and the pure helpers of the
//! worker REST layer. Included via `#[path]` inside the `hub` module, so the
//! store's private surface (lock, save, hub_file, prune) is testable directly.

use super::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Fresh temp dir per store so tests never share `hub/jobs.json`.
fn store_and_dir(tag: &str) -> (Arc<JobStore>, PathBuf) {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("readyhai-hub-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = JobStore::new(dir.clone());
    let _ = tag;
    (store, dir)
}

fn store(tag: &str) -> Arc<JobStore> {
    store_and_dir(tag).0
}

fn req(target: &str) -> JobRequest {
    JobRequest {
        target: target.to_string(),
        profile: "quick".into(),
        ..Default::default()
    }
}

fn sub(target: &str) -> SubmitJob {
    SubmitJob {
        request: req(target),
        requires: vec![],
        lease_secs: None,
        max_attempts: None,
    }
}

fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Move a job's lease into the past without going through the store API.
fn expire_lease(store: &JobStore, id: &str) {
    let mut g = store.lock();
    let j = g.iter_mut().find(|j| j.id == id).expect("job present");
    j.lease_expires_at = Some("2020-01-01T00:00:00+00:00".into());
    store.save(&g).unwrap();
}

#[test]
fn submit_stores_and_persists_job() {
    let (s, dir) = store_and_dir("submit");
    let job = s.submit(sub("https://a.test"), "ops").unwrap();
    assert_eq!(job.status, JobStatus::Pending);
    assert_eq!(job.submitted_by, "ops");
    assert_eq!(job.attempts, 0);
    assert_eq!(job.lease_secs, DEFAULT_LEASE_SECS);
    assert_eq!(job.max_attempts, DEFAULT_MAX_ATTEMPTS);
    assert!(job.id.starts_with("job-"));
    assert!(hub_file(&dir).is_file());
    // The on-disk copy matches memory.
    let on_disk = load_jobs(&dir);
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].id, job.id);
}

#[test]
fn submit_validates_request() {
    let s = store("validate");
    let bad = |r: JobRequest| {
        s.submit(
            SubmitJob {
                request: r,
                requires: vec![],
                lease_secs: None,
                max_attempts: None,
            },
            "ops",
        )
    };
    assert!(matches!(bad(req("   ")), Err(HubError::BadRequest(_))));
    let mut control = req("https://a.test");
    control.target = "https://a.test\n_evil_".into();
    assert!(matches!(bad(control), Err(HubError::BadRequest(_))));
    let mut profile = req("https://a.test");
    profile.profile = "nuclear".into();
    assert!(matches!(bad(profile), Err(HubError::BadRequest(_))));
    let mut browsers = req("https://a.test");
    browsers.browsers = (0..9).map(|i| format!("chrome{i}")).collect();
    assert!(matches!(bad(browsers), Err(HubError::BadRequest(_))));
    let long = req(&format!("https://a.test/{}", "x".repeat(MAX_TARGET_CHARS)));
    assert!(matches!(bad(long), Err(HubError::BadRequest(_))));
    assert!(s.list(None).is_empty(), "rejected submits must not store");
}

#[test]
fn submit_sanitizes_free_text() {
    let s = store("sanitize");
    let mut r = req("  https://a.test  ");
    r.browser_mode = Some("   ".into());
    r.browsers = vec![" chrome ".into(), String::new(), "firefox".into()];
    let job = s
        .submit(
            SubmitJob {
                request: r,
                requires: vec![],
                lease_secs: None,
                max_attempts: None,
            },
            "ops",
        )
        .unwrap();
    assert_eq!(job.request.target, "https://a.test");
    assert_eq!(job.request.browser_mode, None);
    assert_eq!(job.request.browsers, vec![" chrome ", "firefox"]);
}

#[test]
fn submit_rejects_bad_label_tokens() {
    let s = store("labels");
    let mut j = sub("https://a.test");
    j.requires = vec![LabelRequirement {
        key: "env space".into(),
        values: vec![],
    }];
    assert!(matches!(s.submit(j, "ops"), Err(HubError::BadRequest(_))));
    let mut j = sub("https://a.test");
    j.requires = vec![LabelRequirement {
        key: "env".into(),
        values: vec!["bad value".into()],
    }];
    assert!(matches!(s.submit(j, "ops"), Err(HubError::BadRequest(_))));
    // Legit tokens (alnum + .-_:/=%) pass.
    let mut j = sub("https://a.test");
    j.requires = vec![LabelRequirement {
        key: "env".into(),
        values: vec!["eu-west:1".into()],
    }];
    assert!(s.submit(j, "ops").is_ok());
}

#[test]
fn submit_clamps_lease_and_attempts() {
    let s = store("clamps");
    let mut tiny = sub("https://tiny.test");
    tiny.lease_secs = Some(1);
    tiny.max_attempts = Some(0);
    let j = s.submit(tiny, "ops").unwrap();
    assert_eq!(j.lease_secs, MIN_LEASE_SECS);
    assert_eq!(j.max_attempts, 1);
    let mut huge = sub("https://huge.test");
    huge.lease_secs = Some(u64::MAX);
    huge.max_attempts = Some(999);
    let j = s.submit(huge, "ops").unwrap();
    assert_eq!(j.lease_secs, MAX_LEASE_SECS);
    assert_eq!(j.max_attempts, 10);
}

#[test]
fn claim_is_fifo_once_only_and_never_given_twice() {
    let s = store("claim");
    let a = s.submit(sub("https://a.test"), "ops").unwrap();
    let b = s.submit(sub("https://b.test"), "ops").unwrap();
    let c1 = s.claim("w1", &labels(&[])).expect("a is claimable");
    assert_eq!(c1.job.id, a.id, "oldest job first");
    assert_eq!(c1.job.attempts, 1);
    assert_eq!(c1.job.claimed_by.as_deref(), Some("w1"));
    assert!(c1.lease_expires_at > c1.job.claimed_at.unwrap());
    let c2 = s.claim("w2", &labels(&[])).expect("b is next");
    assert_eq!(c2.job.id, b.id);
    assert!(s.claim("w3", &labels(&[])).is_none(), "queue is empty");
}

#[test]
fn claim_requires_a_valid_worker_id() {
    let s = store("workerid");
    s.submit(sub("https://a.test"), "ops").unwrap();
    assert!(s.claim("", &labels(&[])).is_none());
    assert!(s.claim(&"w".repeat(129), &labels(&[])).is_none());
    assert!(s.claim("w1; rm -rf /", &labels(&[])).is_none());
    assert!(s.claim("worker-1.eu_west:2", &labels(&[])).is_some());
}

#[test]
fn label_matching_gates_claims() {
    let s = store("matching");
    let mut j = sub("https://gpu.test");
    j.requires = vec![
        LabelRequirement {
            key: "gpu".into(),
            values: vec![],
        },
        LabelRequirement {
            key: "env".into(),
            values: vec!["staging".into(), "dev".into()],
        },
    ];
    let gpu = s.submit(j, "ops").unwrap();
    let any = s.submit(sub("https://any.test"), "ops").unwrap();
    // A CPU worker may only take the unlabelled job.
    let c = s.claim("cpu1", &labels(&[("env", "staging")])).unwrap();
    assert_eq!(c.job.id, any.id);
    // A worker matching both requirements gets the GPU job.
    let c = s
        .claim("gpu1", &labels(&[("gpu", "a100"), ("env", "dev")]))
        .unwrap();
    assert_eq!(c.job.id, gpu.id);
    // Value mismatch waits.
    assert!(
        s.claim("gpu2", &labels(&[("gpu", "a100"), ("env", "prod")]))
            .is_none()
    );
}

#[test]
fn requirements_met_matrix() {
    let l = labels(&[("env", "staging"), ("tier", "web")]);
    assert!(requirements_met(&[], &l));
    assert!(requirements_met(
        &[LabelRequirement {
            key: "env".into(),
            values: vec![]
        }],
        &l
    ));
    assert!(requirements_met(
        &[LabelRequirement {
            key: "env".into(),
            values: vec!["staging".into()]
        }],
        &l
    ));
    assert!(!requirements_met(
        &[LabelRequirement {
            key: "env".into(),
            values: vec!["prod".into()]
        }],
        &l
    ));
    assert!(!requirements_met(
        &[LabelRequirement {
            key: "missing".into(),
            values: vec![]
        }],
        &l
    ));
}

#[test]
fn renew_only_by_lease_holder_and_clamped() {
    let s = store("renew");
    let j = s.submit(sub("https://a.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    assert!(matches!(
        s.renew(&j.id, "w2", None),
        Err(HubError::Forbidden(_))
    ));
    assert!(matches!(
        s.renew("job-nope", "w1", None),
        Err(HubError::NotFound(_))
    ));
    let bumped = s.renew(&j.id, "w1", Some(999_999)).unwrap();
    assert_eq!(bumped.lease_secs, MAX_LEASE_SECS);
    let shrunk = s.renew(&j.id, "w1", Some(1)).unwrap();
    assert_eq!(shrunk.lease_secs, MIN_LEASE_SECS);
    let held = s.renew(&j.id, "w1", None).unwrap();
    assert_eq!(held.lease_secs, MIN_LEASE_SECS);
    assert!(held.lease_expires_at.is_some());
}

#[test]
fn expired_lease_is_requeued_then_exhausted() {
    let s = store("reap");
    let mut j = sub("https://a.test");
    j.max_attempts = Some(2);
    let j = s.submit(j, "ops").unwrap();
    assert!(s.claim("w1", &labels(&[])).is_some());
    expire_lease(&s, &j.id);
    assert_eq!(s.reap_expired_leases(), 1);
    let after = s.get(&j.id).unwrap();
    assert_eq!(after.status, JobStatus::Pending);
    assert_eq!(after.attempts, 1);
    assert_eq!(after.claimed_by, None);
    assert!(after.error.as_deref().unwrap().contains("lease expired"));
    // Second attempt, expired again: out of attempts, so a loud failure.
    assert!(s.claim("w2", &labels(&[])).is_some());
    expire_lease(&s, &j.id);
    assert_eq!(s.reap_expired_leases(), 0, "no requeue without budget");
    let after = s.get(&j.id).unwrap();
    assert_eq!(after.status, JobStatus::Failed);
    assert!(after.error.as_deref().unwrap().contains("no attempts left"));
    assert_eq!(s.stats().expired_leases_requeued, 1);
}

#[test]
fn claimed_without_expiry_counts_as_expired() {
    let s = store("noexpiry");
    let j = s.submit(sub("https://a.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    {
        let mut g = s.lock();
        g.iter_mut()
            .find(|x| x.id == j.id)
            .unwrap()
            .lease_expires_at = None;
    }
    assert_eq!(s.reap_expired_leases(), 1);
    assert_eq!(s.get(&j.id).unwrap().status, JobStatus::Pending);
}

#[test]
fn lease_expiry_blocks_worker_transitions() {
    let s = store("late");
    let j = s.submit(sub("https://a.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    expire_lease(&s, &j.id);
    assert_eq!(s.reap_expired_leases(), 1); // job is back in the queue
    // The original worker wakes up late: its result must be refused, not stored.
    assert!(matches!(
        s.complete(
            &j.id,
            "w1",
            CompleteJob {
                run_id: None,
                verdict: Some("PASS".into()),
                summary: None,
                findings: None
            }
        ),
        Err(HubError::Forbidden(_))
    ));
    assert!(matches!(
        s.fail(
            &j.id,
            "w1",
            FailJob {
                error: "too late".into(),
                retry: true
            }
        ),
        Err(HubError::Forbidden(_))
    ));
}

#[test]
fn complete_records_honest_results() {
    let s = store("complete");
    let a = s.submit(sub("https://a.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    // Garbage verdict is never a pass; a junk run id is dropped.
    let done = s
        .complete(
            &a.id,
            "w1",
            CompleteJob {
                run_id: Some("../../etc/passwd".into()),
                verdict: Some(" probably-fine ".into()),
                summary: None,
                findings: Some(3),
            },
        )
        .unwrap();
    assert_eq!(done.status, JobStatus::Done);
    assert_eq!(done.verdict.as_deref(), Some("WARN"));
    assert_eq!(done.run_id, None, "invalid run id dropped");
    assert_eq!(done.summary.as_deref(), Some("3 finding(s)"));
    assert!(done.lease_expires_at.is_none());

    let b = s.submit(sub("https://b.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    let done = s
        .complete(
            &b.id,
            "w1",
            CompleteJob {
                run_id: Some(engine::new_run_id()),
                verdict: Some("fail".into()),
                summary: Some("x".repeat(4000)),
                findings: None,
            },
        )
        .unwrap();
    assert_eq!(done.verdict.as_deref(), Some("FAIL"));
    assert!(done.run_id.is_some(), "a valid run id round-trips");
    assert_eq!(
        done.summary.as_deref().unwrap().chars().count(),
        MAX_HUB_TEXT_CHARS
    );
    // Terminal jobs refuse further transitions.
    assert!(matches!(
        s.complete(
            &b.id,
            "w1",
            CompleteJob {
                run_id: None,
                verdict: None,
                summary: None,
                findings: None
            }
        ),
        Err(HubError::Conflict(_))
    ));
    assert!(matches!(
        s.complete(
            &a.id,
            "w2",
            CompleteJob {
                run_id: None,
                verdict: None,
                summary: None,
                findings: None
            }
        ),
        Err(HubError::Forbidden(_))
    ));
}

#[test]
fn complete_without_verdict_is_warn() {
    let s = store("noverdict");
    s.submit(sub("https://a.test"), "ops").unwrap();
    let c = s.claim("w1", &labels(&[])).unwrap();
    let done = s
        .complete(
            &c.job.id,
            "w1",
            CompleteJob {
                run_id: None,
                verdict: None,
                summary: None,
                findings: None,
            },
        )
        .unwrap();
    assert_eq!(done.verdict.as_deref(), Some("WARN"));
    assert_eq!(done.summary, None);
}

#[test]
fn fail_retries_until_attempts_run_out() {
    let s = store("fail");
    let mut j = sub("https://a.test");
    j.max_attempts = Some(2);
    let j = s.submit(j, "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    let after = s
        .fail(
            &j.id,
            "w1",
            FailJob {
                error: "boom".into(),
                retry: true,
            },
        )
        .unwrap();
    assert_eq!(after.status, JobStatus::Pending, "one attempt left");
    assert_eq!(after.claimed_by, None);
    assert_eq!(after.error.as_deref(), Some("boom"));
    s.claim("w2", &labels(&[])).unwrap();
    let after = s
        .fail(
            &j.id,
            "w2",
            FailJob {
                error: "boom again".into(),
                retry: true,
            },
        )
        .unwrap();
    assert_eq!(after.status, JobStatus::Failed, "budget exhausted");
    // retry:false fails immediately even with budget.
    s.submit(sub("https://b.test"), "ops").unwrap();
    let c = s.claim("w3", &labels(&[])).unwrap();
    let after = s
        .fail(
            &c.job.id,
            "w3",
            FailJob {
                error: "no way".into(),
                retry: false,
            },
        )
        .unwrap();
    assert_eq!(after.status, JobStatus::Failed);
    // Error text is capped, not echoed unbounded.
    s.submit(sub("https://c.test"), "ops").unwrap();
    let c = s.claim("w4", &labels(&[])).unwrap();
    let after = s
        .fail(
            &c.job.id,
            "w4",
            FailJob {
                error: "e".repeat(4000),
                retry: false,
            },
        )
        .unwrap();
    assert_eq!(after.error.unwrap().chars().count(), MAX_HUB_TEXT_CHARS);
}

#[test]
fn cancel_stops_delivery_only() {
    let s = store("cancel");
    let a = s.submit(sub("https://a.test"), "ops").unwrap();
    let b = s.submit(sub("https://b.test"), "ops").unwrap();
    let done = s.cancel(&a.id).unwrap();
    assert_eq!(done.status, JobStatus::Cancelled);
    assert_eq!(done.error.as_deref(), Some("cancelled by operator"));
    assert!(matches!(s.cancel(&a.id), Err(HubError::Conflict(_))));
    assert!(matches!(s.cancel("job-nope"), Err(HubError::NotFound(_))));
    // A cancelled job is never claimed again; the sibling still runs.
    let c = s.claim("w1", &labels(&[])).unwrap();
    assert_eq!(c.job.id, b.id);
    // Cancelling a claimed job works too but cannot evict the holder.
    let d = s.cancel(&b.id).unwrap();
    assert_eq!(d.claimed_by.as_deref(), Some("w1"));
}

#[test]
fn list_is_newest_first_and_filters_by_status() {
    let s = store("list");
    let a = s.submit(sub("https://a.test"), "ops").unwrap();
    let b = s.submit(sub("https://b.test"), "ops").unwrap();
    let c = s.submit(sub("https://c.test"), "ops").unwrap();
    let all = s.list(None);
    let ids: Vec<&str> = all.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(ids, vec![c.id.as_str(), b.id.as_str(), a.id.as_str()]);
    s.claim("w1", &labels(&[])).unwrap(); // FIFO: the oldest (a) becomes claimed
    let pending_list = s.list(Some(JobStatus::Pending));
    let pending: Vec<&str> = pending_list.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(pending, vec![c.id.as_str(), b.id.as_str()]);
    let claimed_list = s.list(Some(JobStatus::Claimed));
    let claimed: Vec<&str> = claimed_list.iter().map(|j| j.id.as_str()).collect();
    assert_eq!(claimed, vec![a.id.as_str()]);
}

#[test]
fn restart_requeues_claimed_jobs_and_tolerates_corruption() {
    let (s, dir) = store_and_dir("restart");
    let j = s.submit(sub("https://a.test"), "ops").unwrap();
    s.claim("w1", &labels(&[])).unwrap();
    expire_lease(&s, &j.id);
    drop(s);
    // A "restart" loads the same file: the live lease is recovered.
    let s2 = JobStore::new(dir.clone());
    let after = s2.get(&j.id).unwrap();
    assert_eq!(after.status, JobStatus::Pending);
    assert_eq!(s2.stats().pending, 1);

    // Corrupt file: the store starts empty instead of dying.
    std::fs::write(hub_file(&dir), b"{not json").unwrap();
    let s3 = JobStore::new(dir.clone());
    assert!(s3.list(None).is_empty());
    assert!(hub_file(&dir).is_file());
}

#[test]
fn jobs_survive_restart_mid_flight() {
    let (s, dir) = store_and_dir("persist");
    let j = s.submit(sub("https://a.test"), "ops").unwrap();
    drop(s);
    let s2 = JobStore::new(dir);
    let got = s2.get(&j.id).expect("job survived restart");
    assert_eq!(got.request.target, "https://a.test");
    assert_eq!(got.status, JobStatus::Pending); // not yet claimed: no reaping
}

#[test]
fn stats_count_every_state() {
    let s = store("stats");
    let a = s.submit(sub("https://a.test"), "ops").unwrap();
    let b = s.submit(sub("https://b.test"), "ops").unwrap();
    let c = s.submit(sub("https://c.test"), "ops").unwrap();
    let mut dj = sub("https://d.test");
    dj.max_attempts = Some(1);
    let d = s.submit(dj, "ops").unwrap();
    // FIFO: w1 gets a, w2 gets b, w3 gets d (c is cancelled before w3 asks).
    assert_eq!(s.claim("w1", &labels(&[])).unwrap().job.id, a.id);
    assert_eq!(s.claim("w2", &labels(&[])).unwrap().job.id, b.id);
    s.complete(
        &b.id,
        "w2",
        CompleteJob {
            run_id: None,
            verdict: Some("PASS".into()),
            summary: None,
            findings: None,
        },
    )
    .unwrap();
    s.cancel(&c.id).unwrap();
    assert_eq!(s.claim("w3", &labels(&[])).unwrap().job.id, d.id);
    s.fail(
        &d.id,
        "w3",
        FailJob {
            error: "x".into(),
            retry: true,
        },
    )
    .unwrap();
    let st = s.stats();
    assert_eq!(st.claimed, 1, "a is still held");
    assert_eq!(st.done, 1);
    assert_eq!(st.cancelled, 1);
    assert_eq!(st.failed, 1, "d had no retry budget left");
    assert_eq!(st.pending, 0);
}

#[test]
fn prune_bounds_terminal_jobs() {
    let mut jobs: Vec<Job> = (0..(MAX_JOBS + 25))
        .map(|n| Job {
            id: format!("job-{n:04}"),
            kind: "scan".into(),
            request: req("https://a.test"),
            requires: vec![],
            status: JobStatus::Done,
            created_at: engine::now(),
            claimed_by: None,
            claimed_at: None,
            lease_expires_at: None,
            lease_secs: 60,
            attempts: 1,
            max_attempts: 2,
            run_id: None,
            verdict: None,
            summary: None,
            error: None,
            finished_at: None,
            submitted_by: "ops".into(),
        })
        .collect();
    jobs.push(Job {
        status: JobStatus::Pending,
        ..jobs[0].clone()
    });
    prune(&mut jobs);
    let terminal = jobs.iter().filter(|j| j.status.is_terminal()).count();
    assert_eq!(terminal, MAX_JOBS, "bounded to the cap");
    assert!(jobs.iter().any(|j| j.status == JobStatus::Pending));
    // Oldest dropped first: the first surviving terminal job is #25.
    assert_eq!(
        jobs.iter().find(|j| j.status.is_terminal()).unwrap().id,
        "job-0025"
    );
}

#[test]
fn valid_worker_id_rules() {
    assert!(valid_worker_id("w"));
    assert!(valid_worker_id("worker-01.lng_west:x"));
    assert!(valid_worker_id(&"w".repeat(128)));
    assert!(!valid_worker_id(""));
    assert!(!valid_worker_id(&"w".repeat(129)));
    assert!(!valid_worker_id("w 1"));
    assert!(!valid_worker_id("w/../x"));
}

#[test]
fn add_secs_arithmetics_and_fail_safe() {
    let t = add_secs("2026-01-01T00:00:00+00:00", 60);
    assert_eq!(t, "2026-01-01T00:01:00Z", "RFC3339 UTC renders as Z");
    let wrapped = add_secs("2025-12-31T23:59:30+00:00", 90);
    assert!(wrapped.starts_with("2026-01-01T00:01:"));
    // Garbage input is returned unchanged: a lease must never become unbounded.
    assert_eq!(add_secs("not-a-time", 60), "not-a-time");
    assert_eq!(add_secs("", 60), "");
}

#[test]
fn job_json_exposes_only_what_a_worker_needs() {
    let s = store("json");
    let mut j = sub("https://a.test");
    j.requires = vec![LabelRequirement {
        key: "env".into(),
        values: vec!["staging".into()],
    }];
    j.lease_secs = Some(600);
    let job = s.submit(j, "secret-operator").unwrap();
    let v = job_json(&job);
    assert_eq!(v["id"], job.id);
    assert_eq!(v["target"], "https://a.test");
    assert_eq!(v["profile"], "quick");
    assert_eq!(v["status"], "pending");
    assert_eq!(v["max_attempts"], 2);
    assert_eq!(v["requires"][0]["key"], "env");
    for private in ["submitted_by", "claimed_by", "error", "summary", "run_id"] {
        assert!(
            v.get(private).is_none_or(serde_json::Value::is_null),
            "{private} must not ship to workers"
        );
    }
}

#[test]
fn status_round_trip_and_display() {
    for (s, txt) in [
        (JobStatus::Pending, "pending"),
        (JobStatus::Claimed, "claimed"),
        (JobStatus::Done, "done"),
        (JobStatus::Failed, "failed"),
        (JobStatus::Cancelled, "cancelled"),
    ] {
        assert_eq!(s.as_str(), txt);
        assert_eq!(
            s.is_terminal(),
            matches!(
                s,
                JobStatus::Done | JobStatus::Failed | JobStatus::Cancelled
            )
        );
    }
    assert_eq!(HubError::NotFound("x".into()).to_string(), "x");
}

// -- hub_api pure helpers ---------------------------------------------------

#[test]
fn parse_labels_tolerates_junk() {
    use crate::serve::hub_api::parse_labels;
    let m = parse_labels(Some("env=staging, gpu=a100 ,bad,=x,y=,toolong"));
    assert_eq!(m.get("env").map(String::as_str), Some("staging"));
    assert_eq!(m.get("gpu").map(String::as_str), Some("a100"));
    assert!(!m.contains_key("bad") && !m.contains_key("") && !m.contains_key("y"));
    assert!(parse_labels(None).is_empty());
    // Over-long keys and values are dropped, not truncated.
    let big = format!("k={} v={}", "k".repeat(129), "v".repeat(257));
    let m = parse_labels(Some(&big));
    assert!(m.is_empty());
}

#[test]
fn operator_detail_view_adds_results_but_claim_view_does_not() {
    let s = store("detail");
    let j = s.submit(sub("https://a.test"), "alice").unwrap();
    let detail = job_json_detail(&j);
    assert_eq!(detail["submitted_by"], "alice");
    assert!(detail["verdict"].is_null() && detail["claimed_by"].is_null());
    s.claim("w1", &labels(&[])).unwrap();
    s.complete(
        &j.id,
        "w1",
        CompleteJob {
            run_id: Some("r1".into()),
            verdict: Some("FAIL".into()),
            summary: Some("2 high".into()),
            findings: None,
        },
    )
    .unwrap();
    let done = s.get(&j.id).unwrap();
    let detail = job_json_detail(&done);
    assert_eq!(detail["verdict"], "FAIL");
    assert_eq!(detail["summary"], "2 high");
    assert_eq!(detail["run_id"], "r1");
    assert!(detail["finished_at"].is_string());
    // The claim/worker view must stay narrow even for a finished job.
    let worker_view = job_json(&done);
    for private in [
        "submitted_by",
        "claimed_by",
        "error",
        "summary",
        "run_id",
        "verdict",
    ] {
        assert!(
            worker_view
                .get(private)
                .is_none_or(serde_json::Value::is_null),
            "{private} leaked into the worker view"
        );
    }
    // The detail view never carries credentials or hub paths, either.
    let raw = detail.to_string();
    assert!(!raw.contains("token") && !raw.contains("key_sha256"));
}
