//! Unit tests for `engine::batch`: file parsing/validation, inheritance,
//! worst-verdict aggregation, partial failure, markdown/JSON rendering, and
//! the governor-bounded runner.

use super::*;
use crate::engine::ENV_LOCK;
use crate::model::Profile;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_path(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("readyhai-batch-test-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(tag)
}

fn entry(target: &str) -> BatchEntry {
    BatchEntry {
        target: target.to_string(),
        scope: None,
        profile: None,
        config: None,
        settings: None,
    }
}

fn spec_with(targets: Vec<BatchEntry>) -> BatchSpec {
    BatchSpec {
        targets,
        scope: None,
        profile: None,
        settings: None,
    }
}

fn row(state: BatchRowState, verdict: Option<Verdict>) -> BatchRow {
    BatchRow {
        index: 0,
        target: "https://a.test".into(),
        profile: Profile::Quick,
        run_id: "r".into(),
        report_dir: String::new(),
        state,
        verdict,
        error: None,
        elapsed_ms: None,
    }
}

// -- parsing ----------------------------------------------------------------

#[test]
fn parses_toml_batch_file() {
    let file = temp_path("targets.toml");
    std::fs::write(
        &file,
        r#"
profile = "standard"
[[targets]]
target = "https://a.test"
[[targets]]
target = "  https://b.test  "
profile = "deep"
scope = "scopes/b.toml"
"#,
    )
    .unwrap();
    let spec = load_batch_file(&file).unwrap();
    assert_eq!(spec.profile, Some(Profile::Standard));
    assert_eq!(spec.targets.len(), 2);
    assert_eq!(spec.targets[0].target, "https://a.test");
    assert_eq!(spec.targets[0].profile, None, "inherits batch-wide");
    assert_eq!(spec.targets[1].target, "https://b.test", "trimmed");
    assert_eq!(spec.targets[1].profile, Some(Profile::Deep));
    assert_eq!(
        spec.targets[1].scope,
        Some(std::path::PathBuf::from("scopes/b.toml"))
    );
}

#[test]
fn parse_rejects_bad_batches() {
    // A file with no targets at all.
    assert!(parse_batch_spec("", "toml").is_err());
    // Blank target.
    let blank = spec_with(vec![entry("   ")]);
    let raw = toml::to_string(&blank).unwrap();
    assert!(
        parse_batch_spec(&raw, "toml")
            .unwrap_err()
            .to_string()
            .contains("empty")
    );
    // Duplicate target (after trimming).
    let dup = spec_with(vec![entry("https://a.test"), entry(" https://a.test")]);
    let raw = toml::to_string(&dup).unwrap();
    assert!(
        parse_batch_spec(&raw, "toml")
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    // Too many targets.
    let many = spec_with(
        (0..MAX_BATCH_TARGETS + 1)
            .map(|n| entry(&format!("https://{n}.test")))
            .collect(),
    );
    let raw = toml::to_string(&many).unwrap();
    assert!(
        parse_batch_spec(&raw, "toml")
            .unwrap_err()
            .to_string()
            .contains("limit")
    );
    // Unparsable content, both formats.
    assert!(parse_batch_spec("not toml at all =", "toml").is_err());
    assert!(parse_batch_spec("garbage", "toml").is_err());
    assert!(parse_batch_spec("{", "json").is_err());
    assert!(
        parse_batch_spec("[]", "json").is_err(),
        "empty array has no targets"
    );
}

#[test]
fn parses_json_body_shapes() {
    // Full spec object (the REST body shape).
    let spec = parse_batch_spec(
        r#"{"profile": "standard", "targets": [{"target": "https://a.test"}, {"target": "https://b.test", "profile": "deep"}]}"#,
        "json",
    )
    .unwrap();
    assert_eq!(spec.profile, Some(Profile::Standard));
    assert_eq!(spec.targets[1].profile, Some(Profile::Deep));
    // Bare array of entries is also accepted.
    let spec = parse_batch_spec(r#"[{"target": "https://a.test"}]"#, "json").unwrap();
    assert_eq!(spec.targets.len(), 1);
    assert_eq!(spec.profile, None);
}

#[test]
fn load_batch_file_reports_path_on_io_error() {
    let missing = temp_path("missing.toml");
    let err = load_batch_file(&missing).unwrap_err().to_string();
    assert!(err.contains(&missing.display().to_string()), "{err}");
}

// -- inheritance --------------------------------------------------------------

#[test]
fn entry_opts_precedence_is_entry_then_spec_then_base() {
    let base = ScanOpts {
        target: "unused".into(),
        profile: Some(Profile::Quick),
        settings: Some(std::path::PathBuf::from("base.toml")),
        ..Default::default()
    };
    let mut spec = spec_with(vec![]);
    spec.profile = Some(Profile::Standard);
    spec.settings = Some(std::path::PathBuf::from("spec.toml"));
    spec.scope = Some(std::path::PathBuf::from("spec-scope.toml"));

    let plain = entry_opts(&entry("https://a.test"), &spec, &base);
    assert_eq!(plain.profile, Some(Profile::Standard), "spec beats base");
    assert_eq!(plain.settings, Some(std::path::PathBuf::from("spec.toml")));
    assert_eq!(
        plain.scope,
        Some(std::path::PathBuf::from("spec-scope.toml"))
    );
    assert_eq!(plain.target, "https://a.test");

    let mut own = entry("https://b.test");
    own.profile = Some(Profile::Deep);
    own.settings = Some(std::path::PathBuf::from("own.toml"));
    own.scope = Some(std::path::PathBuf::from("own-scope.toml"));
    let o = entry_opts(&own, &spec, &base);
    assert_eq!(o.profile, Some(Profile::Deep), "entry beats spec");
    assert_eq!(o.settings, Some(std::path::PathBuf::from("own.toml")));
    assert_eq!(o.scope, Some(std::path::PathBuf::from("own-scope.toml")));
}

// -- aggregation ---------------------------------------------------------------

#[test]
fn worst_verdict_is_fail_beats_warn_beats_pass() {
    use BatchRowState::*;
    assert_eq!(worst_verdict(&[]), None);
    let done = |v: Verdict| row(Done, Some(v));
    assert_eq!(
        worst_verdict(&[done(Verdict::Pass), done(Verdict::Pass)]),
        Some(Verdict::Pass)
    );
    assert_eq!(
        worst_verdict(&[done(Verdict::Fail), done(Verdict::Warn)]),
        Some(Verdict::Fail)
    );
    assert_eq!(
        worst_verdict(&[done(Verdict::Pass), done(Verdict::Warn)]),
        Some(Verdict::Warn)
    );
    // Unfinished hides the answer; an error row is FAIL even while others run.
    assert_eq!(
        worst_verdict(&[done(Verdict::Pass), row(Running, None)]),
        None
    );
    assert_eq!(
        worst_verdict(&[row(Running, None), row(Error, None)]),
        Some(Verdict::Fail)
    );
    // A Done row with a missing verdict is treated as FAIL, never Pass.
    assert_eq!(worst_verdict(&[row(Done, None)]), Some(Verdict::Fail));
}

#[test]
fn partial_failure_keeps_sibling_rows() {
    let out = temp_path("partial-out");
    let spec = spec_with(vec![entry("https://ok.test"), entry("https://bad.test")]);
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let summary = run_batch(
        "partial1",
        &spec,
        &out,
        &ScanOpts::default(),
        false,
        None,
        |_row, opts| {
            if opts.target.contains("bad") {
                Err("out of scope".to_string())
            } else {
                Ok(Verdict::Pass)
            }
        },
    );
    drop(_g);
    assert_eq!(summary.total, 2);
    assert_eq!(summary.pass, 1, "the good target still ran");
    assert_eq!(summary.error, 1);
    assert_eq!(summary.worst, Some(Verdict::Fail), "error counts as FAIL");
    assert!(summary.finished);
    assert_eq!(summary.rows[0].verdict, Some(Verdict::Pass));
    assert_eq!(summary.rows[1].state, BatchRowState::Error);
    assert_eq!(summary.rows[1].error.as_deref(), Some("out of scope"));
    assert_eq!(
        summary.rows[1].report_dir,
        out.join("partial1-2").display().to_string()
    );
}

#[test]
fn run_batch_visits_every_target_and_reports_progress() {
    let out = temp_path("runner-out");
    let mut spec = spec_with(vec![
        entry("https://a.test"),
        entry("https://b.test"),
        entry("https://c.test"),
    ]);
    spec.profile = Some(Profile::Quick);
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let progress = Arc::new(Mutex::new(Vec::<i64>::new()));
    let pr = progress.clone();
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let summary = run_batch(
        "batch9",
        &spec,
        &out,
        &ScanOpts::default(),
        true,
        Some(Arc::new(move |rows: Vec<BatchRow>, n: i64| {
            assert_eq!(rows.len(), 3);
            pr.lock().unwrap().push(n);
        })),
        move |_row, _opts| {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(Verdict::Warn)
        },
    );
    drop(_g);
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    assert_eq!(summary.warn, 3);
    assert_eq!(summary.worst, Some(Verdict::Warn));
    let progressed = progress.lock().unwrap().clone();
    assert_eq!(progressed.len(), 3, "one progress call per finished row");
    let mut sorted = progressed.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        vec![1, 2, 3],
        "finished counts 1..3, in any interleave order"
    );
    // Rows keep their submission order regardless of thread finish order.
    let ids: Vec<&str> = summary.rows.iter().map(|r| r.run_id.as_str()).collect();
    assert_eq!(ids, vec!["batch9-1", "batch9-2", "batch9-3"]);
    assert!(summary.rows.iter().all(|r| r.elapsed_ms.is_some()));
}

#[test]
fn panic_in_one_scan_does_not_lose_the_batch() {
    let out = temp_path("panic-out");
    let spec = spec_with(vec![entry("https://a.test"), entry("https://b.test")]);
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let summary = run_batch(
        "batchp",
        &spec,
        &out,
        &ScanOpts::default(),
        false,
        None,
        |_row, opts| {
            if opts.target.contains("a") {
                panic!("simulated scan crash");
            }
            Ok(Verdict::Pass)
        },
    );
    drop(_g);
    assert_eq!(summary.pass, 1);
    assert_eq!(summary.error, 1);
    assert_eq!(summary.worst, Some(Verdict::Fail));
    assert!(
        summary.rows[0]
            .error
            .as_deref()
            .unwrap()
            .contains("panicked")
    );
}

#[test]
fn aggregate_files_render_the_table_and_json() {
    use BatchRowState::*;
    let out = temp_path("render-out");
    let mut err = row(Error, None);
    err.error = Some("boom".into());
    let rows = vec![row(Done, Some(Verdict::Pass)), err, row(Pending, None)];
    let written = write_summary_files(&out, "b7", &rows);
    assert_eq!(written.len(), 2);
    let md = std::fs::read_to_string(out.join("readyhai-batch.md")).unwrap();
    assert!(md.contains("# ReadyHai batch b7"));
    assert!(md.contains("1 pass · 0 warn · 0 fail · 1 error"));
    assert!(md.contains("| PASS |") && md.contains("| ERROR |") && md.contains("| PENDING |"));
    let doc = std::fs::read_to_string(out.join("readyhai-batch.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(v["batch_id"], "b7");
    assert_eq!(v["total"], 3);
    assert_eq!(v["pass"], 1);
    assert_eq!(v["error"], 1);
    assert_eq!(v["pending"], 1);
    assert_eq!(v["finished"], false);
    assert_eq!(v["worst_verdict"], "FAIL");
    assert_eq!(v["exit_code"], 2);
    // Rows round-trip through JSON (the REST registry relies on it).
    let back: Vec<BatchRow> = serde_json::from_value(v["rows"].clone()).unwrap();
    assert_eq!(back.len(), 3);
    assert_eq!(back[1].state, Error);
}

#[test]
fn counts_split_by_state_and_verdict() {
    use BatchRowState::*;
    let c = count_states(&[
        row(Pending, None),
        row(Running, None),
        row(Done, Some(Verdict::Pass)),
        row(Done, Some(Verdict::Warn)),
        row(Done, Some(Verdict::Fail)),
        row(Error, None),
    ]);
    assert_eq!(c["pending"], 1);
    assert_eq!(c["running"], 1);
    assert_eq!(c["pass"], 1);
    assert_eq!(c["warn"], 1);
    assert_eq!(c["fail"], 1);
    assert_eq!(c["error"], 1);
    assert_eq!(c["finished"], 0);
    assert_eq!(
        count_states(&[row(Done, Some(Verdict::Pass))])["finished"],
        1
    );
}
