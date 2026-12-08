//! Tests for the metrics a *reused* browser reports and a headless one does not: console messages
//! with source positions, browser-blocked subresources, network-layer request failures, and the
//! extra timing entries (FCP / DCL / load / TBT / heap / slowest resource).

use super::builder::Built;
use super::builder::build;
use super::model::UiReport;
use crate::qa::model::{Cell, ResultStatus, TestResult};

fn build_json(json: &str) -> Built {
    let rep: UiReport = serde_json::from_str(json).unwrap();
    build(&rep, "nonprod", &|s| s.to_string())
}

fn result<'a>(b: &'a Built, id: &str) -> &'a TestResult {
    b.results.iter().find(|r| r.case_id == id).unwrap()
}

fn cell(b: &Built, row: &str, col: &str) -> Cell {
    let ri = b.coverage.rows.iter().position(|r| r == row).unwrap();
    let ci = b.coverage.columns.iter().position(|c| c == col).unwrap();
    b.coverage
        .cells
        .iter()
        .find(|(r, c, _)| *r == ri && *c == ci)
        .unwrap()
        .2
}

#[test]
fn a_page_no_engine_watched_is_untested_not_clean() {
    let b = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,"vitals":{"lcp_ms":900,"cls":0.0}}]}"#,
    );
    let r = result(&b, "ui./.devtools");
    assert_eq!(r.status, ResultStatus::Blocked, "{r:?}");
    assert!(
        r.actual.contains("does not expose a DevTools session"),
        "{r:?}"
    );
    assert!(r.defect_id.is_none());
    assert_eq!(cell(&b, "/", "devtools"), Cell::Untested);
}

#[test]
fn a_watched_page_with_nothing_failed_passes() {
    // The runner watched the network log and saw nothing wrong. That is a pass, not
    // "untested" — the distinction matters because a clean page is the common case.
    let b = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,"cdp_watch":true,
            "vitals":{"lcp_ms":900,"cls":0.0}}]}"#,
    );
    let r = result(&b, "ui./.devtools");
    assert_eq!(r.status, ResultStatus::Pass, "{r:?}");
    assert!(r.actual.contains("watched the network log"), "{r:?}");
    assert!(r.defect_id.is_none());
    assert_eq!(cell(&b, "/", "devtools"), Cell::Pass);
}

#[test]
fn console_positions_and_blocked_responses_become_evidence_without_a_defect() {
    let b = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,
            "console_positions":[{"text":"each child in a list needs a key","at":"app.js:10:5","source":"warning"}],
            "blocked":[{"url":"https://tracker.example/collect","reason":"csp"}]}]}"#,
    );
    let r = result(&b, "ui./.devtools");
    assert_eq!(r.status, ResultStatus::Pass, "{r:?}");
    assert!(r.actual.contains("1 blocked"), "{r:?}");
    assert!(r.actual.contains("tracker.example/collect"), "{r:?}");
    assert!(r.actual.contains("1 console message"), "{r:?}");
    assert!(
        r.evidence
            .iter()
            .any(|e| e.note.contains("app.js:10:5") && e.note.contains("(warning)")),
        "{:?}",
        r.evidence
    );
    assert_eq!(cell(&b, "/", "devtools"), Cell::Pass);
    assert!(b.defects.is_empty(), "{:?}", b.defects);
}

#[test]
fn three_network_layer_failures_are_a_defect_while_one_stays_noise() {
    let page = |n: usize| {
        let f = (0..n)
            .map(|i| format!(r#"{{"error":"net::ERR_NAME_NOT_RESOLVED","type":"image{i}"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"url":"http://x/","path":"/","status":200,"request_failures":[{f}]}}"#)
    };
    let one = build_json(&format!(r#"{{"pages":[{}]}}"#, page(1)));
    assert_eq!(result(&one, "ui./.devtools").status, ResultStatus::Pass);
    assert!(one.defects.is_empty(), "{:?}", one.defects);

    let three = build_json(&format!(r#"{{"pages":[{}]}}"#, page(3)));
    let r = result(&three, "ui./.devtools");
    assert_eq!(r.status, ResultStatus::Fail, "{r:?}");
    let d = &three.defects[0];
    assert_eq!(d.rule, "qa.ui.broken_subresource");
    assert!(d.actual.contains("ERR_NAME_NOT_RESOLVED"), "{d:?}");
    assert!(d.remediation.contains("network stack"), "{d:?}");
    assert_eq!(r.defect_id.as_deref(), Some(d.id.as_str()));
    assert_eq!(cell(&three, "/", "devtools"), Cell::Fail);
    // The HTTP-status crawl cannot see these, so the browser's own network log is the evidence.
    assert!(
        three
            .results
            .iter()
            .flat_map(|x| x.evidence.iter())
            .any(|e| e.path.ends_with("devtools/requests")),
        "network evidence must be attached"
    );
}

#[test]
fn a_warm_browser_reports_extra_timings_and_a_headless_one_invents_none() {
    let full = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,
            "vitals":{"lcp_ms":1200,"cls":0.01,"fcp_ms":640.4,"tbt_ms":310.0,
                      "dom_content_loaded_ms":410,"load_ms":1500,
                      "js_heap_used_bytes":20971520,"js_heap_total_bytes":41943040,
                      "slow_resources":[{"url":"https://cdn.example/app.js","duration_ms":780.0,"transfer_bytes":524288},
                                        {"url":"https://cdn.example/logo.png","duration_ms":2.0,"transfer_bytes":0}]}}]}"#,
    );
    let r = result(&full, "ui./.vitals");
    assert!(r.actual.contains("FCP 640 ms"), "{r:?}");
    assert!(r.actual.contains("DCL 410 ms"), "{r:?}");
    assert!(r.actual.contains("load 1500 ms"), "{r:?}");
    assert!(r.actual.contains("TBT 310 ms"), "{r:?}");
    assert!(r.actual.contains("app.js (780 ms, 0.5 MiB)"), "{r:?}");
    assert!(r.actual.contains("JS heap 20.0 MiB of 40.0 MiB"), "{r:?}");
    // Paints fast but stays frozen: TBT past the threshold is its own finding, fingerprinted apart
    // from the LCP rule so the two never collapse into one defect.
    assert_eq!(r.status, ResultStatus::Fail, "{r:?}");
    let d = &full.defects[0];
    assert_eq!(d.rule, "qa.ui.slow_page");
    assert!(d.title.contains("TBT"), "{d:?}");
    assert!(d.actual.contains("310 ms"), "{d:?}");
    assert_eq!(r.defect_id.as_deref(), Some(d.id.as_str()));

    // The same page on a browser that reported only LCP/CLS gains nothing and loses nothing.
    let plain = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,"vitals":{"lcp_ms":1200,"cls":0.01}}]}"#,
    );
    let p = result(&plain, "ui./.vitals");
    assert_eq!(p.actual, "LCP 1200 ms, CLS 0.010", "{p:?}");
    assert_eq!(p.status, ResultStatus::Pass);
    assert!(plain.defects.is_empty(), "{:?}", plain.defects);
    assert!(p.evidence.is_empty());
}

#[test]
fn a_zero_transfer_resource_says_cached_instead_of_zero_bytes() {
    let b = build_json(
        r#"{"pages":[{"url":"http://x/","path":"/","status":200,
            "vitals":{"lcp_ms":800,"cls":0,
                      "slow_resources":[{"url":"https://cdn.example/app.css","duration_ms":12.0,"transfer_bytes":0}]}}]}"#,
    );
    let r = result(&b, "ui./.vitals");
    assert!(r.actual.contains("app.css (12 ms, cached)"), "{r:?}");
}
