//! Tests for the Lighthouse half of UI QA: the finding engine
//! ([`super::lighthouse`](super::lighthouse)) and the exec-side wiring
//! ([`super::lh_run`](super::lh_run)). Kept out of `tests.rs` (which covers the crawler
//! report) so neither file sprawls past the repo's line limit.

use super::builder::build;
use super::builder::{B, Built};
use super::lh_run::{lh_disclosure, lh_enabled, lh_urls, merge_lighthouse};
use super::lighthouse;
use super::lighthouse::Thresholds;
use super::model::LighthouseReport;
use super::model::UiReport;
use crate::model::Severity;
use crate::qa::model::*;

// ---------------------------------------------------------------- Lighthouse (Task 4)

const LH_JSON: &str = r#"{
  "lh_version": "12.6.0",
  "form_factor": "mobile",
  "pages": [
    {
      "url": "http://10.99.0.5:8080/",
      "final_url": "http://10.99.0.5:8080/",
      "path": "/",
      "categories": {
        "performance": 0.52,
        "accessibility": 0.74,
        "best_practices": 0.92,
        "seo": 0.65
      },
      "metrics": { "fcp_ms": 2100, "lcp_ms": 4200, "tbt_ms": 380, "cls": 0.18, "speed_index_ms": 3500 },
      "audits": [
        { "id": "render-blocking-resources", "title": "Eliminate render-blocking resources", "score": 0.2, "display_value": "Potential savings of 850 ms", "categories": ["performance"] },
        { "id": "color-contrast", "title": "Background and foreground colors do not have a sufficient contrast ratio", "score": 0, "display_value": "3 elements fail", "categories": ["accessibility"] }
      ],
      "report": "lh/index.html"
    }
  ]
}"#;

fn lh_built(rep: &str) -> Built {
    let rep: LighthouseReport = serde_json::from_str(rep).expect("lighthouse json");
    let mut b = B {
        out: Built::default(),
        env: "nonprod: http://localhost:3000/",
        n: 0,
    };
    let mut m = crate::qa::model::CoverageMatrix::default();
    lighthouse::process(&mut b, &rep, &mut m, &|s: &str| {
        s.replace("http://10.99.0.5:8080", "http://localhost:3000")
    });
    b.out.coverage = m;
    b.out
}

#[test]
fn lighthouse_flags_low_category_scores_and_leaves_passing_ones_alone() {
    let built = lh_built(LH_JSON);
    let rule = |r: &str| built.defects.iter().any(|d| d.rule == r);
    assert!(rule("qa.ui.lighthouse_performance"), "perf 52 must fail");
    assert!(rule("qa.ui.lighthouse_accessibility"), "a11y 74 must fail");
    assert!(rule("qa.ui.lighthouse_seo"), "seo 65 must fail");
    assert!(
        !rule("qa.ui.lighthouse_best_practices"),
        "best practices 92 passes the 80 bar"
    );

    // Severity tracks how far below the bar the score is, not just that it is below it.
    let perf = built
        .defects
        .iter()
        .find(|d| d.rule == "qa.ui.lighthouse_performance")
        .unwrap();
    assert_eq!(
        perf.severity,
        Severity::Medium,
        "52% misses the bar but is not yet unusable"
    );
    assert!(perf.actual.contains("52"), "{}", perf.actual);
    // The audit list is the "how do I fix this" part; it has to reach the report.
    assert!(
        perf.actual.contains("Eliminate render-blocking resources"),
        "{}",
        perf.actual
    );
    // URLs must be the operator's target, not the container address.
    assert_eq!(perf.component, "http://localhost:3000/");
    assert!(
        perf.evidence
            .iter()
            .any(|e| e.path.ends_with("lh/index.html")),
        "the html report is the evidence: {:?}",
        perf.evidence
    );

    let a11y = built
        .defects
        .iter()
        .find(|d| d.rule == "qa.ui.lighthouse_accessibility")
        .unwrap();
    assert_eq!(
        a11y.severity,
        Severity::Medium,
        "74% is a miss, not a crisis"
    );
    // Much lower scores escalate: accessibility below 70% is a real exclusion problem.
    let deep = lh_built(
        r#"{"pages":[{"url":"http://10.99.0.5:8080/","path":"/","categories":{"performance":0.4,"accessibility":0.5,"best_practices":0.95,"seo":0.95}}]}"#,
    );
    let sev = |r: &str| {
        deep.defects
            .iter()
            .find(|d| d.rule == r)
            .map(|d| d.severity)
            .unwrap()
    };
    assert_eq!(sev("qa.ui.lighthouse_performance"), Severity::High);
    assert_eq!(sev("qa.ui.lighthouse_accessibility"), Severity::High);
    assert!(
        a11y.actual.contains("color-contrast") || a11y.actual.contains("contrast"),
        "{}",
        a11y.actual
    );

    // One case + one result per audited page, and a coverage cell that failed.
    assert_eq!(built.cases.len(), 1);
    assert_eq!(built.results.len(), 4, "one result per audited category");
    let col = built
        .coverage
        .columns
        .iter()
        .position(|c| c == "lighthouse")
        .expect("lighthouse column");
    let row = built.coverage.rows.iter().position(|r| r == "/").unwrap();
    assert!(
        built
            .coverage
            .cells
            .iter()
            .any(|(r, c, cell)| *r == row && *c == col && *cell == Cell::Fail),
        "{:?}",
        built.coverage.cells
    );
}

#[test]
fn lighthouse_thresholds_come_from_the_environment_and_garbage_keeps_the_default() {
    let d = lighthouse::Thresholds::from_vars(None, None, None, None);
    assert_eq!(d.performance, 0.80);
    assert_eq!(d.accessibility, 0.90);
    // A percentage means the same thing as the fraction.
    let t = lighthouse::Thresholds::from_vars(Some("60"), Some("0.95"), Some("nope"), Some("150"));
    assert_eq!(t.performance, 0.60);
    assert_eq!(t.accessibility, 0.95);
    assert_eq!(
        t.best_practices, 0.80,
        "unparseable input keeps the default"
    );
    assert_eq!(t.seo, 0.80, "out of range keeps the default");
}

#[test]
fn a_page_lighthouse_could_not_audit_is_untested_never_a_pass() {
    let rep = r#"{"pages":[{"url":"http://10.99.0.5:8080/cart","path":"/cart","error":"audit failed: page load timed out"}],"notes":["lighthouse 12.6.0"]}"#;
    let built = lh_built(rep);
    assert!(
        built.defects.is_empty(),
        "an audit that never ran cannot invent a defect: {:?}",
        built.defects
    );
    assert_eq!(built.results.len(), 1);
    assert_eq!(built.results[0].status, ResultStatus::Blocked);
    let cells: Vec<_> = built.coverage.cells.iter().map(|(_, _, c)| *c).collect();
    assert_eq!(cells, vec![Cell::Untested], "{cells:?}");
    assert!(
        built.notes.iter().any(|n| n.contains("timed out")),
        "{:?}",
        built.notes
    );
}

#[test]
fn poor_core_web_vitals_are_reported_even_when_the_category_score_passes() {
    // Lighthouse's performance score blends metrics; a page can score 85 and still have an
    // unusable LCP on mobile, which is what users actually feel.
    let rep = r#"{"pages":[{"url":"http://10.99.0.5:8080/","path":"/","categories":{"performance":0.85,"accessibility":0.95,"best_practices":0.95,"seo":0.9},"metrics":{"lcp_ms":5200,"cls":0.02,"tbt_ms":60,"fcp_ms":900,"speed_index_ms":1500}}]}"#;
    let built = lh_built(rep);
    let rules: Vec<&str> = built.defects.iter().map(|d| d.rule.as_str()).collect();
    assert_eq!(
        rules,
        vec!["qa.ui.lighthouse_web_vitals"],
        "only the vitals rule should fire: {rules:?}"
    );
    let d = &built.defects[0];
    assert!(d.actual.contains("5200"), "{}", d.actual);
    assert!(
        d.actual.contains("2500"),
        "must state the bar: {}",
        d.actual
    );
}

// ------------------------------------------------- Lighthouse wiring (exec)

/// A crawl report with exactly one a11y defect, so the merge test has a known `UI-001`.
const ONE_DEFECT_UI: &str = r#"{"pages":[{"url":"http://10.99.0.5:8080/","path":"/","status":200,
  "axe":[{"id":"image-alt","impact":"serious","help":"Images must have alternate text","nodes":2,"target":"img.hero"}]}]}"#;

fn ui_rep(s: &str) -> UiReport {
    serde_json::from_str(s).expect("ui json")
}

#[test]
fn lighthouse_audits_the_site_first_then_only_real_routes_from_the_crawl() {
    let rep = ui_rep(
        r#"{"pages":[
             {"url":"http://10.99.0.5:8080/","path":"/"},
             {"url":"http://10.99.0.5:8080/cart","path":"/cart"},
             {"url":"http://10.99.0.5:8080/cart?qty=2","path":"/cart?qty=2"},
             {"url":"http://10.99.0.5:8080/checkout","path":"/checkout#pay"},
             {"url":"http://10.99.0.5:8080/deep","path":"/deep"}]}"#,
    );
    // cbase is the *container* URL (path prefix included), so routes are built on its origin.
    let u = lh_urls("http://host.docker.internal:8080/app", &rep, 3);
    assert_eq!(
        u,
        vec![
            "http://host.docker.internal:8080/app",
            "http://host.docker.internal:8080/cart",
            "http://host.docker.internal:8080/checkout",
        ],
        "the site itself first, `/` not re-audited, query/fragment stripped, capped at 3"
    );
    assert_eq!(lh_urls("http://h:1/", &rep, 0), Vec::<String>::new());
    // A non-http target (a bare host, a file://) must never be handed to the audit container.
    assert!(lh_urls("ftp://h/", &rep, 3).is_empty());
}

#[test]
fn the_lighthouse_env_knob_overrides_the_profile_either_way() {
    assert!(
        lh_enabled(None, true),
        "standard and deep run it by default"
    );
    assert!(
        !lh_enabled(None, false),
        "quick does not, it is minutes per route"
    );
    for off in ["0", "false", "OFF", " off "] {
        assert!(!lh_enabled(Some(off), true), "{off} must force it off");
    }
    for on in ["1", "true", "ON"] {
        assert!(lh_enabled(Some(on), false), "{on} must force it on");
    }
    // An unset or nonsense value keeps the profile default rather than disabling an audit.
    assert!(lh_enabled(Some(""), true));
    assert!(lh_enabled(Some("maybe"), true));
    assert!(!lh_enabled(Some("maybe"), false));
}

#[test]
fn merging_lighthouse_keeps_every_earlier_finding_and_adds_its_own_column() {
    let rep = ui_rep(ONE_DEFECT_UI);
    let mut built = build(&rep, "nonprod", &|s| {
        s.replace("10.99.0.5:8080", "localhost:3000")
    });
    assert_eq!(built.defects.len(), 1);
    assert_eq!(built.defects[0].id, "UI-001");
    let cases_before = built.cases.len();

    let lh: LighthouseReport = serde_json::from_str(LH_JSON).unwrap();
    merge_lighthouse(
        &mut built,
        &lh,
        "nonprod: http://localhost:3000/",
        &|s: &str| s.replace("10.99.0.5:8080", "localhost:3000"),
        &Thresholds::default(),
    );

    // Nothing the crawl found was overwritten, and the lab's defect ids continue from it.
    let ids: Vec<&str> = built.defects.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids[0], "UI-001", "the crawl defect keeps its id");
    assert_eq!(built.defects[0].rule, "qa.ui.a11y");
    assert!(
        ids.contains(&"UI-002"),
        "lighthouse ids continue the sequence: {ids:?}"
    );
    assert!(
        built
            .defects
            .iter()
            .any(|d| d.rule == "qa.ui.lighthouse_performance"),
        "{:?}",
        built.defects
    );
    assert_eq!(
        built.cases.len(),
        cases_before + 1,
        "one case for the audited page"
    );
    // The matrix keeps the crawl's columns and rows and gains `lighthouse`.
    assert!(built.coverage.columns.contains(&"a11y".to_string()));
    assert!(built.coverage.columns.contains(&"lighthouse".to_string()));
    assert_eq!(built.coverage.rows, vec!["/".to_string()]);
    assert!(
        built
            .coverage
            .cells
            .iter()
            .any(|(r, c, cell)| built.coverage.rows[*r] == "/"
                && built.coverage.columns[*c] == "lighthouse"
                && *cell == Cell::Fail),
        "{:?}",
        built.coverage.cells
    );
}

#[test]
fn the_disclosure_note_says_exactly_what_the_lab_measured() {
    let lh: LighthouseReport = serde_json::from_str(LH_JSON).unwrap();
    let notes = lh_disclosure(&lh, &Thresholds::default(), true);
    assert_eq!(
        notes[0],
        "UI Lighthouse 12.6.0: audited 1 page(s) on emulated mobile (throttled). Bars: performance 80%, accessibility 90%, best practices 80%, SEO 80%."
    );
    // A cheap accessibility-only run must stay visible in the note the operator reads.
    let mut cheap = lh.clone();
    cheap.notes.push("accessibility category only".into());
    let n = lh_disclosure(
        &cheap,
        &Thresholds::from_vars(Some("60"), None, None, None),
        false,
    );
    assert!(
        n[0].contains("unthrottled") && n[0].contains("performance 60%"),
        "{}",
        n[0]
    );
    assert_eq!(n[1], "accessibility category only");
}

/// A real `qa-lh.json` captured from `runners/playwright/lighthouse.mjs` running Lighthouse 12.8.2
/// in `readyhai/playwright-runner:local` against a deliberately slow, broken page (truncated to
/// four audits). The hand-written fixtures above encode what we *expect* the wire format to be;
/// this is evidence that it *is*, including the non-breaking space Lighthouse puts in display
/// values and the fact that one audit (`image-alt`) belongs to two categories at once. If
/// Lighthouse changes shape, this test is where we find out.
#[test]
fn a_real_lighthouse_12_report_deserializes_and_flags_the_broken_page() {
    const REAL: &str = r#"
        {
          "lh_version": "12.8.2",
          "form_factor": "mobile",
          "pages": [
            {
              "url": "http://127.0.0.1:8123/",
              "final_url": "http://127.0.0.1:8123/",
              "path": "/",
              "categories": {
                "performance": 0.44,
                "accessibility": 0.67,
                "best-practices": 0.96,
                "seo": 0.82
              },
              "metrics": {
                "fcp_ms": 10619,
                "lcp_ms": 10658,
                "tbt_ms": 461,
                "cls": 0,
                "speed_index_ms": 10802
              },
              "audits": [
                {
                  "id": "largest-contentful-paint",
                  "title": "Largest Contentful Paint",
                  "score": 0,
                  "display_value": "10.7\u00a0s",
                  "categories": [
                    "performance"
                  ]
                },
                {
                  "id": "color-contrast",
                  "title": "Background and foreground colors do not have a sufficient contrast ratio.",
                  "score": 0,
                  "display_value": "",
                  "categories": [
                    "accessibility"
                  ]
                },
                {
                  "id": "image-alt",
                  "title": "Image elements do not have `[alt]` attributes",
                  "score": 0,
                  "display_value": "",
                  "categories": [
                    "accessibility",
                    "seo"
                  ]
                },
                {
                  "id": "meta-description",
                  "title": "Document does not have a meta description",
                  "score": 0,
                  "display_value": "",
                  "categories": [
                    "seo"
                  ]
                }
              ],
              "error": null,
              "report": "lh/0.html"
            }
          ],
          "notes": [
            "/: performance 44, accessibility 67, best-practices 96, seo 82"
          ]
        }
"#;
    let rep: LighthouseReport = serde_json::from_str(REAL).expect("real lighthouse report");
    assert_eq!(rep.lh_version, "12.8.2");
    assert_eq!(rep.form_factor, "mobile");
    let p = &rep.pages[0];
    assert_eq!(p.path, "/");
    assert!(
        p.error.is_none(),
        "the page was audited, so no error: {:?}",
        p.error
    );
    // Scores arrive normalised 0..1 and the strict bars use them unrounded.
    assert_eq!(p.categories.get("performance"), Some(&0.44));
    let m = p.metrics.as_ref().expect("metrics measured");
    assert!(m.lcp_ms > 10_000.0, "lcp {}", m.lcp_ms);

    let built = lh_built(REAL);
    let rules: Vec<&str> = built.defects.iter().map(|d| d.rule.as_str()).collect();
    assert!(rules.contains(&"qa.ui.lighthouse_performance"), "{rules:?}");
    assert!(
        rules.contains(&"qa.ui.lighthouse_accessibility"),
        "{rules:?}"
    );
    // 0.96 and 0.82 clear their 0.80 bars; SEO at 0.82 must not be reported.
    assert!(
        !rules.contains(&"qa.ui.lighthouse_best_practices"),
        "{rules:?}"
    );
    assert!(!rules.contains(&"qa.ui.lighthouse_seo"), "{rules:?}");
    // LCP ~10.6 s is far past the "poor" bar, so the vitals finding fires too.
    assert!(rules.contains(&"qa.ui.lighthouse_web_vitals"), "{rules:?}");
    // The named audits are what a human fixes; the NBSP must survive into the text.
    let perf = built
        .defects
        .iter()
        .find(|d| d.rule.ends_with("performance"))
        .unwrap();
    assert!(
        perf.actual.contains("largest-contentful-paint"),
        "{}",
        perf.actual
    );
    assert_eq!(
        built
            .coverage
            .cells
            .iter()
            .map(|(_, _, c)| *c)
            .collect::<Vec<_>>(),
        vec![Cell::Fail]
    );
}
