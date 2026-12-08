//! Tests for the three UI/UX sections (`ui_ux_rating`, `lighthouse`, `cross_browser`) of the
//! HTML and Markdown reports. The fixtures are deliberately hostile: every string in them is
//! text a model, the target page or a browser engine controls. `tests::sample_qa` mounts them.

use super::html::qa_html;
use super::markdown::markdown;
use super::tests::{sample_qa, sample_run};
use crate::qa::model::Recommendation;
use crate::qa::ui::model::{UiUxDimensions, UiUxRatingReport, VlUiFinding};
use crate::qa::ui::wire::{
    CrossBrowserEngineWire, CrossBrowserWire, LighthousePageWire, LighthouseWire,
};

/// Model output is untrusted text: it can claim anything, so these fixtures say the worst.
pub(crate) fn hostile_rating() -> UiUxRatingReport {
    UiUxRatingReport {
        ui_score: Some(72),
        ux_score: None, // the model declined to score UX: no 0 may appear in its place
        overall_score: Some(70),
        grade: "C".into(),
        dimensions: Some(UiUxDimensions {
            visual_hierarchy: Some(60),
            navigation_and_flow: Some(80),
            ..Default::default()
        }),
        summary: "## Not a heading\n<script>alert(1)</script> | forged | row".into(),
        findings: vec![VlUiFinding {
            severity: "P1".into(),
            category: "#security".into(),
            title: "</td></tr><tr><td>Injected".into(),
            observation: "| a | b |".into(),
            recommendation: "**bold** and `code`".into(),
        }],
        sources: vec!["qwen3-vl-8b @ 1280x720".into()],
    }
}

pub(crate) fn hostile_lighthouse() -> LighthouseWire {
    LighthouseWire {
        performance: Some(61),
        accessibility: Some(90),
        // best_practices and seo were never measured anywhere: absent, never zero.
        pages: vec![LighthousePageWire {
            url: "https://x/<script>p</script>|".into(),
            performance: Some(61),
            accessibility: Some(90),
            ..Default::default()
        }],
        note: Some("Lighthouse 12 skipped 1 audit".into()),
        ..Default::default()
    }
}

pub(crate) fn hostile_cross_browser() -> CrossBrowserWire {
    CrossBrowserWire {
        engines: vec![
            CrossBrowserEngineWire {
                engine: "chromium".into(),
                status: "ok".into(),
                pages: Some(2),
                console_errors: Some(0),
                page_errors: Some(0),
                ..Default::default()
            },
            CrossBrowserEngineWire {
                engine: "firefox|<i>".into(),
                status: "regression".into(),
                diff_percent: Some(6.5),
                pages: Some(2),
                console_errors: Some(2),
                page_errors: Some(0),
                ..Default::default()
            },
            CrossBrowserEngineWire {
                engine: "webkit".into(),
                status: "untested".into(),
                untested: true,
                ..Default::default()
            },
        ],
        pages: 2,
        note: Some("webkit didn't run: browser failed to start".into()),
    }
}

/// A VL rating, a Lighthouse block and a cross-browser table are all built from text the target,
/// the browser or a model controls. Neither renderer may let that text change report structure.
#[test]
fn ui_sections_cannot_forge_report_structure() {
    let run = sample_run(Recommendation::NoGo);
    let h = qa_html(&run, None).unwrap();
    // Escaped, never executed or markup: the model's `<script>` is literal text.
    assert!(
        h.contains("&lt;script&gt;alert(1)"),
        "VL summary is escaped"
    );
    let title_line = h
        .lines()
        .find(|l| l.contains("Injected"))
        .unwrap_or_default()
        .to_string();
    assert!(
        title_line.contains("&lt;&#x2f;td&gt;"),
        "the injected row markup stays text: {title_line}"
    );
    assert!(!h.contains("<script>alert"), "no script from the VL block");
    // The advisory box says what produced it, so advice is never mistaken for a measurement.
    assert!(h.contains("qwen3-vl-8b"));
    // An uncaptured score reads as words, and no absent number became a 0.
    assert!(h.contains("not measured"), "UX score the model skipped");
    assert!(
        !h.contains("Lighthouse did not run"),
        "Lighthouse ran in the fixture, so it must not be reported as skipped"
    );
    // The engine that never started has no error count to read as clean.
    assert!(h.contains("untested"));
    assert!(
        h.contains("6.5%"),
        "the 0-1 fraction from the runner became a percent"
    );

    let m = markdown(&run).unwrap();
    // Its summary starts with `## ` — escaped, so it cannot become a heading of its own.
    assert!(!m.contains("\n## Not a heading"));
    assert!(
        m.contains("\\## Not a heading"),
        "the model's heading is escaped text"
    );
    // Its table row is text inside ours: the real tables are the only structure.
    for line in m.lines().filter(|l| l.starts_with('|')) {
        let body = line.trim_matches('|');
        assert!(
            !body.contains("| forged |"),
            "a model-written cell cannot open a table row: {line}"
        );
    }
    assert_eq!(
        m.lines().filter(|l| l.starts_with("## Lighthouse")).count(),
        1,
        "one Lighthouse heading, whatever the model wrote"
    );
    assert!(m.contains("not measured"));
    assert!(!m.contains("<script>"));
}

/// The same three sections on a run whose engines never ran: the report must say so in words,
/// and must not print a row of zeroes for measurements that do not exist.
#[test]
fn unmeasured_ui_sections_say_so_instead_of_showing_zero() {
    let mut run = sample_run(Recommendation::NoGo);
    let q = run.qa.as_mut().unwrap();
    q.ui_ux_rating = None;
    q.lighthouse = None;
    q.cross_browser = None;
    let h = qa_html(&run, None).unwrap();
    for want in [
        "no vision-model rating was produced",
        "Lighthouse did not run",
        "fewer than two browser engines",
    ] {
        assert!(
            h.contains(want),
            "HTML should explain the missing section: {want}"
        );
    }
    let m = markdown(&run).unwrap();
    for want in [
        "## UI/UX rating\n\nNot measured",
        "## Lighthouse\n\nNot measured",
        "## Cross-browser\n\nNot measured",
    ] {
        assert!(
            m.contains(want),
            "Markdown should carry the heading anyway: {want}"
        );
    }
    let sections = &m[m.find("## UI/UX rating").unwrap()..m.find("## Defects").unwrap()];
    assert!(
        !sections.contains('0') && !sections.contains("| ---"),
        "no fabricated number or empty table for a section that never ran: {sections}"
    );
}

/// The published JSON keys are a contract with the Studio panel; renaming one breaks it silently.
#[test]
fn the_three_sections_travel_under_qa_with_their_published_names() {
    let v = serde_json::to_value(sample_qa(Recommendation::NoGo)).unwrap();
    for key in ["ui_ux_rating", "lighthouse", "cross_browser"] {
        assert!(v.get(key).is_some(), "qa.{key} missing from the JSON");
    }
    assert_eq!(v["lighthouse"]["performance"], 61);
    assert_eq!(v["cross_browser"]["engines"][2]["untested"], true);
    assert!(
        v["cross_browser"]["engines"][2].get("pages").is_none(),
        "an untested engine has no page count to report"
    );
    let ux = v["ui_ux_rating"].get("ux_score");
    assert!(
        ux.is_none() || ux.unwrap().is_null(),
        "a score the model skipped is never a 0: {ux:?}"
    );
    let back: crate::qa::model::QaReport = serde_json::from_value(v).unwrap();
    assert_eq!(back.ui_ux_rating.unwrap().findings.len(), 1);
}

/// A run with no QA UI at all: the keys are absent, and an older report without them still parses.
#[test]
fn a_run_without_ui_qa_omits_all_three_keys() {
    let mut q = sample_qa(Recommendation::Go);
    q.ui_ux_rating = None;
    q.lighthouse = None;
    q.cross_browser = None;
    let v = serde_json::to_value(&q).unwrap();
    for key in ["ui_ux_rating", "lighthouse", "cross_browser"] {
        assert!(
            v.get(key).is_none(),
            "{key} must be absent, not null or zero, when it never ran"
        );
    }
    // What a report written before these sections existed looks like: read it back without error.
    let mut v2 = serde_json::to_value(&q).unwrap();
    let obj = v2.as_object_mut().unwrap();
    for key in ["ui_ux_rating", "lighthouse", "cross_browser"] {
        obj.remove(key);
    }
    let old: crate::qa::model::QaReport = serde_json::from_value(v2).unwrap();
    assert!(old.ui_ux_rating.is_none() && old.lighthouse.is_none() && old.cross_browser.is_none());
}
