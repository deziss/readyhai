//! Tests for the VL UI/UX rater: wire parsing, clamping, defect mapping, shot selection.

use super::model::UiReport;
use super::vl_defects::defects_from_vl_rating;
use super::vl_eval::*;
use super::vl_score::grade_for;
use super::vl_shots::select_shots;
use crate::llm::{client, mock};
use crate::model::Severity;
use serde_json::json;
use std::path::{Path, PathBuf};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rh-vl-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

const GOOD: &str = r#"{
  "ui_score": 72, "ux_score": 61, "overall_score": 66, "grade": "D",
  "summary": "Clear hierarchy but the mobile nav collapses badly.",
  "dimensions": {
    "visual_hierarchy": 80, "layout_and_spacing": 55, "typography_and_readability": 90,
    "color_and_contrast": 40, "responsiveness_and_cross_browser": 30,
    "accessibility_and_clarity": 65, "navigation_and_flow": 50
  },
  "findings": [
    {"severity": "high", "category": "color_and_contrast", "title": "Low contrast body text",
     "observation": "Grey text on grey background fails WCAG AA", "recommendation": "Darken the text"},
    {"severity": "medium", "category": "navigation", "title": "Nav links untargetable on mobile",
     "observation": "Hit targets under 24px", "recommendation": "Increase padding"},
    {"severity": "info", "category": "typography", "title": "Ignored info finding",
     "observation": "Mild", "recommendation": "Optional"}
  ]
}"#;

fn meta() -> VlShotMeta {
    VlShotMeta {
        url: "https://app.test".into(),
        browser: "chromium".into(),
        width: 1280,
        height: 800,
        title: "Home".into(),
        lighthouse: None,
    }
}

#[test]
fn parses_a_known_good_vl_reply_through_the_http_mock() {
    let m = mock::start(|_| GOOD.to_string());
    let cfg = mock::cfg(&m.base, &tmp("good"));
    let report = evaluate_screenshot_with_client(&*client(cfg), b"\x89PNG fake", &meta())
        .expect("a well-formed reply rates the page");
    assert_eq!(report.ui_score, Some(72));
    assert_eq!(report.ux_score, Some(61));
    assert_eq!(report.overall_score, Some(66));
    assert_eq!(report.grade, "D");
    assert_eq!(report.findings.len(), 3);
    assert_eq!(report.dimensions.unwrap().color_and_contrast, Some(40));
}

#[test]
fn the_screenshot_goes_out_as_a_png_attachment() {
    let m = mock::start(|body| {
        assert!(
            body.contains("\"image_url\""),
            "screenshot must ride with the prompt"
        );
        GOOD.to_string()
    });
    let cfg = mock::cfg(&m.base, &tmp("wire"));
    evaluate_screenshot_with_client(&*client(cfg), b"fake-png-bytes", &meta()).unwrap();
    assert_eq!(m.chat_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn clamps_out_of_range_scores_instead_of_passing_them_through() {
    let r = rating_from_json(
        &json!({"ui_score": 173, "ux_score": -20, "grade": "a+", "overall_score": 88}).to_string(),
    )
    .unwrap();
    assert_eq!(r.ui_score, Some(100));
    assert_eq!(
        r.ux_score,
        Some(0),
        "out-of-range values clip into the 0..=100 scale"
    );
    let partial =
        rating_from_json(r#"{"ui_score": null, "ux_score": "n/a", "overall_score": 70}"#).unwrap();
    assert_eq!(
        partial.ui_score, None,
        "a score the model did not give is not a 0"
    );
    assert_eq!(partial.ux_score, None);
    assert_eq!(partial.grade, "C");
    assert_eq!(r.grade, "A+");
    assert_eq!(grade_for(95), "A");
}

#[test]
fn a_reply_without_any_score_is_an_error_not_a_zero_filled_report() {
    assert!(rating_from_json(r#"{"summary": "looks fine"}"#).is_err());
    assert!(rating_from_json("I cannot rate this page.").is_err());
}

#[test]
fn an_endpoint_that_answers_garbage_never_yields_a_report() {
    let m = mock::start(|_| "sorry, I can't read images".to_string());
    let cfg = mock::cfg(&m.base, &tmp("garbage"));
    let err = evaluate_screenshot_with_client(&*client(cfg), b"png", &meta())
        .expect_err("garbage must not become a score");
    assert!(format!("{err:#}").contains("no JSON object"), "{err:#}");
}

#[test]
fn findings_become_advisory_ui_defects_under_the_two_vl_rules() {
    let rating = rating_from_json(GOOD).unwrap();
    let defects = defects_from_vl_rating(&rating, "/checkout");
    assert_eq!(
        defects.len(),
        2,
        "an info finding stays out of the defect list"
    );
    assert_eq!(defects[0].rule, RULE_VL_VISUAL_DEFECT);
    assert_eq!(defects[0].severity, Severity::High);
    assert_eq!(defects[1].rule, RULE_VL_UX_FRICTION);
    assert!(
        defects[0].actual.contains(VL_PROVENANCE),
        "provenance survives into the defect"
    );
    assert!(defects[0].steps_to_reproduce[0].contains("/checkout"));
    assert!(
        defects.iter().all(|d| d.ai_note.is_some()),
        "advisory prose stays labelled"
    );
}

#[test]
fn a_partial_rating_keeps_its_missing_scores_missing() {
    let r = rating_from_json(r#"{"ux_score": 42}"#).unwrap();
    assert_eq!(r.overall_score, None);
    assert_eq!(r.ui_score, None);
    assert_eq!(
        r.grade, "F",
        "a grade is derived from the one score that exists"
    );
}

#[test]
fn ui_report_carries_the_vl_rating_as_none_when_the_runner_omitted_it() {
    let report: UiReport = serde_json::from_str(r#"{"pages": []}"#).unwrap();
    assert!(report.vl_rating.is_none());
    let filled: UiReport =
        serde_json::from_value(json!({"pages": [], "vl_rating": {"grade": "C", "ui_score": 70}}))
            .unwrap();
    let rating = filled.vl_rating.expect("rating present");
    assert!(rating.findings.is_empty() && rating.dimensions.is_none());
}

#[test]
fn rating_a_dir_averages_the_shots_and_labels_their_provenance() {
    let m = mock::start(|_| GOOD.to_string());
    let cfg = mock::cfg(&m.base, &tmp("dir"));
    let dir = tmp("dir-shots");
    write_shot(&dir, "index-1280.png");
    write_shot(&dir, "browsers/firefox-index-375.png");
    let rating = rate_shots_with_client(&*client(cfg), &dir, None)
        .unwrap()
        .expect("two usable shots rate the page");
    assert_eq!(rating.sources.len(), 2);
    assert_eq!(
        rating.ui_score,
        Some(72),
        "identical ratings average to themselves"
    );
    assert!(
        rating
            .findings
            .iter()
            .any(|f| f.observation.ends_with(&format!("[{VL_PROVENANCE}]")))
    );
    assert_eq!(m.chat_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn rating_an_empty_dir_reports_nothing_rather_than_a_zero() {
    let m = mock::start(|_| GOOD.to_string());
    let cfg = mock::cfg(&m.base, &tmp("empty"));
    let dir = tmp("empty-shots");
    std::fs::create_dir_all(&dir).unwrap();
    assert!(
        rate_shots_with_client(&*client(cfg), &dir, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn shot_picker_takes_one_desktop_and_one_mobile_per_engine_and_skips_unusable_files() {
    let dir = tmp("shots");
    write_shot(&dir, "index-1280.png");
    write_shot(&dir, "index-375.png");
    write_shot(&dir, "browsers/chromium-index-1280.png");
    write_shot(&dir, "browsers/firefox-index-375.png");
    write_shot(&dir, "index-375.diff.png");
    std::fs::write(dir.join("huge-1280.png"), vec![0u8; 3 * 1024 * 1024]).unwrap();
    let picked = select_shots(&dir);
    let names: Vec<&str> = picked.iter().map(|s| s.name.as_str()).collect();
    assert!(names.contains(&"index-1280.png"), "{names:?}");
    assert!(names.contains(&"firefox-index-375.png"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.ends_with(".diff.png")),
        "pixel diffs are not pages"
    );
    assert!(
        !names.contains(&"huge-1280.png"),
        "over-cap files are skipped"
    );
    let shot = picked
        .iter()
        .find(|s| s.name == "firefox-index-375.png")
        .unwrap();
    assert_eq!(
        (shot.browser.as_str(), shot.width, shot.height),
        ("firefox", 375, 812)
    );
    assert_eq!(
        shot.title, "index",
        "the page label comes from the file name"
    );
}

fn write_shot(dir: &Path, rel: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"\x89PNG fake screenshot").unwrap();
}
