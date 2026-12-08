//! Rollup math for the three UI/UX sections the report and the API publish.
//!
//! These are the numbers a release decision is made on, so the tests pin the rules that matter:
//! mean over measured values only, a missing value omitted rather than zeroed, the 0–1 fraction
//! the runner stores converted to percent, and an engine that did not run never shown as a pass.

use serde_json::json;

use super::browsers::Selection;
use super::model::{BrowserPageResult, LighthousePageReport, LighthouseReport, UiPage};
use super::wire::{cross_browser_wire, engine_list, lh_choice, lh_skip_note, lighthouse_wire};
use super::{model::UiReport, wire};
use crate::model::Profile;

fn lh_page(path: &str, cats: &[(&str, f64)]) -> LighthousePageReport {
    LighthousePageReport {
        url: format!("http://app{path}"),
        path: path.into(),
        categories: cats.iter().map(|(k, v)| ((*k).to_string(), *v)).collect(),
        ..Default::default()
    }
}

fn lh_report(pages: Vec<LighthousePageReport>) -> LighthouseReport {
    LighthouseReport {
        lh_version: "12.0".into(),
        form_factor: "mobile".into(),
        pages,
        notes: vec!["Lab numbers from a clean profile.".into()],
    }
}

#[test]
fn category_means_round_and_average_over_audited_pages_only() {
    let lh = lh_report(vec![
        lh_page("/", &[("performance", 0.44), ("accessibility", 0.67)]),
        lh_page("/x", &[("performance", 0.56), ("accessibility", 0.72)]),
    ]);
    let w = lighthouse_wire(&lh);
    assert_eq!(w.performance, Some(50), "(44 + 56) / 2");
    assert_eq!(w.accessibility, Some(70), "(67 + 72) / 2 rounds");
    // Neither page was audited for those: omitted, not 0.
    assert_eq!(w.best_practices, None);
    assert_eq!(w.seo, None);
    assert!(!w.untested);
    assert_eq!(w.pages.len(), 2);
    assert_eq!(w.pages[0].url, "/");
    assert_eq!(w.pages[0].performance, Some(44));
    assert_eq!(w.note.as_deref(), Some("Lab numbers from a clean profile."));
}

#[test]
fn a_page_that_failed_to_audit_is_not_counted_as_a_zero() {
    let mut broken = lh_page("/bad", &[]);
    broken.error = Some("Lighthouse crashed".into());
    let w = lighthouse_wire(&lh_report(vec![lh_page("/", &[("seo", 1.0)]), broken]));
    assert_eq!(w.seo, Some(100), "only the audited page counts");
    assert_eq!(w.pages.len(), 1, "a page with no measurement has no row");
}

#[test]
fn every_page_failing_means_the_whole_section_is_untested() {
    let mut a = lh_page("/a", &[]);
    a.error = Some("nav failed".into());
    let w = lighthouse_wire(&lh_report(vec![a]));
    assert!(w.untested);
    assert_eq!(w.performance, None);
    // `untested: true` and no scores is the only honest shape; nothing serialises as 0.
    let v = serde_json::to_value(&w).unwrap();
    assert_eq!(v["performance"], serde_json::Value::Null);
    assert_eq!(v["untested"], json!(true));
}

#[test]
fn empty_report_is_untested_rather_than_perfect() {
    let w = lighthouse_wire(&LighthouseReport::default());
    assert!(w.untested);
    assert_eq!(w.performance, None);
    assert_eq!(w.pages.len(), 0);
}

#[test]
fn a_report_already_normalised_to_hundred_is_not_scaled_twice() {
    let w = lighthouse_wire(&lh_report(vec![lh_page(
        "/",
        &[("performance", 92.0), ("seo", 0.5)],
    )]));
    assert_eq!(w.performance, Some(92));
    assert_eq!(w.seo, Some(50));
}

fn page(path: &str, engine: &str, r: BrowserPageResult) -> UiPage {
    let mut p = UiPage {
        url: format!("http://app{path}"),
        path: path.into(),
        ..Default::default()
    };
    p.browser_results.insert(engine.into(), r);
    p
}

fn sel(names: &[&str]) -> Selection {
    Selection {
        engines: names.iter().map(|s| s.to_string()).collect(),
        rejected: vec![],
    }
}

#[test]
fn one_engine_is_no_comparison_so_no_section_is_published() {
    let rep = UiReport {
        pages: vec![page("/", "chromium", BrowserPageResult::default())],
        ..Default::default()
    };
    assert!(cross_browser_wire(&rep, &sel(&["chromium"])).is_none());
}

#[test]
fn diff_ratio_fraction_becomes_percent_and_the_worst_page_wins() {
    let mut rep = UiReport::default();
    for (path, ratio) in [("/", 0.021), ("/x", 0.0645)] {
        rep.pages.push(page(
            path,
            "firefox",
            BrowserPageResult {
                engine: "firefox".into(),
                diff_ratio_vs_chromium: Some(ratio),
                console_errors: 1,
                ..Default::default()
            },
        ));
        rep.pages.push(page(
            path,
            "chromium",
            BrowserPageResult {
                engine: "chromium".into(),
                // Chromium must never carry a diff against itself.
                diff_ratio_vs_chromium: Some(0.9),
                ..Default::default()
            },
        ));
    }
    let w = cross_browser_wire(&rep, &sel(&["chromium", "firefox"])).unwrap();
    let chromium = &w.engines[0];
    assert_eq!(chromium.engine, "chromium");
    assert_eq!(chromium.status, "ok");
    assert_eq!(chromium.diff_percent, None, "chromium is the reference");
    assert_eq!(chromium.pages, Some(2));
    let firefox = &w.engines[1];
    assert_eq!(firefox.diff_percent, Some(6.5), "worst page, one decimal");
    assert_eq!(firefox.status, "regression");
    assert_eq!(firefox.pages, Some(2));
    assert_eq!(firefox.console_errors, Some(2));
    assert_eq!(w.pages, 2);
}

#[test]
fn a_difference_under_the_noise_bar_is_not_a_regression() {
    let mut rep = UiReport::default();
    rep.pages.push(page(
        "/",
        "webkit",
        BrowserPageResult {
            engine: "webkit".into(),
            diff_ratio_vs_chromium: Some(0.03),
            ..Default::default()
        },
    ));
    rep.pages.push(page(
        "/",
        "chromium",
        BrowserPageResult {
            engine: "chromium".into(),
            ..Default::default()
        },
    ));
    let w = cross_browser_wire(&rep, &sel(&["chromium", "webkit"])).unwrap();
    assert_eq!(w.engines[1].status, "ok");
    assert_eq!(
        w.engines[1].diff_percent,
        Some(3.0),
        "still reported, just not a regression"
    );
}

#[test]
fn an_engine_that_could_not_run_is_untested_with_its_reason() {
    let mut rep = UiReport::default();
    rep.pages.push(page(
        "/",
        "webkit",
        BrowserPageResult {
            engine: "webkit".into(),
            error: Some("browser failed to start".into()),
            diff_ratio_vs_chromium: Some(0.9),
            ..Default::default()
        },
    ));
    rep.pages.push(page(
        "/",
        "chromium",
        BrowserPageResult {
            engine: "chromium".into(),
            ..Default::default()
        },
    ));
    let w = cross_browser_wire(&rep, &sel(&["chromium", "webkit"])).unwrap();
    let wk = &w.engines[1];
    assert_eq!(wk.status, "untested");
    assert!(wk.untested);
    assert_eq!(wk.pages, None);
    assert_eq!(wk.console_errors, None);
    assert_eq!(
        wk.page_errors, None,
        "no numbers at all from an engine that never ran"
    );
    assert_eq!(
        wk.diff_percent, None,
        "an untested engine reports no numbers at all"
    );
    assert_eq!(
        w.note.as_deref(),
        Some("webkit didn't run: browser failed to start")
    );
    let v = serde_json::to_value(&w).unwrap();
    assert_eq!(v["engines"][1]["diff_percent"], serde_json::Value::Null);
    assert_eq!(v["engines"][1]["status"], json!("untested"));
}

#[test]
fn an_engine_selected_but_absent_from_every_page_is_untested() {
    let mut rep = UiReport::default();
    rep.pages.push(page(
        "/",
        "chromium",
        BrowserPageResult {
            engine: "chromium".into(),
            ..Default::default()
        },
    ));
    let w = cross_browser_wire(&rep, &sel(&["chromium", "firefox"])).unwrap();
    assert!(w.engines[1].untested);
    assert_eq!(w.engines[1].status, "untested");
    assert!(w.note.as_deref().unwrap().contains("never rendered a page"));
    assert_eq!(w.pages, 1, "chromium's pages still count");
}

#[test]
fn no_pages_at_all_yields_an_empty_comparison_never_a_pass() {
    let w = cross_browser_wire(&UiReport::default(), &sel(&["chromium", "firefox"])).unwrap();
    assert_eq!(w.pages, 0);
    assert!(w.engines.iter().all(|e| e.untested));
}

#[test]
fn the_browsers_flag_flattens_to_a_list_and_ignores_blanks() {
    assert_eq!(engine_list(&[]), None);
    assert_eq!(engine_list(&["".into(), "  ".into()]), None);
    assert_eq!(
        engine_list(&["Firefox".into(), " webkit ".into()]),
        Some("firefox,webkit".into())
    );
}

#[test]
fn a_typo_in_the_flag_survives_to_the_note_rather_than_replacing_the_matrix() {
    // `selection` owns the rejection rule; this pins that the flag's text reaches it unchanged and
    // that a list of typos still leaves one engine running.
    let raw = engine_list(&["firefox".into(), "explorer".into()]).unwrap();
    let s = super::browsers::selection(Some(raw.as_str()), Profile::Quick);
    assert_eq!(s.engines, ["firefox"]);
    assert_eq!(s.rejected, ["explorer"]);
    let s = super::browsers::selection(engine_list(&["safari".into()]).as_deref(), Profile::Quick);
    assert_eq!(
        s.engines,
        ["chromium"],
        "a typo alone must not empty the matrix"
    );
    // A rejected list of *only* typos still reaches the note: the fallback runs Chromium, but the
    // operator is told the name they typed cannot be driven (`browsers::note` prints `rejected`).
    assert_eq!(s.rejected, ["safari"]);
}

#[test]
fn the_pinned_environment_beats_the_flag_and_otherwise_the_flag_beats_the_gate() {
    // Env pinned either way wins over any flag: that is what the kill-switch is for.
    assert!(!lh_choice(Some(true), Some("0"), true));
    assert!(!lh_choice(Some(true), Some("off"), false));
    assert!(lh_choice(Some(false), Some("1"), false));
    // Env absent or meaningless: the flag decides.
    assert!(lh_choice(Some(true), None, false));
    assert!(!lh_choice(Some(false), Some("maybe"), true));
    // Neither knob spoke: the existing env/profile gate stands.
    assert!(lh_choice(None, None, true));
    assert!(!lh_choice(None, Some(""), false));
}

#[test]
fn the_skip_note_names_whatever_disabled_the_audit() {
    assert!(lh_skip_note(Some(true), Some("off"), true).contains("READYHAI_LIGHTHOUSE"));
    assert!(lh_skip_note(Some(false), None, true).contains("--lighthouse=off"));
    assert!(lh_skip_note(None, None, false).contains("standard profile"));
    // Every wording states the consequence: untested, not passing.
    for note in [
        lh_skip_note(Some(false), None, true),
        lh_skip_note(None, None, false),
        lh_skip_note(None, Some("off"), true),
    ] {
        assert!(note.contains("untested, not passing"), "{note}");
        assert!(note.starts_with("UI Lighthouse not run"), "{note}");
    }
}

#[test]
fn wire_json_uses_the_published_field_names() {
    let mut lh = lighthouse_wire(&lh_report(vec![lh_page(
        "/",
        &[("performance", 0.44), ("seo", 0.82)],
    )]));
    lh.note = None;
    let v = serde_json::to_value(&lh).unwrap();
    assert_eq!(
        v,
        json!({
            "performance": 44,
            "seo": 82,
            "pages": [{ "url": "/", "performance": 44, "seo": 82 }],
            "untested": false,
        })
    );
    let mut rep = UiReport::default();
    rep.pages.push(page(
        "/",
        "firefox",
        BrowserPageResult {
            engine: "firefox".into(),
            diff_ratio_vs_chromium: Some(0.064),
            console_errors: 3,
            page_errors: 1,
            ..Default::default()
        },
    ));
    let cb = cross_browser_wire(&rep, &sel(&["chromium", "firefox"])).unwrap();
    let v = serde_json::to_value(&cb).unwrap();
    assert_eq!(
        v["engines"][1],
        json!({
            "engine": "firefox",
            "status": "regression",
            "diff_percent": 6.4,
            "pages": 1,
            "console_errors": 3,
            "page_errors": 1,
        })
    );
    assert_eq!(v["pages"], json!(1));
    assert!(wire::LighthouseWire::default().pages.is_empty());
}
