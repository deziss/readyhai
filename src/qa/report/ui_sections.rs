//! View models for the three UI/UX sections of a QA report.
//!
//! The rollups on `QaReport` are already numbers; what is left is deciding *how an absent number
//! reads*. Both renderers use this module so the HTML report, the Markdown report and the API say
//! the same words about the same measurement: a value the engine never produced reads
//! "not measured" and is never shown, printed or stored as a 0.

use serde::Serialize;

use crate::qa::ui::model::UiUxRatingReport;
use crate::qa::ui::wire::{CrossBrowserWire, LighthouseWire};

/// Printed for a score, grade or list that does not exist. Never 0, never blank.
pub const NOT_MEASURED: &str = "not measured";

/// Turns an optional 0–100 score into report text.
pub fn num(v: Option<u8>) -> String {
    v.map(|v| v.to_string())
        .unwrap_or_else(|| NOT_MEASURED.into())
}

fn label(s: &str) -> String {
    if s.trim().is_empty() {
        NOT_MEASURED.into()
    } else {
        s.to_string()
    }
}

#[derive(Serialize)]
pub struct RatingView {
    pub ui: String,
    pub ux: String,
    pub overall: String,
    pub grade: String,
    pub dims: Vec<DimView>,
    pub summary: String,
    pub findings: Vec<FindingView>,
    pub sources: Vec<String>,
    /// Names the model that wrote this, so prose is never mistaken for a measurement.
    pub provenance: &'static str,
}

#[derive(Serialize)]
pub struct DimView {
    pub label: String,
    pub n: String,
}

#[derive(Serialize)]
pub struct FindingView {
    pub severity: String,
    pub category: String,
    pub title: String,
    pub observation: String,
    pub recommendation: String,
}

/// Advisory rating of the rendered UI. `None` when no rating parsed — the notes say why, and the
/// report says "not rated" rather than showing empty scores.
pub fn rating_view(r: Option<&UiUxRatingReport>) -> Option<RatingView> {
    let r = r?;
    let empty = &crate::qa::ui::model::UiUxDimensions::default();
    let d = r.dimensions.as_ref().unwrap_or(empty);
    let dims = [
        ("Visual hierarchy", d.visual_hierarchy),
        ("Layout and spacing", d.layout_and_spacing),
        ("Typography and readability", d.typography_and_readability),
        ("Colour and contrast", d.color_and_contrast),
        (
            "Responsiveness and cross-browser",
            d.responsiveness_and_cross_browser,
        ),
        ("Accessibility and clarity", d.accessibility_and_clarity),
        ("Navigation and flow", d.navigation_and_flow),
    ]
    .into_iter()
    .map(|(label, n)| DimView {
        label: label.into(),
        n: num(n),
    })
    .collect();
    Some(RatingView {
        ui: num(r.ui_score),
        ux: num(r.ux_score),
        overall: num(r.overall_score),
        grade: label(&r.grade),
        dims,
        summary: r.summary.clone(),
        findings: r
            .findings
            .iter()
            .map(|f| FindingView {
                severity: label(&f.severity),
                category: label(&f.category),
                title: label(&f.title),
                observation: f.observation.clone(),
                recommendation: f.recommendation.clone(),
            })
            .collect(),
        sources: r.sources.clone(),
        provenance: crate::qa::ui::vl_eval::VL_PROVENANCE,
    })
}

#[derive(Serialize)]
pub struct LighthouseView {
    /// Column headers (four categories).
    pub labels: [&'static str; 4],
    /// `None` when no page scored anything: then there is no row of means to print.
    pub head: Option<Vec<String>>,
    pub pages: Vec<LighthousePageView>,
    pub note: String,
    pub untested: bool,
}

#[derive(Serialize)]
pub struct LighthousePageView {
    pub url: String,
    pub cells: Vec<String>,
}

/// Lighthouse lab audit. `None` when the audit was never run for this target — the section stays
/// absent, like its JSON key, and `notes` already carries why. `untested` inside a present view
/// means it was run and produced no score at all.
pub fn lighthouse_view(l: Option<&LighthouseWire>) -> Option<LighthouseView> {
    const LABELS: [&str; 4] = ["Performance", "Accessibility", "Best practices", "SEO"];
    let l = l?;
    let cells = |perf: Option<u8>, acc: Option<u8>, bp: Option<u8>, seo: Option<u8>| {
        Vec::from([num(perf), num(acc), num(bp), num(seo)])
    };
    Some(LighthouseView {
        labels: LABELS,
        head: (!l.untested).then(|| cells(l.performance, l.accessibility, l.best_practices, l.seo)),
        pages: l
            .pages
            .iter()
            .map(|p| LighthousePageView {
                url: label(&p.url),
                cells: cells(p.performance, p.accessibility, p.best_practices, p.seo),
            })
            .collect(),
        note: l.note.clone().unwrap_or_else(|| NO_SCORE_NOTE.into()),
        untested: l.untested,
    })
}

const NO_SCORE_NOTE: &str = "Nothing ran, so there is nothing to report.";

#[derive(Serialize)]
pub struct CrossBrowserView {
    pub engines: Vec<EngineView>,
    pub pages: usize,
    pub note: String,
}

#[derive(Serialize)]
pub struct EngineView {
    pub engine: String,
    pub status: String,
    pub diff: String,
    pub pages: String,
    pub console_errors: String,
    pub page_errors: String,
    pub untested: bool,
}

/// Cross-browser comparison. `None` unless two or more engines were driven: with one engine the
/// comparison was never asked, and a table of Chromium against itself would be a fiction.
pub fn cross_browser_view(c: Option<&CrossBrowserWire>) -> Option<CrossBrowserView> {
    let c = c?;
    Some(CrossBrowserView {
        engines: c
            .engines
            .iter()
            .map(|e| EngineView {
                engine: label(&e.engine),
                status: label(&e.status),
                // Chromium is the reference, so it has no difference against itself, and an
                // engine that never rendered a page has no difference either.
                diff: e
                    .diff_percent
                    .map(|d| format!("{d:.1}%"))
                    .unwrap_or_else(|| {
                        if e.untested || e.engine == "chromium" {
                            "n/a".into()
                        } else {
                            NOT_MEASURED.into()
                        }
                    }),
                pages: counted(e.untested, e.pages),
                console_errors: counted(e.untested, e.console_errors),
                page_errors: counted(e.untested, e.page_errors),
                untested: e.untested,
            })
            .collect(),
        pages: c.pages,
        note: c.note.clone().unwrap_or_else(|| NO_SCORE_NOTE.into()),
    })
}

/// An untested engine answered no question, so it has no count — not even a reassuring 0.
fn counted<T: std::fmt::Display>(untested: bool, n: Option<T>) -> String {
    match n.filter(|_| !untested) {
        Some(n) => n.to_string(),
        None => NOT_MEASURED.into(),
    }
}
