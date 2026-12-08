//! The UI/UX numbers the report and the API expose, built once in Rust.
//!
//! `QaReport` carries three rollups (`ui_ux_rating`, `lighthouse`, `cross_browser`). The HTML
//! report, the Markdown report and the REST API all read these same values, so the arithmetic —
//! the 0–1 → 0–100 conversion, the mean over audited pages, the pixel-difference percentage —
//! happens here and nowhere else. A number that was never measured is `None`, which serde omits;
//! an omitted number renders as "not measured" and is never printed or stored as a 0.

use serde::{Deserialize, Serialize};

use super::browsers::Selection;
use super::model::{LighthouseReport, UiReport};

/// The four Lighthouse categories, as the runner names them (`lighthouse.rs` uses the same ids).
const CATEGORY_IDS: [&str; 4] = ["performance", "accessibility", "best-practices", "seo"];

/// A rendered page differing by more than this fraction of pixels from Chromium is a
/// cross-browser regression. Same bar as the defect engine (`builder/cross_browser.rs`).
const DIFF_THRESHOLD: f64 = 0.05;

/// Lighthouse rollup: category means over the audited pages plus the per-page breakdown.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LighthouseWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessibility: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_practices: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seo: Option<u8>,
    #[serde(default)]
    pub pages: Vec<LighthousePageWire>,
    /// True when no page produced a single category score — nothing was measured.
    #[serde(default)]
    pub untested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One audited page's category scores (0–100; a category Lighthouse did not score is absent).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LighthousePageWire {
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub performance: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessibility: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_practices: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seo: Option<u8>,
}

/// Cross-browser comparison of the same pages driven in each selected engine.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CrossBrowserWire {
    #[serde(default)]
    pub engines: Vec<CrossBrowserEngineWire>,
    /// Pages the engines were compared on.
    #[serde(default)]
    pub pages: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One engine's row. An engine that never rendered a page carries no numbers at all — a `0`
/// error count from an engine that did not run would read as a clean bill of health.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CrossBrowserEngineWire {
    #[serde(default)]
    pub engine: String,
    /// `ok` | `regression` | `untested`.
    #[serde(default)]
    pub status: String,
    /// Worst per-page pixel difference against Chromium, in percent. Absent for Chromium itself
    /// and for an engine that never rendered a page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_errors: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_errors: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub untested: bool,
}

/// Lighthouse rollup of a finished audit. `note` carries the runner's own disclosure lines.
pub fn lighthouse_wire(lh: &LighthouseReport) -> LighthouseWire {
    // A page Lighthouse could not audit contributed no measurement; it is left out of the mean
    // rather than counted as a 0, and the runner's note already says why.
    let pages: Vec<LighthousePageWire> = lh
        .pages
        .iter()
        .filter(|p| p.error.is_none())
        .map(lighthouse_page_wire)
        .collect();

    let mut counts = [0usize; 4];
    let mut sums = [0f64; 4];
    for p in &pages {
        for (i, v) in [p.performance, p.accessibility, p.best_practices, p.seo]
            .into_iter()
            .enumerate()
        {
            if let Some(v) = v {
                counts[i] += 1;
                sums[i] += v as f64;
            }
        }
    }
    let mean = |i: usize| (counts[i] > 0).then(|| (sums[i] / counts[i] as f64).round() as u8);

    LighthouseWire {
        performance: mean(0),
        accessibility: mean(1),
        best_practices: mean(2),
        seo: mean(3),
        untested: counts.iter().all(|c| *c == 0),
        pages,
        note: join_notes(&lh.notes),
    }
}

fn lighthouse_page_wire(p: &super::model::LighthousePageReport) -> LighthousePageWire {
    let score = |id: &str| score_of(p.categories.get(id).copied());
    LighthousePageWire {
        url: page_label(&p.url, &p.path),
        performance: score(CATEGORY_IDS[0]),
        accessibility: score(CATEGORY_IDS[1]),
        best_practices: score(CATEGORY_IDS[2]),
        seo: score(CATEGORY_IDS[3]),
    }
}

/// Cross-browser rollup for the engines the operator asked for.
///
/// `None` when fewer than two engines were selected: with one engine the comparison question was
/// never asked, and pretending otherwise would show a table of Chromium comparing with itself.
pub fn cross_browser_wire(rep: &UiReport, sel: &Selection) -> Option<CrossBrowserWire> {
    if sel.engines.len() < 2 {
        return None;
    }
    let mut engines = Vec::with_capacity(sel.engines.len());
    let mut notes: Vec<String> = Vec::new();
    let mut compared = 0usize;
    for name in &sel.engines {
        let mut pages = 0usize;
        let mut console_errors = 0u32;
        let mut page_errors = 0u32;
        let mut worst_diff: Option<f64> = None;
        let mut failed: Option<String> = None;
        for p in &rep.pages {
            let Some(r) = p.browser_results.get(name) else {
                continue;
            };
            // An engine that could not load the page measured nothing on it; the builder files the
            // matching "untested" case, and the reason is collected here for the note.
            if let Some(why) = &r.error {
                set_reason(&mut failed, name, why);
                continue;
            }
            pages += 1;
            console_errors = console_errors.saturating_add(r.console_errors);
            page_errors = page_errors.saturating_add(r.page_errors);
            // Chromium is the reference: its own diff against itself is never a finding.
            if name != "chromium"
                && let Some(d) = r.diff_ratio_vs_chromium
            {
                worst_diff = Some(worst_diff.map_or(d, |w| w.max(d)));
            }
        }
        // Selected but never rendered: the row exists, says `untested`, and offers no numbers.
        if pages == 0 {
            engines.push(CrossBrowserEngineWire {
                engine: name.clone(),
                status: "untested".into(),
                untested: true,
                ..Default::default()
            });
            notes.push(failed.unwrap_or_else(|| {
                format!("{name} was selected but never rendered a page, so it is untested.")
            }));
            continue;
        }
        compared = compared.max(pages);
        // The regression bar is the one the defect engine uses, so the table and the defects agree.
        let regress =
            worst_diff.is_some_and(|d| d > DIFF_THRESHOLD) || console_errors > 0 || page_errors > 0;
        engines.push(CrossBrowserEngineWire {
            engine: name.clone(),
            status: if regress { "regression" } else { "ok" }.into(),
            diff_percent: if name == "chromium" {
                None
            } else {
                worst_diff.map(percent)
            },
            pages: Some(pages),
            console_errors: Some(console_errors),
            page_errors: Some(page_errors),
            untested: false,
        });
    }
    Some(CrossBrowserWire {
        engines,
        pages: compared,
        note: join_notes(&notes),
    })
}

/// Percent of pixels differing, one decimal — the backend stores a 0–1 fraction.
fn percent(ratio: f64) -> f64 {
    (ratio.clamp(0.0, 1.0) * 1000.0).round() / 10.0
}

fn set_reason(slot: &mut Option<String>, name: &str, why: &str) {
    if slot.is_some() {
        return;
    }
    let why: String = why.trim().chars().take(160).collect();
    *slot = Some(format!("{name} didn't run: {why}"));
}

fn join_notes(notes: &[String]) -> Option<String> {
    (!notes.is_empty()).then(|| notes.join(" "))
}

/// A page label for the wire: the route path when the runner reported one, else the URL.
fn page_label(url: &str, path: &str) -> String {
    if path.is_empty() {
        url.to_string()
    } else {
        path.to_string()
    }
}

/// 0.0–1.0 (or already 0–100) → the 0–100 the wire and the UI use. `None` stays `None`.
fn score_of(raw: Option<f64>) -> Option<u8> {
    let v = raw?;
    // A runner that reports 0–100 must not be divided down; a lab score is never above 1.0 *per
    // category*, so anything past 1.0 can only be an already-normalised value.
    let p = if v <= 1.0 { v * 100.0 } else { v };
    Some(p.clamp(0.0, 100.0).round() as u8)
}

/// The engine list for `browsers::selection`, from `--browsers`.
///
/// The flag and the environment variable meet at one argument (`selection` takes the raw list),
/// so the caller passes the flag first and the variable second: an explicit flag wins, and the
/// variable is what decides when the flag is absent. An empty list is no instruction at all.
pub fn engine_list(browsers: &[String]) -> Option<String> {
    let list: Vec<String> = browsers
        .iter()
        .map(|b| b.trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty())
        .collect();
    (!list.is_empty()).then(|| list.join(","))
}

/// Whether the Lighthouse lab audit runs, from `--lighthouse` on top of the env/profile gate.
///
/// `gate` is what `lh_run::lh_enabled` answers for `READYHAI_LIGHTHOUSE` and the profile, and it is
/// the fallback. A value the environment actually pinned (`0/false/off`, `1/true/on`) wins over the
/// flag: an operator who set `READYHAI_LIGHTHOUSE=0` for a fragile staging host must not be
/// overridden by one `--lighthouse` on the command line. With the environment silent, the flag
/// decides; with neither, the gate's profile answer stands (Standard and deeper run it, because a
/// lab audit throttles the app it is measuring).
pub fn lh_choice(flag: Option<bool>, env: Option<&str>, gate: bool) -> bool {
    env_decides(env).unwrap_or_else(|| flag.unwrap_or(gate))
}

/// Why Lighthouse did not run, naming the knob that decided it. A category that was never
/// measured is named as untested, never left out as though it had passed.
pub fn lh_skip_note(flag: Option<bool>, env: Option<&str>, standard: bool) -> String {
    const UNTESTED: &str = " Performance, best practices and SEO are untested, not passing.";
    if env_decides(env) == Some(false) {
        return format!("UI Lighthouse not run: disabled by READYHAI_LIGHTHOUSE.{UNTESTED}");
    }
    if flag == Some(false) {
        return format!("UI Lighthouse not run: disabled by --lighthouse=off.{UNTESTED}");
    }
    if standard {
        return format!("UI Lighthouse not run.{UNTESTED}");
    }
    format!(
        "UI Lighthouse not run: it needs the standard profile (--lighthouse forces it on).{UNTESTED}"
    )
}

/// `Some` when `READYHAI_LIGHTHOUSE` itself decided, `None` when it says nothing useful.
fn env_decides(env: Option<&str>) -> Option<bool> {
    match env.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("0") | Some("false") | Some("off") => Some(false),
        Some("1") | Some("true") | Some("on") => Some(true),
        _ => None,
    }
}
