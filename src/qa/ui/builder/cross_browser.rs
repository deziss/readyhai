use super::super::model::{BrowserPageResult, UiReport};
use super::{B, ev};
use crate::model::{Category, Severity};
use crate::qa::model::*;

/// A rendered page differing by more than this fraction of pixels from Chromium is a
/// cross-browser regression. Below it, font-hinting and sub-pixel rounding noise dominates.
const DIFF_THRESHOLD: f64 = 0.05;

/// Per-engine view of the same page: engine-specific JS failures, layout blow-outs, or the user
/// simply seeing a different page in Firefox/Safari than in Chromium.
pub fn process_cross_browser(
    b: &mut B,
    rep: &UiReport,
    m: &mut CoverageMatrix,
    unmap: &dyn Fn(&str) -> String,
) {
    for p in &rep.pages {
        if p.browser_results.is_empty() {
            continue;
        }
        let url = unmap(&p.url);
        let path = if p.path.is_empty() {
            url.clone()
        } else {
            p.path.clone()
        };
        let id = format!("ui.{path}.cross_browser");

        // An engine that could not run the page tells us nothing: note it, never pass it.
        let mut ran: Vec<(&str, &BrowserPageResult)> = Vec::new();
        for (name, r) in &p.browser_results {
            match &r.error {
                Some(why) => b.out.notes.push(format!(
                    "{path}: browser {name} didn't run, so it is untested ({}).",
                    why.chars().take(160).collect::<String>()
                )),
                None => ran.push((name.as_str(), r)),
            }
        }
        if ran.is_empty() {
            b.out.results.push(TestResult {
                case_id: id,
                status: ResultStatus::Blocked,
                actual: "no browser engine completed the page".into(),
                duration_ms: 0,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
            m.set(&path, "cross_browser", Cell::Untested);
            continue;
        }

        b.case(
            id.clone(),
            Technique::Regression,
            Priority::P2,
            format!(
                "Page renders and runs identically in {}",
                ran.iter()
                    .map(|(n, _)| (*n).to_string())
                    .collect::<Vec<_>>()
                    .join("/")
            ),
            url.clone(),
            None,
            vec![
                format!("Open {url} in Chromium, Firefox and WebKit (Safari)"),
                "Compare console/page errors, layout overflow and screenshots".into(),
            ],
            "No engine-only errors, no engine-only overflow, no visible rendering difference",
        );

        let chrome: Option<(&str, &BrowserPageResult)> = ran
            .iter()
            .find(|(n, r)| engine(r, n) == "chromium")
            .copied();
        let others: Vec<(&str, &BrowserPageResult)> = ran
            .iter()
            .filter(|(n, r)| engine(r, n) != "chromium")
            .copied()
            .collect();

        let mut failed: Option<Defect> = None;
        // Comparison findings need a reference engine; a lone engine can only show its errors.
        if chrome.is_some() {
            for (name, r) in &others {
                regression(b, &id, &url, &path, name, r, chrome, &mut failed);
            }
        }
        for (name, r) in &others {
            engine_errors(b, &id, &url, &path, name, r, &mut failed);
        }

        let evid: Vec<Evidence> = ran
            .iter()
            .filter_map(|(n, r)| r.shot.as_ref().map(|s| ev(EvidenceKind::Screenshot, s, n)))
            .collect();
        let detail = summarise(&ran);
        match &failed {
            Some(d) => {
                b.result(&id, Some(d), detail, evid);
                m.set(&path, "cross_browser", Cell::Fail);
            }
            None => {
                b.result(&id, None, detail, evid);
                m.set(
                    &path,
                    "cross_browser",
                    if chrome.is_none() || others.is_empty() {
                        // One engine only: the engine-specific question was never asked.
                        Cell::Untested
                    } else {
                        Cell::Pass
                    },
                );
            }
        }
    }
}

fn engine(r: &BrowserPageResult, key: &str) -> String {
    if r.engine.is_empty() {
        key.to_ascii_lowercase()
    } else {
        r.engine.to_ascii_lowercase()
    }
}

fn regression(
    b: &mut B,
    case_id: &str,
    url: &str,
    path: &str,
    name: &str,
    r: &BrowserPageResult,
    chrome: Option<(&str, &BrowserPageResult)>,
    failed: &mut Option<Defect>,
) {
    let name = engine(r, name);
    let diff = r.diff_ratio_vs_chromium.unwrap_or(0.0);
    let overflows_alone = r.overflow && !chrome.map(|(_, c)| c.overflow).unwrap_or(true);
    if diff <= DIFF_THRESHOLD && !overflows_alone {
        return;
    }
    let reason = if diff > DIFF_THRESHOLD {
        format!(
            "renders differently from Chromium ({:.1}% of pixels differ at the same viewport)",
            diff * 100.0
        )
    } else {
        "overflows horizontally while Chromium does not".into()
    };
    let i = b.defect(
        "qa.ui.cross_browser_regression",
        Category::Quality,
        Severity::Medium,
        format!("Page {reason} in {name}"),
        url.into(),
        format!("qa.ui.cross_browser_regression|{path}|{name}"),
    );
    let d = &mut b.out.defects[i];
    d.expected = "The page renders the same in every engine as it does in Chromium".into();
    d.actual = format!(
        "{name}: {}. Chromium overflow: {}; {name} overflow: {}",
        reason,
        chrome.map(|(_, c)| c.overflow).unwrap_or(false),
        r.overflow
    );
    d.steps_to_reproduce = vec![
        format!("Open {url} in Chromium and take a screenshot"),
        format!("Open {url} in {name} at the same viewport and compare"),
    ];
    d.remediation = format!(
        "Reproduce in {name}; avoid engine-specific CSS/JS assumptions and add a {name}-targeted \
         fallback for the differing layout or feature."
    );
    if let Some(df) = &r.diff_file {
        d.evidence
            .push(ev(EvidenceKind::Screenshot, df, &format!("{name} diff")));
    }
    if let Some(s) = &r.shot {
        d.evidence.push(ev(
            EvidenceKind::Screenshot,
            s,
            &format!("{name} screenshot"),
        ));
    }
    d.cases.push(case_id.into());
    failed.get_or_insert_with(|| d.clone());
}

fn engine_errors(
    b: &mut B,
    case_id: &str,
    url: &str,
    path: &str,
    name: &str,
    r: &BrowserPageResult,
    failed: &mut Option<Defect>,
) {
    let name = engine(r, name);
    if r.console_errors == 0 && r.page_errors == 0 {
        return;
    }
    let i = b.defect(
        "qa.ui.cross_browser_error",
        Category::Quality,
        Severity::High,
        format!(
            "{name}-only errors on {}: {} console, {} uncaught exception(s)",
            path, r.console_errors, r.page_errors
        ),
        url.into(),
        format!("qa.ui.cross_browser_error|{path}|{name}"),
    );
    let d = &mut b.out.defects[i];
    d.expected = "No console errors or uncaught exceptions in any supported engine".into();
    d.actual = format!(
        "{name} reports {} console error(s) and {} page error(s){}",
        r.console_errors,
        r.page_errors,
        if r.samples.is_empty() {
            String::new()
        } else {
            format!("; e.g. {}", r.samples[0])
        }
    );
    d.steps_to_reproduce = vec![
        format!("Open {url} in {name} with the console open"),
        "Observe the error(s) that other engines do not produce".into(),
    ];
    d.remediation = format!(
        "{name} does not support a feature the page relies on (or has an engine-specific bug). \
         Gate the code behind a feature check and provide a fallback."
    );
    if let Some(s) = &r.shot {
        d.evidence.push(ev(
            EvidenceKind::Screenshot,
            s,
            &format!("{name} screenshot"),
        ));
    }
    d.cases.push(case_id.into());
    failed.get_or_insert_with(|| d.clone());
}

fn summarise(ran: &[(&str, &BrowserPageResult)]) -> String {
    let mut parts = Vec::with_capacity(ran.len());
    for (key, r) in ran {
        let name = engine(r, key);
        let diff = match r.diff_ratio_vs_chromium {
            Some(v) if name != "chromium" => format!(", diff {:.1}%", v * 100.0),
            _ => String::new(),
        };
        let over = if r.overflow { ", overflow" } else { "" };
        let small = if r.small_targets > 0 {
            format!(", {} small target(s)", r.small_targets)
        } else {
            String::new()
        };
        parts.push(format!(
            "{name}: {} console/{} page error(s){over}{small}{diff}",
            r.console_errors, r.page_errors
        ));
    }
    parts.join("; ")
}
