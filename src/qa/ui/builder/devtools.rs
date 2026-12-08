//! What a real browser's DevTools session learns that a plain Playwright listener cannot: console
//! messages with the source position the browser reported, subresources the browser itself blocked,
//! and requests that died in the network stack. Chromium answers a DevTools session whether the
//! pass attached over CDP or the runner launched headless Chromium itself (the session is open for
//! vitals either way); Firefox and WebKit do not, so every case here is built from data that was
//! actually collected and nothing is inferred for a pass that collected none.

use super::super::model::{UiPage, UiVitals};
use super::{B, ev};
use crate::model::{Category, Severity};
use crate::qa::model::*;

/// More than this many failed subresources on one page and the page ships broken URLs. Set to 3 so a
/// single flaky third-party call stays noise while a pattern of them becomes a finding.
const BROKEN_LIMIT: usize = 3;
/// Total Blocking Time above which interactivity counts as "poor" in Core Web Vitals terms.
const TBT_POOR_MS: f64 = 200.0;

pub fn process_devtools(b: &mut B, page: &UiPage, url: &str, path: &str, m: &mut CoverageMatrix) {
    let id = format!("ui.{path}.devtools");
    let broken = page.request_failures.clone().unwrap_or_default();
    let blocked = page.blocked.clone().unwrap_or_default();
    let logged = page.console_positions.clone().unwrap_or_default();
    b.case(
        id.clone(),
        Technique::Exploratory,
        Priority::P3,
        "Browser network log shows no failed or blocked subresources".into(),
        url.into(),
        None,
        vec![
            format!("Open {url} in a browser attached over CDP"),
            "Read the DevTools Console and the Network tab's failed requests".into(),
        ],
        "no request-level failures and no browser-blocked subresources",
    );
    if broken.is_empty() && blocked.is_empty() && logged.is_empty() {
        // A watched-and-clean page is a pass; an unwatched one is not evidence of anything. The
        // runner sets the flag only when a DevTools session really was open on this page, so a
        // pass never claims the network was clean when no browser was ever watching it.
        let watched = page.cdp_watch.unwrap_or(false);
        b.out.results.push(TestResult {
            case_id: id.clone(),
            status: if watched {
                ResultStatus::Pass
            } else {
                ResultStatus::Blocked
            },
            actual: if watched {
                "browser watched the network log; no failed or blocked subresources".into()
            } else {
                "no browser network/console detail collected (this engine does not expose a DevTools session)"
                    .into()
            },
            duration_ms: 0,
            attempts: 1,
            evidence: vec![],
            defect_id: None,
        });
        m.set(
            path,
            "devtools",
            if watched { Cell::Pass } else { Cell::Untested },
        );
        return;
    }
    let evidence: Vec<Evidence> = broken
        .iter()
        .take(5)
        .map(|f| {
            ev(
                EvidenceKind::Other,
                "devtools/requests",
                &format!(
                    "request failed: {} {}",
                    f.error,
                    f.r#type.clone().unwrap_or_else(|| "unknown type".into())
                ),
            )
        })
        .chain(blocked.iter().take(5).map(|r| {
            ev(
                EvidenceKind::Other,
                "devtools/requests",
                &format!("blocked by the browser ({}): {}", r.reason, r.url),
            )
        }))
        .chain(logged.iter().take(5).map(|c| {
            ev(
                EvidenceKind::Other,
                "devtools/console",
                &format!(
                    "{} @ {}{}",
                    c.text,
                    c.at.clone()
                        .unwrap_or_else(|| "position not reported".into()),
                    c.source
                        .as_deref()
                        .map(|s| format!(" ({s})"))
                        .unwrap_or_default()
                ),
            )
        }))
        .collect();
    let mut defect: Option<Defect> = None;
    if broken.len() >= BROKEN_LIMIT {
        let i = b.defect(
            "qa.ui.broken_subresource",
            Category::Quality,
            Severity::Low,
            format!(
                "{path} failed to load {} request(s) at the network layer",
                broken.len()
            ),
            url.into(),
            format!("qa.ui.broken_subresource|{path}"),
        );
        let d = &mut b.out.defects[i];
        d.expected = "every subresource request completes".into();
        d.actual = broken
            .iter()
            .take(3)
            .map(|f| f.error.clone())
            .collect::<Vec<_>>()
            .join("; ");
        d.steps_to_reproduce = vec![
            format!("Open {url} in Chrome"),
            "DevTools -> Network -> filter Status: failed".into(),
        ];
        d.remediation = "Fix or remove the failing URLs. A request that dies in the network stack \
                        never shows up in an HTTP-status log, which is why the crawl alone misses \
                        it."
        .into();
        d.cases.push(id.clone());
        defect = Some(d.clone());
    }
    let mut actual = format!(
        "{} failed request(s), {} blocked by the browser, {} console message(s) with source \
         positions",
        broken.len(),
        blocked.len(),
        logged.len()
    );
    if let Some(first) = blocked.first() {
        actual.push_str(&format!(
            "; first blocked: {} ({})",
            first.url, first.reason
        ));
    }
    b.result(&id, defect.as_ref(), actual, evidence);
    m.set(
        path,
        "devtools",
        if defect.is_some() {
            Cell::Fail
        } else {
            Cell::Pass
        },
    );
}

/// Extra wording for the existing vitals case so a reused browser's richer timings show up as
/// evidence rather than as another case. `None` when the browser reported nothing beyond LCP/CLS.
pub fn vitals_detail(v: &UiVitals) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(f) = v.fcp_ms {
        parts.push(format!("FCP {:.0} ms", f));
    }
    if let Some(d) = v.dom_content_loaded_ms {
        parts.push(format!("DCL {:.0} ms", d));
    }
    if let Some(l) = v.load_ms {
        parts.push(format!("load {:.0} ms", l));
    }
    if let Some(t) = v.tbt_ms {
        parts.push(format!("TBT {:.0} ms", t));
    }
    let mut s = parts.join(", ");
    if let Some(r) = v.slow_resources.first() {
        // `transfer_bytes == 0` legitimately means "served from cache", so it is only ever read
        // alongside the duration the browser also reported.
        let size = match r.transfer_bytes {
            Some(0) => ", cached".to_string(),
            Some(bytes) if r.duration_ms.is_some() => format!(", {}", mib(bytes)),
            _ => String::new(),
        };
        let d = r
            .duration_ms
            .map(|d| format!("{d:.0} ms"))
            .unwrap_or_else(|| "duration not reported".into());
        s.push_str(&format!(
            "; slowest subresource {} ({d}{size})",
            shorten(&r.url)
        ));
    }
    if let Some(h) = v.js_heap_used_bytes {
        s.push_str(&format!("; JS heap {}", mib(h)));
        if let Some(t) = v.js_heap_total_bytes {
            s.push_str(&format!(" of {}", mib(t)));
        }
    }
    (!s.is_empty()).then_some(s)
}

/// A second, narrower judgement on the same page: work that blocks interaction. Kept apart from the
/// LCP rule because a page can paint fast and still be frozen while it boots.
pub fn blocking_defect(
    b: &mut B,
    v: &UiVitals,
    url: &str,
    path: &str,
    case_id: &str,
) -> Option<Defect> {
    let tbt = v.tbt_ms?;
    if tbt <= TBT_POOR_MS {
        return None;
    }
    let i = b.defect(
        "qa.ui.slow_page",
        Category::Performance,
        Severity::Medium,
        format!("Render-blocking work: TBT {tbt:.0} ms"),
        url.into(),
        format!("qa.ui.slow_page|tbt|{path}"),
    );
    let d = &mut b.out.defects[i];
    d.expected = "Total Blocking Time under 200 ms".into();
    d.actual = format!("TBT {tbt:.0} ms of long tasks");
    d.steps_to_reproduce = vec![
        format!("Open {url} in Chrome with an empty cache"),
        "DevTools -> Performance -> record the load and sum tasks longer than 50 ms".into(),
    ];
    d.remediation =
        "Split or defer the long tasks: code-split, move work off the main thread, and \
                    avoid synchronous third-party tags during load."
            .into();
    d.cases.push(case_id.into());
    Some(d.clone())
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn shorten(url: &str) -> String {
    let tail = url.rsplit('/').next().unwrap_or(url);
    crate::report::cards::text::clip(if tail.is_empty() { url } else { tail }, 60)
}
