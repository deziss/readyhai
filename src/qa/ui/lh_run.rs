//! The Lighthouse container run: which routes get audited, with what knobs, and how the
//! result is folded back into what qa.mjs already found. The finding rules themselves live in
//! `lighthouse.rs`; this file is only about running the audit honestly.

use std::path::Path;

use super::builder::{B, Built};
use super::image::{HINT, is_missing_image, origin, playwright_image};
use super::lighthouse::{self, Thresholds};
use super::model::{LighthouseReport, UiReport};
use crate::ctx::Ctx;
use crate::tools::{ToolRun, ToolSpec};

/// Tri-state `READYHAI_LIGHTHOUSE` over the profile default. A lab audit costs about a minute per
/// route, so it belongs to the standard profile — but an operator must be able to force it either
/// way (kill it on a fragile staging site, force it on for a quick perf sanity check).
pub(crate) fn lh_enabled(raw: Option<&str>, standard: bool) -> bool {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("0") | Some("false") | Some("off") => false,
        Some("1") | Some("true") | Some("on") => true,
        _ => standard,
    }
}

/// Routes for the lab audit: the site itself first, then the paths qa.mjs already discovered.
/// Never screenshots, query strings, or `READYHAI_CDP_URL` — the audit re-measures the same few
/// routes every run, so it must stay comparable and must not inherit a crawl's noise.
pub(crate) fn lh_urls(cbase: &str, rep: &UiReport, max: usize) -> Vec<String> {
    if !cbase.starts_with("http://") && !cbase.starts_with("https://") {
        return vec![];
    }
    let base = cbase.split(['?', '#']).next().unwrap_or(cbase).to_string();
    let o = origin(cbase);
    let mut urls = vec![base];
    for p in &rep.pages {
        if urls.len() >= max {
            break;
        }
        // Query strings and fragments are per-crawl state, not routes worth a minute each.
        let path = p.path.split(['?', '#']).next().unwrap_or("");
        // The root is the base itself; `/` and `` would only re-audit it.
        if path.is_empty() || path == "/" {
            continue;
        }
        let u = format!("{o}{path}");
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    urls.truncate(max);
    urls
}

/// `1`/`true`/`on` mean yes; anything else (including unset) means no.
fn lh_flag(raw: Option<String>) -> bool {
    matches!(
        raw.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1") | Some("true") | Some("on")
    )
}

/// Everything one Lighthouse container run needs, resolved from the operator's knobs.
pub(crate) struct LhOpts {
    pub urls: Vec<String>,
    pub form_factor: &'static str,
    pub throttled: bool,
    pub a11y_only: bool,
    pub deadline_ms: u64,
    pub timeout_secs: u64,
}

impl LhOpts {
    pub(crate) fn new(cbase: &str, rep: &UiReport) -> Self {
        let v = |k: &str| std::env::var(k).ok();
        // 3 routes by default: enough to catch "the whole site is slow" without turning a
        // standard run into a 10-minute wait. Clamped, because a typo must not hang the check.
        let max = v("READYHAI_LH_MAX_PAGES")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(3)
            .clamp(1, 10);
        let urls = lh_urls(cbase, rep, max);
        // Must equal `SETUP_MS + PER_PAGE_MS * urls.len()` in lighthouse.mjs: a smaller number
        // here would make the script give up on routes it had time for, and the container
        // timeout then sits 30 s above the script deadline so the script can stop itself and
        // still flush the partial report instead of being SIGKILLed mid-write.
        const SETUP_MS: u64 = 90_000;
        const PER_PAGE_MS: u64 = 70_000;
        let deadline_ms = SETUP_MS + PER_PAGE_MS * (urls.len() as u64).min(10);
        Self {
            urls,
            form_factor: if lh_flag(v("READYHAI_LH_DESKTOP")) {
                "desktop"
            } else {
                "mobile"
            },
            // Throttled unless told otherwise: an unthrottled lab number describes this machine.
            throttled: !matches!(
                v("READYHAI_LH_THROTTLED").as_deref().map(str::trim),
                Some("0") | Some("false") | Some("off")
            ),
            a11y_only: lh_flag(v("READYHAI_LH_A11Y_ONLY")),
            deadline_ms,
            timeout_secs: deadline_ms / 1000 + 30,
        }
    }
}

/// The lab-audit container. `None` always comes back with a note explaining itself: a Lighthouse
/// that cannot run must never fail a UI pass that otherwise worked.
pub(crate) fn lighthouse_run(
    ctx: &Ctx,
    out: &Path,
    gw: bool,
    o: &LhOpts,
    notes: &mut Vec<String>,
) -> Option<LighthouseReport> {
    if o.urls.is_empty() {
        notes.push(lh_note("not run: the target URL is not http(s)", ""));
        return None;
    }
    // `attach_cdp`/READYHAI_CDP_URL is deliberately absent: Lighthouse has to own the Chrome
    // process to apply CPU throttling, and the operator's real profile would measure its own
    // extensions and warm cache instead of the product.
    let input = serde_json::json!({
        "urls": o.urls, "base_url": format!("{}/", origin(&o.urls[0])),
        "form_factor": o.form_factor, "throttled": o.throttled, "a11y_only": o.a11y_only,
        "deadline_ms": o.deadline_ms, "skip_audits": [],
    });
    let _ = std::fs::remove_file(out.join("qa-lh.json"));
    let Ok(bytes) = serde_json::to_vec_pretty(&input) else {
        notes.push(lh_note("not run: its input could not be serialised", ""));
        return None;
    };
    if let Err(e) = std::fs::write(out.join("qa-lh-input.json"), bytes) {
        notes.push(lh_note(
            "not run: writing qa-lh-input.json failed",
            &e.to_string(),
        ));
        return None;
    }
    let mut ts = ToolSpec::new(
        "playwright",
        &["node", "/runner/lighthouse.mjs", "/out/qa-lh-input.json"],
    );
    ts.image = Some(playwright_image());
    ts.network = true;
    // The site under audit usually lives on the operator's laptop, not on the container network.
    ts.host_gateway = gw;
    ts.memory = "2g".into();
    ts.timeout_secs = o.timeout_secs;
    // Lighthouse drives Playwright's Chromium, which the image installs under this path.
    ts.env = vec![("PLAYWRIGHT_BROWSERS_PATH".into(), "/ms-playwright".into())];
    // chrome-launcher writes the profile and crashpad into HOME (/tmp, already a writable tmpfs),
    // but the image's pwuser home needs to be writable too, exactly as for the qa.mjs run.
    ts.tmpfs = vec!["/home/pwuser:rw,size=256m,mode=1777".into()];
    let run = match ctx.docker.run(ctx, &ts) {
        Ok(r) => r,
        Err(e) => {
            notes.push(lh_note("could not start", &e.to_string()));
            return None;
        }
    };
    read_lighthouse_report(out, &run, notes)
}

fn read_lighthouse_report(
    out: &Path,
    run: &ToolRun,
    notes: &mut Vec<String>,
) -> Option<LighthouseReport> {
    let why = format!("produced no report (exit {})", run.exit_code);
    let Ok(text) = std::fs::read_to_string(out.join("qa-lh.json")) else {
        notes.push(lh_note(&why, &run.stderr_tail));
        return None;
    };
    match serde_json::from_str::<LighthouseReport>(&text) {
        Ok(lh) if !lh.pages.is_empty() || run.exit_code == 0 => Some(lh),
        Ok(_) => {
            notes.push(lh_note("audited nothing", &run.stderr_tail));
            None
        }
        Err(e) => {
            notes.push(lh_note(
                &format!("report was unreadable: {e}"),
                &run.stderr_tail,
            ));
            None
        }
    }
}

/// One honest line about a Lighthouse that yielded nothing, with the reason. A missing image was
/// already reported by the main UI run, so pointing at the hint again is enough.
fn lh_note(what: &str, tail: &str) -> String {
    let mut note = format!("UI Lighthouse {what}");
    // The reason rides between the two sentences, and HINT is a bare imperative that needs the
    // full stop it does not carry itself.
    let tail: String = tail.trim().chars().take(200).collect();
    if tail.is_empty() {
        if !note.ends_with('.') {
            note.push('.');
        }
    } else {
        let tail = if is_missing_image(&tail) {
            format!("{HINT}.")
        } else if tail.ends_with(['.', '!']) {
            tail
        } else {
            format!("{tail}.")
        };
        note.push_str(" — ");
        note.push_str(&tail);
    }
    note.push_str(" Performance, best practices and SEO are untested, not passing.");
    note
}

/// What the lab actually measured, so a plain-text report can never imply a pass: the runner's own
/// notes (e.g. "accessibility category only") ride along with it.
pub(crate) fn lh_disclosure(
    lh: &LighthouseReport,
    th: &Thresholds,
    throttled: bool,
) -> Vec<String> {
    let form = if lh.form_factor.is_empty() {
        "mobile"
    } else {
        &lh.form_factor
    };
    let scene = if throttled {
        format!("emulated {form} (throttled)")
    } else {
        format!("{form} (unthrottled, this machine's own connection)")
    };
    let head = format!(
        "UI Lighthouse {}: audited {} page(s) on {}. Bars: performance {}%, accessibility {}%, best practices {}%, SEO {}%.",
        if lh.lh_version.is_empty() {
            "?"
        } else {
            &lh.lh_version
        },
        lh.pages.len(),
        scene,
        (th.performance * 100.0) as u32,
        (th.accessibility * 100.0) as u32,
        (th.best_practices * 100.0) as u32,
        (th.seo * 100.0) as u32,
    );
    std::iter::once(head)
        .chain(lh.notes.iter().cloned())
        .collect()
}

/// Folds the lab results into what qa.mjs already built: reusing the same `Built` keeps the
/// defect ids continuing from `UI-00N` and the coverage matrix keeping its existing rows.
pub(crate) fn merge_lighthouse(
    built: &mut Built,
    lh: &LighthouseReport,
    env: &str,
    unmap: &dyn Fn(&str) -> String,
    th: &Thresholds,
) {
    let n = built.defects.len();
    let mut out = std::mem::take(built);
    let mut m = std::mem::take(&mut out.coverage);
    let mut b = B { out, env, n };
    if th.is_default() {
        lighthouse::process(&mut b, lh, &mut m, unmap);
    } else {
        lighthouse::process_with(&mut b, lh, &mut m, unmap, th);
    }
    b.out.coverage = m;
    *built = b.out;
}
