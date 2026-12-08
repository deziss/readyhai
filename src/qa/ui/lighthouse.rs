//! Lighthouse: lab-measured performance, accessibility, best practices and SEO per page.
//!
//! `runners/playwright/lighthouse.mjs` audits key routes and writes the normalised report this
//! module turns into defects with a fix-it list. A page Lighthouse could not audit is *untested*,
//! never a pass: the alternative is a green "performance OK" on a page nothing measured.

use super::builder::{B, ev};
use super::model::{LighthouseAudit, LighthouseMetrics, LighthousePageReport, LighthouseReport};
use crate::model::{Category, Severity};
use crate::qa::model::*;

/// (category id, label, rule). Order is the report order.
const CATEGORIES: [(&str, &str, &str); 4] = [
    ("performance", "Performance", "qa.ui.lighthouse_performance"),
    (
        "accessibility",
        "Accessibility",
        "qa.ui.lighthouse_accessibility",
    ),
    (
        "best-practices",
        "Best practices",
        "qa.ui.lighthouse_best_practices",
    ),
    ("seo", "SEO", "qa.ui.lighthouse_seo"),
];

/// Core Web Vitals "poor" bars (Google's thresholds). The performance *score* blends many audits,
/// so a page can score 85 and still have the LCP a user experiences as broken.
const LCP_POOR_MS: f64 = 2500.0;
const CLS_POOR: f64 = 0.10;
const TBT_POOR_MS: f64 = 200.0;

/// Category score bars. Lighthouse calls anything under 0.90 "orange", too noisy to file on every
/// page; these are the bars below which ReadyHai reports a defect.
#[derive(Debug, Clone)]
pub struct Thresholds {
    pub performance: f64,
    pub accessibility: f64,
    pub best_practices: f64,
    pub seo: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            performance: 0.80,
            accessibility: 0.90,
            best_practices: 0.80,
            seo: 0.80,
        }
    }
}

/// `0.8`, `80` and `80%` all mean 80%. Unparseable or out-of-range input keeps the default,
/// because a typo in the environment must not silently disable an audit.
fn parse_threshold(raw: Option<&str>, default: f64) -> f64 {
    let s = match raw {
        Some(v) => v.trim().trim_end_matches('%').trim(),
        None => return default,
    };
    match s.parse::<f64>() {
        Ok(v) if (0.0..=1.0).contains(&v) => v,
        Ok(v) if (1.0..=100.0).contains(&v) => v / 100.0,
        _ => default,
    }
}

impl Thresholds {
    pub fn from_vars(
        perf: Option<&str>,
        a11y: Option<&str>,
        bp: Option<&str>,
        seo: Option<&str>,
    ) -> Self {
        let d = Self::default();
        Self {
            performance: parse_threshold(perf, d.performance),
            accessibility: parse_threshold(a11y, d.accessibility),
            best_practices: parse_threshold(bp, d.best_practices),
            seo: parse_threshold(seo, d.seo),
        }
    }

    /// Every bar still at its default, i.e. the operator set no `READYHAI_LH_MIN_*` override.
    pub fn is_default(&self) -> bool {
        let d = Self::default();
        self.performance == d.performance
            && self.accessibility == d.accessibility
            && self.best_practices == d.best_practices
            && self.seo == d.seo
    }

    pub fn from_env() -> Self {
        let v = |k: &str| std::env::var(k).ok();
        Self::from_vars(
            v("READYHAI_LH_MIN_PERF").as_deref(),
            v("READYHAI_LH_MIN_A11Y").as_deref(),
            v("READYHAI_LH_MIN_BP").as_deref(),
            v("READYHAI_LH_MIN_SEO").as_deref(),
        )
    }
}

/// `qa.ui.lighthouse_best_practices` -> `best-practices`, matching how audits tag themselves.
fn rule_category(rule: &str) -> &str {
    rule.rsplit(".lighthouse_").next().unwrap_or("")
}

pub fn process(
    b: &mut B,
    rep: &LighthouseReport,
    m: &mut CoverageMatrix,
    unmap: &dyn Fn(&str) -> String,
) {
    process_with(b, rep, m, unmap, &Thresholds::default());
}

pub fn process_with(
    b: &mut B,
    rep: &LighthouseReport,
    m: &mut CoverageMatrix,
    unmap: &dyn Fn(&str) -> String,
    th: &Thresholds,
) {
    for p in &rep.pages {
        let url = unmap(&p.url);
        let path = if p.path.is_empty() {
            url.clone()
        } else {
            p.path.clone()
        };
        let case_id = format!("ui.{path}.lighthouse");
        b.case(
            case_id.clone(),
            Technique::Regression,
            Priority::P2,
            format!(
                "Lighthouse {} audit meets the score bars",
                if rep.form_factor.is_empty() { "mobile" } else { &rep.form_factor }
            ),
            url.clone(),
            None,
            vec![
                format!("Open {url} and run Lighthouse ({} emulation)", if rep.form_factor.is_empty() { "mobile" } else { &rep.form_factor }),
                "Compare the four category scores against the agreed bars".into(),
            ],
            &format!(
                "Performance >= {:.0}%, accessibility >= {:.0}%, best practices >= {:.0}%, SEO >= {:.0}%",
                th.performance * 100.0,
                th.accessibility * 100.0,
                th.best_practices * 100.0,
                th.seo * 100.0
            ),
        );
        if let Some(why) = &p.error {
            blocked(b, m, &path, &case_id, why);
            continue;
        }
        let evid: Vec<Evidence> = p
            .report
            .iter()
            .map(|r| ev(EvidenceKind::Screenshot, r, "Lighthouse HTML report"))
            .collect();
        let mut measured = 0;
        for (cat, label, rule) in CATEGORIES {
            let Some(score) = p.categories.get(cat).copied() else {
                continue;
            };
            measured += 1;
            let bar = bar_for(th, cat);
            let id = format!("{case_id}.{cat}");
            let fails = failing_audits(p, rule);
            if score < bar {
                let i = category_defect(b, rule, label, &url, &path, score, bar, p, &fails);
                let d = b.out.defects[i].clone();
                b.result(&id, Some(&d), d.actual.clone(), evid.clone());
                m.set(&path, "lighthouse", Cell::Fail);
            } else {
                b.result(
                    &id,
                    None,
                    format!("{label}: {:.0}% (bar {:.0}%)", score * 100.0, bar * 100.0),
                    evid.clone(),
                );
                m.set(&path, "lighthouse", Cell::Pass);
            }
        }
        // Web vitals are their own question: they can be poor while the blended score passes.
        if let Some(v) = poor_vitals(p.metrics.as_ref()) {
            let i = vitals_defect(b, &url, &path, &v);
            let d = b.out.defects[i].clone();
            b.result(
                &format!("{case_id}.vitals"),
                Some(&d),
                d.actual.clone(),
                evid.clone(),
            );
            m.set(&path, "lighthouse", Cell::Fail);
        }
        if measured == 0 {
            // Nothing was measured (parser accepted an empty category map): not a pass.
            b.out.results.push(TestResult {
                case_id,
                status: ResultStatus::Blocked,
                actual: "lighthouse returned no category scores".into(),
                duration_ms: 0,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
            m.set(&path, "lighthouse", Cell::Untested);
        }
    }
}

fn bar_for(th: &Thresholds, cat: &str) -> f64 {
    match cat {
        "accessibility" => th.accessibility,
        "best-practices" => th.best_practices,
        "seo" => th.seo,
        _ => th.performance,
    }
}

fn blocked(b: &mut B, m: &mut CoverageMatrix, path: &str, case_id: &str, why: &str) {
    let why = why.chars().take(200).collect::<String>();
    b.out.notes.push(format!(
        "{path}: Lighthouse could not audit the page, so lab performance, accessibility and SEO \
         are untested ({why})."
    ));
    b.out.results.push(TestResult {
        case_id: case_id.into(),
        status: ResultStatus::Blocked,
        actual: format!("lighthouse audit failed: {why}"),
        duration_ms: 0,
        attempts: 1,
        evidence: vec![],
        defect_id: None,
    });
    m.set(path, "lighthouse", Cell::Untested);
}

/// The audit list is the actionable half of a Lighthouse finding, so it goes in `actual`.
fn failing_audits(p: &LighthousePageReport, rule: &str) -> String {
    let cat = rule_category(rule);
    let hits: Vec<&LighthouseAudit> = p
        .audits
        .iter()
        .filter(|a| {
            a.categories
                .iter()
                .any(|c| c.replace('_', "-") == cat && a.score.unwrap_or(1.0) < 0.9)
        })
        .collect();
    let shown: Vec<String> = hits
        .iter()
        .take(4)
        .map(|a| {
            let dv = if a.display_value.is_empty() {
                String::new()
            } else {
                format!(" ({})", a.display_value)
            };
            // Both title and id: the title is what a reader understands in a report, the id is
            // what they search DevTools and the Lighthouse docs for, and ids survive the title
            // rewording between Lighthouse versions.
            format!(
                "{} ({}){} [{:.0}%]",
                a.title,
                a.id,
                dv,
                a.score.unwrap_or(0.0) * 100.0
            )
        })
        .collect();
    let mut s = shown.join("; ");
    if hits.len() > 4 {
        s.push_str(&format!("; +{} more", hits.len() - 4));
    }
    s
}

fn severity_for(rule: &str, score: f64) -> Severity {
    match rule {
        "qa.ui.lighthouse_performance" if score < 0.50 => Severity::High,
        "qa.ui.lighthouse_performance" => Severity::Medium,
        "qa.ui.lighthouse_accessibility" if score < 0.70 => Severity::High,
        "qa.ui.lighthouse_accessibility" => Severity::Medium,
        "qa.ui.lighthouse_best_practices" if score < 0.60 => Severity::Medium,
        _ => Severity::Low,
    }
}

#[allow(clippy::too_many_arguments)]
fn category_defect(
    b: &mut B,
    rule: &str,
    label: &str,
    url: &str,
    path: &str,
    score: f64,
    bar: f64,
    p: &LighthousePageReport,
    fails: &str,
) -> usize {
    let i = b.defect(
        rule,
        Category::Quality,
        severity_for(rule, score),
        format!("Lighthouse {label} score {:.0}% on {path}", score * 100.0),
        url.into(),
        format!("{rule}|{path}"),
    );
    let d = &mut b.out.defects[i];
    d.expected = format!("{label} score >= {:.0}%", bar * 100.0);
    let metrics = match &p.metrics {
        Some(mt) => format!(
            " Metrics: LCP {:.0} ms, CLS {:.3}, TBT {:.0} ms, FCP {:.0} ms.",
            mt.lcp_ms, mt.cls, mt.tbt_ms, mt.fcp_ms
        ),
        // Not measured must be said out loud; the alternative is an empty string a reader
        // interprets as "nothing wrong with the metrics".
        None => " Metrics were not measured by this audit.".into(),
    };
    d.actual = format!(
        "{label}: {:.0}% (bar {:.0}%).{}{}",
        score * 100.0,
        bar * 100.0,
        if fails.is_empty() {
            " No individual audit below the reporting bar.".into()
        } else {
            format!(" Failing audits: {fails}.")
        },
        metrics,
    );
    d.steps_to_reproduce = vec![
        format!("Open {url} in Chrome, DevTools > Lighthouse"),
        format!("Run the {label} category and expand the failed audits"),
    ];
    d.remediation = if fails.is_empty() {
        format!("{label} is dragged down by many small costs rather than one failing audit.")
    } else {
        "Fix the highest-impact failing audits listed in this finding, then re-run the audit to \
         confirm the score moved."
            .into()
    };
    let report: Vec<Evidence> = p
        .report
        .iter()
        .map(|r| ev(EvidenceKind::Screenshot, r, "Lighthouse HTML report"))
        .collect();
    d.evidence.extend(report);
    d.cases.push(format!("ui.{path}.lighthouse"));
    i
}

/// Which Core Web Vitals are in the poor range; empty when all are acceptable.
fn poor_vitals(mt: Option<&LighthouseMetrics>) -> Option<String> {
    let mt = mt?;
    let mut poor: Vec<String> = Vec::new();
    if mt.lcp_ms > LCP_POOR_MS {
        poor.push(format!(
            "LCP {:.0} ms (poor above {:.0} ms)",
            mt.lcp_ms, LCP_POOR_MS
        ));
    }
    if mt.cls > CLS_POOR {
        poor.push(format!("CLS {:.3} (poor above {:.2})", mt.cls, CLS_POOR));
    }
    if mt.tbt_ms > TBT_POOR_MS {
        poor.push(format!(
            "TBT {:.0} ms (poor above {:.0} ms)",
            mt.tbt_ms, TBT_POOR_MS
        ));
    }
    (!poor.is_empty()).then(|| poor.join("; "))
}

fn vitals_defect(b: &mut B, url: &str, path: &str, actual: &str) -> usize {
    // "poor" is already a fail; "seriously poor" (LCP > 4s or CLS > 0.25) is the one that makes
    // the page unusable on a mid-range phone.
    let worst = actual.split("; ").any(|part| {
        part.contains("LCP ") && part.contains(" ms") && parse_first_number(part) > 4000.0
    }) || actual.contains("CLS 0.2")
        || actual.contains("CLS 0.3")
        || actual.contains("CLS 0.4")
        || actual.contains("CLS 0.5");
    let i = b.defect(
        "qa.ui.lighthouse_web_vitals",
        Category::Performance,
        if worst {
            Severity::High
        } else {
            Severity::Medium
        },
        format!("Page has Core Web Vitals in the poor range ({path})"),
        url.into(),
        format!("qa.ui.lighthouse_web_vitals|{path}|{actual}"),
    );
    let d = &mut b.out.defects[i];
    d.expected = format!(
        "LCP <= {:.0} ms, CLS <= {:.2}, TBT <= {:.0} ms",
        LCP_POOR_MS, CLS_POOR, TBT_POOR_MS
    );
    d.actual = actual.into();
    d.steps_to_reproduce = vec![
        format!("Open {url} on a throttled mobile profile"),
        "Record a performance trace and inspect LCP, CLS and TBT".into(),
    ];
    d.remediation = "Address the largest render-blocking or main-thread cost: defer or split \
                    blocking resources, size images before delivery, and reserve space for \
                    late-loading content so it cannot shift layout."
        .into();
    d.cases.push(format!("ui.{path}.lighthouse.vitals"));
    i
}

/// Leading number of a rendered "LCP 5200 ms (...)" fragment, for severity only.
fn parse_first_number(part: &str) -> f64 {
    let digits: String = part
        .chars()
        .skip_while(|c| !c.is_ascii_digit() && *c != '.')
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    digits.parse().unwrap_or(0.0)
}
