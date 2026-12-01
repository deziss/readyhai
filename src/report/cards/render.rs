//! Section and card rendering: header, P0 band, cards, suppressed list.

use crate::model::{Category, Finding, FindingStatus, Run};

use super::Group;
use super::text::{
    CARDS_MAX, DO_MAX, EPSS_HOT, P0_MAX, TITLE_MAX, clip, code, first_sentence, text,
};

pub(super) fn header(run: &Run, open: usize, rules: usize) -> String {
    format!(
        "# ReadyHai triage cards\n\nTarget `{}` \u{b7} profile `{}` \u{b7} readyhai `{}`\n\n\
         **{open}** open finding(s) across **{rules}** rule(s) \u{b7} {} suppressed \u{b7} {} fixed since baseline\n",
        code(&run.target.raw),
        format!("{:?}", run.profile).to_lowercase(),
        code(&run.version),
        run.findings
            .iter()
            .filter(|f| f.status == FindingStatus::Suppressed)
            .count(),
        run.fixed,
    )
}

pub(super) fn p0_band(groups: &[Group]) -> String {
    let hot: Vec<&Group> = groups.iter().filter(|g| g.p0).collect();
    if hot.is_empty() {
        return String::new();
    }
    let mut o = String::from("\n## P0 \u{2014} act now\n\n");
    for g in hot.iter().take(P0_MAX) {
        let risk = risk_hint(g)
            .map(|r| format!(" \u{2014} {r}"))
            .unwrap_or_default();
        o += &format!(
            "- `{}` **[{}]** {}{risk}\n",
            code(&g.lead.rule),
            g.sev.as_str().to_uppercase(),
            clip(&text(&g.lead.title), TITLE_MAX),
        );
    }
    if hot.len() > P0_MAX {
        o += &format!(
            "\n_+{} more P0 rules on the cards below._\n",
            hot.len() - P0_MAX
        );
    }
    o
}

pub(super) fn board(groups: &[Group]) -> String {
    if groups.is_empty() {
        return String::from("\nNo open findings.\n");
    }
    let mut o = String::from("\n## Cards\n");
    for g in groups.iter().take(CARDS_MAX) {
        let f = g.lead;
        o += &format!(
            "\n### [{}] {}{}\n`{}`{} \u{b7} `{}` \u{b7} {}\nRisk: {}\nDo: {}\n",
            g.sev.as_str().to_uppercase(),
            clip(&text(&f.title), TITLE_MAX),
            if g.instances > 1 {
                format!(" \u{00d7}{}", g.instances)
            } else {
                String::new()
            },
            code(&f.rule),
            package_hint(f),
            code(&f.check),
            where_line(g),
            risk_line(g),
            do_line(f),
        );
    }
    if groups.len() > CARDS_MAX {
        o += &format!(
            "\n_+{} more rules in the JSON/SARIF report_\n",
            groups.len() - CARDS_MAX
        );
    }
    o
}

/// ` @ pkg 1.2.3 → 1.2.4` for dependency / vulnerability findings.
fn package_hint(f: &Finding) -> String {
    let Some(p) = &f.package else {
        return String::new();
    };
    let v = f
        .version
        .as_deref()
        .map(|v| format!(" `{}`", code(v)))
        .unwrap_or_default();
    let fix = f
        .fix_version
        .as_deref()
        .map(|v| format!(" \u{2192} `{}`", code(v)))
        .unwrap_or_default();
    format!(" @ `{}`{v}{fix}", code(p))
}

pub(super) fn suppressed(findings: &[Finding]) -> String {
    let mut rows: Vec<(&str, usize, String)> = vec![];
    for f in findings
        .iter()
        .filter(|f| f.status == FindingStatus::Suppressed)
    {
        match rows.iter_mut().find(|(r, _, _)| *r == f.rule) {
            Some((_, n, _)) => *n += 1,
            None => {
                let why = text(
                    f.suppressed_reason
                        .as_deref()
                        .unwrap_or("no reason recorded"),
                );
                rows.push((&f.rule, 1, clip(&why, DO_MAX)));
            }
        }
    }
    if rows.is_empty() {
        return String::new();
    }
    rows.sort_by_key(|(rule, _, _)| *rule);
    let total: usize = rows.iter().map(|(_, n, _)| n).sum();
    let mut o = format!("\n## Suppressed ({total} finding(s))\n");
    for (rule, n, why) in rows {
        o += &format!("- `{}` \u{00d7}{n} \u{2014} {why}\n", code(rule));
    }
    o
}

fn where_line(g: &Group) -> String {
    let mut s = g
        .locs
        .iter()
        .map(|l| format!("`{}`", code(l)))
        .collect::<Vec<_>>()
        .join(" \u{b7} ");
    if g.locs_more > 0 {
        s += &format!(" \u{b7} +{} more", g.locs_more);
    }
    s
}

/// Exploit likelihood from evidence first, then what the finding actually says. The remediation is
/// deliberately not consulted here: it is already the `Do:` line.
pub(super) fn risk_line(g: &Group) -> String {
    risk_hint(g)
        .or_else(|| first_sentence(&g.lead.detail))
        .unwrap_or_else(|| format!("No exploit evidence attached; treat as {}.", g.sev.as_str()))
}

fn risk_hint(g: &Group) -> Option<String> {
    let mut p: Vec<String> = vec![];
    if g.lead.kev {
        p.push("KEV \u{2014} exploited in the wild".into());
    } else if g.hot {
        p.push("exploit evidence on another instance".into());
    }
    if let Some(e) = g.epss {
        p.push(format!(
            "EPSS {e:.2}{}",
            if e >= EPSS_HOT { " (likely)" } else { "" }
        ));
    }
    if !g.attack.is_empty() {
        p.push(format!("ATT&CK {}", g.attack.join("+")));
    }
    (!p.is_empty()).then(|| p.join(" \u{b7} "))
}

fn do_line(f: &Finding) -> String {
    let r = text(&f.remediation);
    if !r.is_empty() {
        return clip(&r, DO_MAX);
    }
    match f.category {
        Category::Security => "Fix in code, then add a test or rule so it cannot come back.",
        Category::SupplyChain => "Pin a patched version (lockfile included) and re-scan.",
        Category::Reliability => "Add the missing health check, probe or limit, then re-run.",
        Category::Observability => "Emit the missing log, metric or trace for this path.",
        Category::Quality => "Simplify or document the change; keep it covered by a test.",
        Category::Operability => "Make it operable: default, alert and runbook for this failure.",
        Category::Performance => "Cut the hot path or cache it; verify with a benchmark.",
    }
    .to_string()
}
