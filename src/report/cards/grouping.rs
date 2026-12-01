//! Collapse card instances per rule and pick each card's representative.

use crate::model::{Finding, FindingStatus, Severity};
use crate::report::common::sev_order;

use super::Group;
use super::text::{EPSS_HOT, LOC_SHOW, code};

/// Collapse instances per rule (first-seen order); callers sort the result.
pub(super) fn group<'a>(open: &[&'a Finding]) -> Vec<Group<'a>> {
    let mut out: Vec<Group<'a>> = vec![];
    for f in open {
        match out.iter_mut().find(|g| g.lead.rule == f.rule) {
            Some(g) => fold(g, f),
            None => {
                let mut g = Group {
                    lead: f,
                    sev: f.severity,
                    instances: 0,
                    hot: false,
                    p0: false,
                    epss: None,
                    // Same lazy mapping the SARIF report applies: explicit ids win,
                    // otherwise the conservative readyhai rule-family table.
                    attack: if f.attack.is_empty() {
                        crate::attack::attack_for(&f.check, &f.rule, f.category)
                            .iter()
                            .map(|t| (*t).to_string())
                            .collect()
                    } else {
                        f.attack.clone()
                    },
                    locs: vec![],
                    locs_more: 0,
                };
                fold(&mut g, f);
                out.push(g);
            }
        }
    }
    out
}

fn fold<'a>(g: &mut Group<'a>, f: &'a Finding) {
    g.instances += 1;
    if sev_order(f.severity) < sev_order(g.sev) {
        g.sev = f.severity;
    }
    let hot = f.kev || f.epss.unwrap_or_default() >= EPSS_HOT;
    g.hot |= hot;
    g.p0 |= hot || (f.severity == Severity::Critical && f.status == FindingStatus::New);
    if f.epss > g.epss {
        g.epss = f.epss;
    }
    for t in &f.attack {
        if !g.attack.iter().any(|a| a == t) {
            g.attack.push(t.clone());
        }
    }
    if !g.locs.iter().any(|l| l == &f.location) {
        if g.locs.len() < LOC_SHOW {
            g.locs.push(f.location.clone());
        } else {
            g.locs_more += 1;
        }
    }
    if rank(f) < rank(g.lead) {
        g.lead = f;
    }
}

/// Card-representative order: P0 first, then exploit signal, then severity, then EPSS.
fn rank(f: &Finding) -> (bool, bool, u8, std::cmp::Reverse<f64>) {
    (
        !(f.severity == Severity::Critical && f.status == FindingStatus::New),
        !(f.kev || f.epss.unwrap_or_default() >= EPSS_HOT),
        sev_order(f.severity),
        std::cmp::Reverse(f.epss.unwrap_or_default()),
    )
}
