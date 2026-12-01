//! Markdown "triage cards" board: one terse verdict card per rule, scannable in ~30 seconds.
//!
//! Inspired by Trail of Bits' triage brocards. A card answers what it is, where, whether it looks
//! exploitable right now and what to do. Findings are deduplicated by `rule`, ordered by severity
//! then rule name (exploit signal shows up as the `P0 — act now` band and as `Risk:` hints rather
//! than reordering the board), capped at `CARDS_MAX`, and followed by a `Suppressed` section.

pub mod grouping;
pub mod render;
pub mod text;

use crate::model::{Finding, FindingStatus, Run};

pub use text::CARDS_MAX;

use grouping::group;
use render::{board, header, p0_band, suppressed};

#[cfg(test)]
mod tests;

/// One rule collapsed into a single card.
pub struct Group<'a> {
    /// Representative instance: P0 first, then exploit signal, then severity, then EPSS.
    pub lead: &'a Finding,
    /// Worst severity among the group's instances.
    pub sev: crate::model::Severity,
    pub instances: usize,
    /// Any instance is KEV-listed or has a hot EPSS.
    pub hot: bool,
    /// Any instance is KEV-listed, hot, or a new critical.
    pub p0: bool,
    pub epss: Option<f64>,
    pub attack: Vec<String>,
    pub locs: Vec<String>,
    pub locs_more: usize,
}

/// Compact Markdown triage board for `run`.
pub fn cards(run: &Run) -> String {
    let open: Vec<&Finding> = run
        .findings
        .iter()
        .filter(|f| f.status != FindingStatus::Suppressed)
        .collect();
    let mut groups = group(&open);
    // Deterministic and boring on purpose: worst severity first, then rule name. The
    // P0 band above is what surfaces KEV / hot-EPSS / new-critical signal to the top.
    groups.sort_by_key(|g| (super::common::sev_order(g.sev), g.lead.rule.as_str()));
    let mut o = header(run, open.len(), groups.len());
    o += &p0_band(&groups);
    o += &board(&groups);
    o += &suppressed(&run.findings);
    o
}
