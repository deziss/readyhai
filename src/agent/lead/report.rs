//! Report construction, quota math, and metric aggregation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::alloc::{Available, allocate, is_write};
use super::area::{Area, AreaNeed, MAX_WORKERS, case_weight, request_demand};
use super::followup::base_id;
use super::schedule::{LeadConfig, Task, bump};
use crate::agent::budget::BudgetUsage;
use crate::agent::types::{
    AgentsReport, AreaReport, CaseExecutionResult, PlannedCase, Quota, TriagedDefect,
    any_prioritised, plan_order,
};

pub(super) fn quota_of(u: &BudgetUsage) -> Quota {
    Quota {
        steps: u.steps,
        requests: u.requests,
        wall_ms: u.elapsed_ms,
        llm_calls: u.llm_calls,
    }
}

pub(super) fn skeleton(by_area: &BTreeMap<Area, Vec<PlannedCase>>, workers: usize) -> AgentsReport {
    AgentsReport {
        workers,
        status: "running".into(),
        waves: 1,
        areas: Area::ALL
            .iter()
            .map(|a| {
                let cases = by_area.get(a).map(Vec::as_slice).unwrap_or(&[]);
                AreaReport {
                    area: a.as_str().into(),
                    status: if cases.is_empty() { "idle" } else { "pending" }.into(),
                    cases: cases.len(),
                    case_ids: cases.iter().map(|c| c.id.clone()).collect(),
                    ..Default::default()
                }
            })
            .collect(),
        ..Default::default()
    }
}

pub(super) fn tasks_for(
    by_area: &BTreeMap<Area, Vec<PlannedCase>>,
    cfg: &LeadConfig,
    avail: &Available,
    reserve_requests: usize,
) -> Vec<Task> {
    let needs: Vec<AreaNeed> = by_area
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(a, v)| {
            // Burst and stateful-chain cases need ~7-10 requests each; weight them accordingly
            // in the lead pool so small State slices don't starve TOCTOU bursts.
            let area_weight: u64 = v
                .iter()
                .map(|c| {
                    let mult = if c.concurrency_burst.is_some_and(|n| n > 1)
                        || c.stateful_steps.as_ref().is_some_and(|s| !s.is_empty())
                    {
                        3
                    } else {
                        1
                    };
                    case_weight(c) * mult
                })
                .sum();
            AreaNeed {
                area: *a,
                weight: area_weight,
                cases: v.len(),
                requests: v.iter().map(|c| request_demand(c, cfg.opts.reruns)).sum(),
            }
        })
        .collect();
    allocate(
        &needs,
        avail,
        reserve_requests,
        cfg.workers.clamp(1, MAX_WORKERS),
    )
    .into_iter()
    .map(|g| Task {
        area: g.area,
        cases: prioritize_reads(by_area[&g.area].clone()),
        grant: g,
    })
    .collect()
}

/// Order the reads of one area by the plan's own priority key, leaving the writes exactly where
/// they were.
///
/// Why: an area only receives a slice of the budget, and `run_task` walks `task.cases` until the
/// slice runs out -- so the order it walks in decides which cases are the ones cut. `order_and_trim`
/// applies the same key to the whole plan, but only when the plan is longer than
/// `hard_limit`/`exec_cap`; a plan that needed no trimming can still be cut *inside* an area, and
/// then the trim's rule was not the rule that decided what ran. This makes the two one rule: when
/// an area's slice runs out, the cases lost are the ones the cut would have dropped -- never simply
/// the ones the emitter happened to emit last.
///
/// The key is the canonical [`plan_order`], not a risk estimate of my own: the tier ladder
/// (reproduced finding > remembered regression > open finding > changed/failed/authz/injection >
/// the rest) encodes measurements this repo already paid for. Most important here, it demotes
/// unvalidated breadth (`attack-data` pack rows, `new-class` probes) to the bottom, because
/// floating un-benchmarked probes previously evicted proven coverage and measured recall dropped.
/// A risk-only sort would undo that: the path-carried traversal probes *are* `risk_level =
/// "critical"`, so sorting on risk lets new-class breadth buy its slot with shipped coverage.
/// Measured note, kept because it is the honest shape of this change: on the fixture target it
/// changes nothing observable (identical statuses and defects at `--max-steps` 3/8/34/36/38/40,
/// fresh-memory and memory-seeded -- emission order there was already canonical or the slice never
/// bound). Even the *observed request sequence* is unchanged: target-side request logs for
/// `--max-steps 40`, same plan and memory state, give an identical multiset of 105 requests (only
/// the random canary ids differ), and of the 946 pairs of distinct requests, 2 change relative
/// order -- the same-binary control runs give 0--2 too, so that residual is the parallel-area
/// interleave, not this sort. And it does *not* fix the real-product starvation recorded in
/// `tests/fixtures/cve-2021-43798/EXPECTED.md`: that run's areas were granted 0 and 2 steps, i.e.
/// a share problem in [`super::alloc::share_capped`], not an order one. It ships as the invariant
/// that area-level cuts follow the plan's priority key -- which is what makes a future share fix
/// testable instead of accidental -- and the tests in `tests.rs` pin that.
///
/// Writes are pinned to their original indices, which keeps [`super::schedule::Turns`] identical:
/// `run_wave` builds the write order from `task.cases.iter().filter(is_write)` and `run_task`
/// marks each write done in that same order, so as long as writes keep both their relative order
/// and their absolute positions, the observed request sequence is unchanged whatever the reads do.
/// Reading is what may move: no read depends on another read's result (baselines, controls and
/// multi-step chains live *inside* one case -- see `exec::probe` and `stateful_steps`), so only
/// writes needed pinning.
pub(super) fn prioritize_reads(cases: Vec<PlannedCase>) -> Vec<PlannedCase> {
    let is_write_slot: Vec<bool> = cases.iter().map(is_write).collect();
    let any_priority = any_prioritised(&cases);
    let key = plan_order(any_priority);
    // Original indices of the reads, ascending. A stable sort keeps the planner's order for cases
    // with equal keys, so this vector is the read sequence and nothing else moves.
    let mut read_order: Vec<usize> = (0..cases.len()).filter(|i| !is_write_slot[*i]).collect();
    read_order.sort_by_key(|i| key(&cases[*i]));

    let mut reads = read_order.into_iter();
    let mut out = Vec::with_capacity(cases.len());
    for (slot, &is_write) in is_write_slot.iter().enumerate() {
        // A write is copied from its own slot, a read from wherever the key put it.
        let i = if is_write {
            slot
        } else {
            reads.next().expect("one read index per read slot")
        };
        out.push(cases[i].clone());
    }
    out
}

pub(super) fn sum_quota(it: impl Iterator<Item = Quota>) -> Quota {
    it.fold(Quota::default(), |a, q| Quota {
        steps: a.steps + q.steps,
        requests: a.requests + q.requests,
        wall_ms: a.wall_ms + q.wall_ms,
        llm_calls: a.llm_calls + q.llm_calls,
    })
}

/// Recompute each area's counters and defect ids from `results` and `defects`: what the area's
/// cases (and their sub-cases) ended as. Called when the lead is done, after verification and
/// triage have changed some statuses, and after a retest.
pub fn recount(a: &mut AgentsReport, results: &[CaseExecutionResult], defects: &[TriagedDefect]) {
    let mut owner: HashMap<String, usize> = HashMap::new();
    for (i, ar) in a.areas.iter().enumerate() {
        for id in &ar.case_ids {
            owner.insert(id.clone(), i);
        }
    }
    for ar in a.areas.iter_mut() {
        ar.executed = 0;
        ar.pass = 0;
        ar.warn = 0;
        ar.fail = 0;
        ar.inconclusive = 0;
        ar.blocked = 0;
        ar.skipped = 0;
        ar.defect_ids.clear();
    }
    for r in results {
        if let Some(i) = base_id(&owner, &r.case_id).map(|b| owner[b]) {
            bump(&mut a.areas[i], std::slice::from_ref(r));
        }
    }
    for d in defects {
        let mut hit: BTreeSet<usize> = BTreeSet::new();
        for id in &d.case_ids {
            if let Some(i) = base_id(&owner, id).map(|b| owner[b]) {
                hit.insert(i);
            }
        }
        for i in hit {
            if !a.areas[i].defect_ids.contains(&d.id) {
                a.areas[i].defect_ids.push(d.id.clone());
            }
        }
    }
}

/// One line per area for the run log.
pub fn summary_lines(a: &AgentsReport) -> String {
    a.areas
        .iter()
        .filter(|x| x.cases > 0 || !x.wave2_added.is_empty())
        .map(|x| {
            format!(
                "{}: {} case(s), {} sent, {} fail, requests {}/{}{}",
                x.area,
                x.cases + x.wave2_added.len(),
                x.executed,
                x.fail,
                x.budget.used.requests + x.wave2_budget.map_or(0, |b| b.used.requests),
                x.budget.allocated.requests + x.wave2_budget.map_or(0, |b| b.allocated.requests),
                if x.wave2_added.is_empty() {
                    String::new()
                } else {
                    format!(", +{} in wave 2", x.wave2_added.len())
                }
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}
