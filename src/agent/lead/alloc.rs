//! Budget slicing and fair-share allocation across areas.

use std::time::Duration;

use super::area::{Area, AreaNeed, MIN_AREA_WALL};
use crate::agent::budget::SliceLimits;
use crate::agent::exec::is_mutating;
use crate::agent::types::{PlannedCase, Quota};

/// What is there to share out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Available {
    pub steps: usize,
    pub requests: usize,
    pub wall: Duration,
    pub llm_calls: usize,
}

/// What one area is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub area: Area,
    pub steps: usize,
    pub requests: usize,
    pub wall: Duration,
    pub llm_calls: usize,
}

impl Grant {
    pub(super) fn limits(&self) -> SliceLimits {
        SliceLimits {
            steps: self.steps,
            requests: self.requests,
            wall: self.wall,
            llm_calls: self.llm_calls,
        }
    }

    pub(super) fn quota(&self) -> Quota {
        Quota {
            steps: self.steps,
            requests: self.requests,
            wall_ms: self.wall.as_millis() as u64,
            llm_calls: self.llm_calls,
        }
    }
}

/// Share `total` units by `weights`, no one above its cap; what the caps leave is not given out.
/// Integer arithmetic with the largest-remainder rule (ties to the earlier index), repeated while
/// capped shares free units for the others: the same inputs always give the same answer.
pub fn share_capped(total: usize, weights: &[u64], caps: &[usize]) -> Vec<usize> {
    let n = weights.len();
    let mut out = vec![0usize; n];
    let mut left = total;
    while left > 0 {
        let active: Vec<usize> = (0..n).filter(|&i| out[i] < caps[i]).collect();
        if active.is_empty() {
            break;
        }
        let wsum: u128 = active.iter().map(|&i| weights[i].max(1) as u128).sum();
        let mut give = vec![0usize; n];
        let mut rem: Vec<(u128, usize)> = vec![];
        let mut given = 0usize;
        for &i in &active {
            let exact = left as u128 * weights[i].max(1) as u128;
            let q = ((exact / wsum) as usize).min(caps[i] - out[i]);
            give[i] = q;
            given += q;
            rem.push((exact % wsum, i));
        }
        rem.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut spare = left - given;
        for &(_, i) in &rem {
            if spare == 0 {
                break;
            }
            if out[i] + give[i] < caps[i] {
                give[i] += 1;
                spare -= 1;
            }
        }
        let moved: usize = give.iter().sum();
        if moved == 0 {
            break;
        }
        for i in 0..n {
            out[i] += give[i];
        }
        left -= moved;
    }
    out
}

/// Split `avail` over the areas. Steps are capped at the area's case count, requests at its demand
/// (and `reserve_requests` of them are held back), wall clock is the area's weighted share of the
/// window times the worker count (so a lone worker gets its fair share and parallel ones may each
/// use most of the window), never below [`MIN_AREA_WALL`] and never above the window.
///
/// A weighted split of a small budget leaves the weakest areas 0 steps, and an area with 0 steps
/// cannot run even the one case that would answer for it (measured: `--max-steps 3` on
/// `tests/fixtures/cve-2021-43798` starves auth and state, see its EXPECTED.md). The last pass
/// therefore lifts every starved area to a floor of one step / one request — see
/// [`lift_zero_grants`] — so a plan with cases in an area always gets that area running while the
/// run can pay for it. Rich budgets, where the split already gives every area at least one, are
/// returned exactly as the weighted split computed them.
pub fn allocate(
    needs: &[AreaNeed],
    avail: &Available,
    reserve_requests: usize,
    workers: usize,
) -> Vec<Grant> {
    let weights: Vec<u64> = needs.iter().map(|n| n.weight).collect();
    let mut steps = share_capped(
        avail.steps,
        &weights,
        &needs.iter().map(|n| n.cases).collect::<Vec<_>>(),
    );
    let mut requests = share_capped(
        avail.requests.saturating_sub(reserve_requests),
        &weights,
        &needs.iter().map(|n| n.requests).collect::<Vec<_>>(),
    );
    lift_zero_grants(&mut steps, needs, &|n| n.cases > 0);
    lift_zero_grants(&mut requests, needs, &|n| n.requests > 0);
    let llm = share_capped(
        avail.llm_calls,
        &weights,
        &vec![avail.llm_calls; needs.len()],
    );
    let window = avail.wall.as_millis();
    let wsum: u128 = weights
        .iter()
        .map(|w| (*w).max(1) as u128)
        .sum::<u128>()
        .max(1);
    let floor = MIN_AREA_WALL.as_millis().min(window);
    needs
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let raw = window * workers.max(1) as u128 * n.weight.max(1) as u128 / wsum;
            Grant {
                area: n.area,
                steps: steps[i],
                requests: requests[i],
                wall: Duration::from_millis(raw.clamp(floor, window) as u64),
                llm_calls: llm[i],
            }
        })
        .collect()
}

/// Lift starved areas to a floor of one unit. An area whose weighted share came out 0 but which
/// has work for this resource (`could_use`) takes one unit from the areas that have several: the
/// heaviest starved area is served first, and units come off the richest donor first, never below
/// one, so donors keep their own quota. Areas with a unit to spare are left alone; where the budget
/// cannot lift every starved area, the heavier ones are lifted and the rest stay at 0, and the
/// total of all grants is unchanged, so it is still within what was available. The same inputs
/// always give the same answer, and a split with no starvation is not touched at all.
fn lift_zero_grants<F>(grants: &mut [usize], needs: &[AreaNeed], could_use: &F)
where
    F: Fn(&AreaNeed) -> bool,
{
    let mut want: Vec<usize> = (0..needs.len())
        .filter(|&i| grants[i] == 0 && could_use(&needs[i]))
        .collect();
    if want.is_empty() {
        return;
    }
    let mut have: Vec<usize> = (0..needs.len()).filter(|&i| grants[i] > 1).collect();
    let by_weight = |a: &usize, b: &usize| needs[*b].weight.cmp(&needs[*a].weight).then(a.cmp(b));
    want.sort_by(by_weight);
    have.sort_by(by_weight);
    let spare: usize = have.iter().map(|&i| grants[i] - 1).sum();
    let give = want.len().min(spare);
    for &i in &want[..give] {
        grants[i] = 1;
    }
    let mut to_take = give;
    for &d in &have {
        if to_take == 0 {
            break;
        }
        let cut = (grants[d] - 1).min(to_take);
        grants[d] -= cut;
        to_take -= cut;
    }
}

/// A case that may change the target: a write method, a write step in a chain, or a burst.
pub fn is_write(c: &PlannedCase) -> bool {
    is_mutating(&c.method)
        || c.concurrency_burst.is_some_and(|n| n > 1)
        || c.stateful_steps
            .as_ref()
            .is_some_and(|s| s.iter().any(|st| is_mutating(&st.method)))
}
