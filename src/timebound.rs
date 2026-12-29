//! Test-support: a wall-clock bound that survives a busy machine.
//!
//! Three tests in this module used to assert an absolute five seconds. They passed on an idle box
//! and went red when other work shared the machine: measured 1.07s and 1.19s idle, then 6.65s and
//! 8.21s with 24 runnable threads on 12 cores. A fixed constant cannot express both worlds, and
//! simply tripling it only moves the threshold without saying why.
//!
//! So the bound is widened by how contended the machine is right now, which keeps the assertion's
//! real meaning (is this work super-linear?) while refusing to grade a test on a scheduler it does
//! not control. Declared `#[cfg(test)]` in `main.rs` (used from `qa` and `serve`), so nothing here
//! reaches the shipped binary -- checked by grepping the release build for `procs_running`.
use std::num::NonZeroUsize;
use std::time::Duration;

/// Runnable (or uninterruptible) tasks reported by the kernel, where the platform exposes it.
fn runnable_tasks() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    stat.lines()
        .find_map(|l| l.strip_prefix("procs_running "))
        .and_then(|v| v.trim().parse().ok())
}

fn cores() -> u64 {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get) as u64
}

/// Scale factor for a wall-clock bound: `ceil(runnable / cores)`, clamped to 1..=8.
///
/// Zero reported cores is treated as "unknown", which scales nothing rather than dividing by it.
/// Pure, so it can be pinned without depending on what else the machine happens to be doing.
fn scale_for(runnable: u64, cores: u64) -> u32 {
    if cores == 0 {
        return 1;
    }
    runnable.div_ceil(cores).clamp(1, 8) as u32
}

/// `base` widened by current contention. On an idle machine this is exactly `base`.
pub(crate) fn bound(base: Duration) -> Duration {
    base * scale_for(runnable_tasks().unwrap_or(1), cores())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scale_only_grows_once_tasks_outrun_the_cores() {
        assert_eq!(scale_for(1, 12), 1);
        assert_eq!(
            scale_for(12, 12),
            1,
            "one runnable task per core is not contention"
        );
        assert_eq!(
            scale_for(13, 12),
            2,
            "the first oversubscription doubles the bound"
        );
        assert_eq!(scale_for(24, 12), 2);
        assert_eq!(
            scale_for(96, 12),
            8,
            "the factor is capped so the bound cannot explode"
        );
        assert_eq!(
            scale_for(4, 0),
            1,
            "zero reported cores must not divide by zero"
        );
    }

    #[test]
    fn the_bound_never_shrinks_below_its_base_and_stays_capped() {
        // Whatever else the machine is doing, the bound only ever widens: load cannot make a test
        // pass that would fail on an idle box, it can only make it more forgiving.
        for base_ms in [1u64, 500, 5_000] {
            let b = Duration::from_millis(base_ms);
            let got = bound(b);
            assert!(got >= b, "{got:?} below base {b:?}");
            assert!(got <= b * 8, "{got:?} exceeds the 8x cap for {b:?}");
        }
    }
}
