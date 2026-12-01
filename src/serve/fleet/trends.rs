//! Verdict / readiness trends per target, computed from run history. Pure functions here so the
//! honesty rules are unit-testable without axum.

use super::model::{self, ScanRow, newest_first, normalize_scan, parse_time, verdict_rank};
use crate::agent::AgentRunReport;
use crate::dashboard::IndexLine;
use serde_json::{Value, json};

pub const DEFAULT_DAYS: i64 = 14;
pub const MAX_DAYS: i64 = 90;

/// Clamp a requested window: oversize values snap to the cap (the caller asked for "as much as
/// allowed"), unparseable / non-positive values fall back to the default window.
pub fn clamp_days(raw: Option<i64>) -> i64 {
    match raw {
        Some(n) if n >= 1 => n.min(MAX_DAYS),
        _ => DEFAULT_DAYS,
    }
}

/// Days since the Unix epoch for a civil date `YYYY-MM-DD` (Howard Hinnant's civil_from_days,
/// inverted; no calendar crate for one subtraction of a fixed rule). None on any malformed input —
/// never a guessed "today".
pub fn epoch_days(date: &str) -> Option<i64> {
    let d = date.get(..10)?;
    let bytes = d.as_bytes();
    let sep_ok = date.len() == 10 || matches!(date.as_bytes().get(10), Some(b'T') | Some(b' '));
    if bytes.len() != 10
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || bytes[4] != b'-'
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || bytes[7] != b'-'
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || !sep_ok
    {
        return None;
    }
    let (y, m, day): (i64, i64, i64) = (
        d[..4].parse().ok()?,
        d[5..7].parse().ok()?,
        d[8..10].parse().ok()?,
    );
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Window start: today (UTC) minus `days`, as an epoch-day number. A run dated before this is out.
pub fn window_start_days(days: i64) -> i64 {
    let today = epoch_days(&crate::engine::today()).unwrap_or(0);
    today - days
}

/// Chronological (oldest-first) events for one target: finished agent runs plus engine rows from
/// the scan list and the index. Each event carries what a chart needs; duplicates (the same run
/// in scans and index) collapse by id, scans winning because they carry a usable timestamp.
pub struct Event {
    pub id: String,
    pub ts: String,
    /// "agent" | "engine"
    pub source: &'static str,
    pub verdict: Option<&'static str>,
    pub score: Option<u32>,
    pub findings: Option<u64>,
    pub defects: Option<usize>,
}

pub fn target_events(
    key: &str,
    reports: &[AgentRunReport],
    scans: &[ScanRow],
    index: &[IndexLine],
) -> Vec<Event> {
    let mut events: Vec<Event> = vec![];
    let mut runs: Vec<&AgentRunReport> = reports
        .iter()
        .filter(|r| model::norm_key(&r.target) == key)
        .collect();
    newest_first(&mut runs, |r| r.started_at.clone());
    for r in runs {
        if r.status == "running" || r.status == "cancelled" {
            continue;
        }
        let ts = r
            .finished_at
            .clone()
            .unwrap_or_else(|| r.started_at.clone());
        if parse_time(&ts).is_none() {
            continue;
        }
        let ledger = r.evidence_ledger.as_ref();
        let verdict = ledger.and_then(model::ledger_verdict);
        events.push(Event {
            id: r.id.clone(),
            ts,
            source: "agent",
            verdict,
            score: ledger.and_then(model::ledger_score),
            findings: None,
            defects: Some(r.triaged_defects.len()),
        });
    }

    let mut seen_ids: Vec<String> = events.iter().map(|e| e.id.clone()).collect();
    // events is agent-only so far, newest-first; scan ids must dedupe against it too.
    for s in scans.iter().filter(|s| s.key == key) {
        if seen_ids.contains(&s.id) || parse_time(&s.ts).is_none() {
            continue;
        }
        seen_ids.push(s.id.clone());
        events.push(Event {
            id: s.id.clone(),
            ts: s.ts.clone(),
            source: "engine",
            verdict: s.verdict,
            score: None,
            findings: Some(s.findings),
            defects: None,
        });
    }
    for l in index.iter().filter(|l| model::norm_key(&l.target) == key) {
        if seen_ids.contains(&l.id) {
            continue;
        }
        seen_ids.push(l.id.clone());
        events.push(Event {
            id: l.id.clone(),
            ts: l.date.clone(),
            source: "engine",
            verdict: normalize_scan(&l.verdict),
            score: None,
            findings: Some(model::index_total(l)),
            defects: l.defects,
        });
    }
    newest_first(&mut events, |e| e.ts.clone());
    events
}

/// Keep events inside the window; events with an unparseable date are dropped (not placed at 0).
pub fn windowed(events: Vec<Event>, days: i64) -> Vec<Event> {
    let start = window_start_days(days);
    events
        .into_iter()
        .filter(|e| epoch_days(&e.ts).is_some_and(|d| d >= start))
        .collect()
}

/// The trend answer for one target, already JSON. `events` must be newest-first.
///
/// Honesty rules:
/// - `regressed` needs two COMPARABLE verdict ranks; otherwise null + `regressed_reason`.
///   NOT_EVALUATED / SCANNED are never comparable.
/// - `points_n` is always present even when 0 — an empty window is reported, not hidden.
pub fn trends_json(key: &str, label: &str, events: &[Event], window_days: i64) -> Value {
    let points: Vec<Value> = events
        .iter()
        .rev() // oldest first reads as a timeline
        .map(|e| {
            json!({
                "ts": e.ts,
                "source": e.source,
                "verdict": e.verdict,
                "score": e.score,
                "findings": e.findings,
                "defects": e.defects,
            })
        })
        .collect();

    let (regressed, reason) = regression(events);
    let comparable_n = events
        .iter()
        .filter(|e| verdict_rank(e.verdict).is_some())
        .count();

    json!({
        "target_key": key,
        "label": label,
        "window_days": window_days,
        "points": points,
        "points_n": points.len(),
        "comparable_points_n": comparable_n,
        "regressed": regressed,
        "regressed_reason": reason,
    })
}

/// Newest-vs-previous comparable verdicts: true when the newest is strictly lower-ranked.
/// Returns (value, reason_when_null).
fn regression(events: &[Event]) -> (Value, Option<String>) {
    let ranks: Vec<u8> = events
        .iter()
        .filter_map(|e| verdict_rank(e.verdict))
        .collect(); // events are newest-first
    match ranks.len() {
        0 => (
            Value::Null,
            Some("no run for this target reached a comparable verdict".into()),
        ),
        1 => (
            Value::Null,
            Some("only one comparable verdict in the window".into()),
        ),
        _ => (json!(ranks[0] < ranks[1]), None),
    }
}

/// Target not in the fleet: 200 + empty points + a reason, never 404 (the UI must be able to
/// distinguish "no data yet" from "server broken", and a typo'd key is not an error).
pub fn empty_trends(key: &str, window_days: i64) -> Value {
    json!({
        "target_key": key,
        "label": Value::Null,
        "window_days": window_days,
        "points": [],
        "points_n": 0,
        "comparable_points_n": 0,
        "regressed": Value::Null,
        "regressed_reason": "no runs or scans found for this target",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_days_matches_the_unix_epoch_rule() {
        assert_eq!(epoch_days("1970-01-01"), Some(0));
        assert_eq!(epoch_days("1970-01-02T00:00:00Z"), Some(1));
        assert_eq!(
            epoch_days("2000-03-01"),
            epoch_days("2000-02-29").map(|d| d + 1)
        );
        // RFC3339 with offset still windows by its date prefix
        assert_eq!(
            epoch_days("2026-12-01T23:59:59+05:30"),
            epoch_days("2026-12-01")
        );
        assert_eq!(epoch_days("garbage"), None);
        assert_eq!(epoch_days(""), None);
        assert_eq!(epoch_days("2026-1-01"), None); // strict width
        assert_eq!(epoch_days("x026-12-01"), None);
        assert_eq!(epoch_days("2026/12/01"), None);
    }

    #[test]
    fn clamp_days_bounds_the_window() {
        assert_eq!(clamp_days(None), DEFAULT_DAYS);
        assert_eq!(clamp_days(Some(30)), 30);
        assert_eq!(clamp_days(Some(0)), DEFAULT_DAYS);
        assert_eq!(clamp_days(Some(-5)), DEFAULT_DAYS);
        assert_eq!(clamp_days(Some(1000)), MAX_DAYS);
    }

    fn ev(ts: &str, verdict: Option<&'static str>) -> Event {
        Event {
            id: ts.to_string(),
            ts: ts.into(),
            source: "agent",
            verdict,
            score: None,
            findings: None,
            defects: None,
        }
    }

    #[test]
    fn regression_needs_two_comparable_verdicts() {
        // Only one comparable verdict: null with a reason, NOT a false.
        let (v, r) = regression(&[ev("2026-12-01", Some("GO"))]);
        assert_eq!(v, Value::Null);
        assert!(r.unwrap().contains("only one"));
        // NOT_EVALUATED is not comparable.
        let (v, r) = regression(&[ev("x", Some("NOT_EVALUATED")), ev("y", Some("GO"))]);
        assert_eq!(v, Value::Null);
        assert!(r.unwrap().contains("only one"));
        let (v, _) = regression(&[]);
        assert_eq!(v, Value::Null);
    }

    #[test]
    fn regression_compares_newest_against_previous_comparable() {
        // newest (GO=4) vs previous (WARN=2): improvement, not regression.
        let (v, _) = regression(&[
            ev("new", Some("GO")),
            ev("mid", Some("NOT_EVALUATED")),
            ev("old", Some("WARN")),
        ]);
        assert_eq!(v, json!(false));
        // newest NO_GO after a GO: regression.
        let (v, _) = regression(&[ev("new", Some("NO_GO")), ev("old", Some("GO"))]);
        assert_eq!(v, json!(true));
        // equal ranks are not a regression.
        let (v, _) = regression(&[ev("new", Some("WARN")), ev("old", Some("WARN"))]);
        assert_eq!(v, json!(false));
        // engine PASS(4) -> FAIL(0) across sources is still a regression.
        let (v, _) = regression(&[ev("new", Some("FAIL")), ev("old", Some("PASS"))]);
        assert_eq!(v, json!(true));
    }

    #[test]
    fn trends_json_reports_points_even_when_empty() {
        let v = trends_json("k", "lbl", &[], 14);
        assert_eq!(v["points_n"], 0);
        assert_eq!(v["points"].as_array().unwrap().len(), 0);
        assert_eq!(v["regressed"], Value::Null);
        assert!(v["regressed_reason"].is_string());
        assert_eq!(v["label"], "lbl");
        assert_eq!(v["window_days"], 14);
    }

    #[test]
    fn trends_json_points_are_oldest_first_and_complete() {
        let events = vec![
            ev("2026-11-30T10:00:00Z", Some("WARN")),
            ev("2026-11-29T10:00:00Z", Some("NO_GO")),
        ];
        let v = trends_json("k", "lbl", &events, 14);
        let pts = v["points"].as_array().unwrap();
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[0]["ts"], "2026-11-29T10:00:00Z"); // oldest first
        assert_eq!(pts[1]["verdict"], "WARN");
        assert_eq!(v["comparable_points_n"], 2);
        assert_eq!(v["regressed"], json!(false));
    }

    #[test]
    fn windowed_drops_undated_and_out_of_range() {
        let today = crate::engine::today();
        let in_range = ev(&format!("{today}T08:00:00Z"), Some("GO"));
        let mut out_of_range = ev("2000-01-01T00:00:00Z", Some("GO"));
        out_of_range.ts = "2000-01-01T00:00:00Z".into();
        let broken = ev("", Some("GO"));
        let kept = windowed(vec![in_range, out_of_range, broken], 1);
        assert_eq!(kept.len(), 1);
        assert!(kept[0].ts.starts_with(&today));
    }
}
