//! Shared fleet model: raw store reads plus the per-target aggregation both fleet endpoints
//! answer with. Kept free of HTTP types — every function here is pure with respect to axum and is
//! unit-tested without a server.
//!
//! Honesty rule inherited from `frontend/src/lib/dashboard.ts`: an absent measurement is reported
//! as absent (`null` + a reason), never as a zero, a 100, or an "OK".

use crate::agent::AgentRunReport;
use crate::agent::EvidenceLedger;
use crate::dashboard::{self, IndexLine};
use crate::serve::worker::read_json;
use crate::vulndb;
use serde_json::Value;

/// Newest agent run reports, newest-first. Running checkpoints are included; callers decide.
pub fn agent_reports() -> Vec<AgentRunReport> {
    crate::serve::agent_api::list_agent_runs_capped()
}

/// GO | CONDITIONAL_GO | NO_GO | NOT_EVALUATED | SCANNED only; anything else is unknown (None).
pub fn normalize_verdict(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GO" => Some("GO"),
        "CONDITIONAL_GO" => Some("CONDITIONAL_GO"),
        "NO_GO" => Some("NO_GO"),
        "NOT_EVALUATED" => Some("NOT_EVALUATED"),
        "SCANNED" => Some("SCANNED"),
        _ => None,
    }
}

/// PASS | WARN | FAIL only; anything else is unknown (None).
pub fn normalize_scan(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "PASS" => Some("PASS"),
        "WARN" => Some("WARN"),
        "FAIL" => Some("FAIL"),
        _ => None,
    }
}

/// Ledger verdict, preferring `gate_verdict` as `ledgerVerdict()` on the frontend does.
pub fn ledger_verdict(l: &EvidenceLedger) -> Option<&'static str> {
    normalize_verdict(l.gate_verdict.as_str())
        .or_else(|| l.verdict.as_deref().and_then(normalize_verdict))
}

/// Exactly `ledgerScore()` on the frontend: a NOT_EVALUATED verdict or an `evaluated: false`
/// ledger reports 0 as a placeholder — that is not a result, so it yields None. Otherwise the
/// backend's own overall score, never a substitute value.
pub fn ledger_score(l: &EvidenceLedger) -> Option<u32> {
    if ledger_verdict(l) == Some("NOT_EVALUATED") || !l.evaluated {
        return None;
    }
    Some(l.overall_readiness)
}

/// A comparable verdict is worth 0..=5, higher being safer. NOT_EVALUATED and SCANNED are not
/// comparable and give None, so a run that never reached a verdict can never count as progress
/// (or regression) against one that did.
pub fn verdict_rank(v: Option<&str>) -> Option<u8> {
    match v? {
        "NO_GO" | "FAIL" => Some(0),
        "WARN" => Some(2),
        "CONDITIONAL_GO" => Some(3),
        "GO" | "PASS" => Some(4),
        _ => None,
    }
}

/// One finished engine scan, reduced to what a fleet row needs.
pub struct ScanRow {
    pub id: String,
    pub key: String,
    pub target_raw: String,
    pub ts: String,
    pub verdict: Option<&'static str>,
    pub findings: u64,
}

/// newest-first by `key`.
pub fn newest_first<T, K: Ord>(items: &mut [T], key: impl Fn(&T) -> K) {
    items.sort_by(|a, b| key(b).cmp(&key(a)));
}

/// Latest finished engine scan per normalised target. A scan without `finished` is still running
/// and has no verdict to report; keyless targets never form rows. Capped like the scans list.
pub fn collect_scans() -> Vec<ScanRow> {
    let base = crate::engine::data_dir().join("runs");
    let Ok(rd) = std::fs::read_dir(&base) else {
        return vec![];
    };
    let mut ids: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| crate::engine::valid_run_id(n) && base.join(n).join("run.json").is_file())
        .collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids.truncate(crate::serve::types::MAX_LISTED_RUNS);

    let mut entries: Vec<(String, Value, String)> = Vec::new();
    for id in ids {
        let Some(run) = read_json(&id, "run.json") else {
            continue;
        };
        let ts = run
            .pointer("/finished")
            .and_then(Value::as_str)
            .or_else(|| run.pointer("/started").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        entries.push((id, run, ts));
    }
    newest_first(&mut entries, |e| e.2.clone());

    let mut seen: Vec<String> = vec![];
    let mut rows = Vec::new();
    for (id, run, ts) in entries {
        let Some(raw) = run.pointer("/target/raw").and_then(Value::as_str) else {
            continue;
        };
        let key = norm_key(raw);
        if key.is_empty() || seen.contains(&key) {
            continue;
        }
        // still running (no finished_at): skip so the newest FINISHED scan wins
        if run
            .pointer("/finished")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            continue;
        }
        seen.push(key.clone());
        let verdict = run
            .get("verdict")
            .and_then(Value::as_str)
            .and_then(normalize_scan);
        let findings = run
            .pointer("/findings")
            .and_then(Value::as_array)
            .map(|a| a.len() as u64)
            .or_else(|| run.pointer("/stats/total").and_then(Value::as_u64))
            .unwrap_or(0);
        rows.push(ScanRow {
            id,
            key,
            target_raw: raw.trim().to_string(),
            ts,
            verdict,
            findings,
        });
    }
    rows
}

/// Latest index line per target key (the engine's own verdict history, day-resolution).
pub fn collect_index() -> Vec<IndexLine> {
    let mut lines = dashboard::read_index(&crate::engine::data_dir().join("index.jsonl"));
    newest_first(&mut lines, |l| l.date.clone());
    let mut seen: Vec<String> = vec![];
    lines.retain(|l| {
        let k = norm_key(&l.target);
        if k.is_empty() || seen.contains(&k) {
            false
        } else {
            seen.push(k);
            true
        }
    });
    lines
}

/// Open vuln DB rows.
pub fn vuln_briefs() -> Vec<vulndb::VulnRecord> {
    vulndb::list(&vulndb::Filter {
        status: Some("open".into()),
        ..Default::default()
    })
}

/// Same normalisation as `targetKey()` in `frontend/src/lib/dashboard.ts`: trim, drop trailing
/// slashes, lowercase. The empty key means "unknown target" and never forms a row.
pub fn norm_key(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_lowercase()
}

/// Human label for a target, mirroring `targetLabel()` on its http(s) case: `host + /path`
/// (`URL.host` keeps a non-default port, drops a default one); a non-URL (repo path, image ref)
/// comes back intact up to 60 chars, ellipsis past that.
pub fn target_label(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return "unknown target".into();
    }
    let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    else {
        let chars: Vec<char> = raw.chars().collect();
        return if chars.len() > 60 {
            let mut s: String = chars.iter().take(57).collect();
            s.push('…');
            s
        } else {
            raw.to_string()
        };
    };
    let default_port = if raw.starts_with("https://") {
        ":443"
    } else {
        ":80"
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.strip_suffix(default_port).unwrap_or(authority);
    let label = format!("{}{}", authority, path.trim_end_matches('/'));
    if label.is_empty() {
        raw.to_string()
    } else {
        label
    }
}

/// Usable only when it looks like an ISO date-time; never substitutes "now".
pub fn parse_time(raw: &str) -> Option<&str> {
    let t = raw.trim();
    let b = t.as_bytes();
    if b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        Some(t)
    } else {
        None
    }
}

/// One row per target the fleet has ever seen, newest signal first. The field names and the
/// null-means-absent rule are what `frontend/src/lib/dashboard.ts` renders.
pub struct Target {
    pub key: String,
    pub label: String,
    pub target: String,
    pub last_seen: String,
    pub agent_verdict: Option<&'static str>,
    /// "agent" | "engine" | "none": which measurement the headline verdict came from.
    pub verdict_basis: &'static str,
    pub readiness: Option<u32>,
    pub defects: Option<usize>,
    pub approval: Option<String>,
    pub active: bool,
    pub engine_verdict: Option<&'static str>,
    pub engine_findings: Option<u64>,
    pub last_scan_id: Option<String>,
    pub open_vulns: usize,
    pub verified_open: usize,
    pub unverified_open: usize,
}

pub fn build_targets(
    reports: &[AgentRunReport],
    scans: &[ScanRow],
    index: &[IndexLine],
    vulns: &[vulndb::VulnRecord],
) -> Vec<Target> {
    let mut keys: Vec<String> = vec![];
    let mut touch = |k: &str| {
        let k = norm_key(k);
        if !k.is_empty() && !keys.contains(&k) {
            keys.push(k);
        }
    };
    for r in reports {
        touch(&r.target);
    }
    for s in scans {
        touch(&s.target_raw);
    }
    for l in index {
        touch(&l.target);
    }
    for v in vulns {
        touch(&v.target);
        touch(&v.target_key); // frontend falls back to target_key when target is empty
    }

    let mut rows: Vec<Target> = keys
        .iter()
        .map(|key| build_one(reports, scans, index, vulns, key))
        .collect();
    newest_first(&mut rows, |t| t.last_seen.clone());
    rows
}

fn build_one(
    reports: &[AgentRunReport],
    scans: &[ScanRow],
    index: &[IndexLine],
    vulns: &[vulndb::VulnRecord],
    key: &str,
) -> Target {
    let mut runs: Vec<&AgentRunReport> = reports
        .iter()
        .filter(|r| norm_key(&r.target) == key)
        .collect();
    newest_first(&mut runs, |r| r.started_at.clone());
    // active: the NEWEST run (any valid time) is still executing — `runLifecycle` on the frontend.
    let active = runs.first().is_some_and(|r| r.status == "running");
    // The release gate reads the newest FINISHED run: a pass still executing has no verdict.
    let fr = runs
        .iter()
        .copied()
        .find(|r| r.status != "running" && r.status != "cancelled");

    let ledger = fr.and_then(|r| r.evidence_ledger.as_ref());
    let agent_verdict = ledger.and_then(ledger_verdict);
    // NOT_EVALUATED / SCANNED are honest verdicts but not comparable results for trend purposes.
    let comparable = verdict_rank(agent_verdict).is_some();
    let readiness = ledger.and_then(ledger_score);

    let scan = scans.iter().find(|s| s.key == key);
    let line = index.iter().find(|l| norm_key(&l.target) == key);
    // Prefer the scan row (it links to a run directory); the index line exists for runs whose
    // directory is gone but whose verdict history remains.
    let engine_verdict = scan
        .and_then(|s| s.verdict)
        .or_else(|| line.and_then(|l| normalize_scan(&l.verdict)));
    let engine_findings = scan.map(|s| s.findings).or_else(|| line.map(index_total));
    let last_scan_id = scan
        .map(|s| s.id.clone())
        .or_else(|| line.map(|l| l.id.clone()));

    let target_raw = runs
        .iter()
        .find(|r| !r.target.trim().is_empty())
        .map(|r| r.target.trim().to_string())
        .or_else(|| scan.map(|s| s.target_raw.clone()))
        .or_else(|| line.map(|l| l.target.clone()))
        .unwrap_or_default();

    let open: Vec<&vulndb::VulnRecord> = vulns
        .iter()
        .filter(|v| {
            let k = norm_key(&v.target);
            (if k.is_empty() {
                norm_key(&v.target_key)
            } else {
                k
            }) == key
        })
        .collect();
    let verified_open = open.iter().filter(|v| v.verification == "verified").count();

    let mut last_seen = String::new();
    if let Some(r) = fr {
        let ts = r.finished_at.as_deref().unwrap_or(&r.started_at);
        if ts > last_seen.as_str() {
            last_seen = ts.to_string();
        }
    }
    for ts in [scan.map(|s| s.ts.as_str()), line.map(|l| l.date.as_str())]
        .into_iter()
        .flatten()
    {
        if ts > last_seen.as_str() {
            last_seen = ts.to_string();
        }
    }

    Target {
        key: key.to_string(),
        label: target_label(&target_raw),
        target: target_raw,
        last_seen,
        agent_verdict,
        verdict_basis: if comparable {
            "agent"
        } else if engine_verdict.is_some() {
            "engine"
        } else {
            "none"
        },
        readiness,
        defects: fr.map(|r| r.triaged_defects.len()),
        approval: fr.and_then(|r| {
            r.approval_status
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        }),
        active,
        engine_verdict,
        engine_findings,
        last_scan_id,
        open_vulns: open.len(),
        verified_open,
        unverified_open: open.len() - verified_open,
    }
}

pub fn index_total(l: &IndexLine) -> u64 {
    let c = &l.counts;
    (c.critical + c.high + c.medium + c.low + c.info) as u64
}
