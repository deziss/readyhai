//! Bounded multi-turn ReAct Lead Loop (Phase 4).
//!
//! After Wave 1 + deterministic Wave 2 finish, summarizes high-signal redacted anomalies
//! (5xx stack traces, reflected parameters, created tokens/records, path hints) across waves,
//! synthesizes adaptive follow-up hypotheses via the LLM (validated strictly through `plan::validate_raw`)
//! with an offline deterministic rule fallback, executes within spare budget while reserving capacity
//! for `verify` + cleanup, and stops early when no new anomalies emerge.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;
use std::time::Duration;

use super::budget::{RunBudget, SliceLimits};
use super::discover::Discovery;
use super::exec::{Credentials, ExecOptions, execute_cases_with};
use super::lead::Area;
use super::oracle::Verdict;
use super::plan::{Depth, Known, RawCase, key_of, validate_raw};
use super::triage::path_of;
use super::types::{CaseExecutionResult, CreatedLedger, PlannedCase, ProbeOracle};
use crate::llm::{Budget, LlmConfig, untrusted};

pub const MAX_REACT_WAVES: usize = 2;
pub const MAX_REACT_CASES_PER_WAVE: usize = 6;

#[derive(Debug, Clone, Default)]
pub struct ReactOutcome {
    pub added_cases: Vec<PlannedCase>,
    pub added_results: Vec<CaseExecutionResult>,
    pub waves_run: usize,
    pub llm_used: bool,
    pub notes: Vec<String>,
}

/// Anomaly signature detected by the OODA loop observer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OodaAnomaly {
    pub anomaly_type: String,
    pub dedup_key: String,
    pub component: String,
    pub method: String,
    pub status_code: Option<u16>,
    pub signals: Vec<String>,
    pub request_payload: Option<String>,
    pub evidence: String,
    pub body_excerpt: String,
    pub hinted_params: Vec<String>,
    pub hinted_routes: Vec<String>,
    pub reflection_signature: Option<String>,
}

pub type Anomaly = OodaAnomaly;

fn body_excerpt(r: &CaseExecutionResult) -> &str {
    if let Some(b) = r.response_body.as_deref() {
        return b;
    }
    r.evidence_detail
        .as_ref()
        .and_then(|d| d.get("response"))
        .and_then(|resp| resp.get("body_excerpt"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

fn has_fail_check(r: &CaseExecutionResult, codes: &[&str]) -> bool {
    r.oracle.as_ref().is_some_and(|o| {
        o.checks
            .iter()
            .any(|c| c.verdict == Verdict::Fail && codes.iter().any(|want| c.code == *want))
    })
}

/// OODA Loop Observer & Orienter: scans execution results for anomalies and categorizes signatures:
/// - `sql_leak`: SQL syntax/driver vocabulary in the response (`SQLSTATE[`, `pg::`, `sqlite3`, …)
/// - `authz_leak`: 403 authorization leaks, revealed roles/tenants, newly minted auth tokens
/// - `schema_leak`: 422/400 validation leaks, exposed schema constraints, parameter types
/// - `ssti_reflection`: template engine error disclosures, evaluated math expressions (`105623`)
/// - `canary_reflection`: reflected user inputs, canary tokens in response body
/// - `error_disclosure`: a 5xx or stack trace with *no* subsystem vocabulary — it leaked, it did
///   not prove a sink. Labelled separately so nothing downstream upgrades a crash into a SQL claim.
/// - `unknown_anomaly`: the run deviated from expectation with no interpretable vocabulary at all
pub fn detect_ooda_anomaly(r: &CaseExecutionResult) -> Option<OodaAnomaly> {
    if matches!(r.status.as_str(), "SKIPPED" | "NOT_APPLICABLE") {
        return None;
    }

    let status = r.response_status.or(r.status_code);
    let body = r
        .response_body
        .as_deref()
        .unwrap_or_else(|| body_excerpt(r));
    let low_body = body.to_ascii_lowercase();
    let low_ev = r.evidence.to_ascii_lowercase();
    let low_fail = r
        .failure_reason
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_500 = status.is_some_and(|s| s >= 500);
    let is_403 = status.is_some_and(|s| s == 403);
    let is_422 = status.is_some_and(|s| s == 422 || s == 400);

    // Canary reflection detection
    let has_canary_oracle = has_fail_check(r, &["injection_reflection"]);
    let has_canary_kw = low_ev.contains("canary")
        || low_body.contains("canary")
        || low_body.contains("rh-canary")
        || low_ev.contains("reflected_input")
        || low_ev.contains("reflection");
    let reflects_payload = r.request_payload.as_deref().is_some_and(|p| {
        let t = p.trim();
        !t.is_empty()
            && (t.to_ascii_lowercase().contains("canary")
                || t.contains("<script")
                || (t.len() >= 4 && !t.starts_with('{') && body.contains(t)))
    });
    let is_canary = has_canary_oracle || (r.status == "FAIL" && has_canary_kw) || reflects_payload;

    // SSTI reflection detection
    let has_ssti_oracle = has_fail_check(r, &["ssti"]);
    let ssti_indicators = [
        "templatesyntaxerror",
        "template",
        "jinja",
        "freemarker",
        "twig",
        "velocity",
        "mako",
        "render(",
        "105623",
        "{{1337*79}}",
        "${1337*79}",
    ];
    let has_ssti_kw = low_fail.contains("ssti")
        || low_ev.contains("ssti")
        || ssti_indicators.iter().any(|ind| low_body.contains(ind));
    let is_ssti = has_ssti_oracle
        || ((is_500 || r.status == "FAIL") && has_ssti_kw)
        || low_body.contains("105623");

    // SQL leak detection. There used to be an oracle arm here too, listing `sqli` and
    // `sql_injection`; the judge has never emitted either code (a SQL error surfaces as
    // `error_disclosure`/`server_error`, a working blind injection as `blind_boolean_injection`,
    // which is labelled more precisely further down), so the whole term was `|| false` and the
    // branch could never fire. It is deleted rather than renamed, and the test in
    // `exploit::coverage::oracle_vocabulary_tests` fails if any un-emitted code returns.

    let sql_indicators = [
        "syntaxerror",
        "unterminated quoted string",
        "quoted string at or near",
        "at or near '",
        "sql syntax",
        "mysql",
        "postgresql",
        "postgres",
        "sqlite",
        "sqlite3",
        "ora-",
        "psycopg2",
        "sequelize",
        "hibernate",
        "database error",
        "sql error",
        "unclosed quotation mark",
        "column does not exist",
        "table does not exist",
        "relation does not exist",
        "sqlstate",
        "pg::",
    ];
    let has_sql_kw = low_ev.contains("sql")
        || low_fail.contains("sql")
        || sql_indicators
            .iter()
            .any(|ind| low_body.contains(ind) || low_ev.contains(ind) || low_fail.contains(ind));
    let is_sql = (is_500 || r.status == "FAIL") && has_sql_kw;

    // AuthZ leak detection (403 authorization leak or created auth tokens)
    let has_auth_oracle = has_fail_check(r, &["authz"]);
    let auth_indicators = [
        "role",
        "permission",
        "unauthorized",
        "forbidden",
        "scope",
        "tenant",
        "claim",
        "policy",
        "jwt",
        "rbac",
        "missing authority",
        "access denied",
        "principal",
    ];
    let has_auth_kw = auth_indicators
        .iter()
        .any(|ind| low_body.contains(ind) || low_ev.contains(ind) || low_fail.contains(ind));
    let is_auth_token_created = status.is_some_and(|s| matches!(s, 200 | 201))
        && matches!(r.method.as_str(), "POST" | "PUT" | "PATCH")
        && !r.is_spa_shell
        && r.technique != "boundary"
        && r.technique != "negative"
        && (low_body.contains("\"token\"")
            || low_body.contains("\"access_token\"")
            || low_body.contains("\"jwt\"")
            || low_body.contains("\"role\""));
    let is_auth = (is_403 && (has_auth_kw || !body.trim().is_empty()))
        || has_auth_oracle
        || is_auth_token_created;

    // Schema leak detection (422/400 validation leaks)
    let schema_indicators = [
        "validation",
        "schema",
        "missing required",
        "value_error",
        "pydantic",
        "fastapi",
        "field required",
        "unprocessable",
        "constraint",
        "expected type",
        "invalid parameter",
        "loc",
    ];
    let has_schema_kw = schema_indicators
        .iter()
        .any(|ind| low_body.contains(ind) || low_ev.contains(ind) || low_fail.contains(ind));
    let is_schema = is_422 && (has_schema_kw || !body.trim().is_empty());

    // 500 stack trace indicators
    let stack_trace_indicators = [
        "traceback",
        "stacktrace",
        "nullpointer",
        "internalservererror",
        "internal server error",
        "exception",
        "at line",
        "fatal error",
        "panic at",
        "debug_backtrace",
        "server_error",
        "typeerror",
        "indexerror",
    ];
    let has_stack_trace = is_500
        || ((is_500 || r.status == "FAIL")
            && stack_trace_indicators.iter().any(|ind| {
                low_body.contains(ind) || low_ev.contains(ind) || low_fail.contains(ind)
            }));

    // Which oracle failed is stronger evidence than what the body looks like: `blind_boolean_injection`,
    // `blind_time_injection` and `oast_callback` are emitted only by judge arms that measured a
    // differential, a latency gap, or a callback. They are read separately (rather than folded into
    // `has_oracle_fail`) so the anomaly can be *labelled* blind instead of being classified by how the
    // response text happens to read. The vocabulary used to name `ssrf_oast`, which no judge has ever
    // emitted — the code is `oast_callback` — so a confirmed out-of-band hit reached the lead as
    // whatever its body resembled, usually a generic error. The alias is gone rather than "kept for
    // stored runs": `CaseExecutionResult` is built by the executor in the same process and has no
    // load path from stored JSON, so nothing could ever have produced that code again. An arm for an
    // unreachable label reads like coverage, which is the failure the test below forbids.
    let blind_bool = has_fail_check(r, &["blind_boolean_injection"]);
    let blind_time = has_fail_check(r, &["blind_time_injection"]);
    // Both out-of-band ids. `oast_xxe_oob` is the same observation (an inbound callback) graded by
    // a different rule because the XXE recipe cannot prove content access; if only the old id were
    // listed here, a confirmed blind XXE would be the one piece of hard evidence the lead never saw.
    let is_oob = has_fail_check(r, &["oast_callback", "oast_xxe_oob"]);
    let has_oracle_fail = blind_bool
        || blind_time
        || is_oob
        || has_fail_check(
            r,
            &[
                "error_disclosure",
                "server_error",
                "injection_reflection",
                "blind_boolean_injection",
                "blind_time_injection",
                "oast_callback",
                "oast_xxe_oob",
                "ssti",
            ],
        );

    if !is_canary
        && !is_ssti
        && !is_sql
        && !is_auth
        && !is_schema
        && !has_stack_trace
        && !has_oracle_fail
    {
        return None;
    }

    // Orient: Categorize anomaly signatures into canonical taxonomy
    let anomaly_type = if is_oob {
        // The label stays the canonical `oast_callback` for both ids: `synthesize_mutation_probe`
        // dispatches on this string and both ids want the same follow-up (a token-bearing OOB
        // probe), and `no_decider_arm_names_a_label_the_orienter_can_never_emit` forbids a label
        // nothing here can emit. The rule id (and therefore the severity) lives on the check, not on
        // the anomaly taxonomy.
        //
        // Measured first, because a callback is a *confirmed* signal while every label below is
        // inferred from response text. An OOB hit that also returned a 500 used to be labelled
        // `sql_leak`/`error_disclosure` from its body, so the one piece of hard evidence in the run
        // was the thing the lead never saw named.
        "oast_callback"
    } else if blind_time {
        "blind_time_injection"
    } else if blind_bool {
        "blind_boolean_injection"
    } else if is_ssti {
        "ssti_reflection"
    } else if is_sql {
        "sql_leak"
    } else if is_canary {
        "canary_reflection"
    } else if is_403 || (is_auth && !is_500) {
        "authz_leak"
    } else if is_422 || (is_schema && !is_500) {
        "schema_leak"
    } else if has_stack_trace || is_500 {
        // A 500 that reached here carried no SQL, template, auth or schema vocabulary: it disclosed
        // an error, it did not prove a query sink. Calling this `sql_leak` made the loop send a
        // `' OR '1'='1--` payload at a crash that never mentioned a database.
        "error_disclosure"
    } else if is_auth {
        "authz_leak"
    } else if is_schema {
        "schema_leak"
    } else {
        "unknown_anomaly"
    };

    let mut signals = Vec::new();
    signals.push(anomaly_type.to_string());
    if is_500 {
        signals.push("http_5xx".to_string());
    }
    if is_403 {
        signals.push("authz_leak".to_string());
    }
    if is_422 {
        signals.push("schema_leak".to_string());
    }
    if is_canary {
        signals.push("reflected_input".to_string());
    }
    if is_auth_token_created {
        signals.push("created_auth_token".to_string());
    }
    if has_fail_check(
        r,
        &[
            "blind_boolean_injection",
            "blind_time_injection",
            "oast_callback",
            "oast_xxe_oob",
            "ssti",
        ],
    ) {
        // `oast_callback` was missing here -- only the never-emitted `ssrf_oast` was listed, so an
        // actually-confirmed callback never set `oob_or_timing_signal`. Signals feed the probe text
        // the lead reads, so the run's hardest evidence was invisible there too: the same drift seen
        // twice in one file, which is why the test below walks every list in this module.
        signals.push("oob_or_timing_signal".to_string());
    }

    let norm_path = path_of(&r.component);
    let dedup_key = format!(
        "{}:{}:{}:{}",
        anomaly_type,
        r.method,
        norm_path,
        signals.join(",")
    );
    let hinted_params = extract_hinted_params(body, r.request_payload.as_deref());
    let hinted_routes = extract_hinted_routes(body, &r.component);

    let reflection_sig = if is_canary {
        r.request_payload.clone().or_else(|| Some("canary".into()))
    } else {
        None
    };

    Some(OodaAnomaly {
        anomaly_type: anomaly_type.to_string(),
        dedup_key,
        component: r.component.clone(),
        method: r.method.clone(),
        status_code: status,
        signals,
        request_payload: r.request_payload.clone(),
        evidence: if r.evidence.is_empty() {
            body_excerpt(r).to_string()
        } else {
            r.evidence.clone()
        },
        body_excerpt: untrusted::redact_then_truncate(body, 280),
        hinted_params,
        hinted_routes,
        reflection_signature: reflection_sig,
    })
}

/// Anomaly candidate predicate maintaining backwards compatibility with lead loops.
pub fn is_anomaly_candidate(r: &CaseExecutionResult) -> bool {
    detect_ooda_anomaly(r).is_some()
}

/// OODA Loop Decider: synthesizes a precision mutation probe targeting the observed anomaly signature.
pub fn synthesize_mutation_probe(anomaly: &OodaAnomaly, target: &str) -> PlannedCase {
    let component = if !anomaly.component.trim().is_empty() {
        path_of(&anomaly.component).to_string()
    } else if let Ok(u) = reqwest::Url::parse(target) {
        let p = u.path();
        if p.is_empty() || p == "/" {
            "/".to_string()
        } else {
            p.to_string()
        }
    } else if target.starts_with('/') {
        target.to_string()
    } else {
        path_of(target).to_string()
    };

    let method = if matches!(anomaly.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        anomaly.method.clone()
    } else {
        "GET".to_string()
    };

    let mut headers = Vec::new();
    let mut content_type = None;
    let mut probe_oracle = None;
    let mut expected_status = None;
    let mut risk_level = "high".to_string();
    let role = Some("anon".to_string());
    let mut secured = None;

    let (technique, title, input_hint, payload, expected_behavior) = match anomaly
        .anomaly_type
        .as_str()
    {
        "authz_leak" => {
            secured = Some(true);
            expected_status = Some(403);
            risk_level = "critical".into();
            headers = vec![
                ("X-Role".into(), "admin".into()),
                ("X-Tenant-Id".into(), "tenant-001".into()),
            ];
            content_type = Some("application/json".into());
            (
                "authz".to_string(),
                format!("OODA AuthZ privilege escalation mutation probe on {method} {component}"),
                format!(
                    "Precision mutation derived from 403 authorization leak anomaly: {}",
                    anomaly.signals.join(", ")
                ),
                Some(json!({"role": "admin", "tenant_id": "tenant-001"}).to_string()),
                "Server must reject unauthorized role tampering and enforce tenant isolation"
                    .to_string(),
            )
        }
        "schema_leak" => {
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("id");
            expected_status = Some(400);
            risk_level = "medium".into();
            content_type = Some("application/json".into());
            let p = if method == "GET" {
                format!("{param}=1000000")
            } else {
                json!({ param: 1000000 }).to_string()
            };
            (
                "boundary".to_string(),
                format!(
                    "OODA Schema boundary mutation probe on {method} {component} via `{param}`"
                ),
                format!(
                    "Precision mutation derived from 422/400 schema leak anomaly via parameter `{param}`"
                ),
                Some(p),
                "Server must gracefully reject or validate out-of-bound parameter".to_string(),
            )
        }
        "ssti_reflection" => {
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("q");
            probe_oracle = Some(ProbeOracle::Ssti {
                expected_eval: "105623".into(),
            });
            let p = if method == "GET" {
                format!("{param}={{{{1337*79}}}}")
            } else {
                json!({ param: "{{1337*79}}" }).to_string()
            };
            (
                "injection".to_string(),
                format!("OODA SSTI mutation probe on {method} {component} via `{param}`"),
                format!(
                    "Precision mutation derived from template rendering anomaly via param `{param}`"
                ),
                Some(p),
                "Server must not evaluate template syntax in user input".to_string(),
            )
        }
        "canary_reflection" => {
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("q");
            let canary = anomaly
                .reflection_signature
                .as_deref()
                .unwrap_or("<rh-canary-01>");
            let p = if method == "GET" {
                format!("{param}={canary}")
            } else {
                json!({ param: canary }).to_string()
            };
            (
                "injection".to_string(),
                format!("OODA Canary reflection XSS probe on {method} {component} via `{param}`"),
                format!(
                    "Precision mutation derived from canary string reflection anomaly via `{param}`"
                ),
                Some(p),
                "Input must be sanitized and HTML-encoded before reflection".to_string(),
            )
        }
        "sql_leak" => {
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("q");
            expected_status = Some(400);
            let p = if method == "GET" {
                format!("{param}=' OR '1'='1--")
            } else {
                content_type = Some("application/json".into());
                json!({ param: "' OR '1'='1--" }).to_string()
            };
            (
                "injection".to_string(),
                format!("OODA SQL injection mutation probe on {method} {component} via `{param}`"),
                format!(
                    "Precision mutation derived from SQL error leak: {}",
                    anomaly.body_excerpt
                ),
                Some(p),
                "Database query must be parameterized and not disclose syntax errors".to_string(),
            )
        }
        "blind_boolean_injection" | "blind_time_injection" | "oast_callback" => {
            // The run produced blind or out-of-band evidence that the response body alone cannot
            // settle. This used to fall into the catch-all below, which mislabelled it `sql_leak`
            // and spent the probe on a `' OR \'1\'=\'1--` payload no oracle could judge. Each code
            // now gets the blind probe whose oracle can actually answer it.
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("q");
            // Equal-length pairs everywhere: a length difference is a confound the judge cannot
            // separate from a genuine boolean effect, and `SLEEP(n)` keeps length constant by
            // construction, which is why the time pair below needs no padding.
            let (true_v, false_v) = match anomaly.anomaly_type.as_str() {
                "blind_time_injection" => ("1 AND SLEEP(3)-- -", "1 AND SLEEP(0)-- -"),
                _ => ("1 AND 1=1", "1 AND 1=2"),
            };
            if method == "POST" || method == "PUT" || method == "PATCH" {
                content_type = Some("application/json".into());
            }
            let wrap = |v: &str| -> String {
                if method == "GET" {
                    format!("{param}={v}")
                } else {
                    json!({ param: v }).to_string()
                }
            };
            let is_time = anomaly.anomaly_type == "blind_time_injection";
            let is_oob = anomaly.anomaly_type == "oast_callback";
            if is_oob {
                // Re-issue with *this run's* token so a callback is attributable to this request
                // rather than to ambient traffic arriving at the listener.
                let marker = crate::agent::exploit::verify::OOB_TEMPLATE_MARKER;
                probe_oracle = Some(ProbeOracle::OastCallback {
                    placeholder: marker.into(),
                    wait_ms: 2000,
                    skill: None,
                });
                (
                    "injection".to_string(),
                    format!(
                        "OODA out-of-band callback probe on {method} {component} via `{param}`"
                    ),
                    "An out-of-band signal was seen; re-issue carrying this run's callback token"
                        .into(),
                    Some(wrap(marker)),
                    "Only a callback bearing this run's token confirms an outbound request"
                        .to_string(),
                )
            } else if is_time {
                // Two timings, never one sleep: the primary is +3s and the control +0s, so a slow
                // shared target cannot masquerade as a delay.
                probe_oracle = Some(ProbeOracle::TimeDelay {
                    baseline_payload: wrap(false_v),
                    min_delay_ms: 3000,
                });
                (
                    "injection".to_string(),
                    format!("OODA time-delay differential on {method} {component} via `{param}`"),
                    "A time-based signal appeared; +3s is compared against an equal-length +0s control"
                        .into(),
                    Some(wrap(true_v)),
                    "The delayed payload must take at least the floor longer than the control"
                        .to_string(),
                )
            } else {
                probe_oracle = Some(ProbeOracle::BooleanDiff {
                    baseline_payload: wrap(true_v),
                    false_payload: wrap(false_v),
                });
                (
                    "injection".to_string(),
                    format!(
                        "OODA blind boolean differential on {method} {component} via `{param}`"
                    ),
                    "A boolean delta did not survive repeats; the equal-length true/false pair \
                     must flip sign when the pair flips"
                        .into(),
                    Some(wrap(true_v)),
                    "Equal-length true/false inputs must differ, and must agree across repeats"
                        .to_string(),
                )
            }
        }
        _ => {
            // Unlabelled deviation: a 5xx or hygiene surprise whose body carried no SQL, template,
            // auth or schema vocabulary. The question here is not "is it injectable" — it is whether
            // the deviation is *input-dependent* at all, which decides between a contract signal and
            // something the exploitation loop should pursue. So re-run the route with an ordinary
            // value and compare. This used to shoot a `' OR '1'='1--` at a crash that had never
            // mentioned a database, which both mislabelled the finding and burned the probe.
            let param = anomaly
                .hinted_params
                .first()
                .map(String::as_str)
                .unwrap_or("q");
            risk_level = "medium".into();
            let p = if method == "GET" {
                format!("{param}=1")
            } else {
                content_type = Some("application/json".into());
                json!({ param: 1 }).to_string()
            };
            (
                "negative".to_string(),
                format!("OODA control probe on {method} {component} via `{param}`"),
                format!(
                    "Control value against an unexplained deviation ({}): a clean answer here means \
                     the deviation depended on the previous input; the same deviation means the route \
                     does this regardless, which is a contract signal, not an injection sink",
                    anomaly.anomaly_type
                ),
                Some(p),
                "An ordinary value must not reproduce the observed deviation".to_string(),
            )
        }
    };

    let mut probe = PlannedCase {
        id: String::new(),
        title,
        component,
        method,
        technique,
        input_hint,
        payload,
        headers,
        content_type,
        probe_oracle,
        expected_behavior,
        expected_status,
        risk_level,
        role,
        secured,
        route_status: anomaly.status_code,
        expect_fields: Vec::new(),
        expected_content_type: None,
        source: Some("ooda".into()),
        stateful_steps: None,
        concurrency_burst: None,
        contract: None,
        changed_ops: Vec::new(),
        area: String::new(),
        regression_of: Vec::new(),
        history_priority: false,
        intel_note: String::new(),
    };
    probe.area = Area::classify(&probe).as_str().to_string();
    probe
}

/// Oscillation Damper preventing runaway cycles and redundant probe generation in the OODA loop.
#[derive(Debug, Clone)]
pub struct OscillationDamper {
    seen_signatures: HashSet<String>,
    adaptive_counts: HashMap<String, usize>,
    max_adaptive_per_endpoint: usize,
}

impl Default for OscillationDamper {
    fn default() -> Self {
        Self::new(3)
    }
}

impl OscillationDamper {
    pub fn new(max_adaptive_per_endpoint: usize) -> Self {
        Self {
            seen_signatures: HashSet::new(),
            adaptive_counts: HashMap::new(),
            max_adaptive_per_endpoint,
        }
    }

    /// Seeds baseline/historical cases so adaptive waves do not duplicate their payloads.
    pub fn seed_seen(&mut self, case: &PlannedCase) {
        let norm_path = path_of(&case.component).to_string();
        let payload_str = case.payload.as_deref().unwrap_or("");
        let sig = format!("{}:{}:{}", case.method, norm_path, payload_str);
        self.seen_signatures.insert(sig);
    }

    /// Checks if a proposed case oscillates (duplicates an earlier probe or exceeds endpoint cap).
    /// Returns true if the probe should be damped (suppressed).
    pub fn should_damp(&mut self, case: &PlannedCase) -> bool {
        let norm_path = path_of(&case.component).to_string();
        let payload_str = case.payload.as_deref().unwrap_or("");
        let sig = format!("{}:{}:{}", case.method, norm_path, payload_str);

        if !self.seen_signatures.insert(sig) {
            return true; // Suppress duplicate payload
        }

        let count = self.adaptive_counts.entry(norm_path).or_insert(0);
        *count += 1;
        if *count > self.max_adaptive_per_endpoint {
            return true; // Exceeded per-endpoint probe limit
        }

        false
    }

    pub fn tracked_count(&self) -> usize {
        self.seen_signatures.len()
    }
}

fn param_hint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:render|eval|compile|param(?:eter)?|field|key)\s*(?:\(|:|is|=)?\s*['"`]?([a-zA-Z_][a-zA-Z0-9_]{0,24})"#)
            .expect("valid param regex")
    })
}

fn route_hint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(/(?:api|admin|internal|v[12]|graphql)[a-zA-Z0-9_./-]*)"#)
            .expect("valid route regex")
    })
}

fn extract_payload_keys(payload: Option<&str>) -> Vec<String> {
    let mut keys = Vec::new();
    let Some(p) = payload.map(str::trim).filter(|s| !s.is_empty()) else {
        return keys;
    };
    if p.starts_with('{')
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(p)
    {
        for k in map.keys() {
            if !k.trim().is_empty() && !keys.contains(k) {
                keys.push(k.clone());
            }
        }
        return keys;
    }
    for pair in p.split('&') {
        if let Some((k, _)) = pair.split_once('=') {
            let clean = k.trim().to_string();
            if !clean.is_empty() && !keys.contains(&clean) {
                keys.push(clean);
            }
        }
    }
    keys
}

fn extract_hinted_params(body: &str, req_payload: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let low = body.to_ascii_lowercase();
    let interesting = low.contains("traceback")
        || low.contains("template")
        || low.contains("syntaxerror")
        || low.contains("param")
        || low.contains("render(")
        || low.contains("keyerror")
        || low.contains("missing")
        || low.contains("ssti");
    if interesting {
        for cap in param_hint_re().captures_iter(body) {
            if let Some(m) = cap.get(1) {
                let name = m.as_str().trim();
                let nl = name.to_ascii_lowercase();
                if !matches!(
                    nl.as_str(),
                    "none" | "null" | "true" | "false" | "error" | "string" | "int" | "for" | "in"
                ) && !out.iter().any(|x| x == name)
                {
                    out.push(name.to_string());
                }
            }
        }
        for common in [
            "tpl", "template", "q", "query", "cmd", "url", "file", "name",
        ] {
            if (low.contains(&format!("{common} param")) || low.contains(&format!("'{common}'")))
                && !out.iter().any(|x| x == common)
            {
                out.push(common.to_string());
            }
        }
    }
    for k in extract_payload_keys(req_payload) {
        if !out.contains(&k) {
            out.push(k);
        }
    }
    if let Ok(val) = serde_json::from_str::<Value>(body)
        && let Some(detail) = val.get("detail").and_then(|d| d.as_array())
    {
        for err in detail {
            if let Some(loc) = err.get("loc").and_then(|l| l.as_array()) {
                for part in loc {
                    if let Some(s) = part.as_str()
                        && !matches!(s, "body" | "query" | "header" | "path")
                        && !out.contains(&s.to_string())
                    {
                        out.push(s.to_string());
                    }
                }
            }
        }
    }
    out
}

fn extract_hinted_routes(body: &str, current_component: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.starts_with("<!") || trimmed.starts_with("<html") {
        return out;
    }
    let cur_path = path_of(current_component);
    for cap in route_hint_re().captures_iter(trimmed) {
        if let Some(m) = cap.get(1) {
            let candidate = m
                .as_str()
                .trim_end_matches(['.', ',', ';', ')', ']', '"', '\'']);
            if candidate != cur_path && candidate.len() > 2 && !out.iter().any(|x| x == candidate) {
                out.push(candidate.to_string());
            }
        }
    }
    out
}

fn extract_anomalies(
    results: &[CaseExecutionResult],
    existing_ssti_paths: &HashSet<String>,
    seen_anomalies: &HashSet<String>,
) -> Vec<OodaAnomaly> {
    let mut out = Vec::new();
    let mut seen_this_wave = HashSet::new();

    for r in results {
        let Some(anomaly) = detect_ooda_anomaly(r) else {
            continue;
        };

        let norm_path = path_of(&r.component);
        if anomaly.anomaly_type == "ssti_reflection" && existing_ssti_paths.contains(norm_path) {
            continue;
        }

        if seen_anomalies.contains(&anomaly.dedup_key)
            || !seen_this_wave.insert(anomaly.dedup_key.clone())
        {
            continue;
        }

        out.push(anomaly);
    }
    out
}

fn enrich_react_oracle(c: &mut PlannedCase) {
    if c.probe_oracle.is_some() {
        return;
    }
    let payload = c.payload.as_deref().unwrap_or("");
    if payload.contains("{{1337*79}}")
        || payload.contains("${1337*79}")
        || payload.contains("<%= 1337*79 %>")
    {
        c.probe_oracle = Some(ProbeOracle::Ssti {
            expected_eval: "105623".into(),
        });
    } else if payload.contains("{{OAST_URL}}") {
        c.probe_oracle = Some(ProbeOracle::OastCallback {
            placeholder: "{{OAST_URL}}".into(),
            wait_ms: 800,
            skill: None,
        });
    } else if payload.contains("evil.invalid") {
        c.probe_oracle = Some(ProbeOracle::OpenRedirect {
            canary_host: "evil.invalid".into(),
        });
    }
}

fn propose_via_llm(
    cfg: &LlmConfig,
    llm_budget: &mut Budget,
    wave: usize,
    anomalies: &[OodaAnomaly],
    disc: &Discovery,
    creds: &Credentials,
    seen_keys: &mut HashSet<String>,
    next_id: &mut usize,
    cap: usize,
    notes: &mut Vec<String>,
) -> Option<Vec<PlannedCase>> {
    let known = Known::new(&disc.routes);
    let routes_summary: Vec<Value> = disc
        .routes
        .iter()
        .filter(|r| !r.catch_all && !r.is_spa_shell)
        .take(30)
        .map(|r| {
            json!({
                "path": r.path,
                "method": r.method,
                "status_code": r.status_code,
                "is_api": r.is_api,
                "auth_wall": r.auth_wall,
                "input_surface": format!("{:?}", r.input_surface),
            })
        })
        .collect();
    let anomaly_summary: Vec<Value> = anomalies
        .iter()
        .take(10)
        .map(|a| {
            json!({
                "anomaly_type": a.anomaly_type,
                "method": a.method,
                "component": a.component,
                "status_code": a.status_code,
                "signals": a.signals,
                "request_payload": a.request_payload,
                "hinted_params": a.hinted_params,
                "hinted_routes": a.hinted_routes,
                "body_excerpt": a.body_excerpt,
            })
        })
        .collect();

    let system = crate::agent::prompts::build_adaptive_mutator_system_prompt();
    let user_prompt = crate::agent::prompts::build_adaptive_mutator_user_prompt(
        wave,
        &routes_summary,
        &anomaly_summary,
        None,
        cap,
    );
    let prompt = if user_prompt.contains("<data>") {
        user_prompt
    } else {
        format!("<data>\n{user_prompt}\n</data>")
    };

    #[derive(Debug, Deserialize)]
    struct AdaptiveMutatorOutput {
        #[serde(default)]
        hypothesis: Option<String>,
        #[serde(default)]
        cases: Vec<RawCase>,
    }

    let res =
        crate::llm::ask_typed::<AdaptiveMutatorOutput>(cfg, llm_budget, &system, &prompt, |p| {
            if p.cases.len() > MAX_REACT_CASES_PER_WAVE * 2 {
                anyhow::bail!("too many cases returned by ReAct planner");
            }
            Ok(())
        });

    match res {
        Ok(out) => {
            if let Some(hypo) = out.hypothesis {
                notes.push(format!("react wave {wave}: OODA LLM hypothesis: {hypo}"));
            }
            if out.cases.is_empty() {
                return Some(Vec::new());
            }
            let mut valid = Vec::new();
            for raw in out.cases {
                if valid.len() >= cap {
                    break;
                }
                match validate_raw(&raw, &known, creds) {
                    Ok(mut c) => {
                        c.source = Some("llm".into());
                        enrich_react_oracle(&mut c);
                        let key = key_of(&c);
                        if !seen_keys.insert(key) {
                            continue;
                        }
                        *next_id += 1;
                        c.id = format!("R{:03}", *next_id);
                        c.area = Area::classify(&c).as_str().to_string();
                        valid.push(c);
                    }
                    Err(e) => {
                        notes.push(format!("react wave {wave}: rejected LLM proposal: {e}"));
                    }
                }
            }
            if valid.is_empty() { None } else { Some(valid) }
        }
        Err(e) => {
            notes.push(format!(
                "react wave {wave}: LLM adaptive proposal failed ({e}); using deterministic fallback"
            ));
            None
        }
    }
}

fn synthesize_offline_followups(
    anomalies: &[OodaAnomaly],
    disc: &Discovery,
    creds: &Credentials,
    seen_keys: &mut HashSet<String>,
    existing_ssti_paths: &mut HashSet<String>,
    next_id: &mut usize,
    cap: usize,
) -> Vec<PlannedCase> {
    let mut out = Vec::new();
    let actor = creds.actor();
    let known_paths: BTreeSet<String> = disc
        .routes
        .iter()
        .filter(|r| !r.catch_all)
        .map(|r| path_of(&r.path).to_string())
        .collect();

    for a in anomalies {
        if out.len() >= cap {
            break;
        }
        let norm_path = path_of(&a.component);
        if !known_paths.contains(norm_path) {
            continue;
        }
        if a.anomaly_type == "ssti_reflection" && existing_ssti_paths.contains(norm_path) {
            continue;
        }

        let mut probe = synthesize_mutation_probe(a, norm_path);
        if let Some(act) = &actor {
            probe.role = Some(act.clone());
        }

        let key = key_of(&probe);
        if seen_keys.insert(key) {
            *next_id += 1;
            probe.id = format!("R{:03}", *next_id);
            if a.anomaly_type == "ssti_reflection" {
                existing_ssti_paths.insert(norm_path.to_string());
            }
            out.push(probe);
        }
    }
    out
}

/// Bounded multi-turn ReAct adaptive execution loop across post-Wave 1/2 HTTP anomalies.
/// Implements the closed-loop OODA cycle: Observe -> Orient -> Decide -> Act with loop bounds and oscillation damping.
#[allow(clippy::too_many_arguments)]
pub fn run_adaptive_waves(
    target: &str,
    depth: Depth,
    disc: &Discovery,
    exec_opts: &ExecOptions,
    created: &CreatedLedger,
    mut llm: Option<(&LlmConfig, &mut Budget)>,
    budget: &mut RunBudget,
    existing_cases: &[PlannedCase],
    existing_results: &[CaseExecutionResult],
) -> ReactOutcome {
    let mut outcome = ReactOutcome::default();
    if depth == Depth::Quick || exec_opts.dry_run || budget.is_cancelled() {
        return outcome;
    }

    let reserve_requests = (budget.max_requests() / 3).max(15);
    let reserve_steps = (budget.max_steps() / 4).max(8);

    let mut seen_keys: HashSet<String> = existing_cases.iter().map(key_of).collect();
    let mut existing_ssti_paths: HashSet<String> = existing_cases
        .iter()
        .filter(|c| matches!(c.probe_oracle, Some(ProbeOracle::Ssti { .. })))
        .map(|c| path_of(&c.component).to_string())
        .collect();
    let mut seen_anomalies = HashSet::new();
    let mut damper = OscillationDamper::default();
    for c in existing_cases {
        damper.seed_seen(c);
    }

    let mut frontier = existing_results.to_vec();
    let mut next_id = 0usize;

    for wave in 1..=MAX_REACT_WAVES {
        // --- Loop bounds check ---
        if budget.is_cancelled() || budget.wall_left() < Duration::from_secs(2) {
            break;
        }
        let avail_steps = budget.steps_left().saturating_sub(reserve_steps);
        let avail_reqs = budget.requests_left().saturating_sub(reserve_requests);
        if avail_steps == 0 || avail_reqs == 0 {
            outcome.notes.push(format!(
                "react wave {wave}: stopped cleanly to preserve verification/cleanup budget"
            ));
            break;
        }

        // --- Step 1: OBSERVE & ORIENT ---
        let anomalies = extract_anomalies(&frontier, &existing_ssti_paths, &seen_anomalies);
        if anomalies.is_empty() {
            break;
        }
        for a in &anomalies {
            seen_anomalies.insert(a.dedup_key.clone());
        }

        let cap = MAX_REACT_CASES_PER_WAVE.min(avail_steps).min(avail_reqs);
        if cap == 0 {
            break;
        }

        outcome.notes.push(format!(
            "ooda wave {wave} orient: observed {} anomalies ({})",
            anomalies.len(),
            anomalies
                .iter()
                .map(|a| a.anomaly_type.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));

        // --- Step 2: DECIDE ---
        let mut proposals = None;
        if let Some((cfg, llm_budget)) = llm.as_mut() {
            let cfg = *cfg;
            let llm_budget: &mut Budget = llm_budget;
            if let Some(cases) = propose_via_llm(
                cfg,
                llm_budget,
                wave,
                &anomalies,
                disc,
                &exec_opts.credentials,
                &mut seen_keys,
                &mut next_id,
                cap,
                &mut outcome.notes,
            ) {
                outcome.llm_used = true;
                proposals = Some(cases);
            }
        }

        let candidate_cases = proposals.unwrap_or_else(|| {
            synthesize_offline_followups(
                &anomalies,
                disc,
                &exec_opts.credentials,
                &mut seen_keys,
                &mut existing_ssti_paths,
                &mut next_id,
                cap,
            )
        });

        // --- Step 3: OSCILLATION DAMPING ---
        let mut wave_cases = Vec::new();
        for case in candidate_cases {
            if !damper.should_damp(&case) {
                wave_cases.push(case);
            } else {
                outcome.notes.push(format!(
                    "ooda wave {wave}: damped oscillating probe on {} {}",
                    case.method, case.component
                ));
            }
        }

        if wave_cases.is_empty() {
            outcome.notes.push(format!(
                "ooda wave {wave}: all candidate probes damped; exiting loop early"
            ));
            break;
        }

        // --- Step 4: ACT ---
        let req_grant = avail_reqs.min(
            wave_cases
                .len()
                .saturating_mul(3 + exec_opts.reruns as usize),
        );
        if req_grant == 0 {
            break;
        }
        let mut slice = budget.slice(
            "react_lead",
            SliceLimits {
                steps: wave_cases.len(),
                requests: req_grant,
                wall: budget.wall_left().min(Duration::from_secs(60)),
                llm_calls: 0,
            },
        );
        let _installed = created.install();
        let wave_results = execute_cases_with(&wave_cases, target, exec_opts, &mut slice);
        budget.absorb(&slice.usage());

        outcome.waves_run += 1;
        frontier = wave_results.clone();
        outcome.added_cases.extend(wave_cases);
        outcome.added_results.extend(wave_results);
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::oracle::{OracleCheck, OracleOutcome};
    use crate::agent::pipeline::{LlmMode, RunOptions, run_with};
    use crate::agent::types::AgentRunRequest;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn mock_llm_react_loop_adapts_on_wave2_exposes_chained_endpoint_and_bounds_waves() {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let app = Router::new()
                    .route(
                        "/",
                        get(|| async {
                            (
                                StatusCode::OK,
                                [(
                                    axum::http::header::CONTENT_TYPE,
                                    "text/html; charset=utf-8",
                                )],
                                "<html><body><a href=\"/api/ping\">Ping</a></body></html>",
                            )
                        }),
                    )
                    .route(
                        "/api/ping",
                        get(|Query(q): Query<HashMap<String, String>>| async move {
                            let tpl = q.get("tpl").map(String::as_str).unwrap_or("");
                            if tpl.contains("{{1337*79}}") {
                                return (
                                    StatusCode::OK,
                                    Json(json!({ "rendered": "105623" })),
                                );
                            }
                            let v = q
                                .get("q")
                                .or_else(|| q.get("host"))
                                .map(String::as_str)
                                .unwrap_or("ok");
                            if v.contains('\'') || v.contains("alert") {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({
                                        "error": "traceback: see query handler at /api/ping for SSTI tpl param"
                                    })),
                                )
                            } else {
                                (StatusCode::OK, Json(json!({ "pong": v })))
                            }
                        }),
                    );

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(format!("http://127.0.0.1:{}", addr.port())).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let base_url = rx.recv().unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let saw_fence = Arc::new(AtomicUsize::new(0));
        let fence_ref = Arc::clone(&saw_fence);
        let m = crate::llm::mock::start(move |body| {
            if body.contains("<data>") && body.contains("SECURITY RULES") {
                fence_ref.fetch_add(1, Ordering::SeqCst);
            }
            if body.contains("adaptive security tester") || body.contains("anomalies") {
                let rn = calls_ref.fetch_add(1, Ordering::SeqCst);
                if rn == 0 {
                    r#"{"cases":[
                        {"title":"ReAct SSTI follow-up via tpl param","component":"/api/ping","method":"GET","technique":"injection","payload":{"tpl":"{{1337*79}}"},"risk_level":"critical"},
                        {"title":"ReAct hallucinated route must be rejected","component":"/api/never/existed","method":"GET","technique":"injection","payload":{"q":"1"}}
                    ]}"#
                    .into()
                } else {
                    r#"{"cases":[]}"#.into()
                }
            } else {
                r#"{"cases":[]}"#.into()
            }
        });

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let llm_cache = std::env::temp_dir().join(format!("rh-react-llm-{nonce}"));
        let run_base = std::env::temp_dir().join(format!("rh-react-run-{nonce}"));
        std::fs::create_dir_all(&run_base).unwrap();
        let mut cfg = crate::llm::mock::cfg(&m.base, &llm_cache);
        cfg.model = format!("react-test-{nonce}");

        let req = AgentRunRequest {
            target: base_url,
            profile: "standard".into(),
            spec_url: None,
            custom_instructions: None,
            max_steps: None,
            dry_run: false,
            thinking: false,
            model_tier: "balanced".into(),
            thinking_budget_tokens: 1024,
            repo: None,
            diff_base: None,
        };
        let budget = RunBudget::new(80, 200, Duration::from_secs(60), 0.0);
        let opts = RunOptions {
            // Loop off: these tests count requests against the plan, and the loop deliberately
            // adds probes of its own. The loop has its own tests in `exploit::tests`.
            exploit_loop: false,
            budget,
            credentials: Credentials::default(),
            llm: LlmMode::Use(Box::new(cfg)),
            reruns: 0,
            verify_k: 1,
            request_timeout: Duration::from_secs(5),
            lookup_requester_ip: false,
            workers: 2,
            memory_dir: None,
            data_dir: Some(
                std::env::temp_dir().join(format!("rh-react-data-{}", std::process::id())),
            ),
        };

        let rep = run_with(&run_base, &req, "react-llm", opts, Some(true)).unwrap();
        let _ = std::fs::remove_dir_all(&llm_cache);
        let _ = std::fs::remove_dir_all(&run_base);

        assert!(
            rep.steps.iter().any(|s| s.action == "ReAct Adaptive Loop"),
            "expected ReAct Adaptive Loop step in report: {:?}",
            rep.steps
        );
        assert_eq!(
            rep.stage_sources.get("react_lead").map(String::as_str),
            Some("llm+deterministic"),
            "expected LLM adaptive source tag in report: {:?}",
            rep.stage_sources
        );
        assert!(
            rep.planned_cases
                .iter()
                .all(|c| c.component != "/api/never/existed"),
            "hallucinated route must never pass validate_raw"
        );
        assert!(
            saw_fence.load(Ordering::SeqCst) > 0,
            "anomalies prompt must fence data with <data> and include SECURITY RULES"
        );
        assert!(
            calls.load(Ordering::SeqCst) <= MAX_REACT_WAVES,
            "ReAct LLM calls exceeded MAX_REACT_WAVES: {}",
            calls.load(Ordering::SeqCst)
        );
        assert!(
            rep.triaged_defects
                .iter()
                .any(|d| d.component.contains("/api/ping") && d.rule == "ssti"),
            "expected LLM-proposed SSTI follow-up via tpl param to fail & triage: {:?}",
            rep.triaged_defects
        );
    }

    #[test]
    fn offline_react_fallback_chains_error_disclosure_and_reflected_input_without_llm() {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let app = Router::new()
                    .route(
                        "/",
                        get(|| async {
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                                "<html><body><a href=\"/api/calc\">Calc</a></body></html>",
                            )
                        }),
                    )
                    // Returns 500 on malformed quotes (anomaly in Wave 1), AND evaluates SSTI `{{1337*79}}`
                    // under query param `q`.
                    .route(
                        "/api/calc",
                        get(|Query(q): Query<HashMap<String, String>>| async move {
                            let v = q.get("q").map(String::as_str).unwrap_or("");
                            if v.contains("{{1337*79}}") {
                                (StatusCode::OK, Json(json!({ "result": 105623 })))
                            } else if v.contains('\'') || v.contains("script") {
                                (
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    Json(json!({ "error": "TemplateSyntaxError in render(q)" })),
                                )
                            } else {
                                (StatusCode::OK, Json(json!({ "value": v })))
                            }
                        }),
                    );

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(format!("http://127.0.0.1:{}", addr.port()))
                    .unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let base_url = rx.recv().unwrap();

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_base = std::env::temp_dir().join(format!("rh-react-off-{nonce}"));
        std::fs::create_dir_all(&run_base).unwrap();

        let req = AgentRunRequest {
            target: base_url,
            profile: "standard".into(),
            spec_url: None,
            custom_instructions: None,
            max_steps: None,
            dry_run: false,
            thinking: false,
            model_tier: "balanced".into(),
            thinking_budget_tokens: 1024,
            repo: None,
            diff_base: None,
        };
        let budget = RunBudget::new(80, 200, Duration::from_secs(60), 0.0);
        let opts = RunOptions {
            // Loop off: these tests count requests against the plan, and the loop deliberately
            // adds probes of its own. The loop has its own tests in `exploit::tests`.
            exploit_loop: false,
            budget,
            credentials: Credentials::default(),
            llm: LlmMode::Off,
            reruns: 0,
            verify_k: 2,
            request_timeout: Duration::from_secs(5),
            lookup_requester_ip: false,
            workers: 2,
            memory_dir: None,
            data_dir: Some(
                std::env::temp_dir().join(format!("rh-react-data-{}", std::process::id())),
            ),
        };

        let rep = run_with(&run_base, &req, "react-offline", opts, Some(true)).unwrap();
        let _ = std::fs::remove_dir_all(&run_base);

        assert!(
            rep.steps.iter().any(|s| s.action == "ReAct Adaptive Loop"),
            "offline ReAct must run when Wave 1 produces 500 error anomaly: {:?}",
            rep.steps
        );
        let ssti = rep
            .triaged_defects
            .iter()
            .find(|d| d.component.contains("/api/calc") && d.rule == "ssti")
            .unwrap_or_else(|| {
                panic!(
                    "expected offline ReAct SSTI follow-up to confirm SSTI on /api/calc; defects={:?}",
                    rep.triaged_defects
                )
            });
        assert!(
            ssti.verified,
            "SSTI from offline ReAct wave must verify cleanly"
        );
    }

    #[test]
    fn test_react_anomaly_detector() {
        let mut result = CaseExecutionResult::default();
        result.status = "FAIL".into();
        result.response_status = Some(500);
        result.response_body =
            Some(r#"{"error":"InternalServerError: NullPointer at AuthService.java:42"}"#.into());
        assert!(is_anomaly_candidate(&result));

        let mut auth_res = CaseExecutionResult::default();
        auth_res.status = "FAIL".into();
        auth_res.response_status = Some(403);
        auth_res.response_body =
            Some(r#"{"error":"Forbidden: requires role 'admin' for tenant_id"}"#.into());
        assert!(is_anomaly_candidate(&auth_res));

        let mut schema_res = CaseExecutionResult::default();
        schema_res.status = "FAIL".into();
        schema_res.response_status = Some(422);
        schema_res.response_body =
            Some(r#"{"detail":[{"loc":["body","user_id"],"msg":"field required"}]}"#.into());
        assert!(is_anomaly_candidate(&schema_res));

        let mut pass_res = CaseExecutionResult::default();
        pass_res.status = "PASS".into();
        pass_res.response_status = Some(200);
        pass_res.response_body = Some(r#"{"status":"ok"}"#.into());
        assert!(!is_anomaly_candidate(&pass_res));
    }

    #[test]
    fn test_ooda_closed_loop_controller() {
        let mut observation = CaseExecutionResult::default();
        observation.status = "FAIL".into();
        observation.response_status = Some(500);
        observation.response_body =
            Some("SyntaxError: unterminated quoted string at or near 'admin'".into());
        let anomaly = detect_ooda_anomaly(&observation).expect("should detect SQL anomaly");
        assert_eq!(anomaly.anomaly_type, "sql_leak");
        let probe = synthesize_mutation_probe(&anomaly, "http://localhost:3000/api/users");
        assert!(probe.method == "GET" || probe.method == "POST");
    }

    #[test]
    fn test_ooda_anomaly_categorization_signatures() {
        // 1. sql_leak
        let mut sql_obs = CaseExecutionResult::default();
        sql_obs.status = "FAIL".into();
        sql_obs.response_status = Some(500);
        sql_obs.response_body = Some("pg::SQLException: column \"secret\" does not exist".into());
        let a = detect_ooda_anomaly(&sql_obs).unwrap();
        assert_eq!(a.anomaly_type, "sql_leak");

        // 2. authz_leak
        let mut auth_obs = CaseExecutionResult::default();
        auth_obs.status = "FAIL".into();
        auth_obs.response_status = Some(403);
        auth_obs.response_body =
            Some("Access Denied: missing required permission 'admin:read'".into());
        let a = detect_ooda_anomaly(&auth_obs).unwrap();
        assert_eq!(a.anomaly_type, "authz_leak");

        // 3. schema_leak
        let mut schema_obs = CaseExecutionResult::default();
        schema_obs.status = "FAIL".into();
        schema_obs.response_status = Some(422);
        schema_obs.response_body = Some(
            "{\"detail\":[{\"loc\":[\"body\",\"account_id\"],\"msg\":\"field required\"}]}".into(),
        );
        let a = detect_ooda_anomaly(&schema_obs).unwrap();
        assert_eq!(a.anomaly_type, "schema_leak");

        // 4. ssti_reflection
        let mut ssti_obs = CaseExecutionResult::default();
        ssti_obs.status = "FAIL".into();
        ssti_obs.response_status = Some(500);
        ssti_obs.response_body =
            Some("TemplateSyntaxError: unexpected char in render(template)".into());
        let a = detect_ooda_anomaly(&ssti_obs).unwrap();
        assert_eq!(a.anomaly_type, "ssti_reflection");

        // 5. canary_reflection
        let mut canary_obs = CaseExecutionResult::default();
        canary_obs.status = "FAIL".into();
        canary_obs.request_payload = Some("CANARY_TEST_XYZ".into());
        canary_obs.response_body = Some("<div>Hello CANARY_TEST_XYZ</div>".into());
        let a = detect_ooda_anomaly(&canary_obs).unwrap();
        assert_eq!(a.anomaly_type, "canary_reflection");
    }

    #[test]
    fn test_ooda_synthesize_mutation_probes_for_all_types() {
        let types = [
            "sql_leak",
            "authz_leak",
            "schema_leak",
            "ssti_reflection",
            "canary_reflection",
        ];
        for t in types {
            let anomaly = OodaAnomaly {
                anomaly_type: t.to_string(),
                dedup_key: format!("{t}:GET:/api/test:sig"),
                component: "/api/test".into(),
                method: "GET".into(),
                status_code: Some(500),
                signals: vec![t.to_string()],
                request_payload: None,
                evidence: "leak evidence".into(),
                body_excerpt: "leak excerpt".into(),
                hinted_params: vec!["param1".into()],
                hinted_routes: Vec::new(),
                reflection_signature: Some("canary_str".into()),
            };
            let probe = synthesize_mutation_probe(&anomaly, "http://localhost:3000");
            assert_eq!(probe.component, "/api/test");
            assert_eq!(probe.method, "GET");
            assert!(probe.payload.is_some());
        }
    }

    #[test]
    fn test_ooda_oscillation_damping() {
        let mut damper = OscillationDamper::new(2);
        let base_anomaly = OodaAnomaly {
            anomaly_type: "sql_leak".into(),
            dedup_key: "k".into(),
            component: "/api/items".into(),
            method: "GET".into(),
            status_code: Some(500),
            signals: vec!["sql_leak".into()],
            request_payload: None,
            evidence: "".into(),
            body_excerpt: "".into(),
            hinted_params: vec!["q".into()],
            hinted_routes: Vec::new(),
            reflection_signature: None,
        };
        let mut case = synthesize_mutation_probe(&base_anomaly, "http://localhost:3000");
        case.payload = Some("q=1".into());

        // 1. First probe accepted
        assert!(!damper.should_damp(&case));

        // 2. Exact same probe suppressed by oscillation damping
        assert!(damper.should_damp(&case));

        // 3. Different payload accepted (count = 2)
        case.payload = Some("q=2".into());
        assert!(!damper.should_damp(&case));

        // 4. Third distinct payload on same endpoint damped by endpoint cap (limit = 2)
        case.payload = Some("q=3".into());
        assert!(damper.should_damp(&case));
    }

    /// A 500 with no database vocabulary used to be labelled `sql_leak`, which then sent
    /// `' OR '1'='1--` at a crash that had never mentioned a database and wrote a SQL claim into
    /// the anomaly the lead and the LLM both read. The name has to mean what it gates on.
    #[test]
    fn a_plain_crash_is_not_reported_as_a_sql_leak() {
        let mut obs = CaseExecutionResult::default();
        obs.status = "FAIL".into();
        obs.response_status = Some(500);
        obs.component = "/api/orders".into();
        obs.method = "GET".into();
        obs.response_body =
            Some("Internal Server Error: NullPointerException at OrderService.submit".into());
        let a = detect_ooda_anomaly(&obs).expect("a 500 is still an anomaly worth one probe");
        assert_eq!(a.anomaly_type, "error_disclosure");
        assert!(
            !a.signals.iter().any(|s| s == "sql_leak"),
            "a label the evidence does not support still reached the lead: {:?}",
            a.signals
        );

        let probe = synthesize_mutation_probe(&a, "http://localhost:3000/api/orders");
        let payload = probe.payload.unwrap_or_default();
        assert!(
            !payload.contains("' OR '1'='1"),
            "an unlabelled crash must not be answered with a SQLi payload: {payload}"
        );
        assert!(
            !probe.title.to_lowercase().contains("sql"),
            "the title claims a sink the response never mentioned: {}",
            probe.title
        );
    }

    /// The converse, so the fix cannot become a blanket "never say sql_leak": real SQL vocabulary
    /// must still be named and must still earn the SQLi mutation probe.
    #[test]
    fn real_sql_vocabulary_still_labels_and_still_probes() {
        let mut obs = CaseExecutionResult::default();
        obs.status = "FAIL".into();
        obs.response_status = Some(500);
        obs.component = "/api/users".into();
        obs.method = "GET".into();
        obs.response_body =
            Some("psycopg2.errors.UndefinedColumn: column \"secret\" does not exist".into());
        let a = detect_ooda_anomaly(&obs).unwrap();
        assert_eq!(a.anomaly_type, "sql_leak");
        let probe = synthesize_mutation_probe(&a, "http://localhost:3000/api/users");
        assert!(probe.payload.unwrap_or_default().contains("' OR '1'='1"));
    }

    /// The `ssrf_oast` bug, made impossible rather than merely fixed.
    ///
    /// `OodaAnomaly.anomaly_type` never leaves this module: nothing in the tree serializes it
    /// (`OodaAnomaly` appears nowhere outside this file), so the orienter's label set and the
    /// decider's match arms are the entire vocabulary. A label the decider handles but the orienter
    /// can never emit is dead code that *reads* like coverage -- which is what `ssrf_oast` was, and
    /// it hid a second bug behind it: `oob_or_timing_signal` was gated on the same never-emitted
    /// code, so a confirmed callback never set that signal either.
    ///
    /// The check reads this module's own source rather than a hand-kept list, because a list is the
    /// thing that drifts. Both directions are pinned: no unmatched-but-emittable label may fall
    /// into the catch-all (asserted behaviourally below), and no decider arm may name a label the
    /// orienter cannot produce (asserted structurally here).
    #[test]
    fn no_decider_arm_names_a_label_the_orienter_can_never_emit() {
        let src = include_str!("react.rs");
        let decider_start = src
            .find("(technique, title, input_hint, payload, expected_behavior) = match anomaly")
            .expect("decider match block");
        let decider_body = &src[decider_start..];
        // Slice from just inside the outer `{` so depth 0 means "in a pattern".
        let open = decider_body
            .find(
                "as_str()
    {",
            )
            .or_else(|| decider_body.find("{"))
            .map(|i| i + decider_body[i..].find('{').unwrap())
            .expect("decider match braces");
        // The loop's arms are indented 8; the catch-all is the first such arm whose pattern is `_`.
        let catch_all = "\n        _ => {";
        let decider_end = decider_body
            .find(catch_all)
            .expect("decider catch-all arm: the loop's source layout changed");
        let arms = labels_from_match_patterns(&decider_body[open + 1..decider_end]);
        // A parse that silently finds nothing would make this test vacuously true, so require the
        // arms the module has today before trusting the comparison.
        assert!(
            arms.len() >= 8,
            "arm extraction found {arms:?}; the decider's shape changed and this test is now blind"
        );

        let ladder_start = src
            .find("let anomaly_type = if is_oob {")
            .expect("orienter label ladder");
        let ladder_end = ladder_start
            + src[ladder_start..]
                .find("let mut signals")
                .expect("end of label ladder");
        let emitted = labels_from_label_ladder(&src[ladder_start..ladder_end]);
        assert!(
            emitted.len() >= 9,
            "emitter extraction found {emitted:?}; the ladder's shape changed and this test is now blind"
        );

        for arm in &arms {
            assert!(
                emitted.iter().any(|e| e == arm),
                "the decider answers `{arm}`, which the orienter can never emit: dead code that \
                 reads like coverage. Either emit it from the ladder or drop the arm -- leaving it \
                 in place is how `ssrf_oast` survived while real callbacks went unanswered."
            );
        }
        // Every label the orienter emits must be either matched by an arm or sent to the catch-all
        // on purpose. Listed explicitly because "deliberate" has to be a decision rather than an
        // absent line: those two produce the *control* probe, whose question is whether the
        // deviation was input-dependent at all.
        let catch_all_labels = ["error_disclosure", "unknown_anomaly"];
        for label in &emitted {
            let covered =
                arms.iter().any(|a| a == label) || catch_all_labels.contains(&label.as_str());
            assert!(
                covered,
                "the orienter emits `{label}` and the decider has no arm for it, so it silently \
                 gets the control probe"
            );
        }
    }

    /// Labels matched by the decider's arms. Reads only match *patterns*, found by brace depth:
    /// a pattern sits directly inside the `match` block (depth 0), while an arm's body opens a
    /// block (depth 1) and is full of unrelated literals -- `"authz".to_string()`, `"critical"`,
    /// `"anon"`. Reading those as labels is exactly how this check would fire on the wrong thing.
    fn labels_from_match_patterns(match_block: &str) -> Vec<String> {
        // `match_block` is the text *inside* the outer braces of the decider's `match`.
        let mut out: Vec<String> = Vec::new();
        let chars: Vec<char> = match_block.chars().collect();
        let mut depth = 0usize;
        let mut i = 0;
        while i < chars.len() {
            match chars[i] {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                '"' if depth == 0 => {
                    let mut j = i + 1;
                    let mut cur = String::new();
                    while j < chars.len() && chars[j] != '"' {
                        if chars[j] == '\\' {
                            j += 2;
                            continue;
                        }
                        cur.push(chars[j]);
                        j += 1;
                    }
                    if is_label(&cur) && !out.contains(&cur) {
                        out.push(cur);
                    }
                    i = j;
                }
                _ => {}
            }
            i += 1;
        }
        out
    }

    /// Labels the ladder can assign: bare `"x"` returns/assignments, comments excluded because a
    /// comment that mentions a label is documentation, not an emitter.
    fn labels_from_label_ladder(text: &str) -> Vec<String> {
        let code: String = text
            .lines()
            .filter(|l| !l.trim().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        snake_literals(&code)
    }

    /// A failure label is one snake_case token: prose, formats and paths contain spaces or braces.
    fn is_label(s: &str) -> bool {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    }

    fn snake_literals(text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '"' {
                let mut j = i + 1;
                let mut cur = String::new();
                while j < chars.len() && chars[j] != '"' {
                    if chars[j] == '\\' {
                        j += 2;
                        continue;
                    }
                    cur.push(chars[j]);
                    j += 1;
                }
                // A label is one snake_case token; prose and formats contain spaces or `{}`.
                if is_label(&cur) && !out.contains(&cur) {
                    out.push(cur);
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
        out
    }

    /// A confirmed out-of-band callback used to be invisible to the orienter: it looked for a code
    /// called `ssrf_oast` that no judge has ever emitted (the code is `oast_callback`), and even as a
    /// generic oracle failure the anomaly was labelled from the *body*, so the one measured signal in
    /// the run was reported to the lead as a generic error. A callback must be named, and answered
    /// with a probe that carries this run's token.
    #[test]
    fn a_confirmed_callback_is_named_as_a_callback() {
        let mut obs = CaseExecutionResult::default();
        obs.status = "FAIL".into();
        // A 500 on purpose: the old ladder labelled by body first, so the callback lost to the crash.
        obs.response_status = Some(500);
        obs.component = "/api/fetch".into();
        obs.method = "POST".into();
        obs.response_body = Some("Internal Server Error while resolving upstream URL".into());
        obs.oracle = Some(OracleOutcome {
            verdict: Verdict::Fail,
            checks: vec![OracleCheck {
                code: "oast_callback".into(),
                verdict: Verdict::Fail,
                severity: None,
                detail: "out-of-band HTTP callback observed: GET /oast/ab12 from 10.0.0.5".into(),
            }],
            warnings: Vec::new(),
            exploratory: false,
        });
        let a = detect_ooda_anomaly(&obs).expect("a callback is the strongest signal there is");
        assert_eq!(a.anomaly_type, "oast_callback");
        // The `signals` list is what gets printed into the follow-up probe the lead reads. It was
        // gated on `ssrf_oast` -- the code no judge emits -- so a real callback left this empty of
        // any out-of-band marker even though the label above was correct.
        assert!(
            a.signals.iter().any(|x| x == "oob_or_timing_signal"),
            "a confirmed callback must be visible in the anomaly's own signals: {:?}",
            a.signals
        );

        let probe = synthesize_mutation_probe(&a, "http://localhost:3000/api/fetch");
        // The payload must be templated, not hardcoded: a token fixed at build time cannot be
        // attributed to this request, and a stale token proves nothing.
        assert!(
            probe
                .payload
                .as_deref()
                .is_some_and(|p| p.contains("{{readyhai:oob-token}}")),
            "the follow-up carries no per-run token: {:?}",
            probe.payload
        );
        assert!(
            matches!(probe.probe_oracle, Some(ProbeOracle::OastCallback { .. })),
            "an OOB follow-up without an OOB oracle cannot be judged: {:?}",
            probe.probe_oracle
        );
    }

    /// Blind differentials are measured, so they outrank body appearance too, and they must be
    /// answered with a blind pair the judge can evaluate rather than a quote-and-OR payload.
    #[test]
    fn a_blind_delta_is_answered_with_a_blind_pair() {
        let mut obs = CaseExecutionResult::default();
        obs.status = "FAIL".into();
        obs.response_status = Some(200);
        obs.component = "/api/search".into();
        obs.method = "GET".into();
        obs.response_body = Some("{\"hits\":12}".into());
        obs.oracle = Some(OracleOutcome {
            verdict: Verdict::Fail,
            checks: vec![OracleCheck {
                code: "blind_boolean_injection".into(),
                verdict: Verdict::Fail,
                severity: None,
                detail: "true/false pair produced a repeated length delta".into(),
            }],
            warnings: Vec::new(),
            exploratory: false,
        });
        let a = detect_ooda_anomaly(&obs).unwrap();
        assert_eq!(a.anomaly_type, "blind_boolean_injection");
        let probe = synthesize_mutation_probe(&a, "http://localhost:3000/api/search");
        let Some(ProbeOracle::BooleanDiff {
            baseline_payload,
            false_payload,
        }) = &probe.probe_oracle
        else {
            panic!(
                "expected a boolean differential, got {:?}",
                probe.probe_oracle
            );
        };
        // Unequal lengths make the whole differential meaningless, so this is the property that
        // decides whether the re-probe is evidence at all.
        assert_eq!(
            baseline_payload.chars().count(),
            false_payload.chars().count(),
            "true/false pair is not equal-length: {baseline_payload} vs {false_payload}"
        );
        assert!(
            !probe
                .payload
                .clone()
                .unwrap_or_default()
                .contains("' OR '1'='1")
        );

        // A payload that cannot be turned into a URL is dropped in silence by the validator, so the
        // pair is only evidence if it actually reaches the wire. Spaces in particular have to be
        // encoded, not merely tolerated.
        for payload in [
            probe.payload.clone().unwrap(),
            baseline_payload.clone(),
            false_payload.clone(),
        ] {
            let mut c = probe.clone();
            c.payload = Some(payload.clone());
            let spec = crate::agent::exec::build_request(&c, "http://localhost:9/")
                .unwrap_or_else(|e| panic!("payload never reaches the wire: {payload} -> {e}"));
            assert!(
                spec.url.contains('%') || !payload.contains(' '),
                "unencoded space in {payload}"
            );
        }
    }

    /// `unknown_anomaly` is the honest residual: a deviation with nothing interpretable in it.
    /// It gets a control probe (is the deviation input-dependent at all?), not an attack payload.
    #[test]
    fn an_unexplained_deviation_asks_a_question_instead_of_asserting_an_attack() {
        let mut obs = CaseExecutionResult::default();
        obs.status = "FAIL".into();
        // Not a 5xx, not a 403/422, no vocabulary: only the oracle's own fail-check fires.
        obs.response_status = Some(200);
        obs.component = "/api/status".into();
        obs.method = "GET".into();
        obs.response_body = Some("{\"health\":\"weird\"}".into());
        // The genuine residual: the judge recorded a server-side error on a *non*-5xx response, so no
        // status band, body vocabulary or oracle label explains it. Nothing here justifies an attack
        // payload, so the probe asks the only question still answerable over HTTP — is the deviation
        // input-dependent at all?
        obs.oracle = Some(OracleOutcome {
            verdict: Verdict::Fail,
            checks: vec![OracleCheck {
                code: "server_error".into(),
                verdict: Verdict::Fail,
                severity: None,
                detail: "the judge flagged a server-side error on a non-5xx response".into(),
            }],
            warnings: Vec::new(),
            exploratory: false,
        });
        let a = detect_ooda_anomaly(&obs).unwrap();
        assert_eq!(a.anomaly_type, "unknown_anomaly");
        let probe = synthesize_mutation_probe(&a, "http://localhost:3000/api/status");
        assert_eq!(probe.technique, "negative");
        assert!(!probe.input_hint.contains("SQL"));
        assert!(!probe.payload.unwrap_or_default().contains("--"));
    }
}
