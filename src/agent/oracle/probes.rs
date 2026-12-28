//! Specialized verification probes: boolean diff, time delay, SSTI, open redirect, OAST, GraphQL introspection, and DOM XSS.

use super::super::triage::severity_for;
use super::super::types::{PlannedCase, ProbeOracle};
use super::crlf;
use super::signatures::has_dom_xss_sink_flow;
use super::types::{Observation, OracleCheck, Severity, Technique, Verdict, chk};
use crate::llm::untrusted::redact_then_truncate;

/// The exploit-loop skill whose only OOB probe is an external-entity reference. Its callback is
/// graded `oast_xxe_oob` (High) instead of the shared `oast_callback` (Critical) — see the
/// `ev.oast_hit` arm below. Kept here because the judge is the consumer that must not drift from
/// the recipe; `exploit/tests.rs` pins it against the recipe's own `skill_id`.
pub(crate) const XXE_SKILL_ID: &str = "xxe-and-entity";

/// Normalize volatile digits and whitespace so timestamps/request IDs don't masquerade as boolean diffs.
pub(crate) fn normalize_diff_body(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(8192));
    let mut prev_space = false;
    for c in s.chars().take(8192) {
        if c.is_ascii_digit() {
            out.push('0');
            prev_space = false;
        } else if c.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    out
}

pub(crate) fn body_meaningfully_differs(
    status_a: u16,
    body_a: &str,
    status_b: u16,
    body_b: &str,
) -> bool {
    if status_a != status_b {
        return true;
    }
    let na = normalize_diff_body(body_a);
    let nb = normalize_diff_body(body_b);
    if na == nb {
        return false;
    }
    let max_len = na.len().max(nb.len());
    let delta = na.len().abs_diff(nb.len());
    if delta >= 24 && (delta * 100) >= max_len.saturating_mul(15) {
        return true;
    }
    let set_a: std::collections::HashSet<&str> = na
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        .collect();
    let set_b: std::collections::HashSet<&str> = nb
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 3)
        .collect();
    let union = set_a.union(&set_b).count();
    if union == 0 {
        return na != nb;
    }
    let inter = set_a.intersection(&set_b).count();
    (inter * 100) < (union * 80)
}

/// Why a response cannot be used as one side of a boolean/NoSQL differential, if it cannot.
///
/// sqlmap keeps its per-DBMS `NOSQL_ERRORS` table for exactly one purpose: `_isError()` makes the
/// comparator `return None` (`inject.py:422-438`), i.e. a driver error *disqualifies* a sample and
/// is never proof. The same polarity must apply to a crashed or blocked side, for a reason that is
/// arithmetic rather than taste: `body_meaningfully_differs` returns `true` for *any* status
/// mismatch, so a `CastError` 500 on the FALSE control "differs" from a 200 TRUE side exactly as
/// loudly as a genuine operator toggle does. Before this gate that was reported as
/// `blind_boolean_injection` at Critical, which is the flaw NoSQLMap (`delta >= 100` -> "Injection
/// works!") and Burp-NoSQLiScanner (which scores `status_code` as a varying attribute) are known
/// for. Measured on MongoDB 7: a real operator injection answers both sides with the *same* status
/// and no error text, while every refusal shape (CastError 500, "$in needs an array", a 429, a WAF
/// 403) differs in status or carries a driver signature.
fn unusable_differential_side(status: u16, body: &str) -> Option<&'static str> {
    if (500..=599).contains(&status) {
        return Some("server error");
    }
    // A rejection says nothing about the predicate. `400` is included (and `404` deliberately is
    // not): "Bad Request" is the server saying it could not parse the request, so the query layer
    // never ran and any difference belongs to the front-end. "Not Found" is an *answer about data*
    // -- an endpoint that 404s when a predicate matches nothing uses exactly the channel a real
    // differential needs, so excluding 404 would throw away true positives.
    if matches!(status, 400 | 401 | 403 | 429) {
        return Some(match status {
            400 => "request rejected as unparseable",
            429 => "rate limited",
            _ => "unauthenticated or forbidden",
        });
    }
    // Narrowed from sqlmap's MongoDB `NOSQL_ERRORS` alternatives, keeping the restraint that file
    // documents: driver-specific phrases only, never the bare word "Mongo" and never a generic
    // phrase such as "not allowed", which ordinary application copy contains. A 200 that embeds one
    // of these is a handler printing an exception rather than a query answering a predicate.
    const DB_ERROR_SIGNATURES: &[&str] = &[
        "mongoservererror",
        "mongoparseerror",
        "mongonetworkerror",
        "mongoruntimeerror",
        "mongobulkwriteerror",
        "mongowriteconcernerror",
        "mongoerror",
        "BSONError",
        "BSONTypeError",
        "mongooseerror",
        "casterror: cast to",
        "unknown operator: $",
        "unknown top level operator: $",
        "$in needs an array",
        "$nin needs an array",
        "regular expression is invalid",
        "uncaught mongodb",
        "net::redis::error",
        "err unknown command",
    ];
    let low = body.to_ascii_lowercase();
    let head = &low[..low.len().min(4096)];
    if DB_ERROR_SIGNATURES.iter().any(|sig| head.contains(sig)) {
        return Some("database error text");
    }
    // Driver names are matched case-sensitively to stay narrow (`BSONError`, not "bson error").
    if body.contains("BSONError") {
        return Some("database error text");
    }
    None
}

pub(crate) fn redirect_targets_host(location: &str, canary_host: &str) -> bool {
    let loc = location.trim();
    let needle = canary_host.to_ascii_lowercase();
    // Protocol-relative or backslash-prefixed bypasses (e.g. //canary.invalid or /\canary.invalid)
    let stripped = loc.trim_start_matches('/').trim_start_matches('\\');
    if let Ok(u) = reqwest::Url::parse(loc)
        && let Some(h) = u.host_str()
    {
        let h = h.to_ascii_lowercase();
        return h == needle || h.ends_with(&format!(".{needle}"));
    }
    if (loc.starts_with("//") || loc.starts_with("/\\"))
        && let Some(host_part) = stripped.split(['/', '?', '#']).next()
    {
        let h = host_part
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        return h == needle || h.ends_with(&format!(".{needle}"));
    }
    false
}

pub(crate) fn probe_oracle_checks(
    case: &PlannedCase,
    o: &Observation,
    _tech: Technique,
    checks: &mut Vec<OracleCheck>,
) {
    let Some(oracle_kind) = &case.probe_oracle else {
        return;
    };
    match oracle_kind {
        ProbeOracle::BooleanDiff { .. } => {
            let Some(ev) = o.probe else {
                checks.push(chk(
                    "blind_boolean_injection",
                    Verdict::Inconclusive,
                    None,
                    "boolean differential probe lacked baseline/control responses",
                ));
                return;
            };
            let (Some(base), Some(ctrl)) = (&ev.baseline, &ev.control) else {
                checks.push(chk(
                    "blind_boolean_injection",
                    Verdict::Inconclusive,
                    None,
                    "boolean differential probe lacked baseline or false control",
                ));
                return;
            };
            // The pair is only meaningful if all three replies actually answered the query. If any
            // side crashed, was blocked, or printed a driver exception, the differential is *not
            // evaluated*: calling it a differential manufactures critical false positives out of
            // `CastError`s, and calling it a pass would imply coverage that was never measured. So
            // the verdict is Inconclusive, with a reason that names the failing side.
            let unexamined = [
                ("true", o.status, o.body),
                ("false", ctrl.status, &ctrl.body),
                ("baseline", base.status, &base.body),
            ]
            .into_iter()
            .find_map(|(side, status, body)| {
                unusable_differential_side(status, body).map(|why| (side, status, why))
            });
            if let Some((side, status, why)) = unexamined {
                checks.push(chk(
                    "boolean_differential_unevaluated",
                    Verdict::Inconclusive,
                    None,
                    format!(
                        "the {side} side of the pair returned HTTP {status} ({why}), so the true/false comparison could not be made: the endpoint was not tested for boolean injection, which is not the same as proven safe"
                    ),
                ));
                return;
            }
            let true_vs_false =
                body_meaningfully_differs(o.status, o.body, ctrl.status, &ctrl.body);
            let true_matches_base =
                !body_meaningfully_differs(base.status, &base.body, o.status, o.body);
            let true_returns_more = (200..300).contains(&o.status)
                && (o.status != ctrl.status || o.body.len() > ctrl.body.len().saturating_add(20));
            if true_vs_false && (true_matches_base || true_returns_more) {
                checks.push(chk(
                    "blind_boolean_injection",
                    Verdict::Fail,
                    Some(severity_for("blind_boolean_injection", Technique::Injection)),
                    format!(
                        "true predicate (HTTP {}, {}B) diverged meaningfully from false control (HTTP {}, {}B)",
                        o.status,
                        o.body.len(),
                        ctrl.status,
                        ctrl.body.len()
                    ),
                ));
            } else {
                checks.push(chk(
                    "blind_boolean_injection",
                    Verdict::Pass,
                    None,
                    "true and false predicates did not induce a boolean response divergence",
                ));
            }
        }
        ProbeOracle::TimeDelay { min_delay_ms, .. } => {
            let Some(base) = o.probe.and_then(|ev| ev.baseline.as_ref()) else {
                checks.push(chk(
                    "blind_time_injection",
                    Verdict::Inconclusive,
                    None,
                    "time-delay probe lacked baseline latency measurement",
                ));
                return;
            };
            let required_delta = ((*min_delay_ms) * 3) / 4;
            if o.latency_ms >= *min_delay_ms
                && o.latency_ms >= base.latency_ms.saturating_add(required_delta)
            {
                checks.push(chk(
                    "blind_time_injection",
                    Verdict::Fail,
                    Some(severity_for("blind_time_injection", Technique::Injection)),
                    format!(
                        "delayed payload took {}ms vs {}ms baseline (threshold {}ms)",
                        o.latency_ms, base.latency_ms, min_delay_ms
                    ),
                ));
            } else {
                checks.push(chk(
                    "blind_time_injection",
                    Verdict::Pass,
                    None,
                    format!(
                        "response latency ({}ms) remained within baseline ({}ms + <{}ms)",
                        o.latency_ms, base.latency_ms, required_delta
                    ),
                ));
            }
        }
        ProbeOracle::Ssti { expected_eval } => {
            let literal_in_payload = case
                .payload
                .as_deref()
                .is_some_and(|p| p.contains(expected_eval.as_str()));
            let in_baseline = o
                .probe
                .and_then(|ev| ev.baseline.as_ref())
                .is_some_and(|b| b.body.contains(expected_eval.as_str()));
            if !expected_eval.is_empty()
                && !literal_in_payload
                && !in_baseline
                && o.body.contains(expected_eval.as_str())
            {
                checks.push(chk(
                    "ssti",
                    Verdict::Fail,
                    Some(severity_for("ssti", Technique::Injection)),
                    format!(
                        "template expression evaluated server-side (rendered '{}')",
                        expected_eval
                    ),
                ));
            } else {
                checks.push(chk(
                    "ssti",
                    Verdict::Pass,
                    None,
                    "template expression was not evaluated server-side",
                ));
            }
        }
        ProbeOracle::OpenRedirect { canary_host } => {
            let loc = o
                .headers
                .iter()
                .find(|(k, _)| k == "location")
                .map(|(_, v)| v.as_str());
            if (300..=399).contains(&o.status)
                && let Some(loc_val) = loc
                && redirect_targets_host(loc_val, canary_host)
            {
                checks.push(chk(
                    "open_redirect",
                    Verdict::Fail,
                    Some(severity_for("open_redirect", Technique::Negative)),
                    format!(
                        "HTTP {} Location redirects to untrusted host '{canary_host}'",
                        o.status
                    ),
                ));
            } else {
                checks.push(chk(
                    "open_redirect",
                    Verdict::Pass,
                    None,
                    "response does not redirect to attacker-controlled origin",
                ));
            }
        }
        ProbeOracle::OastCallback { skill, .. } => {
            let Some(ev) = o.probe else {
                checks.push(chk(
                    "oast_callback",
                    Verdict::Inconclusive,
                    None,
                    "OAST callback evidence not collected",
                ));
                return;
            };
            if ev.oast_unavailable {
                checks.push(chk(
                    "oast_callback",
                    Verdict::Inconclusive,
                    None,
                    "OAST callback listener unavailable during execution",
                ));
            } else if ev.oast_placeholder_unsubstituted {
                checks.push(chk(
                    "oast_callback",
                    Verdict::Inconclusive,
                    None,
                    "OAST callback token never left this process: the placeholder was \
                     still present in the request that was sent",
                ));
            } else if let Some(why) = &ev.oast_unreachable {
                // Before this arm existed the fall-through below answered this case with
                // `Pass("no out-of-band callback received")`: a remote target being unable to dial
                // our loopback listener was recorded as *evidence of absence*, so every blind SSRF
                // on a non-local target was silently cleared. Absence of an observable signal is
                // not absence of the defect.
                checks.push(chk(
                    "oast_callback",
                    Verdict::Inconclusive,
                    None,
                    redact_then_truncate(why, 240),
                ));
            } else if ev.oast_hit {
                let detail = ev
                    .oast_detail
                    .as_deref()
                    .unwrap_or("callback received on OAST listener");
                // The evidence class decides the id, and the id decides the severity. An
                // `OastHit` is only the inbound request (path + token); the judge can never see
                // what the target read, so it cannot distinguish "target fetched an attacker URL"
                // from "target handed the attacker internal content". That is why the producer of
                // the probe is the discriminator: the XXE recipe's callback proves external-entity
                // resolution and nothing more, so it grades `oast_xxe_oob` (High). Every other
                // producer keeps the shared `oast_callback` id, byte-identical, Critical.
                let (code, reason) = if skill.as_deref() == Some(XXE_SKILL_ID) {
                    (
                        "oast_xxe_oob",
                        "out-of-band external-entity resolution observed (callback request only; \
                         response content not observable): ",
                    )
                } else {
                    ("oast_callback", "out-of-band HTTP callback observed: ")
                };
                checks.push(chk(
                    code,
                    Verdict::Fail,
                    Some(severity_for(code, Technique::Injection)),
                    format!("{reason}{detail}"),
                ));
            } else {
                checks.push(chk(
                    "oast_callback",
                    Verdict::Pass,
                    None,
                    "no out-of-band callback received",
                ));
            }
        }
        ProbeOracle::ExcessiveDataExposure => {}
        // GraphQL is judged in its own module because the soundness rules there (a schema must be
        // *returned* to count, a refusal is only credible next to an executability control, a field
        // suggestion needs the field to resolve) do not fit this file's size convention.
        ProbeOracle::GraphqlIntrospection
        | ProbeOracle::GraphqlSchemaDisclosure { .. }
        | ProbeOracle::GraphqlCapability { .. } => {
            super::graphql::graphql_check(case, o, checks);
        }
        ProbeOracle::CrlfHeaderInjection { .. } => {
            crlf::crlf_header_injection_check(case, o, checks);
        }
        ProbeOracle::DomXss { .. } => {
            if let Some(evidence) = has_dom_xss_sink_flow(o.body) {
                checks.push(chk(
                    "dom_xss",
                    Verdict::Fail,
                    Some(Severity::High),
                    format!("untrusted DOM source flows into dangerous sink: {evidence}"),
                ));
            } else {
                checks.push(chk(
                    "dom_xss",
                    Verdict::Pass,
                    None,
                    "no untrusted DOM source-to-sink flow detected in HTML/script response",
                ));
            }
        }
    }
}
