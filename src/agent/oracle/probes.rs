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

/// How many characters of each body `normalize_diff_body` (and therefore `body_meaningfully_differs`)
/// actually reads. Exported as a named constant rather than left inline because the guard in
/// `probe_oracle_checks` must compare body size against the *same* number: a differential whose body
/// exceeds this window has bytes the comparator never looked at, and install-16 showed what a second,
/// private literal does to two halves of one judgement.
pub(crate) const DIFF_BODY_WINDOW: usize = 8192;

/// Normalize volatile digits and whitespace so timestamps/request IDs don't masquerade as boolean diffs.
pub(crate) fn normalize_diff_body(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(DIFF_BODY_WINDOW));
    let mut prev_space = false;
    for c in s.chars().take(DIFF_BODY_WINDOW) {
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
    // Clip by *character*, not byte: `&low[..4096]` panics when byte 4096 lands inside a multibyte
    // character, which is ordinary content (a curly apostrophe, an em dash, any CJK), and this runs for
    // every side of every boolean differential — under `run_guarded` that means a whole failed run.
    let head: String = low.chars().take(4096).collect();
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
            // `body_meaningfully_differs` reads at most `DIFF_BODY_WINDOW` characters of each body.
            // A `true` answer is a *positive* witness (a difference seen inside the window means the
            // bodies really do differ), so a confirmation never rests on unread bytes: it is already
            // witnessed by a within-window divergence. A `false` answer is the opposite — it only
            // says the compared prefixes agreed — so it may not be recorded as "did not diverge" when
            // a body ran past the window. `compared_wholly` is exactly where that asymmetry bites and
            // the size is still known here: the full bodies are in hand, so this is a comparison
            // window we chose, not a transport limit. Refusal posture is the same as the error-side
            // gate below. The full reasoning is in the `else if !compared_wholly` arm.
            let compared_wholly = [o.body, &ctrl.body, &base.body]
                .into_iter()
                .all(|b| b.chars().count() <= DIFF_BODY_WINDOW);
            let true_vs_false =
                body_meaningfully_differs(o.status, o.body, ctrl.status, &ctrl.body);
            // `true_matches_base` is where the direction asymmetry bites a *positive* leg, and it is
            // easy to read backwards: `!meaningfully_differs` is not "equals the baseline", it is "what
            // the comparator read agreed", and past the window that is a `false` answer being consumed
            // as a `true` one. So this leg may only carry a confirmation when the compared bodies were
            // wholly read. `true_returns_more` needs no gate and is left alone on purpose: `a.len() >
            // b.len() + 20` can only hold if b stopped below the read cap on its own (a length above
            // the cap would make b the larger side), so it witnesses a real size difference. Note the
            // gate also buys transport completeness for free: chars() <= 8192 bounds a UTF-8 body at 4
            // bytes per character, so 32768 bytes, which is under the 65536-byte read cap — a wholly
            // compared body cannot have been cut short in transit.
            let true_matches_base = compared_wholly
                && !body_meaningfully_differs(base.status, &base.body, o.status, o.body);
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
            } else if !compared_wholly {
                // Same posture as the error-side gate directly above: an unmeasured differential is
                // disclosed as unevaluated, never recorded as a pass, because a `Pass` is what a
                // report later summarizes as "tested, not vulnerable".
                checks.push(chk(
                    "boolean_differential_unevaluated",
                    Verdict::Inconclusive,
                    None,
                    format!(
                        "a side of the pair is longer than the {}-character window the boolean                          comparator reads, so agreement here only says the compared prefixes                          agreed: this endpoint was not tested for boolean injection, which is not                          the same as proven safe",
                        DIFF_BODY_WINDOW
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
        | ProbeOracle::GraphqlCapability { .. }
        | ProbeOracle::GraphqlFieldAuthority => {
            super::graphql::graphql_check(case, o, checks);
        }
        ProbeOracle::CrlfHeaderInjection { .. } => {
            crlf::crlf_header_injection_check(case, o, checks);
        }
        ProbeOracle::DefaultSecretDifferential {
            header_name,
            default_value,
            source,
            ..
        } => {
            default_secret_check(case, o, header_name, default_value, source, checks);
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
        ProbeOracle::GhostcatDifferential { probe_path, .. } => {
            ghostcat_check(case, o, probe_path, checks);
        }
        ProbeOracle::CacheKeyScope => {
            cache_key_scope_check(case, o, checks);
        }
    }
}

/// Judge the cache key-scope differential.
///
/// The claim this can honestly make is a **precondition**, never a poisoning: "this cache's key
/// excludes the query string", proved by a cache HIT that answered a URL nobody ever requested with
/// the same bytes as an earlier different URL. That is the fact every query-string cache-poisoning
/// advisory is built on, and it is strictly weaker than "content can be swapped", which needs an
/// attacker-controlled input shown to change the served bytes — a different experiment this module
/// deliberately does not run (sending poison is how a detector becomes an incident).
///
/// `control_agrees` narrows the wording, exactly as `oracle::cache::key_scope_verdict` documents:
/// when the bare path answered with *different* bytes the resource is known to respond to its query
/// string, so the identical buster pair is unambiguously a caching artefact; when the bare path
/// answered with the *same* bytes, all three shared one entry — which is what whole-query exclusion
/// looks like, and also what an origin that ignores unknown parameters looks like for a static body.
/// Both are reported at Medium (the key is demonstrably narrower than the URL), but only the first
/// says "the resource varies with its query string", and neither ever says "poisoned".
fn cache_key_scope_check(case: &PlannedCase, o: &Observation, checks: &mut Vec<OracleCheck>) {
    use crate::agent::oracle::cache::{CACHE_KEY_IGNORES_QUERY_CODE, KeyScope, key_scope_verdict};

    let path = case.component.split(['?', '#']).next().unwrap_or("");
    let Some(ev) = o.probe else {
        checks.push(chk(
            CACHE_KEY_IGNORES_QUERY_CODE,
            Verdict::Inconclusive,
            None,
            "the key-scope differential recorded no legs at all, so this route's cache key was not \
             measured; that is not a clean result",
        ));
        return;
    };
    let Some(probe) = &ev.key_scope else {
        checks.push(chk(
            CACHE_KEY_IGNORES_QUERY_CODE,
            Verdict::Inconclusive,
            None,
            "the key-scope differential did not complete on {path}: the legs that answered are not \
             enough to make a key claim, and an unfinished probe refutes nothing",
        ));
        return;
    };
    match key_scope_verdict(probe) {
        KeyScope::IgnoresQuery {
            bytes,
            hit_evidence,
            control_agrees,
        } => {
            let corroboration = if control_agrees {
                "The unparameterised request received the same bytes, which is what whole-query \
                 exclusion (the most common key transformation) looks like — all three URLs share \
                 one path-only entry. It is also consistent with an origin that ignores unknown \
                 parameters for a static body, so this finding claims the key excludes the \
                 parameter, and nothing more."
            } else {
                "The unparameterised request received different bytes, so the resource \
                 demonstrably responds to its query string and the identical buster pair is a \
                 caching artefact rather than an origin that never varies."
            };
            checks.push(chk(
                CACHE_KEY_IGNORES_QUERY_CODE,
                Verdict::Fail,
                Some(severity_for(CACHE_KEY_IGNORES_QUERY_CODE, Technique::Authz)),
                format!(
                    "{path} answered two different query strings with byte-identical {bytes}-byte \
                     bodies, and the second arrived from a cache entry (`{hit_evidence}`). The \
                     second buster was a freshly generated value no visitor had ever requested, so \
                     under correct keying its URL designates a cold object that cannot be answered \
                     from an entry — the hit is only possible because the key omits that \
                     parameter. {corroboration} This is the precondition for query-string cache \
                     poisoning (web cache poisoning/deception), not a demonstration of it: nothing \
                     here wrote to the cache and no content was swapped."
                ),
            ));
        }
        KeyScope::QueryKeyed => checks.push(chk(
            CACHE_KEY_IGNORES_QUERY_CODE,
            Verdict::Pass,
            None,
            format!(
                "{path} answered the two cache-busting query strings with different bodies, so \
                 that part of the query reaches the origin and is part of the cache key: this \
                 route is not exposed to the query-string key-scope defect"
            ),
        )),
        KeyScope::Unevaluable(why) => {
            checks.push(chk(
                CACHE_KEY_IGNORES_QUERY_CODE,
                Verdict::Inconclusive,
                None,
                format!("{path}: {why}"),
            ));
        }
    }
}

/// Judge the Ghostcat (CVE-2020-1938) AJP include differential.
///
/// Three legs over a raw TCP socket, recorded in `o.probe`'s `ghostcat` evidence: the bare
/// forward (baseline), the include of the *serve path itself* (control), and the include of
/// `probe_path` (primary). The claim this reads is narrow on purpose: an unauthenticated
/// include-read of a webapp-local protected resource that the same box's HTTP transport
/// refuses. It is **not** a claim about host-wide file read — on the stock default servlet a
/// path traversal normalizes to null (measured), so the finding must never say
/// "arbitrary file is readable".
///
/// The truth table, and why every leg matters:
/// * all three legs present, baseline and control sensitive-free, primary 2xx with
///   protected-descriptor content, and primary *byte-different* from baseline -> **Fail**
///   (the include attribute is what changed the answer, on a channel HTTP answers 404/400);
/// * any leg never answered (port refused the connection, budget refused the leg,
///   unparseable reply) -> **Inconclusive**, naming the leg. A refused port is the stock
///   patched default (connector closed): "not measured", never "clean".
/// * every leg refused 403 (including the attribute-free baseline) -> **Inconclusive**
///   "connector refuses all attributes (secret/patched default)": the connector is
///   configured to reject untrusted forwards wholesale, which is *not* this defect.
/// * baseline and control 2xx, primary 403 -> **Inconclusive** "attributes refused: the
///   ordering/allowedRequestAttributes default policy was honoured": the connector is open
///   *and patched*. This is the patched-while-open answer, and it must be neither a finding
///   nor a "Pass — not vulnerable": it is a statement about the connector's attribute
///   policy, verified on this target.
/// * control itself leaks -> **Inconclusive** "the control leg also returned
///   descriptor-shaped content": the endpoint leaks over AJP regardless of the include,
///   so the difference cannot be attributed to the probe.
use crate::agent::exec::ajp::AjpLeg;

/// A leg that cannot participate in the comparison: it never produced a parsed reply because
/// the connection refused (port closed), the budget refused the leg, or the reply would not
/// parse within the response cap. A missing leg is what turns a measurement into a "not
/// evaluated": naming which leg it was is what keeps the note honest.
fn leg_missing(name: &str, leg: &Option<AjpLeg>) -> Option<String> {
    match leg {
        Some(l) if l.transport.is_none() => None,
        Some(l) => Some(format!(
            "the {name} leg: {}",
            l.transport.as_deref().unwrap_or("not recorded")
        )),
        None => Some(format!("the {name} leg: not recorded")),
    }
}

/// The recorded head of a leg reads as a protected webapp-local descriptor: the
/// characteristic opening bytes of a `WEB-INF`/`META-INF` XML document (a `web-app` or
/// `web-fragment` root, or a `META-INF` manifest). Structural, not a filename match — the
/// fixture defines the exact bytes and this marker must hold for a real `web.xml` the same
/// way. Deliberately *not* host-path-shaped (`/etc/`, `C:\`): on this transport the finding
/// is a webapp-local descriptor read, and a traversal normalizes to null on the stock
/// default servlet, so a claim about the wider filesystem could not be supported here.
fn protected_descriptor(leg: &AjpLeg) -> bool {
    let head = leg.first_bytes.to_ascii_lowercase();
    let starts_xml = head.trim_start().starts_with("<?xml");
    let names_root = [
        "<web-app",
        "web-fragment",
        "manifest",
        "meta-inf",
        "web-inf",
    ]
    .iter()
    .any(|m| head.contains(m));
    (200..300).contains(&leg.status) && starts_xml && names_root
}

fn ghostcat_check(
    case: &PlannedCase,
    o: &Observation,
    probe_path: &str,
    checks: &mut Vec<OracleCheck>,
) {
    let Some(ev) = o.probe.and_then(|e| e.ghostcat.as_ref()) else {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            "the Ghostcat include differential produced no recorded legs; class not evaluated \
             (not a clean result)",
        ));
        return;
    };
    ghostcat_differential(case, ev, probe_path, checks);
}

/// The truth table. `ghostcat_check` is the entry point; this is the comparison itself, so
/// the "no legs at all" arm can stay a one-liner.
///
/// Rules, in the order they are decided (every non-`Fail` arm is `Inconclusive` unless the
/// refusal that produced it was itself the measurement — see the `Pass` arm's condition):
///
/// 1. any leg missing or unparsed → Inconclusive, naming the leg;
/// 2. all three legs 403 → Inconclusive: wholesale attribute rejection (secret / closed
///    attribute pattern) is patch *status*, not this defect and not a clean claim;
/// 3. baseline 2xx + control 2xx + primary 403 → Inconclusive: open-but-patched;
/// 4. control leaks descriptor bytes the baseline did not → Inconclusive: leaking over the
///    side channel regardless of the include path, so the delta is unattributable;
/// 5. baseline not a clean 2xx → Inconclusive: there is no clean base to diff against;
/// 6. primary 2xx + descriptor-shaped + byte-different from baseline → **Fail**, High;
/// 7. primary not 2xx → Inconclusive. This is doctrine R3: an error leg (a traversal that
///    normalizes to null, a refused attribute, a container exception — all measured shapes in
///    `G13-AJP-EVIDENCE.md` §5/§6, all 500) must never be read as "clean";
/// 8. primary 2xx, byte-identical to baseline → Inconclusive: the attribute had no observable
///    effect, so "refused" and "served nothing" are indistinguishable from this transport;
/// 9. the single `Pass` arm: primary 2xx, ordinary content, bytes *different* from the
///    attribute-free baseline — the include was observably performed and returned nothing
///    protected.
fn ghostcat_differential(
    case: &PlannedCase,
    ev: &crate::agent::exec::ajp::AjpEvidence,
    probe_path: &str,
    checks: &mut Vec<OracleCheck>,
) {
    use super::types::Technique;
    // A differential with a missing leg is an unevaluated differential, named by the leg:
    // port refused (connector closed), budget refused, unparseable reply.
    for (name, leg) in [
        ("baseline", &ev.baseline),
        ("control", &ev.control),
        ("primary", &ev.primary),
    ] {
        let Some(why) = leg_missing(name, leg) else {
            continue;
        };
        let note = if why.contains("refused")
            || why.to_lowercase().contains("denied")
            || why.starts_with("connect")
        {
            format!(
                "{why}: the connector did not answer this leg, which is the stock patched \
                 default (connector closed) or a budget/transport refusal, and the class was \
                 not evaluated on this target (not a clean result)"
            )
        } else {
            format!(
                "{why}: a three-way differential with an absent leg cannot be attributed, so \
                 the class was not evaluated on this target (not a clean result). The target \
                 did answer {method} on its AJP connector, which is what these legs measured.",
                method = case.method,
            )
        };
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            note,
        ));
        return;
    }
    // Every leg is present — the loop above returned otherwise. The `let … else` restates
    // that as a *refusal to judge* rather than a panic in a shipped binary.
    let (Some(baseline), Some(control), Some(primary)) = (
        ev.baseline.as_ref(),
        ev.control.as_ref(),
        ev.primary.as_ref(),
    ) else {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            "a leg the differential needs is absent; class not evaluated (not a clean result)",
        ));
        return;
    };

    // Rule 2. Every leg refused 403, including the attribute-free baseline: the connector
    // rejects untrusted forwards wholesale (AjpSecret or a closed attribute policy). This is
    // a patch status, not this defect.
    if [baseline, control, primary].iter().all(|l| l.status == 403) {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            "all three legs were refused HTTP 403, including the attribute-free baseline: the \
             connector rejects untrusted forwards wholesale (secret or closed attribute \
             policy); this is a patch-status reading, not the include-read defect, and not a \
             'clean' claim",
        ));
        return;
    }
    // Rule 3. Patched-while-open: the connector is reachable and answers the bare forward, but
    // the include attribute is specifically refused. The ordered allowedRequestAttributesPattern
    // default policy honoured the refusal. Neither a finding nor a Pass.
    if (200..300).contains(&baseline.status)
        && (200..300).contains(&control.status)
        && primary.status == 403
    {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            format!(
                "attributes refused: the baseline (HTTP {b}) and the control (HTTP {c}) \
                 answered 2xx but the include leg of {p} was refused HTTP 403 — the ordered \
                 default policy honoured the refusal, so the connector is open while patched \
                 (verified on this target; not a finding and not a 'clean' claim)",
                b = baseline.status,
                c = control.status,
                p = probe_path,
            ),
        ));
        return;
    }
    // Rule 4. The control must not leak: if including the served path itself already returns
    // descriptor-shaped content, the endpoint is leaking over the side channel regardless of
    // the include attribute, so the primary's difference cannot be attributed to the probe.
    if protected_descriptor(control) && !protected_descriptor(baseline) {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            "the control leg (include of the served path itself) also returned \
             descriptor-shaped content while the attribute-free baseline did not: the endpoint \
             is leaking over the AJP side channel regardless of the include path, so the \
             differential cannot be attributed to the include probe",
        ));
        return;
    }
    // Rule 5. The baseline is the only clean comparison a content difference can be attributed
    // against. A baseline that itself reads descriptor-shaped, or that did not answer ordinary
    // 2xx, leaves no clean base: the read cannot be attributed to the include.
    if !((200..300).contains(&baseline.status) && !protected_descriptor(baseline)) {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            format!(
                "the baseline leg (HTTP {b}, {bl}B) is not a clean ordinary answer to an \
                 attribute-free AJP forward, so the include leg's content cannot be attributed \
                 to the include attribute",
                b = baseline.status,
                bl = baseline.body_len,
            ),
        ));
        return;
    }
    // Rule 6 — the finding. baseline clean, control clean, primary 2xx with protected-descriptor
    // content that is not the baseline's bytes. High, not Critical: the leaked scope is
    // webapp-local descriptors and config — not the host's filesystem, which a path traversal
    // from this transport normalizes to null on the stock default servlet (measured against the
    // product, `G13-AJP-EVIDENCE.md` §6).
    // `protected_descriptor` already requires 2xx, so a descriptor-shaped leg never needs a
    // second status test, and a descriptor-shaped leg can never be byte-identical to a
    // baseline that rule 5 already accepted as *not* descriptor-shaped. Both were dead arms;
    // they are recorded here as reasoning instead of living as unreachable code.
    if protected_descriptor(primary) && primary.body_sha256 != baseline.body_sha256 {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Fail,
            Some(severity_for("ajp_include_file_read", Technique::Authz)),
            format!(
                "the AJP include leg returned the webapp-local protected resource {p} \
                 (HTTP {s}, {l}B) while the attribute-free baseline (HTTP {b}, {bl}B) and the \
                 include-of-self control (HTTP {c}, {cl}B) did not; the read is unauthenticated, \
                 over a side channel on a port the target's HTTP surface does not serve",
                p = probe_path,
                s = primary.status,
                l = primary.body_len,
                b = baseline.status,
                bl = baseline.body_len,
                c = control.status,
                cl = control.body_len,
            ),
        ));
        return;
    }
    // Rule 7 (doctrine R3). An error or a refusal is not a clean result. The measured non-2xx
    // answers on this transport are the normalized-to-null traversal refusals and the 500s of
    // §5/§6 of the evidence file, plus the 403s handled explicitly above; none of them shows
    // the include being honoured, so none of them may be reported as "no descriptor read,
    // clean". Descriptor-shaped bytes arriving on an error status land here too: on this
    // transport a body is only *served* when the status says it is.
    if !(200..300).contains(&primary.status) {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            format!(
                "the include leg of {p} answered HTTP {s}, not 2xx, and no descriptor was \
                 served on a 2xx answer: on this transport a refusal or a container error does \
                 not show the include being honoured, so the class was not evaluated on this \
                 target (not a clean result)",
                p = probe_path,
                s = primary.status,
            ),
        ));
        return;
    }
    // Rule 7's sibling: descriptor-shaped bytes on a 2xx that are byte-identical to a baseline
    // rule 5 accepted as *not* descriptor-shaped cannot both be true, so this is only reachable
    // with a leg the recording step mislabelled. It is reported as unconfirmed, never as Fail.
    if protected_descriptor(primary) {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            format!(
                "the include leg of {p} returned descriptor-shaped 2xx content whose recorded \
                 digest is identical to the baseline's, which the baseline's own shape rules \
                 out: the differential is present but unconfirmed, so it is reported as \
                 inconclusive rather than as a read",
                p = probe_path,
            ),
        ));
        return;
    }
    // Rule 8. 2xx, non-descriptor, byte-identical to the attribute-free baseline: the attribute
    // had no observable effect. "Refused" and "served nothing" are indistinguishable here, so
    // the clean claim would be unsupported.
    if primary.body_sha256 == baseline.body_sha256 {
        checks.push(chk(
            "ajp_include_file_read",
            Verdict::Inconclusive,
            None,
            format!(
                "the include leg of {p} answered HTTP {s} with bytes identical to the \
                 attribute-free baseline: the include attribute had no observable effect, so \
                 this measurement cannot distinguish 'attribute refused' from 'include served \
                 nothing'; class not evaluated (not a clean result)",
                p = probe_path,
                s = primary.status,
            ),
        ));
        return;
    }
    // Rule 9 — the only Pass. 2xx, observably not the baseline's bytes, and nothing
    // protected-descriptor-shaped. The clean side of the fixture lands here.
    checks.push(chk(
        "ajp_include_file_read",
        Verdict::Pass,
        None,
        format!(
            "the include leg of {p} answered HTTP {s} with {l}B of ordinary content — not the \
             attribute-free baseline's bytes and not protected-descriptor shaped — so the \
             container performed the include and served no webapp-local descriptor on this \
             target",
            p = probe_path,
            s = primary.status,
            l = primary.body_len,
        ),
    ));
}

/// Judge the vendor-default shared-secret differential. Three requests, three observations:
/// the unauthenticated baseline must **refuse** (401/403), the primary carrying the vendor's
/// published default must return a 2xx with a body, and the wrong-value control (same header,
/// one mutated character) must **refuse** too. Only the conjunction separates "this deployment
/// left the factory credential on" from "this route is simply public" (baseline 2xx), "the
/// secret rotates on real auth material and any random value would pass" (control 2xx), or
/// "nothing was served here" (404/405/410/429/5xx on any side). Every other combination is
/// Inconclusive, and a non-Fail is never a clean result: the refusals that make the class
/// passable must have actually been exercised.
fn default_secret_check(
    case: &PlannedCase,
    o: &Observation,
    header_name: &str,
    default_value: &str,
    source: &str,
    checks: &mut Vec<OracleCheck>,
) {
    let Some(ev) = o.probe else {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            "default-shared-secret probe lacked baseline/control responses",
        ));
        return;
    };
    let (Some(base), Some(ctrl)) = (&ev.baseline, &ev.control) else {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            "default-shared-secret probe lacked the unauthenticated baseline or the wrong-value control",
        ));
        return;
    };
    let refused = |s: u16| matches!(s, 401 | 403);
    let ok = |s: u16| (200..=299).contains(&s);

    // A side answered with something that is not an authorization answer at all. Naming the
    // side is what turns "not measured" into something a reader can act on, mirroring
    // `boolean_differential_unevaluated`: an unevaluated differential must never read as a
    // refutation of the class.
    let unexamined = [
        ("unauthenticated baseline", base.status),
        ("default-secret request", o.status),
        ("wrong-value control", ctrl.status),
    ]
    .into_iter()
    .find_map(|(side, status)| match status {
        404 | 405 | 410 | 429 | 500..=599 => Some((side, status)),
        _ => None,
    });
    if let Some((side, status)) = unexamined {
        checks.push(chk(
            "default_secret_differential_unevaluated",
            Verdict::Inconclusive,
            None,
            format!(
                "the {side} answered HTTP {status}, which is not an authorization answer: the \
                 shared-secret comparison could not be made on {}, so this route was not tested \
                 for a vendor-default bypass, which is not the same as proven safe",
                case.component.split(['?', '#']).next().unwrap_or("")
            ),
        ));
        return;
    }

    if ok(base.status) {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            format!(
                "the route answered HTTP {} with no credentials at all, so there is no access \
                 control for a default secret to bypass here; whether the header is honoured is \
                 unobservable on an already-public route (missing authentication is a different \
                 class, judged by `authz`)",
                base.status
            ),
        ));
        return;
    }
    if !refused(base.status) {
        // e.g. a 3xx that is not a 401/403 denial: no refusal was observed, so the bypass
        // comparison has no reference point.
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            format!(
                "the unauthenticated baseline answered HTTP {}; only a 401/403 establishes that \
                 the route guards access, so no claim about `{header_name}` can be made",
                base.status
            ),
        ));
        return;
    }
    if refused(o.status) {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Pass,
            None,
            format!(
                "the route refused HTTP {} the same way without credentials ({}) and with the \
                 vendor default `{header_name}` set: the published default does not bypass access \
                 control here",
                o.status, base.status
            ),
        ));
        return;
    }
    if !ok(o.status) {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            format!(
                "the default-secret request answered HTTP {}, which neither bypasses nor exercises \
                 the guard: no claim about `{header_name}` can be made",
                o.status
            ),
        ));
        return;
    }
    if o.body.trim().is_empty() {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Inconclusive,
            None,
            format!(
                "the default-secret request answered HTTP {} with an empty body: no protected \
                 content was observed arriving with `{header_name}`, so the claim the doctrine \
                 requires (default secret returns protected data) is unproven",
                o.status
            ),
        ));
        return;
    }
    if refused(ctrl.status) {
        checks.push(chk(
            "default_shared_secret_bypass",
            Verdict::Fail,
            Some(severity_for(
                "default_shared_secret_bypass",
                Technique::Authz,
            )),
            format!(
                "vendor-default shared-secret differential completed on {} ({}): unauthenticated \
                 request refused HTTP {}, request carrying the published default \
                 `{header_name}: {default_value}` returned HTTP {} with {} bytes of protected \
                 content, and the same request with a single character changed in the value was \
                 refused HTTP {} again — the gate opens on the factory credential, not on any \
                 credential (vendor source of the pair: {source})",
                case.method,
                case.component.split(['?', '#']).next().unwrap_or(""),
                base.status,
                o.status,
                o.body.len(),
                ctrl.status
            ),
        ));
        return;
    }
    // The primary succeeded but the control did not *refuse* it: either any value passes (then
    // the header is a routing hint, not a secret) or the control hit a state change; either way
    // the third observation of the doctrine is missing and nothing may be attributed to the
    // vendor default.
    checks.push(chk(
        "default_shared_secret_bypass",
        Verdict::Inconclusive,
        None,
        format!(
            "the default-secret request returned HTTP {} but the wrong-value control answered \
             HTTP {} instead of refusing with 401/403, so the content cannot be attributed to the \
             vendor default `{header_name}`: a control that passes (or answers in some other \
             way) shows only that this route does not gate on the exact value",
            o.status, ctrl.status
        ),
    ));
}
