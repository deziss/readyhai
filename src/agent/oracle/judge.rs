//! Central oracle evaluation engine: dispatches security checks, contract enforcement, and invariants.
//!
//! Cache evidence is read here through `oracle::cache`, which owns every rule about what a CDN
//! header can prove; this file only decides when to ask.

use super::super::triage::severity_for;
use super::super::types::PlannedCase;
use super::access::{cors_check, denied_check, sensitive_checks};
use super::cache::{CacheHit, interpret_headers, shared_cache_invitation};
use super::contract::{
    MassAssignment, class_evidence, contract_checks, excessive_data_exposure_check,
    is_traversal_probe, json_of, mass_assignment_reflection, traversal_signature,
};
use super::expectations::{Expect, derive_expectation, expectation_checks, is_rejection};
use super::framing::{FRAMING_CODE, framing_defect};
use super::probes::probe_oracle_checks;
use super::signatures::{disclosure_signature, is_sensitive_path};
use super::types::{
    Observation, OracleCheck, OracleOutcome, Technique, Verdict, chk, is_cors_case,
};

pub fn judge(case: &PlannedCase, o: &Observation) -> OracleOutcome {
    let tech = Technique::parse(&case.technique);
    let code = o.status;
    let ct = o.content_type.to_ascii_lowercase();
    let html = ct.contains("html");
    let mut checks: Vec<OracleCheck> = vec![];
    let mut warnings: Vec<String> = vec![];
    let exploratory = case.source.as_deref() == Some("llm");

    // 1. a 5xx after any input (negative/injection/boundary especially) is a failure
    if (500..=599).contains(&code) {
        let sev = severity_for("server_error", tech);
        let after = match tech {
            Technique::Injection => "injection-style input",
            Technique::Boundary => "boundary input",
            Technique::Negative => "malformed/negative input",
            _ => "the request",
        };
        checks.push(chk(
            "server_error",
            Verdict::Fail,
            Some(sev),
            format!("server error HTTP {code} after {after}"),
        ));
    } else {
        checks.push(chk(
            "no_server_error",
            Verdict::Pass,
            None,
            format!("HTTP {code}, no server error"),
        ));
    }

    // 2. stack traces / SQL errors / internal paths in any body
    if let Some(sig) = disclosure_signature(o.body) {
        checks.push(chk(
            "error_disclosure",
            Verdict::Fail,
            Some(severity_for("error_disclosure", tech)),
            format!("response discloses {sig}"),
        ));
    }

    // 3. sensitive files: the only question is "is it readable"
    let sensitive = is_sensitive_path(&case.component);
    if sensitive {
        sensitive_checks(case, o, &mut checks);
    }

    // 3b. CORS probe: the answer is the Access-Control-Allow-Origin header, not the status class
    let cors = is_cors_case(case) || o.origin.is_some();
    if cors {
        cors_check(o, &mut checks, &mut warnings);
    }

    // 4. status expectation (expected_status, else expected_behavior)
    if !cors {
        let exp = derive_expectation(case, tech);
        if exp == Expect::Denied && !sensitive {
            denied_check(case, o, tech, &mut checks);
        } else if exp != Expect::Denied {
            expectation_checks(case, o, tech, exp, &mut checks);
        }
    }

    // 4b. cacheable session response: judged off headers the run already has, so it costs no
    // request and writes nothing. The claim is deliberately narrower than "cache poisoning":
    // this response *invites* a shared cache to store and reuse it while also handing out a
    // cookie, which is a configuration defect provable from the headers alone. Whether any CDN
    // actually served those bytes to somebody else needs a second identity and is never claimed
    // here (see `oracle/cache.rs`, rule 1). No `Pass` is emitted when it does not fire: this runs
    // on every response in a run, and a passed check per response would bury the real ones.
    if (200..=299).contains(&code) {
        let pairs = o.headers.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        let invitation = shared_cache_invitation(pairs.clone());
        if invitation.shared_storable && invitation.per_user {
            // Corroboration, never evidence: whatever the cache reports about this one response,
            // the finding is the directive pair above. `Present` and `Silent` are spelled out so a
            // reader cannot mistake "a cache is in front of this" for "it was served from there".
            let reported = match interpret_headers(pairs) {
                CacheHit::Hit => "the cache reporting a HIT for this very response",
                CacheHit::Miss => {
                    "the cache reporting a MISS for this response (it is eligible for later \
                     requests, and that is the defect)"
                }
                CacheHit::Present => "a cache in front of the origin, hit/miss unreported",
                CacheHit::Silent => "no cache header at all, so any storing is invisible",
            };
            checks.push(chk(
                "cacheable_session_exposure",
                Verdict::Fail,
                Some(severity_for("cacheable_session_exposure", tech)),
                format!(
                    "the response sets a cookie while its `Cache-Control` allows a shared cache to \
                     store and reuse it, so this body is eligible to be served to other clients of \
                     the same cache without revalidating; observed: {reported}"
                ),
            ));
        }
    }

    // 4c. ambiguous message framing: also judged off headers the run already holds, so it costs no
    // request. Where 4b reasons about a *cache directive*, this reasons about *where the message
    // ends*: a response that declares both framings (or a final transfer coding that is not
    // `chunked`) is the precondition every smuggling write-up starts from, and RFC 9112 §6.3 calls
    // it a condition that "ought to be handled as an error" regardless of anybody's intent. This is
    // the strongest statement the evidence supports and it is written to stop there: no second
    // parser was observed, so **no desync is claimed**, and silence elsewhere in a run is *not*
    // coverage (a spec-compliant front end strips the conflicting `Content-Length` on the way
    // through, which is why `exploit/coverage.rs` refuses to census this class as tested). Graded
    // Low and emitted as one row per response with no Pass when silent, for the same reason 4b
    // emits no Pass. `oracle::framing` owns the rules and the 1xx/204/304 exemption; ask, don't
    // re-implement.
    if let Some(defect) = framing_defect(
        code,
        &case.method,
        o.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    ) {
        checks.push(chk(
            FRAMING_CODE,
            Verdict::Fail,
            Some(severity_for(FRAMING_CODE, tech)),
            defect.detail(),
        ));
    }

    // 5. reflected payloads (HTML only: a JSON/plain response echoing text is not executable)
    let markup_sent = o.sent_values.iter().any(|v| v.contains('<'));
    if (html || ct.is_empty()) && !o.body.is_empty() {
        let reflected = o.sent_values.iter().any(|v| {
            let danger = v.contains('<')
                || v.to_ascii_lowercase().contains("onerror=")
                || v.to_ascii_lowercase().contains("javascript:");
            danger && v.len() >= 5 && o.body.contains(v.as_str())
        });
        if reflected {
            checks.push(chk(
                "injection_reflection",
                Verdict::Fail,
                Some(severity_for("injection_reflection", tech)),
                "injected markup was reflected unescaped in an HTML response",
            ));
        } else if tech == Technique::Injection && markup_sent && o.truncated {
            // Installment 28, fourth absence site: found by the pin test for the canary rule,
            // which a stray `<` in a canary sentinel reaches first. Same doctrine as the canary
            // arm below — "was not reflected" looked at a prefix and cannot see the tail.
            checks.push(chk(
                "injection_reflection",
                Verdict::Inconclusive,
                None,
                "injected markup is absent from the part of the response that was read, but the \
                 body was truncated at the read cap: reflection in the unread tail was not ruled \
                 out",
            ));
        } else if tech == Technique::Injection && markup_sent {
            checks.push(chk(
                "injection_reflection",
                Verdict::Pass,
                None,
                "injected markup was not reflected unescaped",
            ));
        }
    } else if tech == Technique::Injection
        && markup_sent
        && !ct.is_empty()
        && !html
        && (200..=299).contains(&code)
    {
        // class evidence for an XSS probe: a non-HTML body cannot execute markup in a browser
        checks.push(chk(
            "injection_reflection",
            Verdict::Pass,
            None,
            format!(
                "non-HTML response ({}): injected markup cannot execute",
                o.content_type
            ),
        ));
    }
    if let Some(canary) = o
        .sent_values
        .iter()
        .flat_map(|v| v.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')))
        .find(|w| w.starts_with("CANARY_"))
    {
        if o.body.contains(canary) {
            checks.push(chk(
                "injection_reflection",
                Verdict::Fail,
                Some(severity_for("injection_reflection", tech)),
                format!("canary '{canary}' came back in the response"),
            ));
        } else if code < 500 && o.truncated {
            // Installment 28: the echo would have to be *looked at* to be ruled out. On a body
            // the executor cut at its read cap, "not reflected" is a statement about a prefix.
            checks.push(chk(
                "injection_reflection",
                Verdict::Inconclusive,
                None,
                format!(
                    "canary '{canary}' is absent from the first {} B of the response, but the \
                     body was truncated at the read cap: the reflection could sit in the unread \
                     tail. Not reflected is not established",
                    crate::agent::exec::clients::BODY_CAP
                ),
            ));
        } else if code < 500 {
            checks.push(chk(
                "injection_reflection",
                Verdict::Pass,
                None,
                format!("canary token '{canary}' was not reflected in the response"),
            ));
        }
    }

    // 5b. path traversal: file content that only a traversal can have produced
    if is_traversal_probe(case, o) {
        if let Some(sig) = traversal_signature(o.body) {
            checks.push(chk(
                "path_traversal",
                Verdict::Fail,
                Some(severity_for("path_traversal", tech)),
                format!("response contains {sig} after a directory-traversal sequence"),
            ));
        } else if is_rejection(code) {
            // The refusal status itself is the evidence. `is_rejection` covers the request-rejecting
            // 4xx (400/406/415-style, a WAF that answered the traversal syntax), NOT 401/403/404
            // (those mean the probe was never exercised, handled elsewhere). Either way the verdict
            // rests on the status line, so a cap-cut body could hide nothing behind it: this arm
            // must stay ahead of the truncation gate below.
            checks.push(chk(
                "path_traversal",
                Verdict::Pass,
                None,
                "traversal sequences did not disclose system files or cause server errors",
            ));
        } else if case
            .expected_behavior
            .to_ascii_lowercase()
            .contains("sanitized or blocked")
            && (200..=299).contains(&code)
            && o.truncated
        {
            // Installment 28: 200-with-no-visible-passwd on a body cut at the cap has not
            // "sanitized" anything — the file content could start one byte past the boundary.
            checks.push(chk(
                "path_traversal",
                Verdict::Inconclusive,
                None,
                "no system-file signature in the first part of the response, but the body was \
                 truncated at the executor's read cap, so traversal disclosure was not ruled out",
            ));
        } else if case
            .expected_behavior
            .to_ascii_lowercase()
            .contains("sanitized or blocked")
            && (200..=299).contains(&code)
        {
            checks.push(chk(
                "path_traversal",
                Verdict::Pass,
                None,
                "traversal sequences did not disclose system files or cause server errors",
            ));
        }
    }

    // 5bb. SQL / NoSQL / Operator injection probes: verify no database errors or disclosure signatures
    if tech == Technique::Injection {
        let is_db_probe = case.title.to_ascii_lowercase().contains("sql")
            || case.title.to_ascii_lowercase().contains("nosql")
            || case.title.to_ascii_lowercase().contains("injection probe")
            || case
                .expected_behavior
                .to_ascii_lowercase()
                .contains("no sql error")
            || case
                .expected_behavior
                .to_ascii_lowercase()
                .contains("no database or server error");
        if is_db_probe
            && ((200..=299).contains(&code) || is_rejection(code))
            && code < 500
            && disclosure_signature(o.body).is_none()
            && o.truncated
        {
            // Installment 28: the classic over-claim of absence. A 64 KiB page has no DB error
            // in its first 64 KiB; the footer stack trace could be everything past that.
            checks.push(chk(
                "injection_sanitized",
                Verdict::Inconclusive,
                None,
                "no database error or disclosure signature in the part of the response that was \
                 read, but the body was truncated at the executor's cap: sanitizer behaviour on \
                 the full response was not measured",
            ));
        } else if is_db_probe
            && ((200..=299).contains(&code) || is_rejection(code))
            && code < 500
            && disclosure_signature(o.body).is_none()
        {
            checks.push(chk(
                "injection_sanitized",
                Verdict::Pass,
                None,
                "injected operators and payloads were sanitized without database error or server crash",
            ));
        }
    }

    // 5c. mass assignment: a privileged attribute we injected is echoed back
    match mass_assignment_reflection(o) {
        MassAssignment::Echoed(detail) => checks.push(chk(
            "mass_assignment",
            Verdict::Fail,
            Some(severity_for("mass_assignment", tech)),
            detail,
        )),
        // Installment 31: the echo lives in bytes the executor never read. The PASS this arm
        // used to quietly withhold stayed a PASS by silence; a silent absence claim on a
        // truncated body is exactly what installments 28-30 made visible everywhere else.
        MassAssignment::Unreadable => checks.push(chk(
            "mass_assignment",
            Verdict::Inconclusive,
            None,
            format!(
                "privileged attributes were sent and the answer calls itself JSON, but what the \
                 executor read of it (the first {} B) does not parse: an echo in the unread tail \
                 is neither seen nor ruled out",
                crate::agent::exec::clients::BODY_CAP
            ),
        )),
        MassAssignment::Nothing => {}
    }

    // 6. contract: what the spec documents about the response (statuses, 2xx body schema, latency)
    //    when the plan carries it; otherwise just the field names the spec marks required
    let schema_judged = case
        .contract
        .as_ref()
        .is_some_and(|c| contract_checks(c, o, tech, &mut checks, &mut warnings));
    if !schema_judged && !case.expect_fields.is_empty() && (200..=299).contains(&code) {
        match json_of(o.body) {
            None if o.truncated => checks.push(chk(
                "contract_fields",
                Verdict::Inconclusive,
                None,
                // Installment 30 (ledger-recorded in 28: honest verdict, lying prose). The parse
                // failed, but on a cap-cut body the failure is OURS, not the app's: a prefix of
                // JSON does not parse even when the whole document would. Saying "response is not
                // JSON" imputes malformed JSON to the server from evidence the executor itself
                // clipped. The verdict was already Inconclusive; this makes the reason true.
                format!(
                    "required fields could not be checked: only the first {} B of the response \
                     were read (the executor's cap), and a truncated document does not parse \
                     even when the whole one would — this says nothing about the server's JSON",
                    crate::agent::exec::clients::BODY_CAP
                ),
            )),
            None => checks.push(chk(
                "contract_fields",
                Verdict::Inconclusive,
                None,
                "response is not JSON; required fields could not be checked",
            )),
            Some(v) => {
                let obj = match &v {
                    serde_json::Value::Array(a) => a.first().cloned(),
                    other => Some(other.clone()),
                };
                match obj {
                    Some(serde_json::Value::Object(m)) => {
                        let missing: Vec<&str> = case
                            .expect_fields
                            .iter()
                            .filter(|f| !m.contains_key(f.as_str()))
                            .map(|s| s.as_str())
                            .collect();
                        if missing.is_empty() {
                            checks.push(chk(
                                "contract_fields",
                                Verdict::Pass,
                                None,
                                "all required response fields present",
                            ));
                        } else {
                            checks.push(chk(
                                "contract_fields",
                                Verdict::Fail,
                                Some(severity_for("contract_fields", tech)),
                                format!(
                                    "required response field(s) missing: {}",
                                    missing.join(", ")
                                ),
                            ));
                        }
                    }
                    _ => checks.push(chk(
                        "contract_fields",
                        Verdict::Inconclusive,
                        None,
                        "no object in the response to check required fields against",
                    )),
                }
            }
        }
    }
    if let Some(want) = case
        .expected_content_type
        .as_deref()
        .filter(|w| !w.is_empty())
        && (200..=299).contains(&code)
    {
        if ct.contains(&want.to_ascii_lowercase()) {
            checks.push(chk(
                "content_type",
                Verdict::Pass,
                None,
                format!("content-type contains {want}"),
            ));
        } else {
            checks.push(chk(
                "content_type",
                Verdict::Fail,
                Some(severity_for("content_type", tech)),
                format!("expected content-type {want}, got '{}'", o.content_type),
            ));
        }
    }

    // 7. session cookie hygiene is advisory (case becomes WARN, not FAIL)
    if tech == Technique::StateTransition {
        for (k, v) in o.headers.iter().filter(|(k, _)| k == "set-cookie") {
            let _ = k;
            let name = v.split('=').next().unwrap_or("").trim().to_string();
            let ln = name.to_ascii_lowercase();
            if ["sess", "sid", "auth", "token", "jwt", "login"]
                .iter()
                .any(|s| ln.contains(s))
            {
                let low = v.to_ascii_lowercase();
                if !low.contains("httponly") {
                    warnings.push(format!("session cookie '{name}' is missing HttpOnly"));
                }
                if o.https && !low.contains("secure") {
                    warnings.push(format!(
                        "session cookie '{name}' is missing Secure over HTTPS"
                    ));
                }
            }
        }
    }

    // 7b. Specialized verification oracles (BooleanDiff, TimeDelay, SSTI, OpenRedirect, OAST)
    probe_oracle_checks(case, o, tech, &mut checks);

    // 7c. Excessive Data Exposure (unmasked secret/hash/PII keys in 2xx JSON responses)
    excessive_data_exposure_check(case, o, &mut checks);

    // 8. an LLM-proposed case brings its own expectation. That is a hypothesis, not evidence:
    //    only deterministic invariant checks (5xx, disclosure, reflection, traversal, mass
    //    assignment, CORS, authz on a route discovery/spec says is protected) may fail it.
    if exploratory {
        for c in checks.iter_mut() {
            if c.verdict == Verdict::Fail
                && matches!(
                    c.code.as_str(),
                    "expected_status" | "expected_redirect" | "content_type"
                )
            {
                c.verdict = Verdict::Inconclusive;
                c.severity = None;
                c.detail = format!(
                    "exploratory case: the LLM-proposed expectation is unconfirmed, no deterministic invariant was violated ({})",
                    c.detail
                );
            }
        }
    }

    // 9. verdict
    let has_fail = checks.iter().any(|c| c.verdict == Verdict::Fail);
    let decisive = checks.iter().any(|c| {
        matches!(
            c.code.as_str(),
            "expected_status"
                | "expected_redirect"
                | "authz"
                | "sensitive_exposure"
                | "injection_reflection"
                | "path_traversal"
                | "contract_fields"
                | "content_type"
                | "cors"
                | "blind_boolean_injection"
                | "blind_time_injection"
                | "ssti"
                | "open_redirect"
                | "oast_callback"
                | "oast_xxe_oob"
                | "excessive_data_exposure"
                | "injection_sanitized"
                | "boundary_tolerance"
                | "crlf_header_injection"
                | "default_shared_secret_bypass"
                | "graphql_field_authz_ordering_bypass"
                | "ajp_include_file_read"
        )
    });
    let robustness = matches!(
        tech,
        Technique::Boundary | Technique::Negative | Technique::Injection
    );
    if !has_fail && !decisive {
        if robustness {
            class_evidence(case, o, tech, &mut checks);
        } else {
            checks.push(chk(
                "no_assertion",
                Verdict::Inconclusive,
                None,
                "no machine-checkable expectation for this case (expected_status/expected_behavior)",
            ));
        }
    }
    let verdict = if checks.iter().any(|c| c.verdict == Verdict::Fail) {
        Verdict::Fail
    } else if checks.iter().any(|c| c.verdict == Verdict::Inconclusive) {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };
    OracleOutcome {
        verdict,
        checks,
        warnings,
        exploratory,
    }
}
