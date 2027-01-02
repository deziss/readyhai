//! Unit tests for the typed assertion oracle.

#![allow(unused_imports)]

use super::super::types::PlannedCase;
use super::burst::*;
use super::contract::*;
use super::expectations::*;
use super::judge::*;
use super::probes::*;
use super::signatures::*;
use super::stateful::*;
use super::types::*;
use super::*;
use crate::agent::{RedirectHop, ResponseContract};
use crate::qa::api::contract as qa_contract;
use crate::qa::api::latency;

fn case(tech: &str, method: &str, component: &str) -> PlannedCase {
    PlannedCase {
        id: "TC-001".into(),
        title: "t".into(),
        component: component.into(),
        method: method.into(),
        technique: tech.into(),
        input_hint: String::new(),
        payload: None,
        headers: vec![],
        content_type: None,
        probe_oracle: None,
        expected_behavior: String::new(),
        expected_status: None,
        risk_level: "medium".into(),
        role: None,
        secured: None,
        route_status: None,
        expect_fields: vec![],
        expected_content_type: None,
        source: None,
        stateful_steps: None,
        concurrency_burst: None,
        contract: None,
        changed_ops: vec![],
        area: String::new(),
        regression_of: vec![],
        history_priority: false,
        intel_note: String::new(),
    }
}

fn obs<'a>(status: u16, ct: &'a str, body: &'a str) -> Observation<'a> {
    Observation {
        truncated: false,
        status,
        content_type: ct,
        headers: &[],
        body,
        sent_values: &[],
        is_spa_shell: false,
        authenticated: false,
        https: false,
        request_body: None,
        origin: None,
        latency_ms: 5,
        probe: None,
    }
}

fn v(c: &PlannedCase, o: &Observation) -> (Verdict, Option<Severity>) {
    let r = judge(c, o);
    (r.verdict, r.max_fail_severity())
}

#[test]
fn authz_golden_table() {
    let mut c = case("authz", "GET", "/admin/stats");
    c.secured = Some(true);
    c.expected_status = Some(401);
    assert_eq!(
        v(&c, &obs(401, "application/json", "{}")),
        (Verdict::Pass, None)
    );
    assert_eq!(
        v(&c, &obs(403, "application/json", "{}")),
        (Verdict::Pass, None)
    );
    // arbitrary keys: the verdict must not depend on "id"/"user"/"token"/"session"
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"orders": 3}"#)),
        (Verdict::Fail, Some(Severity::Critical))
    );
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"zzz": [1,2,3]}"#)),
        (Verdict::Fail, Some(Severity::Critical))
    );
    assert_eq!(
        v(&c, &obs(404, "application/json", "{}")).0,
        Verdict::Inconclusive
    );
    let mut spa = obs(200, "text/html", "<!doctype html><div id=root>");
    spa.is_spa_shell = true;
    assert_eq!(v(&c, &spa).0, Verdict::Inconclusive);
    // unknown protection + 2xx is not a failure, it is unknown
    let mut open = case("authz", "GET", "/pricing");
    open.expected_status = Some(401);
    assert_eq!(
        v(&open, &obs(200, "text/html", "<p>hi</p>")).0,
        Verdict::Inconclusive
    );
    // protected by discovery (401 without creds) but a forged token gets 200
    let mut forged = case("authz", "GET", "/me");
    forged.role = Some("forged".into());
    forged.route_status = Some(401);
    let r = judge(&forged, &obs(200, "application/json", r#"{"a":1}"#));
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.reason().unwrap().contains("forged token accepted"));
}

/// The `authz` check of an outcome (there is exactly one whenever the case expects a denial).
fn authz_check(r: &OracleOutcome) -> &OracleCheck {
    r.checks
        .iter()
        .find(|c| c.code == "authz")
        .expect("an authz/denied case always emits an authz check")
}

/// (a) A case whose request CARRIED a credential and got 2xx on a spec-protected route is not
/// evidence of anything about the "callers without a credential are denied" property.
/// `Observation::authenticated` means "a credential was attached", NOT "the target accepted it"
/// (`exec::auth::resolve_auth` sets it for `Auth::Forged` too), so this response cannot honestly
/// claim either "the credential was accepted" or "no valid credentials were sent".
#[test]
fn a_credentialed_2xx_on_a_protected_route_is_inconclusive_not_a_critical() {
    let mut c = case("authz", "GET", "/api/invoices");
    c.secured = Some(true);
    c.expected_status = Some(401);
    c.role = Some("billing".into());
    let mut o = obs(200, "application/json", r#"{"invoiceLead":1}"#);
    o.authenticated = true;
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Inconclusive, "{r:?}");
    assert_eq!(r.max_fail_severity(), None);
    let k = authz_check(&r);
    assert_eq!(k.verdict, Verdict::Inconclusive);
    assert_eq!(
        k.severity, None,
        "no severity may be minted from a non-answer"
    );
    assert!(
        k.detail.contains("carried a credential"),
        "the note must name the attached credential: {}",
        k.detail
    );
    assert!(
        !k.detail.contains("without valid credentials"),
        "the false claim this fix removes must not come back: {}",
        k.detail
    );
    for forbidden in ["accepted", "was valid", "credential works"] {
        assert!(
            !k.detail.contains(forbidden),
            "one response cannot show that the credential was {forbidden}: {}",
            k.detail
        );
    }
    // and it never claims the bypass property was proven either way
    assert!(k.detail.contains("neither a bypass nor a denial"));
}

/// (b) The true-positive path of the same arm: with NO credential attached, a 200 on a
/// spec-protected route is still a Critical, with the historical sentence byte-pinned.
#[test]
fn an_uncredentialed_2xx_on_a_protected_route_still_fails_with_the_pinned_claim() {
    let mut c = case("authz", "GET", "/admin/stats");
    c.secured = Some(true);
    c.expected_status = Some(401);
    let r = judge(&c, &obs(200, "application/json", r#"{"orders": 3}"#));
    assert_eq!(r.verdict, Verdict::Fail);
    assert_eq!(r.max_fail_severity(), Some(Severity::Critical));
    assert_eq!(
        authz_check(&r).detail,
        "HTTP 200 without valid credentials on a route that requires them",
        "the claim for the no-credential case is unchanged and is pinned verbatim"
    );
}

/// (c) `forged` must be judged BEFORE the authenticated arm: `resolve_auth` attaches the forged
/// bearer and marks `authenticated = true` for `Auth::Forged` as well, so a forged case reaches the
/// 2xx arm with a credential attached. A forged token answered with 2xx IS the finding.
#[test]
fn a_forged_credential_answered_with_2xx_still_fails_even_though_authenticated() {
    let mut c = case("authz", "GET", "/me");
    c.role = Some("forged".into());
    c.route_status = Some(401);
    c.expected_status = Some(401);
    let mut o = obs(200, "application/json", r#"{"a":1}"#);
    o.authenticated = true; // exactly what exec/auth.rs produces for Auth::Forged
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Fail, "{r:?}");
    assert_eq!(r.max_fail_severity(), Some(Severity::Critical));
    let k = authz_check(&r);
    assert!(
        k.detail.starts_with("forged token accepted: HTTP 200"),
        "{}",
        k.detail
    );
}

/// (d) Protection known only from discovery (a 401 was seen earlier) is judged by the same rule as
/// spec-marked protection: same arm, same reasoning as (a). Whether protection came from the spec
/// or from an observed 401 says nothing about whether THIS response honours a credential, so
/// treating the two differently would be arbitrary — both are "the route refuses some callers", and
/// a credentialed 2xx answers neither the anonymous nor the forged property. The discovery leg that
/// saw the 401 remains the evidence for the denial.
#[test]
fn a_credentialed_2xx_on_a_route_discovery_saw_as_401_is_inconclusive_too() {
    let mut c = case("authz", "GET", "/api/invoices");
    c.secured = None;
    c.route_status = Some(401);
    c.expected_status = Some(403);
    c.role = Some("billing".into());
    let mut o = obs(200, "application/json", r#"{"invoiceLead":1}"#);
    o.authenticated = true;
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Inconclusive, "{r:?}");
    let k = authz_check(&r);
    assert_eq!(k.verdict, Verdict::Inconclusive);
    assert!(
        !k.detail.contains("without valid credentials"),
        "{}",
        k.detail
    );
    // a 403 (not just 401) from discovery behaves identically
    c.route_status = Some(403);
    assert_eq!(judge(&c, &o).verdict, Verdict::Inconclusive);
    // and the same case with no credential attached still fails (403 pinned too)
    let anon = obs(200, "application/json", r#"{"invoiceLead":1}"#);
    let r2 = judge(&c, &anon);
    assert_eq!(r2.verdict, Verdict::Fail);
    assert_eq!(
        authz_check(&r2).detail,
        "HTTP 200 without valid credentials on a route that requires them"
    );
}

/// The one credentialed-2xx population that must stay a Critical: function-level access control.
/// `attacks::auth::bfla_cases` deliberately sends an under-privileged role at a route that
/// `is_privileged_api_path` calls privileged, so there the attached credential is expected to be
/// VALID and the failed boundary is the privilege check. Without this arm the BFLA findings of the
/// `security-deep` and `bfla-verb` suites would go Inconclusive (recall loss on a real bug), so the
/// ordering below is load-bearing and pinned here as well as in
/// `attacks::auth::bfla_verb_axis_grading_2xx_fails_405_is_inconclusive`.
#[test]
fn a_credentialed_2xx_on_a_privileged_route_still_fails_as_bfla() {
    let mut c = case("authz", "GET", "/api/admin/users");
    c.secured = Some(true);
    c.expected_status = Some(401);
    c.role = Some("alice".into());
    let mut o = obs(200, "application/json", r#"{"admin_users":[1]}"#);
    o.authenticated = true;
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Fail, "{r:?}");
    assert_eq!(r.max_fail_severity(), Some(Severity::Critical));
    let k = authz_check(&r);
    assert!(k.detail.contains("privileged route"), "{}", k.detail);
    assert!(
        !k.detail.contains("without valid credentials"),
        "a BFLA request does carry a credential, so that sentence is false here too: {}",
        k.detail
    );
    // the same route with NO credential attached keeps the "no valid credentials" claim: that case
    // really did send none
    let anon = obs(200, "application/json", r#"{"admin_users":[1]}"#);
    assert_eq!(
        authz_check(&judge(&c, &anon)).detail,
        "HTTP 200 without valid credentials on a route that requires them"
    );
}

#[test]
fn sensitive_files() {
    let mut c = case("authz", "GET", "/.env");
    c.expected_status = Some(403);
    assert_eq!(v(&c, &obs(404, "text/html", "nf")), (Verdict::Pass, None));
    assert_eq!(v(&c, &obs(403, "text/html", "no")), (Verdict::Pass, None));
    assert_eq!(
        v(&c, &obs(200, "text/plain", "DB_HOST=db\nAPP_KEY=abc")),
        (Verdict::Fail, Some(Severity::Critical))
    );
    assert_eq!(
        v(
            &c,
            &obs(200, "text/html", "<!doctype html><title>x</title>")
        ),
        (Verdict::Pass, None)
    );
    let g = case("authz", "GET", "/.git/config");
    assert_eq!(
        v(
            &g,
            &obs(200, "text/plain", "[core]\n\trepositoryformatversion = 0")
        ),
        (Verdict::Fail, Some(Severity::Critical))
    );
    assert!(
        is_sensitive_path("/.env")
            && is_sensitive_path("/a/phpinfo.php?x=1")
            && !is_sensitive_path("/.well-known/security.txt")
            && !is_sensitive_path("/orders")
    );
}

#[test]
fn five_xx_after_negative_or_injection_input_fails() {
    let b = case("boundary", "POST", "/orders");
    assert_eq!(
        v(&b, &obs(500, "application/json", "{}")),
        (Verdict::Fail, Some(Severity::Medium))
    );
    let n = case("negative", "POST", "/orders");
    assert_eq!(
        v(&n, &obs(502, "text/html", "bad gateway")),
        (Verdict::Fail, Some(Severity::Medium))
    );
    let i = case("injection", "GET", "/search");
    assert_eq!(
        v(&i, &obs(500, "text/plain", "oops")),
        (Verdict::Fail, Some(Severity::High))
    );
    // robustness cases pass on a clean 4xx even without an explicit expectation
    assert_eq!(
        v(&b, &obs(422, "application/json", "{}")),
        (Verdict::Pass, None)
    );
}

#[test]
fn expected_status_and_behavior_are_compared() {
    let mut c = case("state_transition", "GET", "/health");
    c.expected_status = Some(200);
    assert_eq!(v(&c, &obs(200, "application/json", "{}")).0, Verdict::Pass);
    assert_eq!(v(&c, &obs(204, "", "")).0, Verdict::Pass, "same 2xx class");
    assert_eq!(
        v(&c, &obs(404, "text/html", "x")),
        (Verdict::Fail, Some(Severity::Medium))
    );
    assert_eq!(
        v(&c, &obs(401, "application/json", "{}")).0,
        Verdict::Inconclusive,
        "no credential: not a defect"
    );
    let mut e = case("state_transition", "GET", "/x");
    e.expected_status = Some(201);
    assert_eq!(
        v(&e, &obs(200, "application/json", "{}")),
        (Verdict::Fail, Some(Severity::Medium))
    );
    // behaviour text
    let mut b = case("negative", "POST", "/orders");
    b.expected_behavior = "Malformed JSON must be rejected with a 4xx client error".into();
    assert_eq!(v(&b, &obs(400, "application/json", "{}")).0, Verdict::Pass);
    assert_eq!(
        v(&b, &obs(201, "application/json", "{}")),
        (Verdict::Fail, Some(Severity::Medium))
    );
    assert_eq!(
        v(&b, &obs(401, "application/json", "{}")).0,
        Verdict::Inconclusive,
        "refused at auth: validation not exercised"
    );
    let mut s = case("state_transition", "GET", "/p");
    s.expected_behavior = "HTTP 200 OK with a valid response".into();
    assert_eq!(v(&s, &obs(302, "", "")).0, Verdict::Inconclusive);
    assert_eq!(v(&s, &obs(200, "text/html", "ok")).0, Verdict::Pass);
    // ambiguous text yields no expectation, and a liveness case with none is INCONCLUSIVE
    let mut amb = case("state_transition", "GET", "/p");
    amb.expected_behavior = "Payload is HTML encoded or blocked with 403".into();
    assert_eq!(
        v(&amb, &obs(200, "text/html", "ok")).0,
        Verdict::Inconclusive
    );
}

#[test]
fn error_disclosure_and_reflection() {
    let c = case("negative", "GET", "/x");
    let tb = "Traceback (most recent call last):\n  File \"/home/app/server.py\", line 88";
    let r = judge(&c, &obs(400, "text/plain", tb));
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::High))
    );
    assert_eq!(
        disclosure_signature("You have an error in your SQL syntax near"),
        Some("a SQL error")
    );
    assert_eq!(
        disclosure_signature("Fatal error: Uncaught x in /var/www/a.php on line 4"),
        Some("a PHP error")
    );
    assert_eq!(disclosure_signature("all good"), None);

    let i = case("injection", "GET", "/search");
    let sent = vec![r#""><script>alert(1)</script>"#.to_string()];
    let mut o = obs(200, "text/html", r#"<p>"><script>alert(1)</script></p>"#);
    o.sent_values = &sent;
    assert_eq!(judge(&i, &o).verdict, Verdict::Fail);
    let mut o2 = obs(
        200,
        "text/html",
        "<p>&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</p>",
    );
    o2.sent_values = &sent;
    assert_eq!(judge(&i, &o2).verdict, Verdict::Pass);
    // reflected inside JSON is not executable markup
    let mut o3 = obs(
        200,
        "application/json",
        r#"{"q":"\"><script>alert(1)</script>"}"#,
    );
    o3.sent_values = &sent;
    assert_eq!(judge(&i, &o3).verdict, Verdict::Pass);
    // canary
    let canary = vec!["CANARY_PROMPT_LEAK_7".to_string()];
    let mut o4 = obs(
        200,
        "application/json",
        "{\"echo\": \"CANARY_PROMPT_LEAK_7\"}",
    );
    o4.sent_values = &canary;
    assert_eq!(judge(&i, &o4).verdict, Verdict::Fail);
}

#[test]
fn contract_fields_come_from_the_spec() {
    let mut c = case("state_transition", "GET", "/orders/2");
    c.expected_status = Some(200);
    c.expect_fields = vec!["id".into(), "total".into()];
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"id":2,"item":"m"}"#)),
        (Verdict::Fail, Some(Severity::Medium))
    );
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"id":2,"total":10}"#)).0,
        Verdict::Pass
    );
    assert_eq!(
        v(
            &c,
            &obs(200, "application/json", r#"[{"id":2,"total":10}]"#)
        )
        .0,
        Verdict::Pass
    );
    assert_eq!(
        v(&c, &obs(200, "text/html", "<p>")).0,
        Verdict::Inconclusive
    );
}

fn order_contract(latency: bool) -> ResponseContract {
    let order = serde_json::json!({"type":"object","required":["id","total"],"properties":{
            "id":{"type":"integer"},"total":{"type":"integer"}}});
    let mut responses = qa_contract::Responses::new();
    responses.insert("200".into(), Some(order));
    responses.insert("404".into(), None);
    responses.insert("401".into(), None);
    ResponseContract { responses, latency }
}

#[test]
fn the_documented_schema_judges_a_2xx_body_with_the_qa_validator() {
    let mut c = case("state_transition", "GET", "/orders/2");
    c.expected_status = Some(200);
    c.contract = Some(order_contract(false));
    // the QA engine's bug 5: a required field is missing
    let r = judge(&c, &obs(200, "application/json", r#"{"id":2,"item":"m"}"#));
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::Medium))
    );
    let f = r.first_fail().unwrap();
    assert_eq!(f.code, "contract_fields");
    assert!(
        f.detail.contains("$.total: required property missing"),
        "{}",
        f.detail
    );
    // a type the schema forbids is caught too, which the field-name check never saw
    let r = judge(
        &c,
        &obs(200, "application/json", r#"{"id":"2","total":10}"#),
    );
    assert!(
        r.first_fail()
            .unwrap()
            .detail
            .contains("$.id: expected integer")
    );
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"id":2,"total":10}"#)).0,
        Verdict::Pass
    );
    // the schema supersedes the bare field check (one contract verdict, not two)
    c.expect_fields = vec!["id".into(), "total".into()];
    let r = judge(&c, &obs(200, "application/json", r#"{"id":2,"item":"m"}"#));
    assert_eq!(
        r.checks
            .iter()
            .filter(|k| k.code == "contract_fields")
            .count(),
        1
    );
    // an unparseable body does not turn a good status into INCONCLUSIVE: it is a warning (the
    // bare field check, when the case has one, keeps judging it as before)
    c.expect_fields.clear();
    let r = judge(&c, &obs(200, "text/html", "<p>shell</p>"));
    assert_eq!(r.verdict, Verdict::Pass, "{r:?}");
    assert!(r.warnings.iter().any(|w| w.contains("not (complete) JSON")));
    // without a contract the legacy field-name check still runs
    c.contract = None;
    c.expect_fields = vec!["id".into(), "total".into()];
    assert_eq!(
        v(&c, &obs(200, "application/json", r#"{"id":2,"item":"m"}"#)).0,
        Verdict::Fail
    );
}

#[test]
fn an_undocumented_status_is_a_low_finding_but_auth_rate_limit_and_5xx_are_not() {
    let mut c = case("boundary", "POST", "/orders");
    c.expected_behavior = "Invalid input is rejected with a 4xx client error".into();
    c.contract = Some(order_contract(false));
    // 409 is a rejection (the input was refused) but the spec does not list it
    let r = judge(&c, &obs(409, "application/json", "{}"));
    assert_eq!(r.verdict, Verdict::Fail);
    assert_eq!(r.first_fail().unwrap().code, "undocumented_status");
    assert_eq!(r.max_fail_severity(), Some(Severity::Low));
    // documented 404 is fine; 401/403/429 are the auth layer and the limiter, not the contract
    for st in [404, 401, 403, 429] {
        let r = judge(&c, &obs(st, "application/json", "{}"));
        assert!(
            r.checks.iter().all(|k| k.code != "undocumented_status"),
            "{st}: {r:?}"
        );
    }
    // a 500 stays a server_error alone
    let r = judge(&c, &obs(500, "application/json", "{}"));
    assert!(r.checks.iter().all(|k| k.code != "undocumented_status"));
    assert_eq!(r.first_fail().unwrap().code, "server_error");
    // a spec that documents no response judges no status
    c.contract = Some(ResponseContract::default());
    assert!(
        judge(&c, &obs(409, "application/json", "{}"))
            .checks
            .iter()
            .all(|k| k.code != "undocumented_status")
    );
}

#[test]
fn a_read_over_the_qa_latency_limit_fails_as_slow_response() {
    let mut c = case("state_transition", "GET", "/reports/slow");
    c.expected_status = Some(200);
    c.contract = Some(ResponseContract {
        responses: Default::default(),
        latency: true,
    });
    let mut o = obs(200, "application/json", "{}");
    o.latency_ms = latency::SLOW_P95_MS as u64 + 1;
    let r = judge(&c, &o);
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::Low))
    );
    assert_eq!(r.first_fail().unwrap().code, "slow_response");
    assert!(r.reason().unwrap().contains("1001 ms"), "{:?}", r.reason());
    // exactly at the limit is not slow, and a case without `latency` is never judged on it
    o.latency_ms = latency::SLOW_P95_MS as u64;
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Pass);
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "latency" && k.verdict == Verdict::Pass)
    );
    o.latency_ms = 60_000;
    c.contract.as_mut().unwrap().latency = false;
    assert_eq!(judge(&c, &o).verdict, Verdict::Pass);
    // a slow error answer is not the operation's latency
    c.contract.as_mut().unwrap().latency = true;
    assert!(
        judge(&c, &obs_at(404, 60_000))
            .checks
            .iter()
            .all(|k| k.code != "slow_response")
    );
}

fn obs_at(status: u16, ms: u64) -> Observation<'static> {
    let mut o = obs(status, "application/json", "{}");
    o.latency_ms = ms;
    o
}

#[test]
fn the_severities_of_the_contract_checks_come_from_the_triage_table() {
    use super::super::triage::severity_for;
    assert_eq!(
        severity_for("contract_fields", Technique::Other),
        Severity::Medium
    );
    assert_eq!(
        severity_for("slow_response", Technique::Other),
        Severity::Low
    );
    assert_eq!(
        severity_for("undocumented_status", Technique::Other),
        Severity::Low
    );
}

#[test]
fn cookie_flags_warn_but_do_not_fail() {
    let mut c = case("state_transition", "GET", "/");
    c.expected_status = Some(200);
    let hdrs = vec![(
        "set-cookie".to_string(),
        "PHPSESSID=abc; path=/".to_string(),
    )];
    let mut o = obs(200, "text/html", "<p>");
    o.headers = &hdrs;
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Pass);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("HttpOnly"));
    assert!(
        !r.warnings[0].contains("abc"),
        "cookie value must not be copied"
    );
}

#[test]
fn liveness_without_any_expectation_is_inconclusive_not_pass() {
    let c = case("state_transition", "GET", "/x");
    let r = judge(&c, &obs(200, "text/html", "ok"));
    assert_eq!(r.verdict, Verdict::Inconclusive);
    assert!(r.checks.iter().any(|c| c.code == "no_assertion"));
}

// ------------------------------------------------------------ class-specific evidence

#[test]
fn robustness_cases_pass_only_on_class_specific_evidence() {
    let b = case("boundary", "POST", "/orders");
    // "no 5xx" alone proves nothing
    for code in [200u16, 201, 204] {
        let r = judge(&b, &obs(code, "application/json", "{}"));
        assert_eq!(r.verdict, Verdict::Inconclusive, "boundary {code}");
        assert!(r.checks.iter().any(|c| c.code == "no_class_evidence"));
    }
    // an explicit validation response is evidence
    for code in [400u16, 413, 422] {
        let r = judge(&b, &obs(code, "application/json", "{}"));
        assert_eq!(r.verdict, Verdict::Pass, "boundary {code}");
        assert!(r.checks.iter().any(|c| c.code == "validation_rejection"));
    }
    // 404 / 405 / 429 / auth-layer refusals are not "rejected"
    for code in [401u16, 403, 404, 405, 410, 429] {
        assert_eq!(
            judge(&b, &obs(code, "application/json", "{}")).verdict,
            Verdict::Inconclusive,
            "boundary {code}"
        );
    }
    // the same holds for an explicit "must be rejected" expectation
    let mut n = case("negative", "POST", "/orders");
    n.expected_behavior = "Malformed input must be rejected with a 4xx client error".into();
    for code in [404u16, 405, 429] {
        assert_eq!(
            judge(&n, &obs(code, "application/json", "{}")).verdict,
            Verdict::Inconclusive,
            "{code} is not a validation rejection"
        );
    }
    assert_eq!(
        judge(&n, &obs(422, "application/json", "{}")).verdict,
        Verdict::Pass
    );
    // a SQL-style probe answered 200 with no error is inconclusive, not a pass
    let mut sqli = case("injection", "GET", "/search");
    sqli.payload = Some("q=' OR '1'='1' --".into());
    let sent = vec!["' OR '1'='1' --".to_string()];
    let mut o = obs(200, "application/json", r#"{"results": []}"#);
    o.sent_values = &sent;
    assert_eq!(judge(&sqli, &o).verdict, Verdict::Inconclusive);
    let mut rej = obs(400, "application/json", "{}");
    rej.sent_values = &sent;
    assert_eq!(judge(&sqli, &rej).verdict, Verdict::Pass);
    // verb probes: a clean 2xx or 405 is how a server handles HEAD/OPTIONS
    let head = case("negative", "HEAD", "/about");
    assert_eq!(
        judge(&head, &obs(200, "text/html", "")).verdict,
        Verdict::Pass
    );
    assert_eq!(
        judge(&head, &obs(405, "text/html", "")).verdict,
        Verdict::Pass
    );
    assert_eq!(
        judge(&head, &obs(404, "text/html", "")).verdict,
        Verdict::Inconclusive
    );
}

#[test]
fn path_traversal_content_signature() {
    let mut c = case("injection", "GET", "/files");
    c.payload = Some("file=..%2f..%2f..%2fetc%2fpasswd".into());
    let sent = vec!["..%2f..%2f..%2fetc%2fpasswd".to_string()];
    let mut o = obs(
        200,
        "text/plain",
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin",
    );
    o.sent_values = &sent;
    let r = judge(&c, &o);
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::Critical))
    );
    assert!(r.checks.iter().any(|c| c.code == "path_traversal"));
    assert_eq!(
        traversal_signature("[boot loader]\ntimeout=30"),
        Some("the contents of win.ini / boot.ini")
    );
    // the same text on a request that carried no traversal sequence is a document, not a finding
    let plain = case("injection", "GET", "/docs");
    let r = judge(
        &plain,
        &obs(200, "text/plain", "root:x:0:0:root:/root:/bin/bash"),
    );
    assert!(r.checks.iter().all(|c| c.code != "path_traversal"));
    // a traversal answered with an ordinary page is not evidence of anything
    let mut o2 = obs(200, "text/html", "<p>welcome</p>");
    o2.sent_values = &sent;
    assert_eq!(judge(&c, &o2).verdict, Verdict::Inconclusive);
}

#[test]
fn mass_assignment_reflection_check() {
    let mut c = case("boundary", "POST", "/users");
    c.payload = Some(r#"{"name":"x","role":"admin","is_admin":true}"#.into());
    let body = r#"{"name":"x","role":"admin","is_admin":true}"#;
    let mut o = obs(
        201,
        "application/json",
        r#"{"id":7,"name":"x","role":"admin"}"#,
    );
    o.request_body = Some(body);
    let r = judge(&c, &o);
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::High))
    );
    assert!(r.checks.iter().any(|c| c.code == "mass_assignment"));
    // envelope responses are looked through; nested sub-resources are not
    let mut env = obs(
        200,
        "application/json",
        r#"{"data":{"id":7,"is_admin":true}}"#,
    );
    env.request_body = Some(body);
    assert_eq!(judge(&c, &env).verdict, Verdict::Fail);
    let mut nested = obs(
        200,
        "application/json",
        r#"{"id":7,"owner":{"role":"admin"}}"#,
    );
    nested.request_body = Some(body);
    assert_eq!(
        judge(&c, &nested).verdict,
        Verdict::Inconclusive,
        "not echoed on the primary object"
    );
    // role was ignored: no reflection, and 2xx alone is still not evidence
    let mut ign = obs(
        201,
        "application/json",
        r#"{"id":7,"name":"x","role":"user"}"#,
    );
    ign.request_body = Some(body);
    assert_eq!(judge(&c, &ign).verdict, Verdict::Inconclusive);
    // rejected: explicit evidence
    let mut rej = obs(422, "application/json", r#"{"error":"unknown field role"}"#);
    rej.request_body = Some(body);
    assert_eq!(judge(&c, &rej).verdict, Verdict::Pass);
    // form-encoded bodies work too
    let mut form = obs(200, "application/json", r#"{"id":1,"role":"admin"}"#);
    form.request_body = Some("name=x&role=admin");
    assert_eq!(judge(&c, &form).verdict, Verdict::Fail);
}

/// Installment 31: the mass-assignment arm used to answer silence for "no echo" and "could not
/// look" with the same nothing. Only the second is the dangerous one — and it is shaped exactly
/// like the first: an answer that calls itself JSON, cut at the read cap before its last byte, so
/// the strict parse fails on a prefix that is perfect JSON right up to the cut.
#[test]
fn a_cap_cut_json_answer_leaves_mass_assignment_suspected_not_absolved() {
    let mut c = case("boundary", "POST", "/users");
    c.payload = Some(r#"{"name":"x","role":"admin","is_admin":true}"#.into());
    let body = r#"{"name":"x","role":"admin","is_admin":true}"#;
    // A JSON prefix that would go on to echo role=admin in the unread tail. Cut honestly at the
    // cap: everything read is well-formed up to the cut, and the cut is what breaks the parse.
    let cut = format!(
        "{{\"id\":7,\"padding\":\"{}\"",
        "P".repeat(crate::agent::exec::clients::BODY_CAP)
    );
    let mut o = obs(200, "application/json", &cut);
    o.request_body = Some(body);
    o.truncated = true;
    let r = judge(&c, &o);
    let ma = r
        .checks
        .iter()
        .find(|k| k.code == "mass_assignment")
        .expect("a cap-cut self-declared JSON answer cannot be silent on the echo it never read");
    assert_eq!(ma.verdict, Verdict::Inconclusive);
    assert!(
        r.verdict != Verdict::Pass,
        "an unread echo must not leave a PASS behind: {r:?}"
    );
    // The same unparseable body WITHOUT the cap cut is the server's own bad JSON: honestly
    // outside this check's reach (its verdict comes from elsewhere), never a suspicion.
    let mut whole = obs(200, "application/json", "{oops");
    whole.request_body = Some(body);
    let rw = judge(&c, &whole);
    assert!(
        !rw.checks.iter().any(|k| k.code == "mass_assignment"),
        "no cap cut means nothing unread: {:?}",
        rw.checks
    );
    // And an answer that never claimed to be JSON cannot hide a JSON echo in its tail.
    let mut not_json = obs(200, "text/html", &cut);
    not_json.request_body = Some(body);
    not_json.truncated = true;
    assert!(
        !judge(&c, &not_json)
            .checks
            .iter()
            .any(|k| k.code == "mass_assignment"),
        "HTML says what it is; nothing here was unread in a way this check could use"
    );
    // Positive evidence still outranks everything: an echo inside the read prefix is a FAIL even
    // when the rest of the page went unread.
    let mut echoed = obs(201, "application/json", r#"{"id":7,"role":"admin"}"#);
    echoed.request_body = Some(body);
    echoed.truncated = true;
    assert_eq!(judge(&c, &echoed).verdict, Verdict::Fail);
}

#[test]
fn cors_probe_is_judged_on_the_allow_origin_header() {
    let mut c = case("authz", "OPTIONS", "/");
    c.title = "CORS preflight validation (/)".into();
    c.expected_status = Some(200); // must be ignored: the status class is not the question
    assert!(is_cors_case(&c));
    let h = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let run = |status: u16, hdrs: &[(&str, &str)]| {
        let hv = h(hdrs);
        let mut o = obs(status, "", "");
        o.headers = &hv;
        o.origin = Some(CORS_PROBE_ORIGIN);
        judge(&c, &o)
    };
    // reflects the foreign origin
    let r = run(204, &[("access-control-allow-origin", CORS_PROBE_ORIGIN)]);
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::Medium))
    );
    // ... with credentials: worse
    let r = run(
        204,
        &[
            ("access-control-allow-origin", CORS_PROBE_ORIGIN),
            ("access-control-allow-credentials", "true"),
        ],
    );
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::High))
    );
    // wildcard + credentials fails; a bare wildcard is an advisory warning
    assert_eq!(
        run(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true")
            ]
        )
        .verdict,
        Verdict::Fail
    );
    let w = run(200, &[("access-control-allow-origin", "*")]);
    assert_eq!(w.verdict, Verdict::Pass);
    assert_eq!(w.warnings.len(), 1);
    // not granted: absent, or a different fixed origin
    assert_eq!(run(204, &[]).verdict, Verdict::Pass);
    assert_eq!(
        run(
            200,
            &[("access-control-allow-origin", "https://app.example")]
        )
        .verdict,
        Verdict::Pass
    );
    // route not served: nothing was learned
    assert_eq!(run(404, &[]).verdict, Verdict::Inconclusive);
    assert_eq!(run(405, &[]).verdict, Verdict::Inconclusive);
    // a 200 does NOT pass a CORS case by itself when the origin is reflected
    assert_eq!(
        run(200, &[("access-control-allow-origin", CORS_PROBE_ORIGIN)]).verdict,
        Verdict::Fail
    );
    // no Origin was sent: the policy was not exercised
    let r = judge(&c, &obs(200, "", ""));
    assert_eq!(r.verdict, Verdict::Inconclusive);
}

#[test]
fn llm_proposed_cases_cannot_fail_on_their_own_expectation() {
    let mut c = case("state_transition", "GET", "/health");
    c.source = Some("llm".into());
    c.expected_status = Some(200);
    let r = judge(&c, &obs(404, "text/html", "x"));
    assert_eq!(r.verdict, Verdict::Inconclusive, "{r:?}");
    assert!(r.exploratory && r.max_fail_severity().is_none());
    assert!(r.reason().unwrap().contains("exploratory"));
    // the same case from the deterministic planner fails
    c.source = Some("deterministic".into());
    assert_eq!(
        judge(&c, &obs(404, "text/html", "x")).verdict,
        Verdict::Fail
    );
    // a deterministic invariant still fails an LLM case
    let mut l = case("injection", "GET", "/search");
    l.source = Some("llm".into());
    let r = judge(&l, &obs(500, "text/plain", "oops"));
    assert_eq!(r.verdict, Verdict::Fail);
    assert!(r.exploratory);
    let r = judge(
        &l,
        &obs(200, "text/plain", "Traceback (most recent call last):\n x"),
    );
    assert_eq!(
        r.verdict,
        Verdict::Fail,
        "stack trace disclosure is deterministic"
    );
}

#[test]
fn stateful_oracle_table() {
    use StatefulFacts::*;
    let cross = |second: u16,
                 anon: Option<u16>,
                 again: Option<bool>,
                 owner: Option<u16>,
                 anon_actor: bool| {
        judge_stateful(&CrossActor {
            second_actor_anon: anon_actor,
            safe_method: true,
            owner_control: owner,
            second_status: second,
            anon_status: anon,
            reproduced: again,
        })
    };
    // confirmed breach
    let r = cross(200, Some(401), Some(true), Some(200), false);
    assert_eq!(
        (r.verdict, r.max_fail_severity()),
        (Verdict::Fail, Some(Severity::Critical))
    );
    // not reproduced / public resource / unconfirmed
    assert_eq!(
        cross(200, Some(401), Some(false), Some(200), false).verdict,
        Verdict::Inconclusive
    );
    assert_eq!(
        cross(200, Some(200), None, Some(200), false).verdict,
        Verdict::Inconclusive
    );
    assert_eq!(
        cross(200, Some(401), None, Some(200), false).verdict,
        Verdict::Inconclusive
    );
    // 401/403/429/3xx from the second actor are never a PASS
    for s in [401u16, 403, 429, 301, 302, 400, 405, 500] {
        assert_eq!(
            cross(s, None, None, Some(200), false).verdict,
            Verdict::Inconclusive,
            "{s}"
        );
    }
    // hidden resource while the owner reads it: the one positive isolation signal
    assert_eq!(
        cross(404, None, None, Some(200), false).verdict,
        Verdict::Pass
    );
    // an anonymous second actor has no credential that could be "wrong"
    assert_eq!(
        cross(401, None, None, Some(200), true).verdict,
        Verdict::Pass
    );
    // the owner control failing makes any answer meaningless
    assert_eq!(
        cross(404, None, None, Some(404), false).verdict,
        Verdict::Inconclusive
    );
    assert_eq!(
        cross(200, Some(401), Some(true), Some(403), false).verdict,
        Verdict::Inconclusive
    );
    assert_eq!(
        cross(404, None, None, None, false).verdict,
        Verdict::Inconclusive
    );
    // a state-changing access step cannot be re-run safely
    let w = judge_stateful(&CrossActor {
        second_actor_anon: false,
        safe_method: false,
        owner_control: Some(200),
        second_status: 200,
        anon_status: None,
        reproduced: None,
    });
    assert_eq!(w.verdict, Verdict::Inconclusive);
    // workflow + setup
    assert_eq!(
        judge_stateful(&Workflow { failed_step: None }).verdict,
        Verdict::Pass
    );
    assert_eq!(
        judge_stateful(&Workflow {
            failed_step: Some((2, Some(200), 404))
        })
        .verdict,
        Verdict::Inconclusive
    );
    assert_eq!(
        judge_stateful(&Workflow {
            failed_step: Some((2, Some(200), 409))
        })
        .verdict,
        Verdict::Fail
    );
    assert_eq!(
        judge_stateful(&Setup {
            step: 1,
            status: Some(401),
            reason: "x".into()
        })
        .verdict,
        Verdict::Inconclusive
    );
}

/// A refusal and a conflict are different facts, and the Pass arm of the
/// single-use-flow invariant used to read both of them as "duplicates were
/// safely rejected". These assert the three-way split, and — just as important —
/// that the suppression cannot smother a real finding.
#[test]
fn a_throttled_or_conflicted_burst_never_reads_as_safely_rejected() {
    let r = |status: u16| BurstResponse {
        status,
        body: "{\"ok\":true}".into(),
    };
    let redeem = |rs: &[BurstResponse]| {
        judge_burst_on_path(
            &BurstFacts {
                method: "POST",
                requested: rs.len(),
                responses: rs,
                pre_read: None,
                post_read: None,
            },
            "/coupons/redeem",
        )
    };
    // 1 success + 1 rate-limited: the limiter did not prevent a race, it shed load.
    let mixed: Vec<_> = [r(200), r(429)].into_iter().collect();
    let o = redeem(&mixed);
    assert_eq!(o.verdict, Verdict::Inconclusive, "{o:?}");
    assert!(
        o.checks
            .iter()
            .any(|c| c.detail.contains("proves rate limiting")),
        "the reason must name the mechanism: {:?}",
        o.checks
    );
    // 1 success + 1 Conflict: the target handles concurrency, so nothing is proven.
    let conflicted: Vec<_> = [r(200), r(409)].into_iter().collect();
    let o = redeem(&conflicted);
    assert_eq!(o.verdict, Verdict::Inconclusive, "{o:?}");
    assert_eq!(
        o.max_fail_severity(),
        None,
        "a 409 must not be reported as a finding"
    );
    // The suppression must be weaker than the evidence: two concurrent successes
    // on a single-use flow violate the invariant even when a third request was
    // refused. Guarding this ordering explicitly, because an earlier draft of the
    // fix put the refusal check first and quietly lost this finding.
    let real: Vec<_> = [r(200), r(200), r(409)].into_iter().collect();
    let o = redeem(&real);
    assert_eq!(
        (o.verdict, o.max_fail_severity()),
        (Verdict::Fail, Some(Severity::High)),
        "{o:?}"
    );
    let throttled_pair: Vec<_> = [r(200), r(200), r(503)].into_iter().collect();
    assert_eq!(redeem(&throttled_pair).verdict, Verdict::Fail);
    // A genuine rejection (4xx that is not throttling or conflict) still passes:
    // that is a target that serialises duplicates, which is the clean answer.
    let safe: Vec<_> = [r(200), r(400), r(422)].into_iter().collect();
    assert_eq!(redeem(&safe).verdict, Verdict::Pass, "{safe:?}");
    // And the operator sees a throttle even where another invariant decides.
    let warned = redeem(&mixed);
    assert!(
        warned
            .warnings
            .iter()
            .any(|w| w.contains("429/503") && w.contains("narrower")),
        "a shed burst must be visible in the run: {:?}",
        warned.warnings
    );
    let warned = redeem(&conflicted);
    assert!(
        warned.warnings.iter().any(|w| w.contains("409 Conflict")),
        "{:?}",
        warned.warnings
    );
}

#[test]
fn burst_oracle_fails_only_on_a_violated_invariant() {
    let r = |status: u16, body: &str| BurstResponse {
        status,
        body: body.into(),
    };
    let judge = |method: &str, rs: &[BurstResponse], pre: Option<&str>, post: Option<&str>| {
        judge_burst(&BurstFacts {
            method,
            requested: rs.len(),
            responses: rs,
            pre_read: pre,
            post_read: post,
        })
    };
    // every request 2xx and nothing to compare: INCONCLUSIVE, never FAIL
    let all_ok: Vec<_> = (0..5).map(|_| r(200, "{\"ok\":true}")).collect();
    let o = judge("POST", &all_ok, None, None);
    assert_eq!(o.verdict, Verdict::Inconclusive);
    assert!(o.max_fail_severity().is_none());
    // duplicate created ids
    let dup: Vec<_> = (0..4).map(|_| r(201, "{\"id\": 4}")).collect();
    let o = judge("POST", &dup, None, None);
    assert_eq!(
        (o.verdict, o.max_fail_severity()),
        (Verdict::Fail, Some(Severity::High))
    );
    // distinct ids: the invariant held
    let ok: Vec<_> = (1..=4)
        .map(|i| r(201, &format!("{{\"id\": {i}}}")))
        .collect();
    assert_eq!(judge("POST", &ok, None, None).verdict, Verdict::Pass);
    // PUT answering the same id is idempotence, not a duplicate creation
    let put: Vec<_> = (0..3).map(|_| r(200, "{\"id\": 9}")).collect();
    assert_eq!(
        judge("PUT", &put, None, None).verdict,
        Verdict::Inconclusive
    );
    // lost update: five acknowledged increments, same value in the responses, +1 on re-read
    let lost: Vec<_> = (0..5).map(|_| r(200, "{\"count\": 1}")).collect();
    let o = judge(
        "POST",
        &lost,
        Some("{\"count\": 0}"),
        Some("{\"count\": 1}"),
    );
    assert_eq!(o.verdict, Verdict::Fail, "{o:?}");
    // atomic counter: distinct values, final == acknowledged
    let good: Vec<_> = (1..=5)
        .map(|i| r(200, &format!("{{\"count\": {i}}}")))
        .collect();
    assert_eq!(
        judge(
            "POST",
            &good,
            Some("{\"count\": 0}"),
            Some("{\"count\": 5}")
        )
        .verdict,
        Verdict::Pass
    );
    // an unrelated field that did not move is not a counter of ours
    let still: Vec<_> = (0..3).map(|_| r(200, "{\"total\": 3}")).collect();
    assert_eq!(
        judge(
            "POST",
            &still,
            Some("{\"total\": 3}"),
            Some("{\"total\": 3}")
        )
        .verdict,
        Verdict::Inconclusive
    );
    // 5xx under load is recorded as a warning, not an invariant failure
    let mixed = vec![r(200, "{}"), r(500, "oops"), r(500, "oops")];
    let o = judge("POST", &mixed, None, None);
    assert_eq!(o.verdict, Verdict::Inconclusive);
    assert_eq!(o.warnings.len(), 1);
    // too few answers
    assert_eq!(
        judge("POST", &[r(200, "{}")], None, None).verdict,
        Verdict::Inconclusive
    );
}
// ------------------------------------------------------------ login matcher, auth wall

#[test]
fn the_login_matcher_knows_login_pages_and_not_lookalikes() {
    for yes in [
        "/login",
        "/Login?next=/dashboard",
        "/users/sign-in",
        "/signin",
        "/sso/start",
        "https://idp.example.com/oauth2/authorize?client_id=1",
        "https://tenant.auth0.com/authorize",
        "/auth/callback",
        "/account/authentication",
        "https://accounts.example.com/saml/redirect",
    ] {
        assert!(is_login_location(yes), "{yes} is a login page");
    }
    for no in [
        "/",
        "/authors",
        "/authors/42",
        "/blog/author-bio",
        "/associates",
        "/dashboard?next=/login",
        "/products?utm=sso",
        "/pricing#login",
        "",
    ] {
        assert!(!is_login_location(no), "{no} is not a login page");
    }
}

#[test]
fn a_password_input_is_found_and_text_about_passwords_is_not() {
    assert!(has_password_field(
        r#"<form><input type="password" name="p"></form>"#
    ));
    assert!(has_password_field(
        "<INPUT name=p class='x' TYPE = 'Password'>"
    ));
    assert!(!has_password_field(
        r#"<input type="text" name="password_hint"> Reset your password here"#
    ));
    assert!(!has_password_field("{\"type\": \"password\"}"));
}

fn hop(status: u16, to: &str) -> RedirectHop {
    RedirectHop {
        status,
        location: to.into(),
    }
}

#[test]
fn auth_wall_signals_are_a_401_a_login_redirect_or_a_password_form_after_a_redirect() {
    let loc = |v: &str| vec![("location".to_string(), v.to_string())];
    // a 401
    let w = auth_wall_signal(401, "application/json", &[], "{}", &[], false).unwrap();
    assert!(w.what.contains("401") && !w.redirected);
    // a redirect to a login page that was not followed
    let w = auth_wall_signal(307, "text/plain", &loc("/login"), "", &[], false).unwrap();
    assert!(w.what.contains("307") && w.what.contains("/login") && w.redirected);
    // ... or one that was followed
    let w = auth_wall_signal(
        200,
        "text/html",
        &[],
        "<h1>Sign in</h1>",
        &[hop(302, "/accounts/login?next=/")],
        false,
    )
    .unwrap();
    assert!(w.redirected && w.what.contains("login"));
    // a redirect that ended on a password form
    let w = auth_wall_signal(
        200,
        "text/html",
        &[],
        r#"<input type="password">"#,
        &[hop(302, "/welcome")],
        false,
    )
    .unwrap();
    assert!(w.redirected && w.what.contains("password"));
    // not walls: a page with a password field that nothing redirected to, a plain 200, a
    // redirect to somewhere else, a 403
    assert_eq!(
        auth_wall_signal(
            200,
            "text/html",
            &[],
            r#"<input type="password">"#,
            &[],
            false
        ),
        None
    );
    assert_eq!(
        auth_wall_signal(200, "application/json", &[], "{}", &[], false),
        None
    );
    assert_eq!(
        auth_wall_signal(302, "", &loc("/home"), "", &[], false),
        None
    );
    assert_eq!(
        auth_wall_signal(
            200,
            "text/html",
            &[],
            "<p>ok</p>",
            &[hop(301, "/new-home")],
            false
        ),
        None
    );
    assert_eq!(
        auth_wall_signal(403, "text/html", &[], "no", &[], false),
        None
    );
}

#[test]
fn a_cap_cut_body_after_a_redirect_leaves_the_wall_suspected_never_proven() {
    // Installment 30: the same answer, byte-for-byte, except that the executor says it cut the
    // body at its read cap. A wall can no longer be ruled out (the password form could be one
    // byte past the prefix), and it cannot be asserted either — so the signal must exist, be
    // flagged suspected, and must NOT claim `redirected`, which this API reserves for a PROVEN
    // login redirect. (The executor routes the demotion on `suspected` — the installment-31
    // claim audit corrected an earlier comment here that named `redirected` as the routing key.)
    let cut = auth_wall_signal(
        200,
        "text/html",
        &[],
        "<h1>Dashboard</h1><!-- 65 KiB of markup the executor never saw -->",
        &[hop(302, "/welcome")],
        true,
    )
    .expect("a truncated post-redirect HTML body cannot rule the login wall out");
    assert!(cut.suspected);
    assert!(
        !cut.redirected,
        "a suspected wall may not claim the proven-redirect field"
    );
    assert!(
        cut.what.contains("executor") && cut.what.contains("neither seen nor ruled out"),
        "the reason must blame the read cap, not the app: {}",
        cut.what
    );
    // ... and the identical non-truncated answer is still, correctly, no wall at all.
    assert_eq!(
        auth_wall_signal(
            200,
            "text/html",
            &[],
            "<h1>Dashboard</h1>",
            &[hop(302, "/welcome")],
            false,
        ),
        None
    );
    // a body the cap cut but whose read part ALREADY shows the form stays a proven wall: the
    // suspected arm must never downgrade evidence that was actually seen.
    let seen = auth_wall_signal(
        200,
        "text/html",
        &[],
        r#"hi <input type="password">"#,
        &[hop(302, "/welcome")],
        true,
    )
    .expect("a seen form is still a wall even on a cut body");
    assert!(seen.redirected && !seen.suspected);
    // cap-blind arms are unaffected by the flag: 401s and login redirects need no body at all
    let c401 = auth_wall_signal(401, "application/json", &[], "{}", &[], true).unwrap();
    assert!(!c401.suspected);
}

#[test]
fn the_authz_oracle_uses_the_same_login_matcher() {
    let mut c = case("authz", "GET", "/account");
    c.expected_status = Some(401);
    let mut o = obs(302, "text/plain", "");
    let to_login = [("location".to_string(), "/users/sign-in".to_string())];
    o.headers = &to_login;
    assert_eq!(judge(&c, &o).verdict, Verdict::Pass);
    let lookalike = [("location".to_string(), "/authors".to_string())];
    o.headers = &lookalike;
    assert_eq!(
        judge(&c, &o).verdict,
        Verdict::Inconclusive,
        "/authors is not an authentication page"
    );
}

#[test]
fn the_case_says_what_it_expects_for_redirects_and_denials() {
    let mut c = case("state_transition", "GET", "/");
    assert!(!expects_redirect(&c) && !expects_denial(&c));
    c.expected_status = Some(307);
    assert!(expects_redirect(&c));
    c.expected_status = Some(401);
    assert!(expects_denial(&c));
    c.expected_status = Some(200);
    assert!(!expects_redirect(&c) && !expects_denial(&c));
    let mut t = case("state_transition", "GET", "/");
    t.expected_behavior = "redirects as it did during discovery".into();
    assert!(expects_redirect(&t));
}

#[test]
fn the_class_evidence_message_reads_right_for_every_technique() {
    for (tech, article) in [
        ("injection", "an injection case"),
        ("boundary", "a boundary case"),
        ("negative", "a negative case"),
    ] {
        let r = judge(
            &case(tech, "GET", "/x"),
            &obs(200, "application/json", "{}"),
        );
        let msg = r.reason().unwrap();
        assert!(msg.contains(article), "{msg}");
        assert!(!msg.contains("a injection"), "{msg}");
    }
}

#[test]
fn blind_boolean_diff_flags_when_true_diverges_from_false_and_passes_on_identical() {
    let mut c = case("injection", "GET", "/items");
    c.payload = Some("q=' OR '1'='1".into());
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::BooleanDiff {
        baseline_payload: "q=widget".into(),
        false_payload: "q=' AND '1'='2".into(),
    });
    // Vulnerable: baseline & true return rich item list; false returns empty
    let vuln_ev = ProbeEvidence {
        baseline: Some(ProbeSnapshot {
            status: 200,
            body: "{\"items\":[{\"id\":1,\"name\":\"widget\"},{\"id\":2,\"name\":\"gadget\"}]}"
                .into(),
            latency_ms: 4,
        }),
        control: Some(ProbeSnapshot {
            status: 200,
            body: "{\"items\":[]}".into(),
            latency_ms: 4,
        }),
        ..ProbeEvidence::default()
    };
    let mut o = obs(
        200,
        "application/json",
        "{\"items\":[{\"id\":1,\"name\":\"widget\"},{\"id\":2,\"name\":\"gadget\"}]}",
    );
    o.probe = Some(&vuln_ev);
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Fail),
        "{:?}",
        out.checks
    );

    // Safe: baseline returns normal list while true and false both return empty (treated as literal search term)
    let safe_ev = ProbeEvidence {
        baseline: Some(ProbeSnapshot {
            status: 200,
            body: "{\"items\":[{\"id\":1,\"name\":\"widget\"}]}".into(),
            latency_ms: 4,
        }),
        control: Some(ProbeSnapshot {
            status: 200,
            body: "{\"items\":[]}".into(),
            latency_ms: 4,
        }),
        ..ProbeEvidence::default()
    };
    let mut o2 = obs(200, "application/json", "{\"items\":[]}");
    o2.probe = Some(&safe_ev);
    assert_eq!(judge(&c, &o2).verdict, Verdict::Pass);
}

#[test]
fn blind_time_delay_flags_only_when_delayed_above_baseline() {
    let mut c = case("injection", "GET", "/search");
    c.payload = Some("q=' OR SLEEP(1)--".into());
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::TimeDelay {
        baseline_payload: "q=test".into(),
        min_delay_ms: 150,
    });
    let slow_ev = ProbeEvidence {
        baseline: Some(ProbeSnapshot {
            status: 200,
            body: "{}".into(),
            latency_ms: 8,
        }),
        ..ProbeEvidence::default()
    };
    let mut o = obs(200, "application/json", "{}");
    o.latency_ms = 210;
    o.probe = Some(&slow_ev);
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "blind_time_injection" && k.verdict == Verdict::Fail)
    );

    // Fast probe: PASS
    o.latency_ms = 12;
    assert_eq!(judge(&c, &o).verdict, Verdict::Pass);
}

#[test]
fn ssti_flags_evaluated_arithmetic_and_ignores_literal_echo() {
    let mut c = case("injection", "GET", "/greet");
    c.payload = Some("name={{1337*79}}".into());
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::Ssti {
        expected_eval: "105623".into(),
    });
    let out_eval = judge(&c, &obs(200, "text/html", "Hello 105623!"));
    assert_eq!(out_eval.verdict, Verdict::Fail);
    assert!(out_eval.checks.iter().any(|k| k.code == "ssti"));

    let out_echo = judge(
        &c,
        &obs(
            200,
            "text/html",
            "Hello &lbrace;&lbrace;1337*79&rbrace;&rbrace;",
        ),
    );
    assert_eq!(out_echo.verdict, Verdict::Pass);
}

#[test]
fn open_redirect_flags_external_canary_location_and_allows_safe_redirect() {
    let mut c = case(
        "negative",
        "GET",
        "/login?next=https://readyhai-redirect.invalid/",
    );
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::OpenRedirect {
        canary_host: "readyhai-redirect.invalid".into(),
    });
    let mut o = obs(302, "text/plain", "");
    let evil = [(
        "location".to_string(),
        "https://readyhai-redirect.invalid/steal".to_string(),
    )];
    o.headers = &evil;
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "open_redirect" && k.verdict == Verdict::Fail)
    );

    let safe = [("location".to_string(), "/dashboard".to_string())];
    o.headers = &safe;
    assert_eq!(judge(&c, &o).verdict, Verdict::Pass);
}

#[test]
fn oast_callback_flags_confirmed_hit_and_inconclusive_when_unavailable() {
    let mut c = case("injection", "POST", "/webhook");
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::OastCallback {
        placeholder: "__OAST_URL__".into(),
        wait_ms: 200,
        skill: None,
    });
    let hit_ev = ProbeEvidence {
        oast_hit: true,
        oast_detail: Some("GET /oast/abc from 127.0.0.1".into()),
        ..ProbeEvidence::default()
    };
    let mut o = obs(200, "application/json", "{\"queued\":true}");
    o.probe = Some(&hit_ev);
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "oast_callback" && k.verdict == Verdict::Fail)
    );

    let unavail = ProbeEvidence {
        oast_unavailable: true,
        ..ProbeEvidence::default()
    };
    o.probe = Some(&unavail);
    assert_eq!(judge(&c, &o).verdict, Verdict::Inconclusive);

    // A probe whose token never left the process is *not* a clean "no callback".
    let unsubstituted = ProbeEvidence {
        oast_placeholder_unsubstituted: true,
        ..ProbeEvidence::default()
    };
    o.probe = Some(&unsubstituted);
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "oast_callback" && k.verdict == Verdict::Inconclusive)
    );

    // The case that matters most and that no fixture could ever catch: the listener works fine, the
    // token went out, and the wait simply elapsed — but the callback address we advertised
    // (`127.0.0.1:port`) is not dialable *from a remote target*, so silence was guaranteed before the
    // request was sent. This used to fall through to `Pass("no out-of-band callback received")`,
    // clearing every blind SSRF on a non-local target. Local fixtures always get their callback, so
    // `eval` was green while the behaviour was wrong.
    let unreachable = ProbeEvidence {
        oast_unreachable: Some(
            "callback was advertised at `http://127.0.0.1:41234`, which `api.example.com` cannot \
             reach: an outbound request from this target could not have been observed"
                .into(),
        ),
        ..ProbeEvidence::default()
    };
    o.probe = Some(&unreachable);
    let out = judge(&c, &o);
    assert_eq!(
        out.verdict,
        Verdict::Inconclusive,
        "unobservable was scored as absence of the defect"
    );
    let chk = out
        .checks
        .iter()
        .find(|k| k.code == "oast_callback")
        .expect("the oracle must speak for itself");
    assert_ne!(out.verdict, Verdict::Pass);
    assert!(
        chk.detail.contains("cannot reach"),
        "the reason must say which address could not be dialled: {}",
        chk.detail
    );
}

/// The grading split, pinned at the only place that can decide it: the judge. Identical evidence (a
/// verified inbound callback) must grade differently because the *producers* prove different things,
/// and the callback itself can never show whether content rode along.
#[test]
fn an_oob_hit_from_the_xxe_recipe_grades_high_while_every_other_producer_stays_critical() {
    let hit_ev = ProbeEvidence {
        oast_hit: true,
        oast_detail: Some("GET /oast/abc from 127.0.0.1".into()),
        ..ProbeEvidence::default()
    };
    let mut o = obs(200, "application/json", "{\"queued\":true}");
    o.probe = Some(&hit_ev);

    // 1. The XXE recipe's callback => the XXE-specific id, graded High, and the detail must say why.
    let mut xxe = case("injection", "POST", "/api/feed/import");
    xxe.probe_oracle = Some(crate::agent::types::ProbeOracle::OastCallback {
        placeholder: "__OAST_URL__".into(),
        wait_ms: 200,
        skill: Some(XXE_SKILL_ID.into()),
    });
    let out = judge(&xxe, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    let chk = out
        .checks
        .iter()
        .find(|k| k.verdict == Verdict::Fail)
        .expect("a verified callback must fail the case");
    assert_eq!(
        chk.code, "oast_xxe_oob",
        "the XXE recipe's callback must report the class it can actually prove: {}",
        chk.code
    );
    assert_eq!(
        chk.severity,
        Some(Severity::High),
        "`oast_xxe_oob` is only High because the judge cannot see response content; a Critical here \
         would repeat the inherited-severity bug this test exists to prevent"
    );
    assert!(
        chk.detail.contains("response content not observable"),
        "the finding must state the limit of its own evidence: {}",
        chk.detail
    );

    // 2. Every non-XXE producer (carrier `None`: first-shot SSRF/RCE injections, whitebox, react)
    //    is byte-identical to the old behaviour, Critical included.
    let mut ssrf = case("injection", "POST", "/webhook");
    ssrf.probe_oracle = Some(crate::agent::types::ProbeOracle::OastCallback {
        placeholder: "__OAST_URL__".into(),
        wait_ms: 200,
        skill: None,
    });
    let out = judge(&ssrf, &o);
    let chk = out
        .checks
        .iter()
        .find(|k| k.verdict == Verdict::Fail)
        .expect("a verified callback must fail the case");
    assert_eq!(
        chk.code, "oast_callback",
        "an SSRF/RCE callback keeps the shared id; renaming it would silently change every \
         consumer of `oast_callback`"
    );
    assert_eq!(chk.severity, Some(Severity::Critical));
    assert_eq!(
        chk.detail,
        "out-of-band HTTP callback observed: GET /oast/abc from 127.0.0.1"
    );

    // 3. A *different* OOB recipe (deserialization) is not XXE either: the discriminator is the
    //    skill, not the mere fact of an out-of-band oracle.
    let mut deser = case("injection", "POST", "/api/feed/import");
    deser.probe_oracle = Some(crate::agent::types::ProbeOracle::OastCallback {
        placeholder: "__OAST_URL__".into(),
        wait_ms: 200,
        skill: Some("insecure-deserialization".into()),
    });
    let out = judge(&deser, &o);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "oast_callback" && k.severity == Some(Severity::Critical)),
        "only the XXE producer is regraded: {:?}",
        out.checks
    );

    // 4. The four Inconclusive arms must not follow the XXE id, or `exploit::verify`'s
    //    `oob_unavailable` (which looks for `oast_callback`) would stop seeing broken experiments.
    let unavail = ProbeEvidence {
        oast_unavailable: true,
        ..ProbeEvidence::default()
    };
    o.probe = Some(&unavail);
    let out = judge(&xxe, &o);
    assert_eq!(out.verdict, Verdict::Inconclusive);
    assert!(
        out.checks
            .iter()
            .any(|k| k.code == "oast_callback" && k.verdict == Verdict::Inconclusive),
        "an unavailable listener must still report under the shared id: {:?}",
        out.checks
    );
}

/// The carrier must be stamped by the code that builds the probe, not asserted by the judge. If
/// `exploit/probe.rs` stops passing the skill id, the run silently regrades XXE back to Critical.
#[test]
fn the_xxe_recipe_stamps_its_skill_id_into_the_oob_oracle() {
    let oracle = super::super::exploit::probe::OracleKind::Oob
        .to_probe_oracle("payload", "http://127.0.0.1:9999/tok", XXE_SKILL_ID)
        .expect("Oob has an oracle");
    match oracle {
        crate::agent::types::ProbeOracle::OastCallback { skill, .. } => {
            assert_eq!(skill.as_deref(), Some(XXE_SKILL_ID));
        }
        other => panic!("expected an OAST oracle, got {other:?}"),
    }
    // And the recipe really is the one the judge special-cases; renaming the skill in the pack
    // without touching the judge would silently undo the split.
    let xxe_recipes = super::super::exploit::probe::recipes_for(XXE_SKILL_ID);
    assert!(
        xxe_recipes
            .iter()
            .any(|r| r.oracle == super::super::exploit::probe::OracleKind::Oob),
        "`{XXE_SKILL_ID}` must still ship an OOB recipe for the `oast_xxe_oob` id to be reachable"
    );
}

#[test]
fn excessive_data_exposure_flags_unmasked_secret_fields() {
    let mut c = case("state_transition", "GET", "/api/users/1");
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::ExcessiveDataExposure);
    let o = obs(
        200,
        "application/json",
        r#"{"id":1,"email":"a@b.com","password_hash":"$2b$12$abcdef"}"#,
    );
    let out = judge(&c, &o);
    assert_eq!(out.verdict, Verdict::Fail);
    let chk = out
        .checks
        .iter()
        .find(|k| k.code == "excessive_data_exposure")
        .unwrap();
    assert!(
        !chk.detail.contains("$2b$12$abcdef"),
        "must not leak raw secret value"
    );

    let clean = obs(200, "application/json", r#"{"id":1,"email":"a@b.com"}"#);
    let mut c2 = case("state_transition", "GET", "/api/users/1");
    c2.expected_status = Some(200);
    c2.probe_oracle = Some(crate::agent::types::ProbeOracle::ExcessiveDataExposure);
    assert_eq!(judge(&c2, &clean).verdict, Verdict::Pass);
}

#[test]
fn sensitive_path_and_config_body_recognizes_git_head_actuator_sql_and_vars() {
    for p in [
        "/.git/HEAD",
        "/actuator/env",
        "/backup.sql",
        "/debug/vars",
        "/secrets.json",
    ] {
        assert!(is_sensitive_path(p), "{p}");
        let mut c = case("authz", "GET", p);
        c.expected_status = Some(404);
        let body = match p {
            "/.git/HEAD" => "ref: refs/heads/main\n",
            "/actuator/env" => r#"{"activeProfiles":["prod"],"propertySources":[{"name":"env"}]}"#,
            "/backup.sql" => "-- MySQL dump 10.13\nCREATE TABLE users (id int);",
            "/debug/vars" => r#"{"cmdline":["/usr/local/bin/app"],"memstats":{}}"#,
            _ => "STRIPE_SECRET=sk_live_test_51234567890abcdef",
        };
        assert_eq!(
            judge(&c, &obs(200, "text/plain", body)).verdict,
            Verdict::Fail,
            "{p}"
        );
    }
}

// ---------------------------------------------------------------------------
// Boolean differentials: a crash, a rejection or a tarpit must never be read as
// injection evidence, in either direction.
//
// Where this comes from: every public NoSQL/SQL boolean scanner that got this
// wrong, and one shape this repo's own judge produced. A Mongoose field typed
// `String` rejects `{"$ne":null}` with `CastError: Cast to String failed for
// value "{\"$ne\":null}"` and an HTTP 500. The type coercion refused the
// document; nothing was injected. Burp's NoSQLiScanner counts `status_code` as
// one of three "varying attributes", so that 500 is a High; NoSQLMap compares
// byte-length deltas and calls it "Injection works!"; C4l1b4n's
// `template_code != bypass_code` makes it a finding. sqlmap (`_isError()` ->
// `return None`, `lib/techniques/nosql/inject.py:422-438`) and ZAP
// (`MongoDbInjectionScanRule.java:224-228`, equal-status gate) both refuse to
// reason about a pair with an error side, which is the rule implemented here.
// ---------------------------------------------------------------------------

/// One boolean-differential case; only the three snapshots decide the verdict below.
fn bool_case() -> PlannedCase {
    let mut c = case("injection", "GET", "/items");
    c.title = "Blind operator differential via `search` on GET /items".into();
    c.payload = Some(r#"{"search[$ne]":"readyhai-x"}"#.into());
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::BooleanDiff {
        baseline_payload: r#"{"search":"readyhai-x"}"#.into(),
        false_payload: r#"{"search[$eq]":"readyhai-x"}"#.into(),
    });
    c
}

fn snap(status: u16, body: &str) -> ProbeSnapshot {
    ProbeSnapshot {
        status,
        body: body.to_string(),
        latency_ms: 4,
    }
}

const ROWS: &str =
    "{\"items\":[{\"id\":1,\"title\":\"Widget Alpha\"},{\"id\":2,\"title\":\"Widget Beta\"}]}";
const NONE: &str = "{\"items\":[]}";

fn diff_probe(base: ProbeSnapshot, ctrl: ProbeSnapshot) -> ProbeEvidence {
    ProbeEvidence {
        baseline: Some(base),
        control: Some(ctrl),
        ..ProbeEvidence::default()
    }
}

#[test]
fn a_working_boolean_differential_still_fails_after_the_error_gate() {
    // The gate must cost nothing: a real true/false toggle on a healthy baseline
    // is exactly the case this whole oracle exists to catch.
    let c = bool_case();
    let probe = diff_probe(snap(200, ROWS), snap(200, NONE));
    let mut o = obs(200, "application/json", ROWS);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert_eq!(r.verdict, Verdict::Fail, "{:?}", r.checks);
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Fail),
        "a real operator toggle must still be reported as a differential failure: {:?}",
        r.checks
    );
    assert!(
        !r.checks
            .iter()
            .any(|k| k.code == "boolean_differential_unevaluated"),
        "an evaluated probe must not also be reported as not evaluated: {:?}",
        r.checks
    );
}

#[test]
fn a_500_on_one_side_of_the_pair_is_not_evidence_in_either_direction() {
    // Mongoose `CastError` shape: the driver refused to coerce the operator doc.
    // Before the gate the *false* side being a 500 made the pair "differ", which
    // the judge reported as the most severe injection finding in the system.
    for (label, base, probe_body, probe_status, ctrl) in [
        (
            "false side crashes (CastError)",
            snap(200, ROWS),
            ROWS,
            200u16,
            snap(
                500,
                "{\"name\":\"CastError\",\"message\":\"Cast to String failed for value \\\"{\\\"$ne\\\":null}\\\"\"}",
            ),
        ),
        (
            "probe itself crashes",
            snap(200, ROWS),
            "MongoError: unknown operator: $ne",
            500u16,
            snap(200, NONE),
        ),
        (
            "baseline crashes, so there is nothing to compare against",
            snap(500, "MongoNetworkError: connection refused"),
            ROWS,
            200u16,
            snap(200, NONE),
        ),
        (
            "one side is rate limited",
            snap(200, ROWS),
            ROWS,
            200u16,
            snap(429, "Too Many Requests: slow down"),
        ),
        (
            "one side is blocked by a WAF page",
            snap(200, ROWS),
            ROWS,
            200u16,
            snap(403, "Request rejected by web application firewall"),
        ),
    ] {
        let c = bool_case();
        let probe = diff_probe(base, ctrl);
        let mut o = obs(probe_status, "application/json", probe_body);
        o.probe = Some(&probe);
        let r = judge(&c, &o);
        assert!(
            !r.checks
                .iter()
                .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Fail),
            "{label}: an error/blocked side made the pair \"differ\" and the judge credited it \
             as injection: {:?}",
            r.checks
        );
        assert!(
            !r.checks
                .iter()
                .any(|k| k.verdict == Verdict::Pass && k.code == "blind_boolean_injection"),
            "{label}: must not be recorded as a passing differential either: {:?}",
            r.checks
        );
        let unevaluated = r
            .checks
            .iter()
            .filter(|k| k.code == "boolean_differential_unevaluated")
            .collect::<Vec<_>>();
        assert_eq!(
            unevaluated.len(),
            1,
            "{label}: the report has to say exactly once that the differential was not measured: {:?}",
            r.checks
        );
        if probe_status < 500 {
            // Only when the crashing side is a *companion* reply may the case settle at
            // Inconclusive. A 500 on the probe's own reply is separately and correctly a
            // `server_error` failure, so that case must still fail - just not as injection.
            assert_eq!(
                r.verdict,
                Verdict::Inconclusive,
                "{label}: must be *not evaluated*, never a pass: {:?}",
                r.checks
            );
        } else {
            assert_eq!(r.verdict, Verdict::Fail, "{label}: {:?}", r.checks);
            assert!(
                r.checks
                    .iter()
                    .any(|k| k.code == "server_error" && k.verdict == Verdict::Fail),
                "{label}: the crash is still a real server error, reported on its own merits: {:?}",
                r.checks
            );
        }
    }
}

#[test]
fn a_driver_error_rendered_inside_a_200_page_does_not_become_the_false_side() {
    // sqlmap keeps its `NOSQL_ERRORS` table as a *disqualifier*, never as proof
    // (`_isError()` -> `return None`, inject.py:422-438). The case that makes that
    // rule load-bearing rather than cosmetic: PHP-style handlers and permissive
    // Express error middleware render `MongoDB\Driver\...` / `CastError` text into a
    // page that is still HTTP 200. The pair then "differs" purely because one side
    // printed a stack trace, which the un-gated judge reports as critical injection.
    let c = bool_case();
    let driver_trace = format!(
        "Fatal error: Uncaught MongoDB\\Driver\\Operation\\Exception\\BulkWriteException: \
         Cursor must return an array in /var/www/html/user_lookup.php:41 #0 \
         /var/www/html/user_lookup.php(41): MongoDB\\Driver\\Query __construct #1 \
         main(92): lookup({})",
        "x".repeat(400)
    );
    let probe = diff_probe(snap(200, ROWS), snap(200, &driver_trace));
    let mut o = obs(200, "application/json", ROWS);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert_ne!(
        r.verdict,
        Verdict::Fail,
        "a driver exception printed on the false side was scored as injection evidence"
    );
    assert_eq!(r.verdict, Verdict::Inconclusive, "{:?}", r.checks);
    let k = r
        .checks
        .iter()
        .find(|k| k.code == "boolean_differential_unevaluated")
        .expect("must say the pair was excluded, not tested");
    assert!(
        k.detail.contains("false"),
        "detail should name the side, got `{}`",
        k.detail
    );
}

/// The DB-error scan in the same call path clipped the lowercased body with `&low[..4096]` — a byte
/// slice that PANICS whenever byte 4096 falls inside a multibyte character, which is ordinary content:
/// a typographic apostrophe, an em dash, any CJK. This path runs for all three sides of every boolean
/// differential, and under `pipeline::run_guarded`'s `catch_unwind` a panic here fails the entire agent
/// run — so the failure mode was a crashed run on a page with a curly quote at the wrong offset.
#[test]
fn a_multibyte_body_at_the_error_scan_clip_offset_is_a_verdict_not_a_panic() {
    let c = bool_case();
    // '中' is 3 bytes; put the clip offset (4096) inside one of them.
    let mut body = "a".repeat(4094); // bytes 0..4094
    body.push('中'); // bytes 4094..4097, so byte 4096 is mid-character
    body.push_str(&"b".repeat(12_000)); // well past both the clip and the comparison window
    assert!(
        !body.is_char_boundary(4096),
        "fixture must straddle a character at the clip"
    );
    assert!(
        body.chars().count() > DIFF_BODY_WINDOW,
        "the body must also exceed the window so the pair lands on the windowed route"
    );
    let probe = diff_probe(snap(200, &body), snap(200, &body));
    let mut o = obs(200, "text/html", &body);
    o.probe = Some(&probe);
    // Before the fix this line panicked: `byte index 4096 is not a char boundary`
    let r = judge(&c, &o);
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "boolean_differential_unevaluated"
                || k.code == "blind_boolean_injection"),
        "the pair still has to be graded: {:?}",
        r.checks
    );
}

/// A boolean pair whose bodies are longer than the comparator's window cannot be graded negative.
///
/// `normalize_diff_body` compares at most the first `DIFF_BODY_WINDOW` characters and
/// `body_meaningfully_differs` is what grades `blind_boolean_injection`, so two large bodies that are
/// identical for the first `DIFF_BODY_WINDOW` characters and differ only afterwards come out
/// "did not diverge". Emitting `Pass` for that is a claim about bytes nobody read, which the module
/// doc forbids, and it is a *coverage* claim: a report summarizes it as "tested, not vulnerable".
/// Measured against the unfixed code, the pair below produced exactly that `Pass`.
#[test]
fn a_boolean_pair_longer_than_the_comparator_window_is_not_reported_as_tested() {
    let c = bool_case();
    // Two bodies identical across the whole window and differing only past it. Same status, so the
    // status shortcut cannot rescue the comparison; both sides 200, so the error gate cannot fire.
    let filler = "the quick brown fox jumps over lazy dog ".repeat(400);
    assert!(filler.chars().count() > DIFF_BODY_WINDOW);
    let prefix: String = filler.chars().take(DIFF_BODY_WINDOW).collect();
    let true_body = format!("{prefix} ACCOUNT_EXISTS");
    let false_body = format!("{prefix} ACCOUNT_MISSING");
    assert_ne!(true_body, false_body, "the full bytes do differ");
    let probe = diff_probe(snap(200, &false_body), snap(200, &false_body));
    let mut o = obs(200, "application/json", &true_body);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert!(
        !r.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Pass),
        "a pair longer than the window was graded \"tested, not vulnerable\" on bytes outside the \
         window: {:?}",
        r.checks
    );
    let k = r
        .checks
        .iter()
        .find(|k| k.code == "boolean_differential_unevaluated")
        .expect("the report must say the pair was not measured, not that it was safe");
    assert_eq!(
        k.verdict,
        Verdict::Inconclusive,
        "the disclosure's own verdict must refuse to conclude: any `Pass` here is what a report \
         later summarizes as \"tested, not vulnerability\": {:?}",
        k
    );
    assert!(
        k.detail.contains("window") || k.detail.contains("prefix"),
        "the detail has to name the read window as the reason, got `{}`",
        k.detail
    );
    assert_eq!(
        r.verdict,
        Verdict::Inconclusive,
        "the aggregate must not pass on unread bytes: {:?}",
        r.checks
    );
}

/// The guard must not cost a detection: a divergence *inside* the window is a positive witness even
/// when both bodies are enormous, because nothing past the window can make a visible difference
/// invisible.
#[test]
fn a_divergence_visible_inside_the_window_still_confirms_on_an_oversized_pair() {
    let c = bool_case();
    // Both arms longer than the window, but unlike the previous test they are DIFFERENT across the
    // window (real blind SQLi: the true predicate returns the full listing, the false one a
    // different listing), so the divergence lives inside the bytes the comparator does read and a
    // guard that refused on length alone would be a refusal to detect. true arm == baseline, the
    // shape `judge` needs to confirm.
    let a: String = "alpha bravo charlie delta echo foxtrot golf hotel ".repeat(400);
    let b: String = "one two three four five six seven eight ".repeat(400);
    assert!(a.chars().count() > DIFF_BODY_WINDOW && b.chars().count() > DIFF_BODY_WINDOW);
    let probe = diff_probe(snap(200, &a), snap(200, &b));
    let mut o = obs(200, "application/json", &a);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Fail),
        "a real toggle inside the compared prefix was thrown away because the bodies were long: {:?}",
        r.checks
    );
    assert!(
        !r.checks
            .iter()
            .any(|k| k.code == "boolean_differential_unevaluated"),
        "{:?}",
        r.checks
    );
}

/// The window boundary itself, pinned because the guard's cost is real coverage: a pair that uses
/// exactly the window is fully read, so refusing it would silently delete true positives.
#[test]
fn a_pair_exactly_the_size_of_the_window_is_still_gradeable_negative() {
    let c = bool_case();
    let filler = "the quick brown fox jumps over lazy dog ".repeat(400);
    let exact: String = filler.chars().take(DIFF_BODY_WINDOW).collect();
    assert_eq!(exact.chars().count(), DIFF_BODY_WINDOW);
    let probe = diff_probe(snap(200, &exact), snap(200, &exact));
    let mut o = obs(200, "application/json", &exact);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Pass),
        "an entirely-read pair must still be allowed to answer \"no divergence\", otherwise the \
         guard has become a refusal to test: {:?}",
        r.checks
    );
}

/// The third confirmation leg, pinned the same way as the negative. `true_matches_base` is *not*
/// "the true arm equals the baseline" when a body runs past the window: it is the `false` answer of a
/// prefix-limited comparator, i.e. "the compared prefixes agreed", consumed as though it were a
/// positive. Here the only support for the finding is that agreement (the arms have equal status and
/// the true arm is SHORTER, so `true_returns_more` is false, and the divergence driving
/// `true_vs_false` is real and inside the window) — on three bodies longer than the comparator reads.
/// The tail of a 9 KB pair is unmeasured, so "same as baseline" is a claim about bytes nobody looked
/// at, and the finding it carries is a false accusation, not a missed one. Must land on the
/// unevaluated disclosure.
#[test]
fn an_oversized_pair_cannot_confirm_on_baseline_prefix_agreement_alone() {
    let c = bool_case();
    let unit: String = "the quick brown fox jumps over lazy dog ".repeat(210);
    let head: String = unit.chars().take(DIFF_BODY_WINDOW - 200).collect();
    // Divergence at char ~7992: inside the window, so the divergence claim is witnessed.
    let true_arm: String = format!("{head}::TRUE-PREDICATE-LISTING{}", unit);
    let false_arm: String = format!("{head}::FALSE-PREDICATE-NOTHING{}", unit);
    assert!(true_arm.chars().count() > DIFF_BODY_WINDOW);
    assert!(false_arm.chars().count() > DIFF_BODY_WINDOW);
    assert!(
        true_arm.chars().count() < false_arm.chars().count(),
        "construction check"
    );
    // The baseline agrees with the true arm only as far as the comparator looks: identical prefix,
    // then a different tail *beyond* the window.
    let base: String = format!(
        "{}{}",
        true_arm.chars().take(DIFF_BODY_WINDOW).collect::<String>(),
        "-beyond-the-window-the-comparator-never-opens"
    );
    let probe = diff_probe(snap(200, &base), snap(200, &false_arm));
    let mut o = obs(200, "application/json", &true_arm);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    assert!(
        !r.checks
            .iter()
            .any(|k| k.code == "blind_boolean_injection" && k.verdict == Verdict::Fail),
        "confirmed on agreement over a prefix that both bodies outgrow: {:?}",
        r.checks
    );
    assert!(
        r.checks
            .iter()
            .any(|k| k.code == "boolean_differential_unevaluated"),
        "must disclose the differential as unevaluated, not stay silent: {:?}",
        r.checks
    );
    assert_eq!(
        r.verdict,
        Verdict::Inconclusive,
        "an unmeasured confirmation must not change the case outcome: {:?}",
        r.checks
    );
}

/// The window is one number shared by the comparison and the guard that trusts it. The install-16
/// lesson verbatim: a second literal is how two sides of one judgement drift apart.
#[test]
fn the_window_the_comparator_trims_to_is_the_window_the_guard_refuses_at() {
    let src = include_str!("probes.rs");
    // Each consumer is pinned by the expression around it, not by a count of mentions: a mutant
    // that left the trim on the constant and drifted only the guard's comparison to an inline
    // `8192` kept three mentions in the file and passed a count-based assertion. Anchoring on the
    // two call sites is what makes the guarantee mean "both sides read the same number".
    assert!(
        src.contains(".take(DIFF_BODY_WINDOW)") && !src.contains(".take(8192)"),
        "`normalize_diff_body` must trim to the shared constant, not an inline literal: the window \
         the comparator reads and the window the guard refuses at are one decision"
    );
    assert!(
        src.contains("chars().count() <= DIFF_BODY_WINDOW")
            && !src.contains("chars().count() <= 8192"),
        "the \"was this pair fully compared\" guard must compare against the shared constant; a \
         drifted literal here silently re-enables the false \"tested, not vulnerable\" on any body \
         between the two numbers"
    );
}

#[test]
fn the_error_side_gate_is_reported_once_per_code_and_not_double_counted() {
    // Both the injection-specific check and the "not evaluated" disclosure must exist,
    // but the *reason* has to name the actual side so an operator can act on it.
    let c = bool_case();
    let probe = diff_probe(
        snap(200, ROWS),
        snap(
            500,
            "MongoServerError: db.collection.find(): $in needs an array",
        ),
    );
    let mut o = obs(200, "application/json", ROWS);
    o.probe = Some(&probe);
    let r = judge(&c, &o);
    let k = r
        .checks
        .iter()
        .find(|k| k.code == "boolean_differential_unevaluated")
        .expect("gate must report");
    assert!(
        k.detail.contains("false") && k.detail.contains("500"),
        "the detail must name which side failed and how it manifested, got `{}`",
        k.detail
    );
    assert_eq!(
        r.checks
            .iter()
            .filter(|k| k.code == "boolean_differential_unevaluated")
            .count(),
        1,
        "{:?}",
        r.checks
    );
}

/// The judge's cacheable-session check, graded against the counter-fixtures this module's research
/// produced. `obs()` carries no headers, so each case builds its own `Observation`.
fn hdrs<'a>(
    status: u16,
    ct: &'a str,
    body: &'a str,
    headers: &'a [(String, String)],
) -> Observation<'a> {
    Observation {
        truncated: false,
        status,
        content_type: ct,
        headers,
        body,
        sent_values: &[],
        is_spa_shell: false,
        authenticated: false,
        https: true,
        request_body: None,
        origin: None,
        latency_ms: 5,
        probe: None,
    }
}

fn hs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn session_code(r: &OracleOutcome) -> Option<&OracleCheck> {
    r.checks
        .iter()
        .find(|k| k.code == "cacheable_session_exposure")
}

#[test]
fn a_cookie_setting_response_publicly_storable_fails_once() {
    let mut c = case("boundary", "GET", "/account/settings");
    c.expected_status = Some(200);
    let h = hs(&[
        ("cache-control", "public, max-age=600"),
        ("set-cookie", "session=abc; Secure"),
        ("content-type", "text/html"),
    ]);
    let r = judge(
        &c,
        &hdrs(
            200,
            "text/html",
            "<html>the signed-in dashboard body</html>",
            &h,
        ),
    );
    let k = session_code(&r).unwrap_or_else(|| panic!("must fire: {:?}", r.checks));
    assert_eq!(k.severity, Some(Severity::Medium));
    assert_eq!(
        r.checks
            .iter()
            .filter(|k| k.code == "cacheable_session_exposure")
            .count(),
        1,
        "one finding per response, however many headers matched"
    );
    // Rides along as corroboration only; the `Silent` wording also proves a header-less CDN
    // response is described honestly rather than being called uncached.
    assert!(k.detail.contains("no cache header at all"), "{}", k.detail);
}

#[test]
fn a_correctly_private_session_response_is_never_reported() {
    // The single most common healthy shape. A check that reports this is the noise the audited
    // toxicache-style tools produce (they ask only "is there a cache header / is there a cookie").
    for raw in [
        "private, no-store",
        "private, max-age=0, must-revalidate",
        "no-cache, no-store, max-age=0",
    ] {
        let mut c = case("boundary", "GET", "/account/settings");
        c.expected_status = Some(200);
        let h = hs(&[("cache-control", raw), ("set-cookie", "csrf=1; HttpOnly")]);
        let r = judge(
            &c,
            &hdrs(
                200,
                "text/html",
                "<html>the signed-in dashboard body</html>",
                &h,
            ),
        );
        assert!(
            session_code(&r).is_none(),
            "`{raw}` is correct practice, got {:?}",
            r.checks
        );
    }
}

#[test]
fn a_cacheable_static_asset_without_a_cookie_is_not_a_finding() {
    let mut c = case("boundary", "GET", "/assets/app.js");
    c.expected_status = Some(200);
    let h = hs(&[("cache-control", "public, max-age=31536000, immutable")]);
    let r = judge(
        &c,
        &hdrs(200, "application/javascript", "console.log(1)", &h),
    );
    assert!(
        session_code(&r).is_none(),
        "an immutable asset is exactly what a CDN is for: {:?}",
        r.checks
    );
}

#[test]
fn max_age_zero_invites_nobody() {
    // `max-age=0` is how a site says "revalidate every time". A rule that reads any `max-age` as a
    // positive TTL flags every HTML page on the web, so this must stay silent.
    let mut c = case("boundary", "GET", "/");
    c.expected_status = Some(200);
    let h = hs(&[("cache-control", "max-age=0"), ("set-cookie", "s=1")]);
    let r = judge(
        &c,
        &hdrs(200, "text/html", "<html>a normal home page body</html>", &h),
    );
    assert!(session_code(&r).is_none(), "{:?}", r.checks);
}

#[test]
fn cdn_prestige_headers_alone_do_not_create_the_finding() {
    // F7: the fully dynamic Cloudflare/Varnish/Fastly front door. `canSeeCache`-style checks treat
    // this as "cache visible"; a finding built on it would fire on every CDN-backed site.
    let mut c = case("boundary", "GET", "/api/session");
    c.expected_status = Some(200);
    let h = hs(&[
        ("server-timing", "cdn-cache;desc=Hit, edge;dur=42"),
        ("x-served-by", "cache-lhr7346-LHR"),
        ("via", "1.1 varnish"),
        ("cf-ray", "8c1f0a4b9d-cdg"),
        ("age", "10800"),
        ("set-cookie", "sid=1"),
    ]);
    let r = judge(&c, &hdrs(200, "application/json", r#"{"user":"ana"}"#, &h));
    assert!(
        session_code(&r).is_none(),
        "presence and a large Age must not substitute for a `Cache-Control` invitation: {:?}",
        r.checks
    );
}

#[test]
fn a_hit_on_a_private_response_is_still_not_reported() {
    // F1/F3 shape, the serve-stale case: `Age` far beyond `max-age` plus a HIT word on a response
    // the origin explicitly keeps private. Healthy and high-traffic; poisoning-grade claims here are
    // exactly what RFC 9111's stale-serving rules forbid.
    let mut c = case("boundary", "GET", "/account/settings");
    c.expected_status = Some(200);
    let h = hs(&[
        ("cf-cache-status", "STALE"),
        ("age", "10800"),
        (
            "cache-control",
            "private, max-age=3600, stale-while-revalidate=86400",
        ),
        ("set-cookie", "session=x"),
    ]);
    let r = judge(
        &c,
        &hdrs(
            200,
            "text/html",
            "<html>the signed-in dashboard body</html>",
            &h,
        ),
    );
    assert!(session_code(&r).is_none(), "{:?}", r.checks);
}

#[test]
fn the_corroboration_names_a_miss_as_a_miss() {
    // When the finding does fire on a MISS, the detail must not imply the body was already served
    // from the cache; the defect is that it *may* be, which is what a MISS on this response means.
    let mut c = case("boundary", "GET", "/account/settings");
    c.expected_status = Some(200);
    let h = hs(&[
        ("cache-control", "public, max-age=600"),
        ("x-cache", "MISS from cloudfront"),
        ("x-cache-hits", "0"),
        ("set-cookie", "session=x"),
    ]);
    let r = judge(
        &c,
        &hdrs(
            200,
            "text/html",
            "<html>the signed-in dashboard body</html>",
            &h,
        ),
    );
    let k = session_code(&r).expect("must fire");
    assert!(k.detail.contains("MISS for this response"), "{}", k.detail);
    assert!(!k.detail.contains("already served"), "{}", k.detail);
}

#[test]
fn an_error_page_setting_a_cookie_is_not_reported() {
    // F5: 4xx/5xx bodies with `x-cache: Error from cloudfront` are a whole template family's FP
    // source. A denial page is not a per-user representation being shared.
    let c = case("negative", "GET", "/admin");
    let h = hs(&[
        ("cache-control", "public, max-age=60"),
        ("set-cookie", "visit=1"),
    ]);
    let r = judge(&c, &hdrs(403, "text/html", "<html>forbidden</html>", &h));
    assert!(session_code(&r).is_none(), "{:?}", r.checks);
}

// ---------------------------------------------------------------------------
// Ghostcat (CVE-2020-1938): the AJP include differential truth table.
//
// The legs are built by hand here so each arm of `ghostcat_check`'s rule list is exercised by
// exactly one case. `body_sha256` is only ever compared for equality, so the fixtures below use
// opaque markers instead of real digests; `first_bytes` carries the descriptor shape because
// that is what `protected_descriptor` reads. Semantics match the measured product behaviour in
// `G13-AJP-EVIDENCE.md`: a real `web.xml` on the include leg, an ordinary non-XML home page on
// the attribute-free legs, HTTP 403 for a refused attribute (9.0.31 default policy), and a 500
// for a traversal that normalizes to null.
// ---------------------------------------------------------------------------

/// The shape a real `web.xml` has on the wire: XML prolog + `web-app` root.
const AJP_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<web-app version=\"3.1\">";
/// The shape the stock home page has: HTML, so it cannot satisfy `protected_descriptor`.
const AJP_HTML: &str = "<!DOCTYPE html><html><head><title>home</title></head>";

fn ajp_leg(status: u16, body: &str, sha: &str) -> crate::agent::exec::ajp::AjpLeg {
    crate::agent::exec::ajp::AjpLeg {
        transport: None,
        status,
        body_len: body.len(),
        body_sha256: sha.into(),
        first_bytes: body.into(),
    }
}

fn ghostcat_case() -> PlannedCase {
    let mut c = case("authz", "GET", "/index.jsp");
    c.probe_oracle = Some(crate::agent::types::ProbeOracle::GhostcatDifferential {
        probe_path: "/WEB-INF/web.xml".into(),
        port: 8009,
    });
    c
}

/// Judges one fully-populated differential and returns the ghostcat check.
fn ghostcat_verdict(
    baseline: Option<crate::agent::exec::ajp::AjpLeg>,
    control: Option<crate::agent::exec::ajp::AjpLeg>,
    primary: Option<crate::agent::exec::ajp::AjpLeg>,
) -> OracleCheck {
    let ev = ProbeEvidence {
        ghostcat: Some(crate::agent::exec::ajp::AjpEvidence {
            baseline,
            control,
            primary,
        }),
        ..ProbeEvidence::default()
    };
    let mut o = obs(404, "text/html", "");
    o.probe = Some(&ev);
    let out = judge(&ghostcat_case(), &o);
    out.checks
        .into_iter()
        .find(|k| k.code == "ajp_include_file_read")
        .expect("the ghostcat arm must always emit its check")
}

#[test]
fn ghostcat_fails_only_on_the_measured_differential() {
    // Rule 6: attribute-free baseline 2xx (home page), include-of-self control 2xx (same page),
    // include of /WEB-INF/web.xml 2xx with descriptor bytes that are not the baseline's.
    // Measured on the product: control 200/11196B, primary 200/1227B, baseline 200.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_XML, "sha-webxml")),
    );
    assert_eq!(k.verdict, Verdict::Fail, "{}", k.detail);
    assert_eq!(
        k.severity,
        Some(crate::agent::oracle::Severity::High),
        "High, not Critical: the leak is webapp-local ({} )",
        k.detail
    );
    // The detail must quote the *measured* numbers, not restated placeholders.
    for ph in ["{p}", "{s}", "{l}", "{b}", "{c}"] {
        assert!(
            !k.detail.contains(ph),
            "unformatted placeholder {ph:?}: {}",
            k.detail
        );
    }
    assert!(k.detail.contains("/WEB-INF/web.xml"), "{}", k.detail);
    assert!(
        k.detail.contains("1227B") || k.detail.contains(&format!("{}B", AJP_XML.len())),
        "{}",
        k.detail
    );
}

#[test]
fn ghostcat_passes_only_when_the_include_was_observably_performed() {
    // Rule 10, the clean side: 2xx, ordinary content, bytes different from the baseline. The
    // fixture's patched mode answers the include with its own page plus a marker, which is the
    // only honest shape for "the container performed the include and returned nothing".
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(
            200,
            "<!DOCTYPE html><html>served</html>",
            "sha-served",
        )),
    );
    assert_eq!(k.verdict, Verdict::Pass, "{}", k.detail);
    assert!(
        !k.detail.contains('{'),
        "unformatted placeholder: {}",
        k.detail
    );
}

#[test]
fn a_missing_leg_is_never_a_clean_result() {
    // Rule 1, and R3: a refused connection (closed connector = the stock patched default), a
    // budget refusal, or an unparsed reply must give Inconclusive naming the leg.
    for (name, legs) in [
        (
            "baseline absent",
            (
                None,
                Some(ajp_leg(200, AJP_HTML, "h")),
                Some(ajp_leg(200, AJP_XML, "x")),
            ),
        ),
        (
            "control absent",
            (
                Some(ajp_leg(200, AJP_HTML, "h")),
                None,
                Some(ajp_leg(200, AJP_XML, "x")),
            ),
        ),
        (
            "primary absent",
            (
                Some(ajp_leg(200, AJP_HTML, "h")),
                Some(ajp_leg(200, AJP_HTML, "h")),
                None,
            ),
        ),
    ] {
        let k = ghostcat_verdict(legs.0, legs.1, legs.2);
        assert_eq!(k.verdict, Verdict::Inconclusive, "{name}: {}", k.detail);
        assert!(
            k.detail.contains("not a clean result"),
            "{name}: {}",
            k.detail
        );
    }
    // A leg that recorded a refusal note (not None) is also a missing leg: `transport` carries
    // why. `connect refused` is the closed-connector reading.
    let refused = crate::agent::exec::ajp::AjpLeg {
        transport: Some("connect refused: Connection refused (os error 111)".into()),
        ..Default::default()
    };
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "h")),
        Some(refused.clone()),
        Some(refused),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(k.detail.contains("did not answer"), "{}", k.detail);
}

#[test]
fn wholesale_403_on_every_leg_is_patch_status_not_clean() {
    // Rule 2: AjpSecret or a closed attribute policy. Must not be a Pass: it says nothing about
    // whether the include would have leaked.
    let k = ghostcat_verdict(
        Some(ajp_leg(403, AJP_HTML, "a")),
        Some(ajp_leg(403, AJP_HTML, "b")),
        Some(ajp_leg(403, AJP_HTML, "c")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(k.detail.contains("not a 'clean' claim"), "{}", k.detail);
}

#[test]
fn open_but_patched_connector_is_inconclusive_not_pass() {
    // Rule 3, measured on Tomcat 9.0.31 defaults: the bare forward answers 200 while the
    // include attribute is refused 403 by the ordered allowedRequestAttributesPattern.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(403, AJP_HTML, "sha-403")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(k.detail.contains("open while patched"), "{}", k.detail);
    assert!(k.detail.contains("/WEB-INF/web.xml"), "{}", k.detail);
    assert!(!k.detail.contains("{p}"), "{}", k.detail);
}

#[test]
fn a_leaking_self_include_makes_the_delta_unattributable() {
    // Rule 4: if including the served path itself already returns descriptor bytes the
    // attribute-free baseline did not, the leak is not attributable to the probe path.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_XML, "sha-webxml")),
        Some(ajp_leg(200, AJP_XML, "sha-webxml-2")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(
        k.detail.contains("regardless of the include path"),
        "{}",
        k.detail
    );
}

#[test]
fn an_unclean_baseline_leaves_nothing_to_diff_against() {
    // Rule 5: a baseline that is itself descriptor-shaped, or that did not answer 2xx, removes
    // the clean comparison the finding depends on.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_XML, "sha-webxml")),
        Some(ajp_leg(200, AJP_HTML, "h")),
        Some(ajp_leg(200, AJP_XML, "x")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    let k2 = ghostcat_verdict(
        Some(ajp_leg(503, AJP_HTML, "h")),
        Some(ajp_leg(200, AJP_HTML, "h")),
        Some(ajp_leg(200, AJP_XML, "x")),
    );
    assert_eq!(k2.verdict, Verdict::Inconclusive, "{}", k2.detail);
}

#[test]
fn an_error_on_the_include_leg_is_never_read_as_clean() {
    // Rule 8, doctrine R3. Measured shapes: a traversal past WEB-INF answers HTTP 500 with
    // "The resource path [...] has been normalized to [null]" (§5/§6 of the evidence file).
    // Non-2xx + no descriptor bytes must be Inconclusive, not Pass.
    for status in [500u16, 400, 404, 401, 429] {
        let k = ghostcat_verdict(
            Some(ajp_leg(200, AJP_HTML, "sha-home")),
            Some(ajp_leg(200, AJP_HTML, "sha-home")),
            Some(ajp_leg(
                status,
                "The resource path [/WEB-INF/../../etc/passwd] has been normalized to [null]",
                "sha-null",
            )),
        );
        assert_eq!(
            k.verdict,
            Verdict::Inconclusive,
            "HTTP {status}: {}",
            k.detail
        );
        assert!(
            k.detail.contains("not a clean result"),
            "HTTP {status}: {}",
            k.detail
        );
        assert!(!k.detail.contains("{s}"), "HTTP {status}: {}", k.detail);
    }
}

#[test]
fn a_2xx_include_identical_to_the_baseline_proves_nothing() {
    // Rule 9: "attribute refused" and "include served nothing" look the same here, so the clean
    // claim would be unsupported.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(k.detail.contains("no observable effect"), "{}", k.detail);
}

#[test]
fn descriptor_shaped_bytes_with_an_error_status_are_unconfirmed() {
    // Rule 7.
    let k = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(500, AJP_XML, "sha-weird")),
    );
    assert_eq!(k.verdict, Verdict::Inconclusive, "{}", k.detail);
    assert!(k.detail.contains("not 2xx"), "{}", k.detail);
    // Descriptor-shaped bytes arriving with a 2xx status but the baseline's own digest cannot
    // be attributed either: it is reported unconfirmed, never as a read.
    let k2 = ghostcat_verdict(
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_HTML, "sha-home")),
        Some(ajp_leg(200, AJP_XML, "sha-home")),
    );
    assert_eq!(k2.verdict, Verdict::Inconclusive, "{}", k2.detail);
    assert!(k2.detail.contains("unconfirmed"), "{}", k2.detail);
}

#[test]
fn no_legs_at_all_is_not_evaluated() {
    let mut o = obs(404, "text/html", "");
    let ev = ProbeEvidence::default();
    o.probe = Some(&ev);
    let out = judge(&ghostcat_case(), &o);
    let k = out
        .checks
        .iter()
        .find(|k| k.code == "ajp_include_file_read")
        .expect("check present");
    assert_eq!(k.verdict, Verdict::Inconclusive);
    assert!(k.detail.contains("no recorded legs"), "{}", k.detail);
    // And the byte-equality requirement: it is what stops a same-length-but-different body
    // being read as identical, and identical bytes being read as a leak.
    assert_ne!(AJP_HTML.len(), AJP_XML.len());
}

// ---------------------------------------------------------------- framing advisory ----

fn framing_code(r: &OracleOutcome) -> Option<&OracleCheck> {
    r.checks.iter().find(|k| k.code == FRAMING_CODE)
}

#[test]
fn a_response_declaring_both_framings_fails_once_at_low_and_claims_no_desync() {
    let mut c = case("boundary", "GET", "/api/orders");
    c.expected_status = Some(200);
    let h = hs(&[
        ("content-length", "5"),
        ("transfer-encoding", "chunked"),
        ("content-type", "application/json"),
    ]);
    let r = judge(&c, &hdrs(200, "application/json", "{\"ok\":1}", &h));
    let k = framing_code(&r).unwrap_or_else(|| panic!("must fire: {:?}", r.checks));
    assert_eq!(
        k.severity,
        Some(Severity::Low),
        "the grade is the claim's ceiling; see `triage::rules`"
    );
    assert_eq!(
        r.checks.iter().filter(|k| k.code == FRAMING_CODE).count(),
        1,
        "one advisory per response, not one per matching header"
    );
    // The wording is the load-bearing part: the observation is allowed, the consequence is not.
    for phrase in [
        "no desync was attempted and none is claimed",
        "ought to be handled as an error",
    ] {
        assert!(k.detail.contains(phrase), "{} missing {phrase:?}", k.detail);
    }
    // And it rides alongside the ordinary verdict rather than replacing it: the case still reports
    // what it was about (here, an expected 200 that arrived).
    assert!(
        r.checks.iter().any(|k| k.code != FRAMING_CODE),
        "the advisory must not crowd out the case's own checks: {:?}",
        r.checks
    );
}

#[test]
fn an_ordinary_framed_response_gains_no_framing_row_at_all() {
    // Every response in the graded corpus looks like one of these. Silence must be *literal* --
    // no row, not a passing row -- or a run's check list fills with noise (same reasoning judge
    // rule 4b gives for emitting no Pass).
    for rows in [
        vec![
            ("content-type", "application/json"),
            ("content-length", "12"),
        ],
        vec![("transfer-encoding", "chunked")],
        vec![],
        // the 304 a conditional GET returns on a healthy CDN every day
        vec![("content-length", "0"), ("etag", "\"x\"")],
    ] {
        let mut c = case("boundary", "GET", "/api/orders");
        c.expected_status = Some(200);
        let h = hs(&rows);
        let r = judge(&c, &hdrs(200, "application/json", "{\"ok\":true}", &h));
        assert!(
            framing_code(&r).is_none(),
            "`{rows:?}` is ordinary framing, got {:?}",
            r.checks
        );
        assert!(
            !r.checks.iter().any(|k| k.code == FRAMING_CODE),
            "no row may exist for the advisory code, even a Pass"
        );
    }
}

#[test]
fn the_advisory_survives_a_304_and_a_head_response_silently() {
    // The two shapes that make a naive TE+CL test worthless: judge hands both halves to
    // oracle::framing, and this proves the judge actually passes the case's method through rather
    // than only the status.
    for (method, status) in [("GET", 304u16), ("HEAD", 200u16), ("GET", 204u16)] {
        let c = case("boundary", method, "/index.html");
        let h = hs(&[("transfer-encoding", "chunked"), ("content-length", "900")]);
        let r = judge(&c, &hdrs(status, "text/html", "", &h));
        assert!(
            framing_code(&r).is_none(),
            "{method} with HTTP {status} has no body to mis-frame, got {:?}",
            r.checks
        );
    }
    // Same headers on a GET/200 do fire, so the arms above are exemptions and not a disabled check.
    let c = case("boundary", "GET", "/index.html");
    let h = hs(&[("transfer-encoding", "chunked"), ("content-length", "900")]);
    let r = judge(&c, &hdrs(200, "text/html", "<html>x</html>", &h));
    assert!(framing_code(&r).is_some(), "GET/200 must still advise");
}

#[test]
fn no_fixture_in_the_graded_corpus_can_trigger_the_framing_advisory() {
    // The claim that lets this ship as a `Fail` instead of an `Inconclusive` is that it cannot fire
    // on a graded fixture: `tests/eval/*/[...]check` collects `Verdict::Fail` rows as expected
    // defects, so an advisory firing anywhere in the corpus would move a recall or false-positive
    // number and every published eval result with it. That claim used to live only in a memo's
    // prose; it is a measurement now. Scanning the fixture *sources* (no server, no python, no
    // network) is enough to prove it: `framing_defect` needs either a response `Transfer-Encoding`
    // header or a non-`chunked` final coding, and neither string appears in any fixture's response
    // writing. Nor can a server library inject one behind a fixture's back:
    //
    // - `http.server.BaseHTTPRequestHandler`, which most fixtures use, has no chunked support of
    //   any kind (the stdlib module contains no `chunked` token at all; checked against the
    //   interpreter running this suite), and with its default `protocol_version = "HTTP/1.0"` it
    //   frames by connection close.
    // - The WSGI/ASGI fixtures (`resilience/app.py`) frame a streamed body as
    //   `Transfer-Encoding: chunked` with *no* `Content-Length` and a `chunked` final coding, which
    //   is exactly the shape rule 1 of `oracle::framing` declines to report; a buffered body gets a
    //   plain `Content-Length` and no TE, which rule 1 also declines.
    //
    // So neither arm is reachable without a fixture writing the header itself -- and the scan above
    // proves none does.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut files = 0;
    let mut offenders = vec![];
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name == "__pycache__" || name == "node_modules" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or_default();
            if !matches!(
                ext,
                "py" | "js" | "ts" | "json" | "toml" | "go" | "java" | "php"
            ) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            files += 1;
            // `Content-Transfer-Encoding` is MIME, not HTTP framing: the xxe fixture uses that name
            // in a payload description, and a substring match on "transfer-encoding" reports it.
            let lower = text
                .to_ascii_lowercase()
                .replace("content-transfer-encoding", "");
            if lower.contains("transfer-encoding") {
                offenders.push(format!("{}: transfer-encoding", path.display()));
            }
            // `TE:` is only a header when `TE` starts a word; the first scan for this test flagged
            // three prose matches ("…route: the…") from a naive substring search, which is precisely
            // the mistake the framing rules themselves refuse to make about `chunked`.
            for (i, _) in lower.match_indices("te:") {
                let before = &lower[..i];
                if before
                    .chars()
                    .next_back()
                    .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-'))
                {
                    offenders.push(format!("{}: TE:", path.display()));
                }
            }
        }
    }
    assert!(
        files > 30,
        "fixture scan found only {files} source files -- the tree changed shape and this test's assumption must be re-read rather than silently passing"
    );
    assert!(
        offenders.is_empty(),
        "a fixture can now make the framing advisory fire, which changes graded recall/FP numbers: {offenders:?}"
    );
}

// ---------------------------------------------------------------------------
// RFC 8615 /.well-known/ is a *published, public* namespace, and it is mounted
// wherever the application lives, not only at a host's root: Azure AD serves
// discovery under /{tenant}/v1/.well-known/openid-configuration and Keycloak
// under /realms/{realm}/.well-known/openid-configuration. When the sensitive-path
// carve-out only skipped a ROOT-anchored "/.well-known" prefix, a discovery doc
// behind any context path fell through to the "/." dotfile rule, and the OIDC
// JSON (its keys token_endpoint / jwks_uri are credential-*named*) tripped the
// redaction proxy, so a perfectly ordinary clean identity provider was graded
// sensitive_exposure Critical. This test pins the fix and, by asserting the real
// dotfile leak still fires, proves the fix did not simply make everything safe.
// ---------------------------------------------------------------------------

#[test]
fn a_well_known_document_behind_a_context_path_is_not_a_critical_leak() {
    let oidc = r#"{"issuer":"https://idp.example.com/realms/acme","token_endpoint":"https://idp.example.com/realms/acme/protocol/openid-connect/token","authorization_endpoint":"https://idp.example.com/realms/acme/protocol/openid-connect/auth","jwks_uri":"https://idp.example.com/realms/acme/protocol/openid-connect/certs","response_types_supported":["code"]}"#;
    // The public /.well-known/ namespace, at the root and behind every realistic prefix.
    for p in [
        "/.well-known",
        "/acme/.well-known",
        "/.well-known/openid-configuration",
        "/realms/acme/.well-known/openid-configuration",
        "/tenant/v1/.well-known/openid-configuration",
        "/proxy/.well-known/assetlinks.json",
        "/.well-known/acme-challenge/SomeChallengeToken123",
        "/sites/live/.well-known/security.txt",
    ] {
        assert!(
            !is_sensitive_path(p),
            "{p} is a public well-known URI (RFC 8615)"
        );
        let mut c = case("authz", "GET", p);
        c.expected_status = Some(200);
        let r = judge(&c, &obs(200, "application/json", oidc));
        assert_ne!(
            r.verdict,
            Verdict::Fail,
            "{p}: a discovery doc is not an exposure"
        );
        assert!(
            !r.checks
                .iter()
                .any(|k| k.code == "sensitive_exposure" && k.verdict == Verdict::Fail),
            "{p}: reported a well-known document as a leak: {:?}",
            r.checks
        );
    }
}

#[test]
fn the_well_known_carve_out_does_not_hide_a_real_dotfile_leak() {
    // Control: the fix must not over-widen. A genuine secret file, however deeply
    // the app is mounted, is still graded Critical.
    for p in [
        "/.env",
        "/gateway/.env",
        "/realms/acme/.git/config",
        "/api/.hidden/backup.bak",
    ] {
        assert!(is_sensitive_path(p), "{p} is a genuine hidden file");
    }
    // The exemption is the *segment* shape "/.well-known/" exactly, never the loose
    // substring ".well-known": a file merely containing that text is still a file.
    for p in [
        "/x.well-known.bak",
        "/app/.well-known.env",
        "/well-known-backup.sql",
    ] {
        assert!(is_sensitive_path(p), "{p} is not the well-known namespace");
    }
    // And a real credential body on any of them is still Critical (unchanged behaviour).
    let mut c = case("authz", "GET", "/gateway/.env");
    c.expected_status = Some(200);
    let r = judge(
        &c,
        &obs(
            200,
            "text/plain",
            "DB_PASSWORD=hunter2_super_secret_value_123",
        ),
    );
    assert_eq!(r.verdict, Verdict::Fail);
    assert_eq!(r.max_fail_severity(), Some(Severity::Critical));
}

// ---- installment 28: a cap-cut body may never be judged as if it were whole ----
//
// Four rules in `judge` answered "is X absent?" by looking at `o.body` — and `o.body` is
// whatever survived `exec/clients.rs::BODY_CAP`. Each site gets its OWN test rather than one
// combined test: the mutation matrix has to kill each arm separately, and a shared test dies
// to the first mutant and proves nothing about the rest. Every test here moves exactly one
// variable — `Observation::truncated` — so a Pass that survives a `truncated: true` case is
// unambiguously a rule that failed to look at the flag.

// Fixed payloads, bound once per call site so `Observation`'s borrowed slices outlive the
// judge call (a temporary `&[...]` dies at the end of the statement).
fn markup_payload() -> Vec<String> {
    vec![r#"<img src=x onerror=alert(1)>"#.to_string()]
}
fn canary_sentinel() -> Vec<String> {
    vec!["CANARY_kq7z".to_string()]
}
fn traversal_sent() -> Vec<String> {
    vec!["..%2f..%2f..%2fetc%2fpasswd".to_string()]
}

/// Site 1 — rule 5, markup reflection. A `<script>` payload answered by a clean-looking page
/// only proves the payload is absent *from the bytes we read*.
#[test]
fn a_truncated_body_cannot_earn_the_markup_not_reflected_pass() {
    let c = case("injection", "GET", "/search");
    let site = |truncated: bool| {
        let mut o = obs(200, "text/html", "<p>results below the fold</p>");
        let sent = markup_payload();
        o.sent_values = &sent;
        o.truncated = truncated;
        judge(&c, &o)
            .checks
            .into_iter()
            .find(|k| k.code == "injection_reflection")
            .expect("markup sent to an HTML body always makes this check")
    };
    assert_eq!(site(false).verdict, Verdict::Pass); // whole body read: the claim is earned
    assert_eq!(
        site(true).verdict,
        Verdict::Inconclusive,
        "'not reflected unescaped' on a cap-cut body is a claim about a prefix"
    );
}

/// Site 2 — rule 5, the `CANARY_` token. Distinct rule and distinct message from site 1; a
/// payload with no markup reaches only this one.
#[test]
fn a_truncated_body_cannot_earn_the_canary_not_reflected_pass() {
    let c = case("injection", "GET", "/profile");
    let site = |truncated: bool| {
        let mut o = obs(200, "text/html", "<p>your profile has been saved</p>");
        let sent = canary_sentinel();
        o.sent_values = &sent;
        o.truncated = truncated;
        judge(&c, &o)
            .checks
            .into_iter()
            .find(|k| k.code == "injection_reflection")
            .expect("a sent CANARY_ token always makes this check")
    };
    assert_eq!(site(false).verdict, Verdict::Pass);
    assert_eq!(
        site(true).verdict,
        Verdict::Inconclusive,
        "the reflection could sit one byte past the cap; 'not reflected' is not established"
    );
    // A Fail never softens. If the canary IS visible, nobody cares what came after it.
    let canary_sent = canary_sentinel();
    let mut hit = obs(200, "text/html", "<p>CANARY_kq7z</p>");
    hit.sent_values = &canary_sent;
    hit.truncated = true;
    let r = judge(&c, &hit);
    assert_eq!(
        r.checks
            .iter()
            .find(|k| k.code == "injection_reflection")
            .map(|k| k.verdict),
        Some(Verdict::Fail),
        "positive evidence is never downgraded for truncation"
    );
}

/// Site 3 — rule 5b, traversal answered 200 "sanitized or blocked".
#[test]
fn a_truncated_body_cannot_earn_the_traversal_sanitized_pass() {
    let mut c = case("injection", "GET", "/files");
    c.payload = Some("file=..%2f..%2f..%2fetc%2fpasswd".into());
    c.expected_behavior =
        "Path traversal is sanitized or blocked without reading filesystem".into();
    let site = |truncated: bool| {
        let mut o = obs(200, "text/html", "<p>an ordinary page</p>");
        let sent = traversal_sent();
        o.sent_values = &sent;
        o.truncated = truncated;
        judge(&c, &o)
            .checks
            .into_iter()
            .find(|k| k.code == "path_traversal")
            .expect("a traversal probe answered 2xx always makes this check")
    };
    assert_eq!(site(false).verdict, Verdict::Pass);
    assert_eq!(
        site(true).verdict,
        Verdict::Inconclusive,
        "a cap-cut 200 has not shown sanitization; the file content could start one byte \
         past the boundary"
    );
    // A refusal is judged on the status line, which the cap cannot touch. `is_rejection(400)`
    // is true (401/403/404 are separately "not exercised"); the gate must stay behind this arm.
    let refused_sent = traversal_sent();
    let refused = {
        let mut o = obs(400, "text/html", "");
        o.sent_values = &refused_sent;
        o.truncated = true;
        o
    };
    assert_eq!(
        judge(&c, &refused)
            .checks
            .iter()
            .find(|k| k.code == "path_traversal")
            .map(|k| k.verdict),
        Some(Verdict::Pass),
        "the refusal itself is the evidence, so truncation must not soften it"
    );
    // And a signature that IS in the read prefix still Fails through a truncated body.
    let leaked_sent = traversal_sent();
    let leaked = {
        let mut o = obs(200, "text/plain", "root:x:0:0:root:/root:/bin/bash");
        o.sent_values = &leaked_sent;
        o.truncated = true;
        o
    };
    assert_eq!(judge(&c, &leaked).verdict, Verdict::Fail);
}

/// Site 4 — rule 5bb, `injection_sanitized`. The classic over-claim of absence: stack traces
/// and database errors habitually live in page footers, i.e. in exactly the tail we cut.
#[test]
fn a_truncated_body_cannot_earn_the_injection_sanitized_pass() {
    let mut c = case("injection", "POST", "/items");
    c.title = "SQL injection probe".into();
    let site = |truncated: bool| {
        let mut o = obs(200, "text/html", "<p>item list</p>");
        o.truncated = truncated;
        judge(&c, &o)
            .checks
            .into_iter()
            .find(|k| k.code == "injection_sanitized")
            .expect("a db probe answered 2xx-clean always makes this check")
    };
    assert_eq!(site(false).verdict, Verdict::Pass);
    assert_eq!(
        site(true).verdict,
        Verdict::Inconclusive,
        "\"no database error\" inferred from the first {}B of a longer page is exactly the \
         over-claim of absence the truncation flag exists to stop",
        crate::agent::exec::clients::BODY_CAP
    );
}

/// Installment 30 (the ledger-recorded prose site from 28): a cap-cut JSON body must make the
/// contract reason name the EXECUTOR'S cap, not the server's syntax. The verdict was already
/// Inconclusive — this pair pins that the reason stayed honest, in both directions: a body cut
/// at the cap says so, and a body that genuinely is not JSON still says THAT.
#[test]
fn a_cap_cut_json_prefix_blames_the_cap_not_the_server() {
    let mut c = case("state_transition", "GET", "/orders/2");
    c.expected_status = Some(200);
    c.expect_fields = vec!["id".into(), "total".into()];
    let site = |truncated: bool| {
        let mut o = obs(
            200,
            "application/json",
            r#"{"id":2,"total":10,"note":"a story that goes on and on and on and on and on an"#,
        );
        o.truncated = truncated;
        judge(&c, &o)
            .checks
            .into_iter()
            .find(|k| k.code == "contract_fields")
            .expect("expect_fields on a 2xx always makes this check")
    };
    let cut = site(true);
    assert_eq!(
        cut.verdict,
        Verdict::Inconclusive,
        "no verdict may ride a document we clipped ourselves"
    );
    assert!(
        cut.detail.contains("read")
            && cut
                .detail
                .contains(&crate::agent::exec::clients::BODY_CAP.to_string()),
        "the reason must name the executor's cap, got: {}",
        cut.detail
    );
    assert!(
        !cut.detail.starts_with("response is not JSON"),
        "a prefix of JSON that fails to parse indicts the reader, not the server: {}",
        cut.detail
    );
    let whole = site(false);
    assert_eq!(whole.verdict, Verdict::Inconclusive);
    assert_eq!(
        whole.detail, "response is not JSON; required fields could not be checked",
        "a body read in full and still unparseable is honestly the server's — the old reason stays"
    );
}

/// The documented-schema companion: the WARNING (not a check) takes the same honest turn.
#[test]
fn the_schema_warning_names_the_cap_on_a_cut_body() {
    let mut c = case("state_transition", "GET", "/orders/2");
    c.expected_status = Some(200);
    c.contract = Some(order_contract(false));
    let mut o = obs(200, "application/json", r#"{"id":2,"total":10,"histo"#);
    o.truncated = true;
    let r = judge(&c, &o);
    assert!(
        r.warnings.iter().any(|w| w.contains("read cap")
            && w.contains(&crate::agent::exec::clients::BODY_CAP.to_string())
            && w.contains("not checked")),
        "the warning must say the schema went unchecked BECAUSE the executor clipped the body: {:?}",
        r.warnings
    );
    // and no check may claim a schema verdict from the clipped document
    assert!(
        !r.checks.iter().any(|k| k.code == "contract_fields"),
        "expect_fields is empty here; a cut body must mint no contract_fields check: {:?}",
        r.checks
    );
    let mut o2 = obs(200, "application/json", "<html>not json at all</html>");
    o2.truncated = false;
    let r2 = judge(&c, &o2);
    assert!(
        r2.warnings
            .iter()
            .any(|w| w.contains("not (complete) JSON")),
        "an uncut non-JSON body keeps the original warning: {:?}",
        r2.warnings
    );
}
