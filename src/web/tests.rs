use super::checks;
use super::client::{container_url, host_of};
use super::nuclei::parse_nuclei;
use super::playwright::{is_missing_image, parse_playwright};
use super::schemathesis::junit_failure_text;
use super::smoke::{csp_findings, tls_findings};
use super::zap::{parse_zap, parse_zap_report, zap_active};
use crate::ctx::Ctx;
use crate::model::*;

#[test]
fn hosts() {
    assert_eq!(host_of("http://user@localhost:8080/x"), "localhost");
    // Backslash in the authority: the client connects to evil.example, so must we.
    assert_eq!(
        host_of("https://evil.example\\@app.nonprod.example/"),
        "evil.example"
    );
    assert_eq!(
        container_url("http://127.0.0.1:3000/a").0,
        "http://host.docker.internal:3000/a"
    );
    assert!(!container_url("https://example.com").1);
}

#[test]
fn playwright_parse() {
    let j = r#"{"pages":[{"url":"http://a/","status":200,"console_errors":["x 1","y"],"page_errors":["TypeError: z"],
      "failed_requests":[{"url":"http://a/api","status":503,"failure":""},{"url":"http://a/api","status":503,"failure":""},{"url":"http://a/n","status":404,"failure":""},{"url":"http://a/f","status":0,"failure":"net::ERR"}],
      "broken_links":["http://a/dead (404)"],
      "storage_leaks":[{"store":"localStorage","key":"auth_token","kind":"jwt"}],
      "cookie_issues":[{"name":"session_id","httpOnly":false,"secure":true}],
      "sourcemaps":["http://a/app.js.map"],
      "postmessage_issues":["e => eval(e.data)"],
      "screenshot":"page-0.png"}]}"#;
    let (f, lines) = parse_playwright(j).unwrap();
    let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
    assert_eq!(rules.iter().filter(|r| **r == "web.5xx").count(), 1);
    assert!(
        rules.contains(&"web.page_error")
            && rules.contains(&"web.console_error")
            && rules.contains(&"web.broken_link")
            && rules.contains(&"web.4xx")
            && rules.contains(&"web.storage_secret")
            && rules.contains(&"web.cookie_httponly")
            && rules.contains(&"web.sourcemap_exposed")
            && rules.contains(&"web.postmessage_no_origin")
    );
    assert_eq!(
        f.iter()
            .find(|x| x.rule == "web.page_error")
            .unwrap()
            .severity,
        Severity::High
    );
    assert_eq!(lines.len(), 3);
    assert!(is_missing_image("Unable to find image 'x' locally"));
}

#[test]
fn junit_failure_text_skips_selfclosing() {
    let x = r#"<testsuite><testcase name="A" time="1"/><testcase name="B" time="2"><failure message="ST101">- ST101 Server error &lt;x&gt;

Reproduce with: curl</failure></testcase></testsuite>"#;
    let m = junit_failure_text(x);
    assert!(!m.contains_key("A"));
    assert_eq!(m["B"], "- ST101 Server error <x>");
}

#[test]
fn zap_parse() {
    let j = r#"{"site":[{"alerts":[{"pluginid":"10038","alert":"CSP","riskcode":"2","desc":"<p>x</p>","instances":[{"uri":"http://a/"},{"uri":"http://a/b"}]}]}]}"#;
    let f = parse_zap(j).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "zap.10038");
    assert_eq!(f[0].severity, Severity::Medium);
}

#[test]
fn nuclei_parse_and_lock_pin() {
    let (img, pinned) = crate::tools::image_for("nuclei");
    assert!(img.starts_with("projectdiscovery/nuclei@sha256:"), "{img}");
    assert!(pinned);
    assert!(
        checks()
            .iter()
            .any(|c| c.id == "tool.nuclei" && !c.intrusive)
    );

    let jsonl = concat!(
        r#"{"template-id":"CVE-2023-22515","info":{"name":"Atlassian Confluence Broken Access Control","severity":"critical","description":"Privilege escalation.","remediation":"Upgrade Confluence.","classification":{"cve-id":["CVE-2023-22515"],"cwe-id":["CWE-284"]}},"matched-at":"https://app.example/setup/setupadministrator.action"}"#,
        "\n",
        r#"{"template-id":"git-config-exposure","info":{"name":"Git Config Exposed","severity":"medium"},"matched-at":"https://app.example/.git/config"}"#,
        "\n"
    );
    let findings = parse_nuclei(jsonl).unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].check, "tool.nuclei");
    assert_eq!(findings[0].rule, "nuclei.CVE-2023-22515");
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(
        findings[0].location,
        "https://app.example/setup/setupadministrator.action"
    );
    assert!(findings[0].ids.contains(&"CVE-2023-22515".to_string()));
    assert_eq!(findings[1].severity, Severity::Medium);
}

#[test]
fn zap_active_parses_xml_and_json_and_requires_deep_nonprod() {
    let act = checks()
        .into_iter()
        .find(|c| c.id == "tool.zap_active")
        .expect("tool.zap_active check registered");
    assert!(act.intrusive);
    assert_eq!(act.min_profile, Profile::Deep);

    let xml = r#"<?xml version="1.0"?>
<OWASPZAPReport version="2.15.0">
  <site name="https://app.example">
    <alerts>
      <alertitem>
        <pluginid>40018</pluginid>
        <alert>SQL Injection</alert>
        <riskcode>3</riskcode>
        <desc>&lt;p&gt;SQLi possible.&lt;/p&gt;</desc>
        <solution>&lt;p&gt;Use prepared statements.&lt;/p&gt;</solution>
        <instances>
          <instance><uri>https://app.example/search?q=1</uri></instance>
        </instances>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>"#;
    let xml_f = parse_zap_report(xml, "tool.zap_active").unwrap();
    assert_eq!(xml_f.len(), 1);
    assert_eq!(xml_f[0].check, "tool.zap_active");
    assert_eq!(xml_f[0].rule, "zap.40018");
    assert_eq!(xml_f[0].severity, Severity::High);
    assert_eq!(xml_f[0].location, "https://app.example/search?q=1");

    let mk_ctx = |profile: Profile, nonprod: bool| Ctx {
        run_id: "r1".into(),
        target: Target {
            kind: TargetKind::Web,
            raw: "https://app.example".into(),
            path: None,
            image: None,
            url: Some("https://app.example".into()),
            openapi: None,
            host: None,
            apk: None,
            device: None,
        },
        profile,
        run_dir: std::env::temp_dir(),
        snapshot: None,
        facts: crate::facts::Facts::default(),
        docker: crate::tools::Docker {
            available: true,
            mode: crate::tools::MountMode::Bind,
            cache_dir: std::env::temp_dir(),
        },
        cfg: crate::config::TargetConfig::default(),
        error_lines: std::sync::Mutex::new(vec![]),
        nonprod,
        qa: None,
    };
    let out_std = zap_active(&mk_ctx(Profile::Standard, true)).unwrap();
    assert!(matches!(out_std.status, Some(CheckStatus::Skipped(_))));
    let out_prod = zap_active(&mk_ctx(Profile::Deep, false)).unwrap();
    assert!(matches!(out_prod.status, Some(CheckStatus::Skipped(_))));
}

#[test]
fn weak_csp_and_tls_findings_are_emitted() {
    let mut out = vec![];
    csp_findings(
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' http://cdn.example",
        "https://example.com/",
        &mut out,
    );
    assert!(out.iter().any(|f| f.rule == "web.weak_csp"));
    let d = &out
        .iter()
        .find(|f| f.rule == "web.weak_csp")
        .unwrap()
        .detail;
    assert!(d.contains("unsafe-inline") && d.contains("unsafe-eval") && d.contains("http:"));

    let mut clean = vec![];
    csp_findings(
        "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'",
        "https://example.com/",
        &mut clean,
    );
    assert!(clean.is_empty(), "{clean:?}");

    let expiring = crate::network::TlsChainAudit {
        is_https: true,
        measured: true,
        tls_version: "TLSv1.1".into(),
        cipher: "TLS_RSA_WITH_AES_128_CBC_SHA".into(),
        cert_issuer: "Let's Encrypt".into(),
        cert_subject: "example.com".into(),
        cert_sans: vec![],
        not_after: Some("Jan 01 00:00:00 2026 GMT".into()),
        days_remaining: Some(5),
        is_self_signed: false,
        is_intermediate_missing: true,
        ocsp_stapled: Some(false),
        chain_length: Some(1),
        verify_result: Some("21 (unable to verify)".into()),
        not_measured: vec![],
        diagnosis: String::new(),
    };
    let mut tls_out = vec![];
    tls_findings(&expiring, "https://example.com/", false, &mut tls_out);
    let rules: Vec<&str> = tls_out.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"web.tls_weak_protocol"), "{rules:?}");
    assert!(rules.contains(&"web.tls_expiring"), "{rules:?}");
    assert!(rules.contains(&"web.tls_untrusted"), "{rules:?}");
    // Not expired yet: 5 days out the finding must say "expires in", never "expired".
    let exp = tls_out
        .iter()
        .find(|f| f.rule == "web.tls_expiring")
        .unwrap();
    assert!(exp.title.contains("expires in 5 day"), "{}", exp.title);
    assert!(
        !exp.title.to_lowercase().contains("expired"),
        "{}",
        exp.title
    );
    assert_eq!(exp.severity, Severity::Medium);
}

fn tls(days: Option<i64>, measured: bool) -> crate::network::TlsChainAudit {
    crate::network::TlsChainAudit {
        is_https: true,
        measured,
        tls_version: "TLSv1.3".into(),
        cipher: "TLS_AES_256_GCM_SHA384".into(),
        cert_issuer: "Let's Encrypt".into(),
        cert_subject: "example.com".into(),
        cert_sans: vec![],
        not_after: Some("Jan 01 00:00:00 2026 GMT".into()),
        days_remaining: days,
        is_self_signed: false,
        is_intermediate_missing: false,
        ocsp_stapled: Some(true),
        chain_length: Some(3),
        verify_result: Some("0 (ok)".into()),
        not_measured: if measured {
            vec![]
        } else {
            vec!["openssl is not available".into()]
        },
        diagnosis: String::new(),
    }
}

#[test]
fn a_certificate_in_its_last_day_is_not_reported_as_expired() {
    // `days_remaining` floors: Some(0) means "expires somewhere in the next 24 hours", which
    // for an auto-renewing certificate is an ordinary healthy state. The old `days <= 0` test
    // called it High "TLS certificate expired" while the certificate was still fully valid,
    // which is exactly the false positive the network scorer (audit.rs) had already been fixed
    // to avoid by testing `days < 0`.
    for days in [0i64, 1] {
        let mut out = vec![];
        tls_findings(
            &tls(Some(days), true),
            "https://example.com/",
            false,
            &mut out,
        );
        let f = out
            .iter()
            .find(|f| f.rule == "web.tls_expiring")
            .unwrap_or_else(|| panic!("days={days} should still be flagged as expiring: {out:?}"));
        assert_eq!(f.severity, Severity::Medium, "days={days}: {}", f.title);
        assert!(
            !f.title.to_lowercase().contains("expired"),
            "a still-valid certificate (days={days}) must not be called expired: {}",
            f.title
        );
    }
    // Negative means genuinely past notAfter: only then is it High and called expired.
    let mut out = vec![];
    tls_findings(
        &tls(Some(-3), true),
        "https://example.com/",
        false,
        &mut out,
    );
    let f = out
        .iter()
        .find(|f| f.rule == "web.tls_expiring")
        .expect("an expired certificate must be flagged");
    assert_eq!(f.severity, Severity::High);
    assert!(f.title.to_lowercase().contains("expired"), "{}", f.title);
}

#[test]
fn an_unmeasured_https_handshake_is_a_finding_not_silence() {
    // openssl missing / timeout / failed handshake must not leave the report saying only
    // "no TLS issues seen". The gap itself has to appear.
    let mut out = vec![];
    tls_findings(&tls(None, false), "https://example.com/", false, &mut out);
    let f = out
        .iter()
        .find(|f| f.rule == "web.tls_not_measured")
        .unwrap_or_else(|| panic!("an unmeasured handshake must be surfaced: {out:?}"));
    assert!(
        f.detail.contains("openssl is not available"),
        "the reason must be carried into the report: {}",
        f.detail
    );
    assert!(f.detail.contains("coverage gap"), "{}", f.detail);

    // And a measured clean handshake still says nothing about it.
    let mut clean = vec![];
    tls_findings(
        &tls(Some(90), true),
        "https://example.com/",
        false,
        &mut clean,
    );
    assert!(clean.is_empty(), "{clean:?}");

    // An http:// target has no TLS to measure: no noise there either.
    let mut plain = vec![];
    let mut a = tls(Some(90), true);
    a.is_https = false;
    tls_findings(&a, "http://example.com/", false, &mut plain);
    assert!(plain.is_empty(), "{plain:?}");
}

#[test]
fn transport_is_judged_from_the_response_not_the_typed_url() {
    use super::smoke::transport_verdict;
    // `http://` typed, the site 301s to `https://`, reqwest follows it (same-host policy), so the
    // response this verdict is taken from came over TLS. Reporting "Target served over plain HTTP"
    // for this site is wrong twice: it implements the remediation the finding recommends, and it
    // used to skip the HSTS and certificate checks that speak about the connection made.
    let v = transport_verdict("https://app.example/signup", "app.example");
    assert!(v.tls);
    assert!(
        !v.report_plain_http(),
        "a redirected HTTPS response is not plaintext"
    );
    assert!(
        v.check_tls_hardening(),
        "its TLS hardening must be examined"
    );

    // Genuinely plaintext: the finding is correct and TLS checks do not apply.
    let p = transport_verdict("http://app.example/signup", "app.example");
    assert!(!p.tls);
    assert!(p.report_plain_http());
    assert!(!p.check_tls_hardening());

    // Loopback is exempt from the plaintext finding, over either transport.
    let l = transport_verdict("http://127.0.0.1:3000/", "127.0.0.1");
    assert!(
        !l.report_plain_http(),
        "local targets are not reported for lacking TLS"
    );
    assert!(l.local);
}

#[test]
fn a_redirect_to_https_reports_no_plaintext_and_still_wants_hsts() {
    use super::smoke::transport_review;
    use reqwest::Url;
    use reqwest::header::HeaderMap;
    let typed = "http://app.example/signup";
    let u = |s: &str| Url::parse(s).unwrap();
    // The whole call chain of smoke(): the client follows the same-host 301, so the response URL
    // is the HTTPS one. This is the case the old `url.starts_with` check got backwards.
    let headers = HeaderMap::new();
    let https = transport_review(typed, &u("https://app.example/signup"), &headers);
    assert!(
        https.plain_http.is_none(),
        "redirected-to-TLS is not plaintext"
    );
    assert_eq!(
        https.missing,
        vec!["Strict-Transport-Security"],
        "a TLS answer without HSTS is still worth reporting"
    );
    assert!(https.verdict.check_tls_hardening());

    // Plaintext really is reported, against the URL the operator entered.
    let plain = transport_review(typed, &u(typed), &headers);
    let f = plain.plain_http.expect("plaintext must be reported");
    assert_eq!(f.rule, "web.no_tls");
    assert_eq!(f.location, typed);
    assert!(
        plain.missing.is_empty(),
        "HSTS does not apply to a plaintext site: {:?}",
        plain.missing
    );
    assert!(!plain.verdict.check_tls_hardening());

    // With HSTS present, nothing is missing.
    let mut hsts = HeaderMap::new();
    hsts.insert("strict-transport-security", "max-age=1".parse().unwrap());
    let ok = transport_review(typed, &u("https://app.example/signup"), &hsts);
    assert!(ok.missing.is_empty(), "{:?}", ok.missing);

    // Loopback over TLS: neither the finding nor an HSTS complaint.
    let local = transport_review(
        "http://127.0.0.1:8443/",
        &u("https://127.0.0.1:8443/"),
        &headers,
    );
    assert!(local.plain_http.is_none());
    assert!(local.missing.is_empty(), "{:?}", local.missing);
}

#[test]
fn locality_is_the_typed_scope_decision_not_a_claim_from_the_response() {
    use super::smoke::transport_review;
    use reqwest::Url;
    use reqwest::header::HeaderMap;
    let u = |s: &str| Url::parse(s).unwrap();
    // Scope -- and therefore the loopback exemption -- was decided from the typed URL at parse
    // time. A response asserting a different host must not move it: taking locality from
    // `resp.url()` made the exemption and the `audit_tls_chain` "is this local?" argument
    // depend on what the responder says (an attacker-influenced value), while the scope gate a
    // few lines earlier stays on the typed URL. The two verdicts must agree on one host.
    let local_scope = transport_review(
        "http://127.0.0.1:3000/",
        &u("http://remote-claims-to-be.example/x"),
        &HeaderMap::new(),
    );
    assert!(
        local_scope.plain_http.is_none(),
        "a loopback-scoped target is exempt from the plaintext finding regardless of the \
         response URL"
    );
    assert!(local_scope.verdict.local);

    // And the mirror: a remote typed target gets no exemption from a local-looking response URL.
    let remote_scope = transport_review(
        "http://app.example/",
        &u("http://127.0.0.1/evidence"),
        &HeaderMap::new(),
    );
    assert!(!remote_scope.verdict.local);
    assert!(
        remote_scope.plain_http.is_some(),
        "a remote plaintext site is reported even if the response URL points at loopback"
    );
}

// ---------------------------------------------------------------------------
// Schemathesis: which report is ours, and what a failed case is allowed to mean.
//
// Both bugs below were live: the check accepted any `junit*.xml` in the shared /out dir, and
// classified cases by grepping the failure *prose* for "500"/"5xx"/"server error".

#[test]
fn only_the_report_we_asked_for_counts_as_ours() {
    use super::schemathesis::{SCHEMATHESIS_REPORT, is_our_report};
    assert!(is_our_report("schemathesis-junit.xml"));
    // The real default name: `junit-<%Y%m%dT%H%M%SZ>.xml` (config/_report.py
    // `ReportsConfig.get_path` @ v4.34.4). It is what the old `starts_with("junit")` accepted.
    assert!(!is_our_report("junit-20260101T000000Z.xml"));
    // The file the `junit` tool writes into the same /out dir (src/tools/checks.rs); accepting
    // it let another tool's failures be reported as Schemathesis findings and suppressed the
    // "wrote no report" error.
    assert!(!is_our_report("junit.xml"));
    assert!(!is_our_report("results.xml"));
    // Extension-only or substring lookalikes must not pass either.
    assert!(!is_our_report("schemathesis-junit.xml.bak"));
    assert!(!is_our_report("not-schemathesis-junit.xml"));
    assert!(SCHEMATHESIS_REPORT.ends_with("/schemathesis-junit.xml"));
}

#[test]
fn st_codes_reads_only_the_codes() {
    use super::schemathesis::st_codes;
    // The JUnit writer sets `message` to `", ".join(sorted(codes))` (reporting/junitxml.py).
    assert_eq!(st_codes("ST101, ST401"), ["ST101", "ST401"]);
    assert_eq!(st_codes("ST418"), ["ST418"]);
    assert!(st_codes("").is_empty());
    assert!(st_codes("Custom check failed").is_empty());
    // A four-digit future code is NOT read as the three-digit prefix, or a new upstream code
    // would silently inherit ST121's High server-error verdict.
    assert!(st_codes("ST1210").is_empty());
}

/// The false-positive pin: the old classifier grepped the failure text for "500", so a
/// schema-conformance failure mentioning any number containing "500" became a High server error.
#[test]
fn a_schema_violation_mentioning_500_is_not_a_server_error() {
    use super::schemathesis::{classify_case, st_codes};
    let message = "ST108"; // authoritative: what the writer put in `message`
    let detail = "- ST108 Response violates schema\n\n[200] OK: `/orders/500?limit=5000`\n\
                  `500 internal records returned, expected 50` 5xx-like text: server error";
    let codes = st_codes(message);
    // The prose is deliberately loaded with every token the old code tested for.
    for bait in ["500", "5xx", "server error"] {
        assert!(detail.contains(bait), "fixture must still carry {bait}");
    }
    let (rule, cat, sev) = classify_case(&codes, detail);
    assert_eq!(rule, "api.schema_conformance");
    assert_eq!(cat, Category::Quality, "not to be promoted to Security");
    assert_eq!(sev, Severity::Medium, "not to be promoted to High");
}

#[test]
fn each_documented_code_gets_its_own_rule() {
    use super::schemathesis::classify_case;
    let c = |s: &str| classify_case(&[s.to_string()], "");
    // docs/reference/checks.md + failures.md @ v4.34.4.
    assert_eq!(
        c("ST401"),
        ("api.auth_not_enforced", Category::Security, Severity::High)
    );
    assert_eq!(
        c("ST402"),
        ("api.authz_bypass", Category::Security, Severity::High)
    );
    assert_eq!(
        c("ST203"),
        (
            "api.required_header_unenforced",
            Category::Security,
            Severity::Medium
        )
    );
    assert_eq!(
        c("ST201"),
        (
            "api.invalid_input_accepted",
            Category::Security,
            Severity::Medium
        )
    );
    assert_eq!(
        c("ST204"),
        ("api.undeclared_method", Category::Quality, Severity::Low)
    );
    assert_eq!(
        c("ST205"),
        (
            "api.allow_header_mismatch",
            Category::Quality,
            Severity::Low
        )
    );
    assert_eq!(
        c("ST301"),
        ("api.use_after_free", Category::Reliability, Severity::High)
    );
    assert_eq!(
        c("ST302"),
        (
            "api.resource_not_found",
            Category::Reliability,
            Severity::Medium
        )
    );
    // ST112 is `max_response_time`, not a schema comparison: it must not fall in the ST1xx
    // conformance bucket.
    assert_eq!(
        c("ST112"),
        ("api.slow_response", Category::Performance, Severity::Medium)
    );
    // Every not_a_server_error code is a High server error, not just ST101.
    for code in ["ST101", "ST102", "ST113", "ST119", "ST121"] {
        assert_eq!(
            c(code),
            ("api.server_error", Category::Reliability, Severity::High),
            "{code} is reported by not_a_server_error"
        );
    }
    // Conformance family.
    for code in ["ST103", "ST104", "ST107", "ST108", "ST114", "ST118"] {
        assert_eq!(
            c(code),
            (
                "api.schema_conformance",
                Category::Quality,
                Severity::Medium
            ),
            "{code} is a schema/response conformance code"
        );
    }
    // Nothing recognisable: say so instead of guessing from wording.
    assert_eq!(
        classify_case(&[], "everything looks fine to me, 500 server errors"),
        ("api.check", Category::Quality, Severity::Medium)
    );
    assert_eq!(
        c("ST901"),
        ("api.check", Category::Quality, Severity::Medium),
        "custom checks get their own name, not a built-in rule"
    );
    // Security outranks the server-error set when a case carries both, because the auth
    // finding is the one a human triages first.
    assert_eq!(
        classify_case(&["ST101".into(), "ST401".into()], ""),
        ("api.auth_not_enforced", Category::Security, Severity::High)
    );
}

#[test]
fn a_real_shaped_report_end_to_end() {
    use super::schemathesis::{classify_case, junit_failure_text, st_codes};
    use crate::tools::parse_junit;
    use std::collections::HashMap;
    // Shaped like reporting/junitxml.py output: `message` carries only the sorted codes and the
    // prose is the element body. One passing case, one server error, one conformance failure
    // whose body mentions 500, and one errored case with no message at all (record_error()).
    let xml = r#"<testsuites><testsuite name="pytest" tests="4">
<testcase classname="tests.test_api" name="GET /health 200" time="0.1"/>
<testcase classname="tests.test_api" name="POST /orders" time="0.2"><failure message="ST101, ST103">- ST101 Server error

[500] Internal Server Error: `boom`

Reproduce with: curl -X POST http://t/orders</failure></testcase>
<testcase classname="tests.test_api" name="GET /orders/500" time="0.3"><failure message="ST108">- ST108 Response violates schema

[200] OK: `/orders/500` 5xx-looking body</failure></testcase>
<testcase classname="tests.test_api" name="GET /slow" time="0.4"><error message="failed on setup with &quot;deadline exceeded&quot;"></error></testcase>
</testsuite></testsuites>"#;
    let details = junit_failure_text(xml);
    let cases: Vec<_> = parse_junit(xml)
        .into_iter()
        .filter(|x| x.failed || x.errored)
        .collect();
    assert_eq!(cases.len(), 3, "the passing testcase is skipped");
    let mut by_rule: HashMap<&str, usize> = HashMap::new();
    for case in &cases {
        let detail = details.get(&case.name).cloned().unwrap_or_default();
        let (rule, _, _) = classify_case(&st_codes(&case.message), &detail);
        *by_rule.entry(rule).or_default() += 1;
    }
    assert_eq!(by_rule["api.server_error"], 1);
    assert_eq!(by_rule["api.schema_conformance"], 1);
    assert_eq!(
        by_rule["api.check"], 1,
        "the errored case has no ST code and must not be invented into a rule"
    );
    // That case's message is "ST101, ST103": the server-error code must win over the
    // conformance code, and it is the only server error in the report.
    assert_eq!(by_rule.get("api.server_error"), Some(&1));
    // The body of a real failure keeps its detail and drops the reproduce dump.
    assert!(details["POST /orders"].contains("[500] Internal Server Error"));
    assert!(!details["POST /orders"].contains("curl"));
}

/// The D6 pin: the crawler used to write `page_errors: ["navigation failed: <goto timeout>"]`,
/// which this parser reported as High "Uncaught JavaScript exception". A page that never loaded
/// has no evidence about its JavaScript in either direction.
#[test]
fn a_page_that_never_loaded_is_not_reported_as_a_javascript_exception() {
    let j = r#"{"pages":[{"url":"http://a/dead","status":0,"nav_error":"crawler: timeout navigating to page: kind=timeout page.goto: Timeout of 15000ms exceeded.","console_errors":[],"page_errors":[],"failed_requests":[],"broken_links":[],"storage_leaks":[],"cookie_issues":[],"sourcemaps":[],"postmessage_issues":[]}]}"#;
    let (f, lines) = parse_playwright(j).unwrap();
    let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
    assert!(
        !rules.contains(&"web.page_error"),
        "a navigation failure must not be reported as an uncaught exception: {rules:?}"
    );
    assert_eq!(rules, vec!["web.nav_timeout"], "exactly one honest finding");
    assert_eq!(f[0].severity, Severity::Low);
    assert!(f[0].title.contains("timed out"), "{}", f[0].title);
    assert!(lines.iter().any(|l| l.starts_with("nav_error: ")));

    // Each kind gets its own rule, and nothing claims a JS bug.
    for (kind, rule, sev) in [
        ("net", "web.unreachable", Severity::Medium),
        ("timeout", "web.nav_timeout", Severity::Low),
        ("aborted", "web.page_not_crawled", Severity::Info),
        ("other", "web.nav_error", Severity::Low),
    ] {
        let j = format!(
            r#"{{"pages":[{{"url":"http://a/","status":0,"nav_error":"crawler: navigation error: kind={kind} boom","page_errors":[]}}]}}"#
        );
        let (f, _) = parse_playwright(&j).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, rule, "kind={kind}");
        assert_eq!(f[0].severity, sev, "kind={kind}");
    }

    // A real exception on a page that DID load is still High.
    let j = r#"{"pages":[{"url":"http://a/","status":200,"page_errors":["TypeError: cannot read x"]}]}"#;
    let (f, _) = parse_playwright(j).unwrap();
    assert_eq!(f[0].rule, "web.page_error");
    assert_eq!(f[0].severity, Severity::High);
}

/// D5: a key named `authMode` holding "saml" is not a credential. The decision moved to the
/// runner (runners/playwright/storage.mjs); the parser's job is to refuse a `name_only` entry
/// even if one arrives, and to report the observation quietly at Low.
#[test]
fn a_credential_shaped_key_name_is_a_review_note_not_a_high_leak() {
    let j = r#"{"pages":[{"url":"http://a/","status":200,
      "storage_leaks":[],
      "storage_observations":[{"store":"localStorage","key":"authMode","value_len":4},{"store":"localStorage","key":"sessionTimeout","value_len":4}]}]}"#;
    let (f, _) = parse_playwright(j).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "web.storage_key_review");
    assert_eq!(f[0].severity, Severity::Low);
    assert!(
        !f[0].title.to_lowercase().contains("credential exposed"),
        "{}",
        f[0].title
    );
    assert!(
        f[0].title.contains("2 client-storage key(s)"),
        "{}",
        f[0].title
    );

    // A name_only leak (an older report, or a hand-written one) must not become a High either.
    let j = r#"{"pages":[{"url":"http://a/","storage_leaks":[{"store":"localStorage","key":"authMode","kind":"name_only"}]}]}"#;
    let (f, _) = parse_playwright(j).unwrap();
    assert!(
        f.iter().all(|x| x.rule != "web.storage_secret"),
        "name_only must never book a credential leak"
    );

    // And a value-proved credential is still High -- the guard must not blunt the real signal.
    let j = r#"{"pages":[{"url":"http://a/","storage_leaks":[{"store":"localStorage","key":"access_token","kind":"jwt","value_len":108}]}]}"#;
    let (f, _) = parse_playwright(j).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "web.storage_secret");
    assert_eq!(f[0].severity, Severity::High);
    assert!(f[0].title.contains("jwt"));
}
