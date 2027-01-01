use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::client::{client, host_of, is_local, origin_of};
use crate::ctx::Ctx;
use crate::model::*;

pub fn gate(ctx: &Ctx) -> Option<CheckOutput> {
    if !ctx.docker.available {
        return Some(CheckOutput::status(CheckStatus::Skipped(
            "docker not available".into(),
        )));
    }
    None
}

pub use super::security_headers::{cookie_findings, csp_findings, hdr, tls_findings};

/// What the transport of one response tells us.
#[derive(Debug, PartialEq, Eq)]
pub struct TransportVerdict {
    /// The response arrived over TLS. Whether that came from a redirect or from the typed URL
    /// makes no difference to any verdict below -- in both cases the content the reader received
    /// was encrypted, which is what these checks assert.
    pub tls: bool,
    /// Whether the host is exempt from the plain-HTTP finding (loopback).
    pub local: bool,
}

impl TransportVerdict {
    /// Report "Target served over plain HTTP"? Only when the connection that was actually made
    /// carried no TLS and the host is not loopback.
    pub fn report_plain_http(&self) -> bool {
        !self.tls && !self.local
    }

    /// Run the HSTS and certificate checks, which are statements about an HTTPS connection.
    pub fn check_tls_hardening(&self) -> bool {
        self.tls
    }
}

/// The transport part of a smoke test, decided from the response rather than the typed target.
pub struct TransportReview {
    /// HSTS and certificate checks are statements about an HTTPS connection; they apply only
    /// when the verdict says TLS, and the plaintext finding only when it says plaintext.
    pub verdict: TransportVerdict,
    /// "Target served over plain HTTP", when the connection that was made really was plaintext.
    pub plain_http: Option<Finding>,
    /// Security headers missing because of transport alone.
    pub missing: Vec<&'static str>,
}

/// The transport half of a smoke test.
///
/// `typed` is what the operator entered (it decides locality and names the finding); `observed` is
/// the URL the response finally arrived from (it decides the transport). Both are needed: the
/// response URL wins on transport, the typed URL wins on scope. This decision used to sit inline as
/// `url.starts_with("https://")` on the *typed* target, so a site that redirects `http://` to
/// `https://` -- which is what the plaintext finding itself recommends -- was reported as serving
/// plaintext while its HSTS and certificate checks were skipped. Keeping the choice inside one
/// function is what lets the tests pin it.
pub fn transport_review(
    typed: &str,
    observed: &reqwest::Url,
    headers: &reqwest::header::HeaderMap,
) -> TransportReview {
    // `observed` is a `Url`, not a `&str`: the only value that should ever be passed here is
    // `Response::url()`. That makes the mistake *look* unnatural at the callsite, but it does not
    // make it impossible -- mutant `S-s3` rewrites `resp.url()` to `Url::parse(&url).unwrap()`,
    // compiles, and no unit test can see it, because typed and observed are the same string in
    // every test that has no redirect to perform. Killing it needs an e2e test that redirects
    // across a scheme, which needs a TLS-capable test server; recorded as deferred rather than
    // claimed as pinned.
    //
    // Locality deliberately comes from the TYPED host while the transport comes from the
    // response. The typed host is what scope and the loopback exemption were decided on at parse
    // time (`src/web/client.rs` refuses cross-host redirects, so a redirect cannot move the scan
    // to another host); taking it from the response instead exempts `http://localhost@evil.test/`
    // from the plaintext finding. One source, used by every caller below.
    let verdict = transport_verdict(observed.as_str(), &host_of(typed));
    let plain_http = verdict.report_plain_http().then(|| {
        Finding::new(
            "web.smoke",
            "web.no_tls",
            Category::Security,
            Severity::Medium,
            "Target served over plain HTTP",
            typed,
        )
        .remediation("Serve over HTTPS and redirect HTTP to HTTPS.")
    });
    // HSTS only *requires* attention on a TLS connection that real visitors use; a loopback site
    // would be reported for a header no browser here would honour.
    let missing =
        if verdict.tls && !verdict.local && hdr(headers, "strict-transport-security").is_none() {
            vec!["Strict-Transport-Security"]
        } else {
            vec![]
        };
    TransportReview {
        verdict,
        plain_http,
        missing,
    }
}

/// Split the transport judgement: the *response* URL decides TLS, the *typed* host decides
/// locality.
///
/// `observed` is `Response::url()`, which reqwest sets to the *last* URL in the redirect chain;
/// reading `starts_with("https://")` off the typed target instead is what silently re-brands a
/// working HTTPS site as plaintext. `scope_host` is `host_of(typed)` -- the host scope was
/// decided on -- precisely so locality cannot drift to whatever host a response claims; see
/// `transport_review`.
pub fn transport_verdict(observed: &str, scope_host: &str) -> TransportVerdict {
    TransportVerdict {
        tls: observed.starts_with("https://"),
        local: is_local(scope_host),
    }
}

pub fn smoke(ctx: &Ctx) -> Result<CheckOutput> {
    let url = ctx.target.url.clone().context("no target url")?;
    let c = client(true)?;
    let mut out: Vec<Finding> = vec![];
    let mut add = |mut f: Finding| {
        f.finalize();
        out.push(f);
    };
    let t = Instant::now();
    let resp = match c.get(&url).send() {
        Ok(r) => r,
        Err(e) => {
            let mut f = Finding::new(
                "web.smoke",
                "web.5xx",
                Category::Reliability,
                Severity::High,
                "Target unreachable",
                &url,
            )
            .detail(format!("GET failed: {e}"))
            .remediation("Verify the service is running and reachable from the scanner.");
            f.finalize();
            return Ok(CheckOutput::findings(vec![f]));
        }
    };
    let latency = t.elapsed();
    let status = resp.status().as_u16();
    let path_of = |u: &str| {
        let rest = u.split_once("://").map(|x| x.1).unwrap_or(u);
        let p = rest.find(['/', '?']).map(|i| &rest[i..]).unwrap_or("/");
        p.split('?').next().unwrap_or("/").to_string()
    };
    if status >= 400 {
        ctx.error_line("web.http", &format!("GET {} -> {status}", path_of(&url)));
    }
    let headers = resp.headers().clone();
    if status >= 500 {
        add(Finding::new(
            "web.smoke",
            "web.5xx",
            Category::Reliability,
            Severity::High,
            format!("Server error {status}"),
            &url,
        )
        .detail(format!("GET returned HTTP {status}."))
        .remediation("Fix the server error; check application logs."));
    } else if status >= 400 {
        add(Finding::new(
            "web.smoke",
            "web.4xx",
            Category::Reliability,
            Severity::Medium,
            format!("Client error {status} on target URL"),
            &url,
        )
        .detail(format!("GET returned HTTP {status}."))
        .remediation("Confirm the URL is correct and publicly reachable."));
    }
    if latency > Duration::from_secs(2) {
        add(Finding::new(
            "web.smoke",
            "web.slow",
            Category::Performance,
            Severity::Low,
            "Slow response",
            &url,
        )
        .detail(format!(
            "Response took {} ms (threshold 2000 ms).",
            latency.as_millis()
        ))
        .remediation("Profile the endpoint; add caching or reduce backend latency."));
    }
    // The transport to judge is the one the response arrived over, not the one that was typed.
    // A target entered as `http://` that redirects to `https://` reaches this point holding the
    // HTTPS response, and reporting it as "served over plain HTTP" is doubly wrong: the site
    // already implements the findings own remediation, and the HSTS and certificate checks below
    // -- the checks that speak about the connection actually made -- were skipped for it.
    let host = host_of(&url);
    let review = transport_review(&url, resp.url(), &headers);
    let verdict = review.verdict;
    let mut missing = review.missing;
    if let Some(f) = review.plain_http {
        add(f);
    }
    let mut sec_extra = vec![];
    let csp = hdr(&headers, "content-security-policy");
    if let Some(ref policy) = csp {
        csp_findings(policy, &url, &mut sec_extra);
    } else {
        missing.push("Content-Security-Policy");
    }
    if verdict.check_tls_hardening() {
        let parsed_u = resp.url().clone();
        let port = parsed_u.port_or_known_default().unwrap_or(443);
        let audit = crate::network::audit_tls_chain(&parsed_u, &host, port, 5000);
        // `verdict.local`, not a second `is_local(&host)`: one locality decision for the whole
        // transport block, so no two checks in it can disagree about which host was scanned.
        tls_findings(&audit, &url, verdict.local, &mut sec_extra);
    }
    for f in sec_extra {
        add(f);
    }
    if hdr(&headers, "x-content-type-options").is_none() {
        missing.push("X-Content-Type-Options");
    }
    let fa = csp
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if hdr(&headers, "x-frame-options").is_none() && !fa {
        missing.push("X-Frame-Options");
    }
    if hdr(&headers, "referrer-policy").is_none() {
        missing.push("Referrer-Policy");
    }
    if !missing.is_empty() {
        add(Finding::new(
            "web.smoke",
            "web.missing_headers",
            Category::Security,
            Severity::Medium,
            format!("Missing security headers: {}", missing.join(", ")),
            &url,
        )
        .detail(format!("Response lacks: {}.", missing.join(", ")))
        .remediation("Add the listed headers at the reverse proxy or application."));
    }
    for name in ["server", "x-powered-by"] {
        if let Some(v) = hdr(&headers, name)
            && v.chars().any(|c| c.is_ascii_digit())
        {
            add(Finding::new(
                "web.smoke",
                "web.version_disclosure",
                Category::Security,
                Severity::Low,
                format!("Version disclosed in {name} header"),
                &url,
            )
            .detail(format!("{name}: {v}"))
            .remediation("Strip version details from Server / X-Powered-By.")
            .fp_key(format!("{url}#{name}")));
        }
    }
    let mut cf = vec![];
    cookie_findings(&headers, &url, &mut cf);
    for f in cf {
        add(f);
    }

    // CORS probe
    let probe = "https://readyhai-probe.invalid";
    if let Ok(r) = c.get(&url).header("Origin", probe).send() {
        let acao = hdr(r.headers(), "access-control-allow-origin");
        let acac = hdr(r.headers(), "access-control-allow-credentials")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let bad = match acao.as_deref() {
            Some("*") if acac => Some("wildcard origin with credentials"),
            Some(o) if o == probe => Some("arbitrary Origin is reflected"),
            _ => None,
        };
        if r.status().as_u16() >= 400 {
            ctx.error_line(
                "web.http",
                &format!(
                    "GET {} -> {} (CORS probe)",
                    path_of(&url),
                    r.status().as_u16()
                ),
            );
        }
        if let Some(why) = bad {
            add(Finding::new(
                "web.smoke",
                "web.cors_permissive",
                Category::Security,
                Severity::Medium,
                "Permissive CORS policy",
                &url,
            )
            .detail(format!("CORS: {why} (credentials allowed: {acac})."))
            .remediation(
                "Allow-list trusted origins; never reflect Origin or combine * with credentials.",
            ));
        }
    }
    // Health endpoints
    let origin = origin_of(&url);
    let healthy = ["/health", "/healthz", "/api/health", "/ready"]
        .iter()
        .any(|p| {
            c.get(format!("{origin}{p}"))
                .send()
                .map(|r| r.status().is_success())
                .unwrap_or(false)
        });
    if !healthy {
        add(Finding::new(
            "web.smoke",
            "web.no_health",
            Category::Reliability,
            Severity::Low,
            "No health endpoint found",
            &origin,
        )
        .detail("None of /health, /healthz, /api/health, /ready returned 2xx.")
        .remediation("Expose a health endpoint for orchestrators and monitors."));
    }
    Ok(CheckOutput::findings(out))
}
