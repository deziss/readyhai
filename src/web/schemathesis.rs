use std::collections::HashMap;

use anyhow::{Context, Result};
use regex::Regex;

use super::client::{container_url, discover_openapi, origin_of};
use super::smoke::gate;
use crate::ctx::Ctx;
use crate::model::*;
use crate::tools::{ToolSpec, parse_junit};

/// testcase name -> text of its first failure/error element (Schemathesis puts the prose there).
pub fn junit_failure_text(xml: &str) -> HashMap<String, String> {
    let case_re =
        Regex::new(r#"(?s)<testcase\b[^>]*?\bname="([^"]*)"[^>/]*>(.*?)</testcase>"#).unwrap();
    let body_re = Regex::new(r"(?s)<(?:failure|error)\b[^>]*>(.*?)</(?:failure|error)>").unwrap();
    let un = |t: &str| {
        t.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#x27;", "'")
            .replace("&amp;", "&")
    };
    let mut m = HashMap::new();
    for c in case_re.captures_iter(xml) {
        if let Some(b) = body_re.captures(&c[2]) {
            // drop the HTML/body dump after the check list: keep text up to "Reproduce with"
            let t = un(&b[1]);
            let t = t
                .split("Reproduce with")
                .next()
                .unwrap_or(&t)
                .trim()
                .to_string();
            m.insert(un(&c[1]), t);
        }
    }
    m
}

/// Filename this check asks Schemathesis to write, and the ONLY file it will read as its own.
pub const SCHEMATHESIS_REPORT: &str = "/out/schemathesis-junit.xml";

/// True when `file_name` is the report `schemathesis` was told to write.
///
/// The check used to accept anything `junit*.xml`/`*schemathesis*` in the shared `/out`
/// directory. `/out` is shared by every container check in a run, and `junit.xml` in
/// particular is the file `src/tools/checks.rs` reads for the `junit` tool: with both checks
/// enabled, a foreign report was parsed as Schemathesis findings, and its mere presence also
/// suppressed the "Schemathesis produced no report" error -- so a run where Schemathesis
/// crashed could report another tool's failures as if they were its own API findings.
pub fn is_our_report(file_name: &str) -> bool {
    file_name
        == std::path::Path::new(SCHEMATHESIS_REPORT)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
}

/// ST-failure codes Schemathesis named for one test case.
///
/// Its JUnit writer sets the `message` attribute to `", ".join(sorted(codes))` and puts the
/// prose in the element body (`src/schemathesis/reporting/junitxml.py`, tag v4.34.4), so the
/// codes are the authoritative signal and the prose is not. `docs/reference/checks.md` states
/// the same rule: match on the code, which "stays the same across releases".
pub fn st_codes(message: &str) -> Vec<String> {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    // Bounded on both sides: an unbounded `ST[0-9]{3}` would read a future four-digit code
    // (say ST1210) as ST121 and book it as a High server error. Not matching is the honest
    // failure mode -- the case falls through to the generic `api.check` rule.
    let re = RE.get_or_init(|| Regex::new(r"\bST[0-9]{3}\b").unwrap());
    re.find_iter(message)
        .map(|m| m.as_str().to_string())
        .collect()
}

/// Codes reported by the `not_a_server_error` check.
///
/// `docs/reference/failures.md` at the pinned tag v4.34.4 lists four of them, in the
/// "`--exclude-checks not_a_server_error` turns it off, along with ..." line under each entry:
/// ST101 (server error), ST102 (server error on undeclared request Content-Type), ST113 (GraphQL
/// server error) and ST119 (server could not decode the request). Upstream `main` adds ST121 to
/// the same list; it is kept here so a lockfile bump does not silently drop those cases to the
/// generic bucket.
///
/// The old classifier knew only ST101 and caught the rest by grepping the prose for "500" /
/// "5xx" / "server error", which matched any text containing "500" -- a URL, a port, a byte
/// count, an `ST108` payload sample -- and booked it as a High `api.server_error`.
const SERVER_ERROR_CODES: [&str; 5] = ["ST101", "ST102", "ST113", "ST119", "ST121"];

/// Map one failed/errored JUnit case to (rule, category, severity).
///
/// Classification is by code only. The prose is deliberately not consulted: it carries request
/// and response dumps, so a substring test on it is a false-positive generator (see the note on
/// SERVER_ERROR_CODES). `detail` is kept in the signature because the finding text uses it; the
/// verdict does not depend on it.
pub fn classify_case(codes: &[String], detail: &str) -> (&'static str, Category, Severity) {
    let _ = detail;
    let has = |c: &str| codes.iter().any(|x| x == c);
    if has("ST401") {
        // "API accepts requests without authentication"
        return ("api.auth_not_enforced", Category::Security, Severity::High);
    }
    if has("ST402") {
        // "Object-level authorization bypass"
        return ("api.authz_bypass", Category::Security, Severity::High);
    }
    if has("ST203") {
        // "Missing required header accepted": the doc files this under Input handling, not
        // Security, so it no longer borrows the auth_not_enforced rule name.
        return (
            "api.required_header_unenforced",
            Category::Security,
            Severity::Medium,
        );
    }
    if SERVER_ERROR_CODES.iter().any(|c| has(c)) {
        return ("api.server_error", Category::Reliability, Severity::High);
    }
    if has("ST201") {
        return (
            "api.invalid_input_accepted",
            Category::Security,
            Severity::Medium,
        );
    }
    if has("ST202") || has("ST206") {
        // ST206 (GraphQL client error) is reported by the same `positive_data_acceptance` check
        // as ST202 (docs/reference/checks.md), and means the same thing for a GraphQL operation.
        return (
            "api.valid_input_rejected",
            Category::Reliability,
            Severity::Medium,
        );
    }
    if has("ST204") {
        // Was previously demoted to Low only when the prose happened to say "returned 501";
        // with codes deciding, that defensive string test is not needed any more.
        return ("api.undeclared_method", Category::Quality, Severity::Low);
    }
    if has("ST205") {
        return (
            "api.allow_header_mismatch",
            Category::Quality,
            Severity::Low,
        );
    }
    if has("ST301") {
        return ("api.use_after_free", Category::Reliability, Severity::High);
    }
    if has("ST302") {
        return (
            "api.resource_not_found",
            Category::Reliability,
            Severity::Medium,
        );
    }
    if has("ST112") {
        // ST112 (response time limit exceeded) is the one ST1xx code that comes from a
        // *threshold* check (`max_response_time`), not from comparing a response to the schema.
        // It must be decided before the ST1xx catch-all below, or a slow endpoint is reported as
        // a schema bug.
        return ("api.slow_response", Category::Performance, Severity::Medium);
    }
    if codes.iter().any(|c| c.starts_with("ST1")) {
        // Remaining ST1xx codes are response/schema conformance (docs/reference/checks.md).
        return (
            "api.schema_conformance",
            Category::Quality,
            Severity::Medium,
        );
    }
    // No code at all: a run-level error written straight into the report, or a custom check
    // (ST901). Name it honestly rather than guessing a category from its wording.
    ("api.check", Category::Quality, Severity::Medium)
}

pub fn schemathesis(ctx: &Ctx) -> Result<CheckOutput> {
    let url = ctx.target.url.clone().context("no target url")?;
    let spec = match ctx
        .target
        .openapi
        .clone()
        .or_else(|| discover_openapi(&url))
    {
        Some(s) => s,
        None => {
            return Ok(CheckOutput::status(CheckStatus::NotApplicable(
                "no OpenAPI spec given or discovered".into(),
            )));
        }
    };
    if let Some(o) = gate(ctx) {
        return Ok(o);
    }
    let (base, gw) = container_url(&origin_of(&url));
    let (schema, gw2) = if spec.starts_with("http") {
        container_url(&spec)
    } else {
        // local spec file: stage it into the mounted /out dir so the container can read it
        let out = ctx.out_dir();
        std::fs::create_dir_all(&out)?;
        std::fs::copy(&spec, out.join("openapi-spec.json"))
            .with_context(|| format!("cannot read spec {spec}"))?;
        ("/out/openapi-spec.json".to_string(), false)
    };
    let mut ts = ToolSpec::new(
        "schemathesis",
        &[
            "run",
            &schema,
            "--url",
            &base,
            "--checks",
            "all",
            "--max-examples",
            "20",
            "--report",
            "junit",
            // Name the file ourselves. With only `--report-dir`, Schemathesis writes
            // `junit-<UTC timestamp>.xml` (config/_report.py `ReportsConfig.get_path`, checked
            // at tag v4.34.4), and `junit*.xml` is exactly the name other tooling writes into
            // the SAME /out dir: src/tools/checks.rs reads /out/junit.xml for the `junit` tool.
            // Owning the name is what makes "this report came from Schemathesis" a fact rather
            // than an inference from a shared filename.
            "--report-junit-path",
            SCHEMATHESIS_REPORT,
        ],
    );
    ts.network = true;
    ts.host_gateway = gw || gw2;
    ts.timeout_secs = 600;
    let run = ctx.docker.run(ctx, &ts)?;
    let mut findings = vec![];
    let mut parsed_any = false;
    // Reports over the read cap: skipped, and the check says so (Partial) instead of passing.
    let mut oversize_notes: Vec<String> = vec![];
    let mut saw_report = false;
    if let Ok(rd) = std::fs::read_dir(ctx.out_dir()) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("xml") {
                continue;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !is_our_report(name) {
                // A file we did not write says nothing about what Schemathesis found, and
                // counting it would also silence the "produced no report" error below.
                continue;
            }
            saw_report = true;
            let xml = match crate::tools::read_text_capped(&p, crate::tools::MAX_OUT_BYTES) {
                Ok(x) => x,
                Err(e) if crate::tools::is_oversize(&e) => {
                    oversize_notes.push(format!("{e:#}"));
                    continue;
                }
                Err(_) => continue,
            };
            parsed_any = true;
            let details = junit_failure_text(&xml);
            for case in parse_junit(&xml) {
                if !(case.failed || case.errored) {
                    continue;
                }
                let detail_txt = details.get(&case.name).cloned().unwrap_or_default();
                let (rule, cat, sev) = classify_case(&st_codes(&case.message), &detail_txt);
                let msg: String = if detail_txt.is_empty() {
                    case.message.clone()
                } else {
                    detail_txt
                }
                .chars()
                .take(600)
                .collect();
                let mut f = Finding::new(
                    "tool.schemathesis",
                    rule,
                    cat,
                    sev,
                    format!("API check failed: {} ({})", case.name, case.message),
                    case.name.clone(),
                )
                .detail(msg)
                .remediation(
                    "Reproduce with Schemathesis against the failing operation and fix the handler or the schema.",
                );
                f.finalize();
                findings.push(f);
            }
        }
    }
    if !saw_report && oversize_notes.is_empty() {
        // No report of OURS in /out. Exit 0 does not make that a pass: the engine's own
        // "no failures" claim cannot be checked against a report that was never written.
        return Ok(CheckOutput::status(CheckStatus::Errored(format!(
            "schemathesis wrote no {SCHEMATHESIS_REPORT} (exit {}): {}",
            run.exit_code,
            run.stderr_tail.chars().take(300).collect::<String>()
        ))));
    }
    if !parsed_any && oversize_notes.is_empty() && run.exit_code != 0 {
        return Ok(CheckOutput::status(CheckStatus::Errored(format!(
            "schemathesis exited {} with an unreadable report: {}",
            run.exit_code,
            run.stderr_tail.chars().take(300).collect::<String>()
        ))));
    }
    Ok(crate::tools::partial(oversize_notes, findings))
}
