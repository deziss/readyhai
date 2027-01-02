//! Core types for the typed assertion oracle: verdicts, severities, techniques, checks, and observations.

use super::super::types::PlannedCase;
use serde::{Deserialize, Serialize};

/// Snapshot of a companion request sent by the executor/verifier (`baseline` or `false` control).
#[derive(Debug, Clone, Default)]
pub struct ProbeSnapshot {
    pub status: u16,
    pub body: String,
    pub latency_ms: u64,
}

/// Companion evidence gathered alongside the primary response for specialized verification oracles.
#[derive(Debug, Clone, Default)]
pub struct ProbeEvidence {
    pub baseline: Option<ProbeSnapshot>,
    pub control: Option<ProbeSnapshot>,
    pub oast_hit: bool,
    pub oast_detail: Option<String>,
    pub oast_unavailable: bool,
    /// The callback placeholder was still in the request that went out, so no token was
    /// ever armed: an absent callback here says nothing about the target.
    pub oast_placeholder_unsubstituted: bool,
    /// The callback address we advertised cannot be reached *from the target*, so a callback
    /// could not have arrived regardless of whether the defect exists. The text explains which
    /// addresses were involved. Silence here is not evidence of absence.
    pub oast_unreachable: Option<String>,
    /// Header block of the CRLF probe's *baseline* response (same URL, no control bytes), as raw
    /// name/value pairs; the baseline's status and body ride on [`ProbeEvidence::baseline`].
    /// Without them the differential that separates a real header-block injection from ordinary
    /// body reflection cannot be computed, and the answer must be inconclusive.
    pub crlf_baseline_headers: Option<Vec<(String, String)>>,
    /// Why the raw transport could or could not carry the probe (e.g. `https://` is unsupported,
    /// a connect timeout, a scope refusal). Any text here makes the result inconclusive by
    /// construction: a probe that never reached the target refutes nothing.
    pub crlf_transport: Option<String>,
    /// GraphQL field-suggestion resolve attempts: `(field name asked for, that request's response)`.
    /// One entry per *suggested name*, not one combined query, because GraphQL validates the whole
    /// document before executing any of it — a single unresolvable name in a multi-name query nulls
    /// the entire proof. The oracle reports only names that came back non-null, so this is the list
    /// of candidate-plus-evidence pairs the finding may be built from.
    pub graphql_resolve: Vec<(String, ProbeSnapshot)>,
    /// The three legs of a Ghostcat (CVE-2020-1938) AJP include differential, sent over a *raw
    /// TCP socket*, not the HTTP transport this struct's snapshots were built for. Each leg stores
    /// what the judge actually needs instead of the full transcript: status, body length, the
    /// body's SHA-256 and a first-bytes tag for leg identity. Replay is exact by construction,
    /// without the byte-fidelity problem the raw-HTTP classes have: the AJP forward encoder
    /// (`exec::ajp::ForwardRequest::encode`) is a *pure* function of the variant's inputs
    /// (port, probe path, the case URL's host), so re-encoding a recorded leg reproduces the
    /// identical wire bytes and re-sends the identical request — the HTTP classes cannot promise
    /// that because their companions ride a request builder that re-derives encoding. A `None`
    /// leg is a leg that was not recorded: connection refused (port closed), a budget that ran
    /// out, or an unparseable reply. The judge reads exactly those three legs and nothing else
    /// from the AJP side channel; the HTTP response the case's primary leg received is the
    /// target answering its own AJP probe request, and it is *not* part of this differential.
    pub ghostcat: Option<crate::agent::exec::ajp::AjpEvidence>,
    /// The three legs of the cache key-scope differential (`attacks::cachekey` +
    /// `oracle::cache::key_scope_verdict`): two benign buster-parameter GETs and the
    /// unparameterised control. `ProbeSnapshot` carries no headers, and the judgement *needs*
    /// each leg's hit/miss reading, so the legs are stored pre-reduced: status, body, and the
    /// header-derived [`super::cache::CacheHit`] that the verdict consumes. A `None` here means
    /// the differential never ran (budget refused, transport died) — which the judge reports as
    /// "not evaluated", never as a clean answer.
    pub key_scope: Option<super::cache::KeyScopeProbe>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Pass,
    Fail,
    Inconclusive,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn priority(self) -> &'static str {
        match self {
            Severity::Critical => "P0",
            Severity::High => "P1",
            Severity::Medium => "P2",
            Severity::Low => "P3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Technique {
    Authz,
    Boundary,
    Negative,
    Injection,
    StateTransition,
    Other,
}

impl Technique {
    pub fn parse(s: &str) -> Technique {
        match s.trim().to_ascii_lowercase().as_str() {
            "authz" | "auth_matrix" | "authorization" | "authz_matrix" => Technique::Authz,
            "boundary" => Technique::Boundary,
            "negative" => Technique::Negative,
            "injection" | "sqli" | "ssti" | "xss" | "sql_injection" => Technique::Injection,
            "state_transition" | "state" | "liveness" => Technique::StateTransition,
            _ => Technique::Other,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Technique::Authz => "authz",
            Technique::Boundary => "boundary",
            Technique::Negative => "negative",
            Technique::Injection => "injection",
            Technique::StateTransition => "state_transition",
            Technique::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleCheck {
    pub code: String,
    pub verdict: Verdict,
    #[serde(default)]
    pub severity: Option<Severity>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleOutcome {
    pub verdict: Verdict,
    pub checks: Vec<OracleCheck>,
    /// Advisory findings that do not fail the case (the case is reported as WARN).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// The case was proposed by the LLM. Its own expectations (expected status, content type) are
    /// not evidence, so only deterministic invariant checks can fail it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exploratory: bool,
}

impl OracleOutcome {
    pub fn max_fail_severity(&self) -> Option<Severity> {
        self.checks
            .iter()
            .filter(|c| c.verdict == Verdict::Fail)
            .filter_map(|c| c.severity)
            .max()
    }
    pub fn first_fail(&self) -> Option<&OracleCheck> {
        // the most severe failing check leads
        self.checks
            .iter()
            .filter(|c| c.verdict == Verdict::Fail)
            .max_by_key(|c| c.severity)
    }
    /// One-line reason for the report.
    pub fn reason(&self) -> Option<String> {
        let pick = |v: Verdict| -> Vec<&str> {
            self.checks
                .iter()
                .filter(|c| c.verdict == v)
                .map(|c| c.detail.as_str())
                .collect()
        };
        let f = pick(Verdict::Fail);
        if !f.is_empty() {
            return Some(f.join("; "));
        }
        let i = pick(Verdict::Inconclusive);
        if !i.is_empty() {
            return Some(i.join("; "));
        }
        if !self.warnings.is_empty() {
            return Some(self.warnings.join("; "));
        }
        None
    }
}

/// What the executor saw. Borrowed so judging never copies bodies.
pub struct Observation<'a> {
    pub status: u16,
    pub content_type: &'a str,
    /// Lower-cased header names.
    pub headers: &'a [(String, String)],
    /// Response body (capped by the executor).
    pub body: &'a str,
    /// `body` is the **prefix** of a larger response: the executor hit its read cap. A
    /// signature absent from a truncated body has not been ruled out, it has not been looked
    /// for, so verdicts that rest on absence may not draw from it. False means either the
    /// whole body arrived or the reader cannot tell — never "the tail was checked".
    pub truncated: bool,
    /// Decoded query/body values we sent (used for reflection checks).
    pub sent_values: &'a [String],
    pub is_spa_shell: bool,
    /// A credential was attached to the request.
    pub authenticated: bool,
    pub https: bool,
    /// Request body as sent (JSON or form), for the mass-assignment reflection check.
    pub request_body: Option<&'a str>,
    /// `Origin` header sent with the request (CORS probe), if any.
    pub origin: Option<&'a str>,
    /// How long the response took, in milliseconds.
    pub latency_ms: u64,
    /// Optional companion evidence (baseline, differential control, OAST hit) for specialized oracles.
    pub probe: Option<&'a ProbeEvidence>,
}

/// Foreign origin sent by the CORS probe. `.invalid` can never be a real site.
pub const CORS_PROBE_ORIGIN: &str = "https://readyhai-cors-probe.invalid";

/// A CORS probe is an OPTIONS case whose title/hint says so. The executor sends `Origin` for it
/// and the oracle judges the `Access-Control-Allow-Origin` answer, not the status class.
pub fn is_cors_case(case: &PlannedCase) -> bool {
    case.method.trim().eq_ignore_ascii_case("OPTIONS")
        && (case.title.to_ascii_lowercase().contains("cors")
            || case.input_hint.to_ascii_lowercase().contains("cors"))
}

pub(crate) fn chk(
    code: &str,
    verdict: Verdict,
    severity: Option<Severity>,
    detail: impl Into<String>,
) -> OracleCheck {
    OracleCheck {
        code: code.into(),
        verdict,
        severity,
        detail: detail.into(),
    }
}

pub(crate) fn outcome(checks: Vec<OracleCheck>, warnings: Vec<String>) -> OracleOutcome {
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
        exploratory: false,
    }
}
