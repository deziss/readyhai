//! Test case planning, probe oracles, contracts, and scheduling prioritization.

use serde::{Deserialize, Serialize};

use super::defaults::{default_method, default_oast_wait_ms};
use super::execution::StatefulStep;

/// What the spec documents about the responses of a case's operation. It travels with the case,
/// so the oracle and every verifier replay judge against the same contract without the spec.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseContract {
    /// Documented statuses ("200", "2XX", "default") to the JSON schema of a 2xx body. Only 2xx
    /// bodies are validated, so other statuses carry just their key.
    pub responses: crate::qa::api::contract::Responses,
    /// A plain read: its latency is judged against the QA engine's threshold
    /// (`qa::api::latency`).
    #[serde(default)]
    pub latency: bool,
}

/// Optional deterministic differential / timing / template / redirect / OAST verification oracle
/// attached to a [`PlannedCase`], executed identically during exploration and verification replays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeOracle {
    BooleanDiff {
        baseline_payload: String,
        false_payload: String,
    },
    TimeDelay {
        baseline_payload: String,
        min_delay_ms: u64,
    },
    Ssti {
        expected_eval: String,
    },
    OpenRedirect {
        canary_host: String,
    },
    OastCallback {
        placeholder: String,
        #[serde(default = "default_oast_wait_ms")]
        wait_ms: u64,
        /// Which exploit skill built this probe, when a recipe did. The judge cannot tell an
        /// "the target fetched my URL" callback from an "the target sent me its data" callback —
        /// `OastHit` only carries the inbound request (path + token), never the response the
        /// target read. So the only honest way to grade the two classes apart is the *producer* of
        /// the probe: a callback provoked by the XXE recipe proves external-entity resolution
        /// (High), a callback provoked by anything else stays the shared `oast_callback` Critical.
        /// `None` for every non-recipe producer (SSRF/RCE injections, whitebox, ReAct), which is
        /// therefore byte-identical to the old behaviour. Serde-default so old run.json files load.
        #[serde(default)]
        skill: Option<String>,
    },
    ExcessiveDataExposure,
    /// GraphQL introspection: does this endpoint hand the schema to a caller? Judged only on
    /// `data.__schema.types[]` / `__type.name` content, and a *refusal* is credited only when the
    /// executor's companion `{__typename}` request proves the endpoint executes queries at all.
    GraphqlIntrospection,
    /// GraphQL schema disclosure through error diagnostics. `probe_query` asks for a misspelled
    /// field so a lenient implementation answers "Did you mean …?"; `resolve_template` is the
    /// follow-up query with `__READYHAI_FIELDS__` where the suggested names get spliced, and the
    /// follow-up resolving one of them to a non-null value is the second half of the proof.
    GraphqlSchemaDisclosure {
        /// The field names the probe asked for, kept so the report can say *which* names were tried
        /// when it says nothing leaked. Without them "no disclosure" silently over-claims: it only
        /// ever means "no disclosure for these names".
        probe_names: Vec<String>,
        /// Template for the resolve request, with [`oracle::graphql::RESOLVE_SLOT`] marking where
        /// one suggested field is spliced. Built by the executor from what the response leaked.
        resolve_template: String,
    },
    /// A GraphQL resource-limit probe (batched aliases / deep nesting). Carries no payload of its
    /// own — the case's payload *is* the probe — because what it can prove is narrower than the
    /// other oracles: only an unhandled server error, never "limits are enforced".
    GraphqlCapability {
        probe_label: String,
    },
    DomXss {
        #[serde(default)]
        canary: String,
    },
    /// CRLF / HTTP header injection. `marker` is the random token the probe tried to smuggle into
    /// the response's own header block; `position` names where the bytes were placed (query value,
    /// path segment, body field) and `encoding` says how they were carried (`literal-crlf`,
    /// `pct0d0a`, `double-encoded`, `overlong`). Judged only against the raw header block of the
    /// probe response compared with a baseline response to the same URL without the control bytes.
    CrlfHeaderInjection {
        marker: String,
        position: String,
        encoding: String,
    },
    /// Vendor-default shared-secret header bypass (see `attacks::defaultsecret`). The primary
    /// request carries `header_name: default_value` — a credential **the vendor published**, not
    /// one observed on this target. `wrong_value` is a deterministic mutation of the same literal
    /// and rides the control request; the unauthenticated baseline carries no candidate header at
    /// all. A finding requires all three observations (baseline refuses, default answers with
    /// protected content, wrong value refuses); anything less is inconclusive. `source` names the
    /// vendor documentation line the pair was copied from, so every claim is checkable.
    DefaultSecretDifferential {
        header_name: String,
        default_value: String,
        wrong_value: String,
        source: String,
    },
    /// GraphQL field-authority ordering bypass. The probe rewrites the primary case's payload to
    /// a batch containing one opener field (F_ok) and one gated field (F_no) discovered from the
    /// target's own introspection schema. A finding occurs when the batch returns both fields'
    /// data non-null, proving the gated field's authority check was skipped on the second element.
    GraphqlFieldAuthority,
    /// Ghostcat (CVE-2020-1938) differential over the AJP/1.3 forward connector. AJP is a raw
    /// side channel on a *different transport and port* than the HTTP target the case names, so
    /// this oracle carries the endpoint's TCP port and the protected resource to include-read;
    /// the host is the target URL's host (see `exec::ajp` and `attacks::ghostcat`). Judged on three
    /// legs actually sent: the attribute-free baseline and the serve-itself control must come back
    /// clean (the *endpoint* refuses nothing — it is the probe's attributes that differ) while the
    /// include leg returns protected-descriptor content that baseline does not. Every other outcome
    /// — port closed, 403 on all legs, 403 only on the include leg — is Inconclusive, never a clean
    /// Pass: this is a patch-status reading, and it is deliberately *not* a claim about the host's
    /// filesystem (on the stock default servlet a path traversal normalizes to null, measured).
    GhostcatDifferential {
        /// The webapp-local protected resource the include leg reads (`/WEB-INF/web.xml`, a
        /// `META-INF/*` descriptor, a class file). Serde-default so old plans load.
        #[serde(default = "default_ghostcat_probe_path")]
        probe_path: String,
        /// The AJP connector's TCP port, distinct from the HTTP port the case URL uses.
        #[serde(default = "default_ghostcat_port")]
        port: u16,
    },
    /// Cache key-scope differential (`oracle::cache`, `attacks::cachekey`). Three *ordinary,
    /// unauthenticated GETs* of one already-served resource: the same path with two different
    /// random buster parameters, then the same path with **no** parameter at all. Two different
    /// query strings answered byte-identical **from a cache entry** (a real hit reading on the
    /// second response, never a header that merely says a cache exists) shows the cache key
    /// excludes the query string — the precondition every query-string cache-poisoning advisory
    /// (PortSwigger's web-cache deception/research corpus and the CDN advisories it seeded) is
    /// built on. The unparameterised request is a *control that corroborates without gating*:
    /// answering differently proves the resource responds to its query string, while answering
    /// identically is what whole-query exclusion — the most common transformation — looks like,
    /// so it narrows the reported claim rather than blocking it (see `key_scope_verdict`).
    /// Nothing here *writes* to the cache and nothing here claims content was swapped, so the
    /// oracle can only ever report the precondition (`cache_key_ignores_query`, Medium), a real
    /// negative (the query IS in the key), or "nothing follows" — it never poisons, so it never
    /// needs a mitigation and never needs to be made safe by being read-only twice.
    CacheKeyScope,
}

fn default_ghostcat_probe_path() -> String {
    crate::agent::exec::ajp::DEFAULT_PROBE_PATH.to_string()
}

fn default_ghostcat_port() -> u16 {
    crate::agent::exec::ajp::DEFAULT_AJP_PORT
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedCase {
    pub id: String,
    pub title: String,
    pub component: String,
    #[serde(default = "default_method")]
    pub method: String, // GET | HEAD | OPTIONS | POST | PUT | PATCH | DELETE
    pub technique: String, // boundary | negative | authz | state_transition | injection
    pub input_hint: String,
    /// For GET/HEAD/OPTIONS this becomes the query string (JSON object or k=v&k2=v2 or free text -> q=);
    /// for body methods it is the request body.
    #[serde(default)]
    pub payload: Option<String>,
    /// Custom request headers attached to the request (excluding credential overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// Explicit Content-Type override for the request body (validated).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Optional specialized verification oracle (differential, timing, SSTI, redirect, OAST, PII).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_oracle: Option<ProbeOracle>,
    pub expected_behavior: String,
    #[serde(default)]
    pub expected_status: Option<u16>,
    pub risk_level: String, // critical | high | medium | low
    /// Credential role: anon | forged | user | admin | ... (token from RH_<ROLE>_TOKEN). None = infer.
    #[serde(default)]
    pub role: Option<String>,
    /// Spec says this operation needs credentials (Some(true)) / is public (Some(false)).
    #[serde(default)]
    pub secured: Option<bool>,
    /// Status seen for this route during discovery (no credentials).
    #[serde(default)]
    pub route_status: Option<u16>,
    /// Response fields the spec marks required (contract check).
    #[serde(default)]
    pub expect_fields: Vec<String>,
    #[serde(default)]
    pub expected_content_type: Option<String>,
    /// deterministic | openapi | llm
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub stateful_steps: Option<Vec<StatefulStep>>,
    #[serde(default)]
    pub concurrency_burst: Option<u32>,
    /// The response contract of the operation (see [`ResponseContract`]): documented statuses,
    /// 2xx body schema, latency. Planned from the spec only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<ResponseContract>,
    /// The changed operations (`GET /search`) this case tests, when the run is change-aware. A
    /// case with an entry here is planned first and dropped last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_ops: Vec<String>,
    /// The area worker that runs this case: `auth`, `contract`, `state` or `ui` (see `lead::Area`).
    /// Set by the planner; a plan from an older build has none and the lead classifies the case.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub area: String,
    /// Fingerprints of the known defects (the agent's memory of this target) this case re-tests:
    /// it belongs to the failing case class of an open or recently fixed defect. Set by the
    /// planner, which puts these cases first so the report can say still open or fixed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regression_of: Vec<String>,
    /// The operation failed, or was flaky, in an earlier run: planned early. Only ever reorders,
    /// it never removes or adds a case.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub history_priority: bool,
    /// Why this case runs early because of the run's project intelligence (the vulnerability
    /// database and the opt-in exploitation engine): the planner writes
    /// [`INTEL_REPRODUCED`]<rule> when the case re-tests a finding that safe templates
    /// re-confirmed live this run, or [`INTEL_OPEN`]<rule> when it relates to a finding the
    /// database still holds open. Advisory priority only — it reorders, never adds, drops or
    /// reclassifies anything, and no verdict reads it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub intel_note: String,
}

/// [`PlannedCase::intel_note`] prefix: the finding was re-confirmed live this run.
pub const INTEL_REPRODUCED: &str = "re-tests reproduced finding ";
/// [`PlannedCase::intel_note`] prefix: the finding is merely known-open in the database.
pub const INTEL_OPEN: &str = "re-tests known-open finding ";

/// Intel tier of a case: 0 re-tests a finding reproduced live right now, 1 relates to a
/// known-open database finding, 2 neither. Feeds [`plan_order`]: a live weakness outranks a
/// merely-known one, which outranks the memory's regression probes.
pub fn intel_rank(c: &PlannedCase) -> u8 {
    if c.intel_note.starts_with(INTEL_REPRODUCED) {
        0
    } else if c.intel_note.starts_with(INTEL_OPEN) {
        1
    } else {
        2
    }
}

/// `PlannedCase::source` of a planner-made ledger row that sends nothing: no technique has a
/// surface on the discovered routes. The executor turns it into a NOT_APPLICABLE result
/// (`BlockReason::NoSurface`) without a request, a step or any budget.
pub const SRC_NOT_APPLICABLE: &str = "ledger:not_applicable";
/// Same, for routes behind a login wall with no credential to get past it: a BLOCKED result
/// (`BlockReason::AuthWall`).
pub const SRC_AUTH_WALL: &str = "ledger:auth_wall";

impl PlannedCase {
    /// A planner-made ledger row (see [`SRC_NOT_APPLICABLE`], [`SRC_AUTH_WALL`]), not a request.
    pub fn is_ledger_row(&self) -> bool {
        matches!(
            self.source.as_deref(),
            Some(SRC_NOT_APPLICABLE) | Some(SRC_AUTH_WALL)
        )
    }

    /// Does this case carry a reason to run early that comes from *evidence* rather than from what
    /// kind of case it is: it reproduces an open finding, re-tests a remembered defect, belongs to
    /// an operation that failed or was flaky before, has an operator directive attached, or tests a
    /// changed operation. These are the signals that make a case no longer speculative, and they are
    /// deliberately narrower than the tier-3 membership test in [`plan_order`], which also admits
    /// every authz and injection case (that is a class judgement, not evidence).
    pub fn has_priority_signal(&self) -> bool {
        !self.intel_note.is_empty()
            || !self.regression_of.is_empty()
            || self.history_priority
            || self.source.as_deref() == Some("directives")
            || !self.changed_ops.is_empty()
    }
}

pub fn profile_case_cap(profile: &str) -> Option<usize> {
    match profile.trim().to_ascii_lowercase().as_str() {
        "quick" => Some(20),
        _ => None,
    }
}

/// Sort key: lower runs first and is dropped last. Access control (auth), stateful scenarios and
/// OpenAPI-derived cases outrank generic probes; the root liveness probe is always kept.
pub fn case_priority(c: &PlannedCase) -> (u8, u8) {
    let class = if c.technique == "authz"
        || c.technique == "injection"
        || c.component == "/"
        || c.source.as_deref() == Some("directives")
    {
        0
    } else if c.stateful_steps.as_ref().is_some_and(|s| !s.is_empty())
        || c.concurrency_burst.is_some_and(|b| b > 1)
    {
        1
    } else if c.source.as_deref() == Some("openapi") {
        2
    } else if c.is_ledger_row() {
        3
    } else if c.source.as_deref() == Some("llm") {
        5
    } else {
        4
    };
    let risk = match c.risk_level.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };
    (class, risk)
}

/// The sort key of a plan that has to be cut or ordered. With nothing to prioritise (`any_priority`
/// false) every case shares one tier, so the key reduces to [`case_priority`]. Otherwise the cases
/// that re-test a finding the run reproduced live come first, then the cases that re-test a past
/// defect (memory regression probes — the agent's own remembered reproduction always outranks
/// advisory database context), then those related to a merely-known-open database finding, then
/// every case that tests a changed operation or one with a failing or flaky past (and the root
/// liveness probe, which is always kept), then the rest, each tier by [`case_priority`]. So
/// truncation drops unchanged, never-failed operations with no open finding first. Within that
/// third tier, changed operations sort ahead of the unchanged authz/injection cases that share it.
/// With no intel markers anywhere the relative order is what it was before the intel tiers existed.
pub fn plan_order(any_priority: bool) -> impl Fn(&PlannedCase) -> (u8, u8, u8, u8) {
    move |c| {
        let (class, risk) = case_priority(c);
        // Rows that came from an operator/attack-data pack (`source == "attack-data"`) or from a
        // class this build just started shipping (`"new-class"`) are incremental breadth, not
        // priority, so they sit in the ordinary tier at the bottom class and are the first thing the
        // cap removes. Measured reason, twice over: with packs sharing the injection tier, every
        // payload added to the pack silently deleted an *existing* case at the cap -- the eval
        // benchmark's blind boolean SQLi went undetected because pack rows spent the budget, and a
        // `boundary` case stopped being planned in another suite. The same thing then happened to a
        // *built-in* probe: adding the NoSQL operator differential cost `security-deep` a shipped
        // business-logic case (recall 1.00 -> 0.917, measured by reverting only those probes), which
        // is how this rule was proved to need a predicate rather than a source-string comparison.
        // Being written in Rust instead of a TSV does not make a probe validated. Breadth that is new
        // and not yet benchmarked must not be bought with coverage that already works; it may cost a
        // slot only in what is left over.
        //
        // Only when nothing *else* argues for the case. A pack row that reproduces an open finding,
        // re-tests a remembered defect, has failed before, carries an operator directive or touches a
        // changed operation is no longer speculative breadth, and demoting it would put payload
        // provenance above evidence. Same signals `any_prioritised` and tier 3 already use.
        let speculative_breadth = unvalidated_breadth(c).is_some() && !c.has_priority_signal();
        if speculative_breadth {
            return (4, 1, 6, risk);
        }
        let tier = match intel_rank(c) {
            0 => 0,
            _ if !c.regression_of.is_empty() => 1,
            1 => 2,
            _ if !any_priority
                || !c.changed_ops.is_empty()
                || c.history_priority
                || c.source.as_deref() == Some("directives")
                || c.technique == "authz"
                || c.technique == "injection"
                || c.component == "/" =>
            {
                3
            }
            _ => 4,
        };
        // Inside the "priority" tier, a case that tests a *changed* operation sorts ahead of one
        // that merely happens to be injection or authz. The tier is deliberately shared -- a
        // critical unchanged authz probe must not be cut before a changed one -- but with no
        // tie-break the two were ordered only by class and risk, so once injection payloads grew
        // past a handful, unchanged injection cases began sharing a key with changed ones and won
        // their slots by insertion order. A run told it was testing the change first, and the plan
        // quietly spent the cut on unrelated injections. Outside this tier the component is a
        // constant, so no other tier's relative order moves.
        let changed_first = tier == 3 && !c.changed_ops.is_empty();
        (tier, u8::from(!changed_first), class, risk)
    }
}

/// Which kind of *unvalidated breadth* this case is, if any: `attack-data` payload-pack rows, or
/// built-in probes of a class this build only just started shipping ([`PACK_CASE_SOURCE`] /
/// [`NEW_CLASS_CASE_SOURCE`], set at the emitter by the two emitters whose new probes were each
/// measured evicting a graded case at the cap: the injection emitter (pack rows, the twin/NoSQL
/// differentials) and the BFLA verb axis in `attacks/auth.rs`). `None` means the
/// case is coverage this project has already benchmarked, so the case-cap cut may not be spent on
/// it while unvalidated breadth remains.
///
/// Kept as a function of the case rather than a stored field so an older stored plan (which has no
/// such source) keeps its old ordering. The two kinds stay distinguished because they are reported
/// differently: a dropped pack row means the operator-supplied payloads exceed the profile, a
/// dropped new-class probe means a check shipped in this build did not get its first run.
pub(crate) fn unvalidated_breadth(c: &PlannedCase) -> Option<&'static str> {
    match c.source.as_deref() {
        s if s == Some(crate::agent::attacks::injection::PACK_CASE_SOURCE) => Some(PACK_BREADTH),
        s if s == Some(crate::agent::attacks::injection::NEW_CLASS_CASE_SOURCE) => {
            Some(NEW_CLASS_BREADTH)
        }
        _ => None,
    }
}

/// Label for pack-row breadth in plan-cap and memory reporting.
pub(crate) const PACK_BREADTH: &str = "attack-data payload";

/// Label for just-shipped built-in probes in the same reporting.
pub(crate) const NEW_CLASS_BREADTH: &str = "newly shipped probe";

/// Does any case of the plan test a changed operation?
pub fn any_changed(cases: &[PlannedCase]) -> bool {
    cases.iter().any(|c| !c.changed_ops.is_empty())
}

/// Does any case of the plan have a reason to run early: a changed operation, a failing or flaky
/// past, a known defect to re-test, or a related open/reproduced finding? Feeds [`plan_order`].
pub fn any_prioritised(cases: &[PlannedCase]) -> bool {
    cases.iter().any(|c| {
        !c.changed_ops.is_empty()
            || c.history_priority
            || !c.regression_of.is_empty()
            || !c.intel_note.is_empty()
    })
}
