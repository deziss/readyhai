//! Ghostcat (CVE-2020-1938) as a *hinted*, *egress-gated* AJP include differential.
//!
//! # The defect this measures
//!
//! When a servlet container (the reference measurement here is Apache Tomcat; the same AJP
//! attribute surface exists in other implementations) runs a forward connector that accepts
//! `SC_A_REQ_ATTRIBUTE` requests from untrusted hosts, an unauthenticated caller can splice a
//! `javax.servlet.include.*` attribute into a forward and have the container read a
//! webapp-local protected resource (`/WEB-INF/web.xml`, a `META-INF/*` descriptor) through a
//! read-only include, returning its bytes over the AJP side channel. The same path, asked
//! over the target's own HTTP transport, is answered 404/400: the differential *is* the
//! evidence (see `oracle::probes::ghostcat_check` for the truth table and
//! `exec::ajp` for the byte-verified transport).
//!
//! # What this class deliberately does NOT claim
//!
//! The leaked scope is the webapp's own descriptors and configuration. A path traversal past
//! `WEB-INF` normalizes to `null` on the stock default servlet (measured against the product
//! this session, `G13-AJP-EVIDENCE.md` §6), so there is no "read `/etc/passwd`" claim here:
//! that would over-read the evidence by a class. The finding's severity is High, not
//! Critical, on exactly that boundary (`triage::rules::severity_for`).
//!
//! # Why the class is hinted, not enumerated
//!
//! AJP is a different transport on a *different port* than the HTTP target the run names.
//! Enumerating ports is out of doctrine for this agent, and scanning for an open AJP
//! connector to *assert* it is here is itself the intrusive action this class's egress gate
//! exists to police. So the planner is deliberately narrower than a scanner:
//!
//! * **hinted** — the run plans a ghostcat case only when the operator's spec document (the
//!   OpenAPI `info`/`components`/`servers` text as parsed by discovery) or a discovery
//!   signal explicitly names the AJP side channel (`ajp`, an `8009` port, a `tomcat`
//!   connector). An unnamed host never gets a connector probe from this class. The fixture's
//!   spec declares the hint; a real operator who knows they run AJP puts the same sentence
//!   in their spec. This is the same "spec tells the agent what it runs" contract `intel`
//!   and `bfla` already use, extended to the case "the surface is on another port".
//! * **egress-gated** — the whole batch is gated the way `defaultsecret` gates its: the
//!   target's origin is checked against the operator's scope with `intrusive = true`
//!   ([`crate::scope::egress_guard`]), *before a single connection is opened*. A run whose
//!   scope refuses intrusive probes runs zero AJP legs and discloses the class as not
//!   evaluated, rather than silently skipping or silently opening the socket.
//! * **cap 1** — at most one case per target, per run. The differential is a property of
//!   the connector, not of a route: more cases would re-measure the same port with
//!   different serve paths and would spend budget to confirm what the first case already
//!   answered. (If the first case is inconclusive because the port closed, that *is* the
//!   measurement about this connector: one more probe of the same closed port would not
//!   change it.)

use std::time::Duration;

use crate::agent::budget::{RunBudget, SliceLimits};
use crate::agent::discover::Discovery;
use crate::agent::exec::{ExecOptions, execute_cases_with};
use crate::agent::oracle::{OracleCheck, OracleOutcome, Verdict};
use crate::agent::plan::Depth;
use crate::agent::types::execution::CaseExecutionResult;
use crate::agent::types::{PlannedCase, ProbeOracle};
use crate::scope::{Scope, egress_guard};

/// The failure code these rows report under (owned in `exploit/coverage.rs`, severed to a
/// real severity in `triage/rules.rs`, judged in `oracle/probes.rs`).
pub const GHOSTCAT_CODE: &str = "ajp_include_file_read";

/// `PlannedCase::technique` for these rows. Deliberately `authz`, matching
/// `defaultsecret`'s choice: it keeps the case out of the auth-wall relabel, makes the
/// anonymous-forever `role` answer the half of the differential this class actually tests,
/// and turns redirect following off so the raw answer this oracle reads (which is the AJP
/// side channel's, not the HTTP primary's) is preserved.
const TECHNIQUE: &str = "authz";

/// The default AJP connector port; the case's `ProbeOracle::GhostcatDifferential::port`
/// carries this unless the hint names a specific port.
pub const GHOSTCAT_DEFAULT_PORT: u16 = crate::agent::exec::ajp::DEFAULT_AJP_PORT;

/// Requests per case: the three AJP legs (`baseline`, `control`, `primary`). The HTTP primary
/// request the dispatch arm still sends (the case names a real route on the target, so the
/// run's evidence log shows the probe) is charged by the ordinary transport and is *not*
/// part of the differential.
pub const REQUESTS_PER_PROBE: usize = 3;

/// The discovery signals that name the AJP side channel in an operator spec. Matched case-
/// insensitively against the spec document's serialized text. `8009` (the AJP default port)
/// and `ajp` are the two forms the fixture and realistic operator specs use; a bare
/// `tomcat` is NOT a hint (it names the container, not its forward connector, and asserting
/// the connector is open from the container name alone would be exactly the version-banner
/// claim doctrine forbids).
pub const HINT_TOKENS: &[&str] = &["ajp", "8009"];

/// A ghostcat probe is "hinted" when any hint token (case-insensitive) appears in the
/// operator's spec document text.
pub fn hinted_by_spec(spec: &crate::agent::discover::SpecDoc) -> bool {
    let text = spec.doc.to_string();
    let lower = text.to_ascii_lowercase();
    HINT_TOKENS.iter().any(|t| lower.contains(t))
}

/// The discovery-level hint (a signal that names the AJP side channel). Kept separate from
/// the spec hint so a future discovery pass can add its own signal without editing the
/// spec matcher.
pub fn hinted_by_discovery_signals(signals: &[String]) -> bool {
    signals.iter().any(|s| {
        let lower = s.to_ascii_lowercase();
        HINT_TOKENS.iter().any(|t| lower.contains(t))
    })
}

/// At most one case, on the route the differential should serve. The differential is a
/// property of the connector, so the choice of route changes the HTTP primary (evidence)
/// but not the AJP answer: pick the first eligible GET/HEAD route, preferring a non-public
/// one so the HTTP-side evidence log shows a refusal rather than a 200 (which a naive
/// reader could mis-read as "the endpoint is public, no finding" even though the AJP legs
/// answered the differential). Returns `None` when no route is eligible or no hint fired.
pub fn plan_probe(disc: &Discovery) -> Option<PlannedCase> {
    let hinted = disc.spec.as_ref().is_some_and(hinted_by_spec)
        || hinted_by_discovery_signals(&disc.tech.detected_signals);
    if !hinted {
        return None;
    }
    let eligible: Vec<&crate::agent::types::DiscoveredRoute> = disc
        .routes
        .iter()
        .filter(|r| {
            matches!(
                r.method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD"
            ) && !r.catch_all
        })
        .collect();
    let route = eligible
        .iter()
        .find(|r| r.auth_wall || r.secured == Some(true))
        .or_else(|| eligible.iter().find(|r| r.status_code == 200))
        .copied()
        .or_else(|| eligible.first().copied())
        .or_else(|| disc.routes.first())?;
    let port = GHOSTCAT_DEFAULT_PORT;
    let probe_path = crate::agent::exec::ajp::DEFAULT_PROBE_PATH.to_string();
    Some(PlannedCase {
        id: format!("{GHOSTCAT_CODE}-1"),
        title: format!(
            "AJP include differential on {m} {path} (Ghostcat, CVE-2020-1938): baseline / \
             include-of-self control / include of {probe_path} over port {port}",
            m = route.method.to_ascii_uppercase(),
            path = route.path
        ),
        component: route.path.clone(),
        method: "GET".to_string(),
        technique: TECHNIQUE.into(),
        input_hint: "three-leg AJP differential over a raw TCP socket; see exec::ajp and \
                     oracle::probes::ghostcat_check"
            .into(),
        payload: None,
        headers: Vec::new(),
        content_type: None,
        probe_oracle: Some(ProbeOracle::GhostcatDifferential { probe_path, port }),
        // See the denial-argument on `defaultsecret`'s build_probe: the co-emitted authz
        // check should read this class's verdict, not a separately-derived expectation.
        expected_behavior: String::new(),
        expected_status: None,
        risk_level: "high".into(),
        // Anonymous: the baseline leg of the differential is unauthenticated by
        // construction, and an operator token riding along would poison that half.
        role: Some("anon".into()),
        secured: None,
        route_status: None,
        expect_fields: Vec::new(),
        expected_content_type: None,
        source: Some("deterministic".into()),
        stateful_steps: None,
        concurrency_burst: None,
        contract: None,
        changed_ops: Vec::new(),
        area: String::new(),
        regression_of: Vec::new(),
        history_priority: false,
        intel_note: String::new(),
    })
}

/// The outcome of the stage, shaped like `defaultsecret::DefaultSecretOutcome` so the
/// pipeline keeps cases/results positionally paired.
pub struct GhostcatOutcome {
    pub cases: Vec<PlannedCase>,
    pub results: Vec<CaseExecutionResult>,
    pub note: String,
    pub carried: usize,
    pub planned: usize,
    pub class_not_evaluated: bool,
}

/// A row whose transport did not produce a judgement (budget refused, target unreachable
/// from the AJP side, malformed reply): the class's own Inconclusive is grafted on so the
/// ledger cannot read it as a measurement of this class. Mirrors
/// `defaultsecret::unevaluated_check`.
fn unevaluated_check(reason: &str) -> OracleCheck {
    OracleCheck {
        code: GHOSTCAT_CODE.into(),
        verdict: Verdict::Inconclusive,
        severity: None,
        detail: reason.chars().take(240).collect(),
    }
}

/// Plans (if the hint fires) and runs the ghostcat AJP differential for this run. Never
/// fails the run: everything that prevents a measurement becomes a visible note.
///
/// `scope` is passed in (not read from env): the intrusive-egress gate, with
/// `intrusive = true`, runs once over the target's origin *before a single connection is
/// opened*. A run whose scope refuses intrusive probes runs no AJP legs and discloses the
/// class as not evaluated.
pub fn run_ghostcat_probes(
    target: &str,
    disc: &Discovery,
    depth: Depth,
    scope: Option<&Scope>,
    exec_opts: &ExecOptions,
    budget: &mut RunBudget,
) -> GhostcatOutcome {
    if depth == Depth::Quick {
        return GhostcatOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note: "AJP include differential (Ghostcat): not attempted at the quick profile; \
                   class not evaluated (not a clean result)."
                .to_string(),
            carried: 0,
            planned: 0,
            class_not_evaluated: true,
        };
    }
    let Some(case) = plan_probe(disc) else {
        return GhostcatOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note: "AJP include differential (Ghostcat): no hint naming the AJP side channel in \
                   the operator spec or discovery signals, so no probe was planned; the class is \
                   hint-gated by design (AJP is a different port, not an enumeration target) and \
                   was not evaluated here (not a clean result)."
                .to_string(),
            carried: 0,
            planned: 0,
            class_not_evaluated: true,
        };
    };
    // The intrusive gate. A run whose scope refuses intrusive probes opens no socket at all.
    if let Err(e) = egress_guard(target, scope, true) {
        return GhostcatOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note: format!(
                "AJP include differential (Ghostcat): refused by the intrusive egress gate \
                 ({e}); no AJP connection was opened, and the class was not evaluated on this \
                 target (not a clean result)."
            ),
            carried: 0,
            planned: 1,
            class_not_evaluated: true,
        };
    }
    let keep = 1;
    let per = REQUESTS_PER_PROBE;
    let cases = vec![case.clone()];
    let mut slice = budget.slice(
        "ghostcat",
        SliceLimits {
            steps: keep,
            requests: keep * per,
            wall: budget.wall_left().min(Duration::from_secs(30)),
            llm_calls: 0,
        },
    );
    let mut results = execute_cases_with(&cases, target, exec_opts, &mut slice);
    budget.absorb(&slice.usage());

    let mut carried = 0usize;
    for row in &mut results {
        let measured = row
            .oracle
            .as_ref()
            .is_some_and(|o| o.checks.iter().any(|c| c.code == GHOSTCAT_CODE));
        if measured {
            carried += 1;
        } else {
            let reason = row
                .failure_reason
                .clone()
                .unwrap_or_else(|| "the probe produced no AJP include judgement".into());
            match row.oracle.as_mut() {
                Some(o) => {
                    o.checks.push(unevaluated_check(&reason));
                    o.verdict = Verdict::Inconclusive;
                }
                None => {
                    row.oracle = Some(OracleOutcome {
                        verdict: Verdict::Inconclusive,
                        checks: vec![unevaluated_check(&reason)],
                        warnings: Vec::new(),
                        exploratory: false,
                    });
                }
            }
        }
    }
    let mut note = format!(
        "AJP include differential (Ghostcat): {carried} of 1 planned probe(s) ran the \
         three-leg differential over the AJP side channel (attribute-free baseline / \
         include-of-self control / include of {probe} on port {port}); the port is not an \
         enumeration target, so at most one probe is planned per run.",
        probe = crate::agent::exec::ajp::DEFAULT_PROBE_PATH,
        port = GHOSTCAT_DEFAULT_PORT
    );
    if carried == 0 {
        note.push_str(" The probe was refused or blocked without a measurement.");
    }
    GhostcatOutcome {
        cases,
        results,
        note,
        carried,
        planned: 1,
        class_not_evaluated: false,
    }
}

/// The plan-time disclosure sentence, placed beside `defaultsecret::plan_note`.
pub fn plan_note(hinted: bool) -> String {
    if hinted {
        "AJP include differential (Ghostcat): one probe planned (the spec or a discovery \
         signal names the AJP side channel); the probe is a three-leg AJP differential over a \
         raw TCP socket — attribute-free baseline, include of the served path itself, and the \
         include of /WEB-INF/web.xml on port 8009 — with the target's origin gate checked \
         with `intrusive=true` before any connection is opened. No more than one probe per \
         run: the differential is a property of the connector."
            .to_string()
    } else {
        "AJP include differential (Ghostcat): not planned this run (no operator-spec or \
         discovery hint naming the AJP side channel: the class is hint-gated by design — the \
         AJP connector is a different port than the HTTP target, and enumerating ports is out \
         of doctrine for this agent)."
            .to_string()
    }
}
