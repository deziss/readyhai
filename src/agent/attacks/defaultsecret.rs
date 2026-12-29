//! Vendor-default shared-secret header bypass: the class where a gateway trusts a **published**
//! factory credential sent as a request header, and nobody changed it.
//!
//! # The defect this measures
//!
//! Some servers grant access by comparing one request header against a shared secret that ships
//! in the vendor's own configuration file. The two candidates below are copied from vendor
//! distributions, not invented:
//!
//! * **Nacos** — `distribution/conf/application.properties` at tag `2.0.3`, **lines 167-168**
//!   (fetched and re-read this session; 165-166 are the vendor's own two comment lines):
//!   `nacos.core.auth.server.identity.key=serverIdentity` and
//!   `nacos.core.auth.server.identity.value=security`. The vendor comment above them reads "The
//!   two properties is the white list for auth and used by identity the request from other
//!   server" — i.e. whoever sends this pair *is* another server. Unlike the APISIX file, this
//!   file carries **no** must-be-changed warning for this pair, so the deployment risk here is
//!   nobody noticing, not being told and ignoring it. The same file has
//!   `nacos.core.auth.enabled=false` (line 147), so the pair only becomes a gate once auth is
//!   switched on — which is exactly the state where an unrotated default matters.
//! * **Apache APISIX** — `conf/config.yaml` at tag `3.9.1`, **line 62** (also re-read this
//!   session): under `deployment.admin.admin_key` the entry `key: edd1c9f034335f136f87ad84b625c8f1`
//!   with the vendor's own trailing comment "using fixed API token has security risk, please
//!   update it when you deploy to production environment". That value is what the Admin API
//!   compares the `X-API-key` request header against (`check_token` in `apisix/admin/init.lua`
//!   reads `ctx.var.http_x_api_key`). So the two pairs differ in more than their spelling: APISIX
//!   ships the warning, Nacos does not.
//!
//! (Nacos' *unauthenticated* 1.x pseudo-forgery via `User-Agent: Nacos-Server` is a **different**
//! defect: no claim here covers it, and this build was measured refusing that UA trick.)
//!
//! # Safety decision — this module's payload is literally a credential
//!
//! `exec::Credentials` (`exec/credentials.rs`) is built so that it *never* uses token material
//! observed from the server, and its documentation makes that a rule, not a preference. This
//! module never routes through `Credentials` and never reads `RH_*_TOKEN` material, because its
//! two literals are not this target's secret material at all: they are **public vendor
//! documentation constants**, identical for every installation, printed in the vendor's own
//! distribution archive. The hard rules this module keeps:
//!
//! * exactly the two cited pairs, hard-coded; nothing from the environment and nothing observed
//!   in a response, JS file or error message is ever placed in a request header here;
//! * at most one request per pair per route — a named-pair differential, never a brute-forcer;
//! * every pair ships with a **wrong-value control** ([`wrong_of`]), so a finding can never rest
//!   on "some value in this header opened the route";
//! * the headers pass through `exec::builder::sanitize_custom_headers` unchanged. That sanitizer
//!   refuses `Authorization`/`Cookie` in `PlannedCase::headers`, and this module obeys that guard
//!   rather than routing around it — which is why the candidate list is custom-header only: no
//!   HTTP-basic default-password pairs, no cookies. Both cited defects use non-standard identity
//!   headers, so the restriction costs nothing that is actually shipped by a vendor.
//!
//! # The judgement needs three observations, not one
//!
//! A single 200 with the header says nothing (the route may simply be public). The probe is
//! therefore a three-request differential sent by the **ordinary** case transport
//! ([`crate::agent::exec::probe::send_with_probe_oracle`]'s pre-send companions): an
//! unauthenticated baseline (candidate header absent — must refuse 401/403), the primary carrying
//! the published default (must answer 2xx *with content*), and a wrong-value control (same
//! header, one character mutated — must refuse again). Every other combination is Inconclusive.
//! A baseline that answers 200 unauthenticated is explicitly **not this class** (missing
//! authentication is `authz`'s business), and 404/405/410/429/5xx on any side leaves the
//! differential unevaluated, never clean. The truth table lives in
//! `oracle::probes::default_secret_check`; the severity argument (why a completed proof is High
//! and not Critical) in `triage::rules::severity_for`.
//!
//! `PlannedCase::secured` and `route_status` are deliberately left `None` even when discovery saw
//! a 401: `oracle::access::denied_check` reads those fields as "spec/discovery says this route
//! requires credentials", and with them set the co-emitted `authz` check would report the primary
//! 2xx as a Critical credential-bypass Fail stacked on top of this module's High finding — making
//! the *rule identity* of the defect depend on a discovery-time status instead of on the
//! differential this class actually measured. With both `None`, `denied_check` contributes only
//! its honest informational Inconclusive ("nothing here says this route must be protected") or a
//! Pass when the route refused, and the defect's code is always this class's own.
//!
//! # No `verify/plan.rs` skip needed (unlike CRLF)
//!
//! The credential rides in `PlannedCase::headers`, which `build_request` re-attaches
//! byte-identically, so a k-replay through `Plan::Http` repeats exactly the request that failed
//! (baseline and wrong-value control are re-sent by the same dispatch arm). CRLF had to leave
//! replay because its wire bytes cannot be reconstructed; these can.
//!
//! # What this does NOT buy
//!
//! Two named pairs, total. No header-name enumeration, no HTTP-basic default-password spray, no
//! credential stuffing, no brute-force loop, no claim about any other product or any other
//! secret. GET/HEAD routes only — a probe can never mutate state. One finding describes one route
//! on one origin as proven by one three-request observation.

use std::time::Duration;

use serde_json::json;

use crate::agent::budget::{RunBudget, SliceLimits};
use crate::agent::discover::Discovery;
use crate::agent::exec::{ExecOptions, execute_cases_with};
use crate::agent::oracle::{OracleCheck, OracleOutcome, Verdict};
use crate::agent::plan::Depth;
use crate::agent::types::execution::CaseExecutionResult;
use crate::agent::types::{DiscoveredRoute, PlannedCase, ProbeOracle};
use crate::scope::{Scope, egress_guard};

/// The failure code these rows report under (owned in `exploit/coverage.rs`, severed to a real
/// severity in `triage/rules.rs`, judged in `oracle/probes.rs`).
pub const DEFAULT_SECRET_CODE: &str = "default_shared_secret_bypass";

/// `PlannedCase::technique` for these rows. Deliberately `authz`: it is the one technique that
/// (a) exempts the case from the auth-wall relabel (`exec::http::auth_wall_of`), (b) makes
/// `auth_for` answer `Auth::None` — an operator credential must never ride along, since the
/// unauthenticated answer is half of this class's evidence — and (c) switches redirect following
/// off (`exec::clients::follows_redirects`) so the raw 401/403/2xx is preserved as evidence
/// instead of being followed into a login page.
const TECHNIQUE: &str = "authz";

/// Requests per candidate on one route: unauthenticated baseline + default-secret primary +
/// wrong-value control.
pub const REQUESTS_PER_PROBE: usize = 3;

/// One vendor-default pair this build can honestly test. Both literals must be traceable to the
/// vendor's own distribution file cited in `source`; a candidate without a line-level citation
/// is how a detector becomes a rumor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Request header the product trusts.
    pub header: &'static str,
    /// The value shipped by the vendor, verbatim.
    pub default: &'static str,
    /// Where the pair is published (vendor file + line), printed into every claim.
    pub source: &'static str,
}

/// The two pairs this build ships, in plan order.
pub const CANDIDATES: &[Candidate] = &[
    Candidate {
        header: "serverIdentity",
        default: "security",
        // Both artifacts verified this session, and they differ, so both are named: the git
        // distribution file at tag 2.0.3 (232 lines) carries the pair at 167-168, while the shipped
        // docker image trims the file to 49 lines with the same pair at 28-29
        // (`grep -n identity /home/nacos/conf/application.properties`).
        source: "Nacos 2.0.3 git distribution/conf/application.properties:167-168; shipped image \
                 /home/nacos/conf/application.properties:28-29 (same default \
                 nacos.core.auth.server.identity.key/value pair, no shipped warning)",
    },
    Candidate {
        header: "X-API-key",
        default: "edd1c9f034335f136f87ad84b625c8f1",
        source: "Apache APISIX 3.9.1 conf/config.yaml:62 (deployment.admin.admin_key key, shipped \
                 with its own must-be-changed security warning)",
    },
];

/// The control value: deterministic one-character mutation of the published default — last
/// character nudged, length preserved, and a hex default keeps a hex control so a target that
/// checks the secret's *format* cannot be what makes the control refuse (only the exact value
/// can). Never random: the plan, the reproduction curl and the report must all show a value
/// reproducible from the source alone. Defaults outside a hex alphabet gain a `~` tail, which no
/// vendor ships in either candidate shape; `tests` pin non-equality for every shipped pair.
pub fn wrong_of(default: &str) -> String {
    let Some(last) = default.chars().last() else {
        return "~".to_string();
    };
    let mutated = if last.is_ascii_hexdigit() {
        match last.to_digit(16) {
            Some(0) => '1',
            Some(d) if d < 15 => char::from_digit(d + 1, 16).unwrap_or(last),
            _ => 'e',
        }
    } else {
        '~'
    };
    let mut w: String = default.chars().take(default.chars().count() - 1).collect();
    w.push(mutated);
    if w == default {
        w.push('~');
    }
    w
}

/// Probes per run. Each probe is three deliberate requests against a route that may hold a
/// secret nobody rotated; `Quick` sends none.
fn case_cap(depth: Depth) -> usize {
    match depth {
        Depth::Quick => 0,
        Depth::Standard => 2,
        Depth::Deep => 3,
    }
}

/// Copied from `injection.rs`/`crlf.rs` (private there): pointing identity headers at a login or
/// token endpoint is noise, not coverage — those routes are public by design, which this class's
/// own baseline rule could not judge anyway.
fn is_credential_flow(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "login", "logout", "signin", "signup", "register", "auth", "token", "password", "reset",
        "verify", "otp",
    ]
    .iter()
    .any(|k| p.contains(k))
}

/// Served, read-only, not a credential flow, not a soft-404 catch-all.
fn route_eligible(r: &DiscoveredRoute) -> bool {
    matches!(
        r.method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD"
    ) && !r.catch_all
        && !is_credential_flow(&r.path)
}

/// Priority when the cap forces a choice; higher is planned first. A route that already showed an
/// auth wall in discovery is where a default secret is a finding rather than a tautology.
fn route_priority(r: &DiscoveredRoute) -> u8 {
    if r.auth_wall || r.secured == Some(true) {
        2
    } else if r.status_code == 200 && r.is_api {
        1
    } else {
        0
    }
}

/// One candidate pair on one route, fully built. Public for tests: the exact header/value/oracle
/// triple is the claim, so it deserves a direct look.
#[derive(Debug, Clone)]
pub struct DefaultSecretProbe {
    pub case: PlannedCase,
    pub candidate: &'static Candidate,
}

/// The component (path) a probe requests, with template placeholders filled benignly
/// (`{id}` -> `1`), mirroring `crlf::fill_placeholders`.
fn component_for(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some((head, tail)) = rest.split_once('{') {
        out.push_str(head);
        match tail.split_once('}') {
            Some((_, after)) => {
                out.push('1');
                rest = after;
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Builds the case for one (route, candidate) pair. The case *is* the primary (default-secret)
/// request: `headers` carries the published pair and the oracle carries the pair plus its
/// wrong-value control, so the plan, the reproduction curl and the replay all show exactly the
/// credential the finding is about.
fn build_probe(
    r: &DiscoveredRoute,
    cand: &'static Candidate,
    ordinal: usize,
) -> DefaultSecretProbe {
    let component = component_for(&r.path);
    let case = PlannedCase {
        id: format!("DSEC-{ordinal}-{}", cand.header.replace('-', "")),
        title: format!(
            "vendor-default shared secret `{}` differential on {} {} (pair cited to: {})",
            cand.header,
            r.method.to_ascii_uppercase(),
            component,
            cand.source
        ),
        component,
        method: r.method.trim().to_ascii_uppercase(),
        technique: TECHNIQUE.into(),
        input_hint: format!(
            "three-request differential on header `{}`: header absent, published default value, \
             wrong-value control",
            cand.header
        ),
        payload: None,
        headers: vec![(cand.header.to_string(), cand.default.to_string())],
        content_type: None,
        probe_oracle: Some(ProbeOracle::DefaultSecretDifferential {
            header_name: cand.header.to_string(),
            default_value: cand.default.to_string(),
            wrong_value: wrong_of(cand.default),
            source: cand.source.to_string(),
        }),
        // Empty on purpose. `derive_expectation` still maps this case to `Expect::Denied`
        // (`technique == Authz && !ok_words`), which runs the informational `denied_check` beside
        // this oracle's verdict; expectation *words* here would make that co-emitted check assert
        // something this class does not claim. `secured`/`route_status` stay `None` for the same
        // reason — see the module doc's denied_check paragraph.
        expected_behavior: String::new(),
        expected_status: None,
        risk_level: "high".into(),
        // Anonymous forever: an operator token riding along would poison the baseline half of the
        // differential, and the `Credentials` rule (never use the server's own material) is
        // honoured precisely by never consulting `Credentials` for these values.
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
    };
    DefaultSecretProbe {
        case,
        candidate: cand,
    }
}

/// Picks routes and pairs, deterministically (spec order, then sorted crawl order — no hash
/// iteration, so two runs over the same discovery plan the same probes). Spec operations come
/// first (the spec is what says a route *should* be guarded, this class's precondition); crawled
/// routes follow by priority, deduped against the spec picks. Candidates are assigned round-robin
/// over the selected routes so a multi-route run exercises every shipped pair.
pub fn plan_probes(disc: &Discovery, cap: usize) -> Vec<DefaultSecretProbe> {
    if cap == 0 || CANDIDATES.is_empty() {
        return Vec::new();
    }
    let mut routes: Vec<DiscoveredRoute> = Vec::new();
    let mut spec_ops: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();

    if let Some(spec) = disc.spec.as_ref().filter(|s| !s.ops.is_empty()) {
        let mut ops: Vec<_> = spec
            .api_ops()
            .into_iter()
            .filter(|a| {
                matches!(a.method.as_str(), "GET" | "HEAD")
                    && !is_credential_flow(&a.path)
                    && !a.path.contains('*')
            })
            .collect();
        // secured first, then path: the spec already ranks where a guard exists.
        ops.sort_by(|a, b| {
            b.secured
                .cmp(&a.secured)
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.method.cmp(&b.method))
        });
        for op in ops.into_iter().take(cap.saturating_mul(2)) {
            if !spec_ops.insert((op.method.clone(), op.path.clone())) {
                continue;
            }
            match disc
                .routes
                .iter()
                .find(|r| r.path == op.path && r.method.eq_ignore_ascii_case(&op.method))
                .cloned()
            {
                Some(r) if route_eligible(&r) => routes.push(r),
                // Documented in the spec but never crawled: still worth one request — the class
                // judges the guard live through the baseline request, and a 404 answers
                // `unevaluated`, never clean. A minimal stand-in keeps prioritisation uniform.
                None => routes.push(DiscoveredRoute {
                    path: op.path.clone(),
                    method: op.method.clone(),
                    is_api: true,
                    secured: Some(op.secured),
                    auth_wall: op.secured,
                    source: "openapi".into(),
                    ..Default::default()
                }),
                Some(_) => {}
            }
        }
    }
    let mut crawled: Vec<DiscoveredRoute> = disc
        .routes
        .iter()
        .filter(|r| {
            route_eligible(r)
                && r.source != "probe"
                && !spec_ops.contains(&(r.method.to_ascii_uppercase(), r.path.clone()))
        })
        .cloned()
        .collect();
    crawled.sort_by(|a, b| {
        route_priority(b)
            .cmp(&route_priority(a))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.method.cmp(&b.method))
    });
    routes.extend(crawled);

    routes
        .into_iter()
        .take(cap)
        .enumerate()
        .map(|(i, r)| build_probe(&r, &CANDIDATES[i % CANDIDATES.len()], i + 1))
        .collect()
}

/// Outcome of the stage, for the pipeline to splice into the report and disclose. Shaped like
/// `crlf::CrlfOutcome` so the stage wiring keeps cases and results positionally paired.
pub struct DefaultSecretOutcome {
    /// The probe cases, paired 1:1 with [`DefaultSecretOutcome::results`] in the same order.
    /// Returned (like `browser_security`'s and CRLF's) so the pipeline adds them to the plan as
    /// well as to the results: a result with no plan entry breaks plan-to-result isomorphism, the
    /// case-id ordering, and the per-budget accounting of rows.
    pub cases: Vec<PlannedCase>,
    pub results: Vec<CaseExecutionResult>,
    /// One disclosure sentence: what was compared, or exactly why nothing was.
    pub note: String,
    /// Probes that produced a real measurement of this class (any verdict, including an
    /// inconclusive judgement), out of `planned`.
    pub carried: usize,
    pub planned: usize,
    /// True when the class could not run at all (no eligible route, Quick, no budget): then
    /// `cases`/`results` are empty and the note says the class was *not evaluated*.
    pub class_not_evaluated: bool,
}

/// The judgement path we did not take, as an Inconclusive check under this class's own code
/// (mirrors `crlf::transport_outcome`): a probe that never reached the target refutes nothing.
fn unevaluated_check(reason: &str) -> OracleCheck {
    OracleCheck {
        code: DEFAULT_SECRET_CODE.into(),
        verdict: Verdict::Inconclusive,
        severity: None,
        detail: reason.chars().take(240).collect(),
    }
}

/// Plans and runs this run's default-secret probes through the ordinary transport. Never fails
/// the run: everything that prevented a measurement becomes a visible row plus note text.
///
/// `scope` is passed in (not read from env) so the caller decides whether intrusive probes may
/// run at all. The origin cannot drift: `build_request` refuses any component leaving the target
/// origin, and [`egress_guard`] with `intrusive = true` — the same gate the ordinary transport
/// applies — runs over the target before a single request is sent.
pub fn run_default_secret_probes(
    target: &str,
    disc: &Discovery,
    depth: Depth,
    scope: Option<&Scope>,
    exec_opts: &ExecOptions,
    budget: &mut RunBudget,
) -> DefaultSecretOutcome {
    let cap = case_cap(depth);
    let probes = plan_probes(disc, cap);
    let planned = probes.len();
    if planned == 0 {
        let note = match depth {
            Depth::Quick => "default shared-secret headers: not attempted at the quick profile, \
                             where the class plans no probe; class not evaluated (not a clean \
                             result)."
                .to_string(),
            _ => "default shared-secret headers: no served GET/HEAD route outside credential \
                  flows was eligible, so no shipped candidate pair saw a probe; class not \
                  evaluated (not a clean result)."
                .to_string(),
        };
        return DefaultSecretOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note,
            carried: 0,
            planned: 0,
            class_not_evaluated: true,
        };
    }

    // Gate the whole batch the way the ordinary transport gates every request. The probe URLs'
    // origin equals the target's origin by construction, so one guard covers the batch.
    if let Err(e) = egress_guard(target, scope, true) {
        // Deliberately no rows, with CRLF's reasoning (`crlf::run_crlf_with`): these probes were
        // never sent, and a row is a record about a probe. A batch that never started belongs in
        // the notes -- bolted-on rows would also land *after* the plan's truncation arithmetic and
        // break the count the `plan truncated` note publishes. Rows only appear for probes the
        // transport actually attempted.
        return DefaultSecretOutcome {
            carried: 0,
            planned,
            class_not_evaluated: true,
            note: format!(
                "default shared-secret headers: NOT EVALUATED, 0 of {planned} probe(s) sent: \
                 scope refused the differential before any request left ({e:#}). This is not a \
                 clean result and must not be read as one; no shipped pair was exercised on this \
                 target. Rows only appear for probes that were actually attempted."
            ),
            cases: Vec::new(),
            results: Vec::new(),
        };
    }

    // A slice with reserve against the run's remaining budget, like `browser_security`. The
    // multiplier is the trio plus the FAIL reruns of the trio (`ExecOptions::reruns` re-sends
    // companions with the primary; only a FAIL is ever re-sent, and these are safe GET/HEAD
    // reads, which the rerun path allows).
    let per = REQUESTS_PER_PROBE * (1 + exec_opts.reruns as usize);
    let keep = planned
        .min(budget.steps_left())
        .min(budget.requests_left() / per);
    if keep == 0 {
        return DefaultSecretOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note: format!(
                "default shared-secret headers: {planned} probe(s) were planned but the run's \
                 remaining budget cannot cover one {per}-request differential; class not \
                 evaluated (not a clean result)."
            ),
            carried: 0,
            planned,
            class_not_evaluated: true,
        };
    }
    let cases: Vec<PlannedCase> = probes[..keep].iter().map(|p| p.case.clone()).collect();
    let mut slice = budget.slice(
        "default_secret",
        SliceLimits {
            steps: keep,
            requests: keep * per,
            wall: budget.wall_left().min(Duration::from_secs(30)),
            llm_calls: 0,
        },
    );
    let mut results = execute_cases_with(&cases, target, exec_opts, &mut slice);
    budget.absorb(&slice.usage());

    // A row judged by the transport always carries this class's check (the oracle is attached to
    // every case). Rows without it never got a judgement at all — budget refusal, transport
    // error — so the class's own Inconclusive is grafted on, keeping the row's transport
    // evidence, so no part of the ledger can read them as a measurement of this class.
    let mut carried = 0usize;
    for row in &mut results {
        let measured = row
            .oracle
            .as_ref()
            .is_some_and(|o| o.checks.iter().any(|c| c.code == DEFAULT_SECRET_CODE));
        if measured {
            carried += 1;
        } else {
            let reason = row
                .failure_reason
                .clone()
                .unwrap_or_else(|| "the probe produced no default-secret judgement".into());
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
        "default shared-secret headers: {carried} of {planned} planned probe(s) ran the full \
         three-request differential (header absent / vendor default / wrong value) on GET/HEAD \
         routes. Shipped candidates: {}.",
        CANDIDATES
            .iter()
            .map(|c| format!("`{}: {}` [{}]", c.header, c.default, c.source))
            .collect::<Vec<_>>()
            .join("; ")
    );
    if keep < planned {
        note.push_str(&format!(
            " The remaining budget allowed {keep} of {planned}; the unplanned ones were not \
             tested (not a clean result)."
        ));
    }
    let skipped = results.len() - carried;
    if skipped > 0 {
        note.push_str(&format!(
            " {skipped} probe(s) were refused or blocked without a measurement."
        ));
    }
    DefaultSecretOutcome {
        cases,
        results,
        note,
        carried,
        planned,
        class_not_evaluated: false,
    }
}

/// The plan-time disclosure sentence, for the plan's own notes (placed next to CRLF's, whose text
/// says the opposite — *that* class cannot ride the transport this one fits — so the plan
/// discloses where each class is tested instead of saying nothing).
pub fn plan_note() -> String {
    "Default shared-secret headers: unlike CRLF, this class fits the ordinary transport \
     unchanged, so its probes arrive as planned cases at execution time: a cited list of \
     vendor-published header secrets (Nacos `serverIdentity: security`, APISIX `X-API-key`) is \
     differential-tested per eligible GET/HEAD route — header absent, published default, \
     wrong-value control — and only refuse/opens/refuses is ever reported. Two named pairs total, \
     read-only verbs, never a brute-forcer."
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::exec::Auth;
    use std::sync::{Arc, Mutex};

    const NACOS: &Candidate = &Candidate {
        header: "serverIdentity",
        default: "security",
        source: "test",
    };

    fn route(path: &str, method: &str, status: u16) -> DiscoveredRoute {
        DiscoveredRoute {
            path: path.into(),
            method: method.into(),
            status_code: status,
            ..Default::default()
        }
    }

    fn disc_with(routes: Vec<DiscoveredRoute>) -> Discovery {
        Discovery {
            routes,
            ..Default::default()
        }
    }

    #[test]
    fn wrong_value_never_equals_the_default_for_any_shipped_candidate() {
        // The control is the third observation; if it could coincide with the default, the class
        // could report a bypass whose control itself passes. Pin it for every shipped pair.
        for c in CANDIDATES {
            let w = wrong_of(c.default);
            assert_ne!(
                w, c.default,
                "control must differ from the default of {}",
                c.header
            );
            assert_eq!(
                w.chars().count(),
                c.default.chars().count(),
                "one-character mutation"
            );
        }
    }

    #[test]
    fn wrong_value_is_deterministic_and_hex_preserving() {
        // Same input -> same output on every run: the literal in the report must be reproducible
        // from the source alone, with no randomness to record.
        let hex = "edd1c9f034335f136f87ad84b625c8f1";
        assert_eq!(wrong_of(hex), wrong_of(hex));
        let w = wrong_of(hex);
        assert!(
            w.bytes().all(|b| b.is_ascii_hexdigit()),
            "hex default -> hex control ({w}): keeps a format check from being what refuses the \
             control, leaving only the exact secret"
        );
        assert_eq!(w, "edd1c9f034335f136f87ad84b625c8f2");
        // Non-hex default: the last character leaves the alphabet, deterministically.
        assert_eq!(wrong_of("security"), "securit~");
        assert_eq!(wrong_of(""), "~");
    }

    #[test]
    fn planned_case_carries_the_credential_in_a_sanitizer_legal_header() {
        // The safety decision depends on never touching Authorization/Cookie: prove the shipped
        // candidate headers *pass* the ordinary builder's sanitizer unchanged, so nothing in this
        // class has to route that guard around.
        use crate::agent::exec::sanitize_custom_headers;
        let r = route("/nacos/v1/ns/instance", "GET", 401);
        for cand in CANDIDATES {
            let p = build_probe(&r, cand, 1);
            let passed = sanitize_custom_headers(&p.case.headers, false)
                .unwrap_or_else(|e| panic!("{} rejected by the sanitizer: {e}", cand.header));
            assert_eq!(
                passed, p.case.headers,
                "headers must pass through unchanged"
            );
        }
    }

    #[test]
    fn probe_case_shape_forces_anonymous_and_raw_status() {
        let r = route("/apisix/admin/routes", "GET", 401);
        let p = build_probe(&r, &CANDIDATES[1], 2);
        let c = &p.case;
        assert_eq!(c.role.as_deref(), Some("anon"));
        assert_eq!(c.technique, "authz");
        assert!(c.expected_status.is_none());
        assert!(c.expected_behavior.is_empty());
        assert!(c.payload.is_none());
        assert_eq!(
            c.secured, None,
            "denied_check must stay informational (module doc)"
        );
        assert_eq!(c.route_status, None);
        assert_eq!(
            c.headers,
            vec![(
                "X-API-key".to_string(),
                "edd1c9f034335f136f87ad84b625c8f1".to_string()
            )]
        );
        match c.probe_oracle.clone().unwrap() {
            ProbeOracle::DefaultSecretDifferential {
                header_name,
                default_value,
                wrong_value,
                source,
            } => {
                assert_eq!(header_name, "X-API-key");
                assert_eq!(default_value, "edd1c9f034335f136f87ad84b625c8f1");
                assert_ne!(wrong_value, default_value);
                assert!(
                    source.contains("APISIX"),
                    "the citation rides with every claim"
                );
            }
            other => panic!("wrong oracle: {other:?}"),
        }
        // `authz` + `anon` is the load-bearing pairing the transport contract relies on:
        assert_eq!(crate::agent::exec::auth_for(c), Auth::None);
        assert!(
            !crate::agent::exec::follows_redirects(c),
            "the raw 401/403/2xx is the evidence; a followed redirect destroys it"
        );
    }

    #[test]
    fn credential_flows_writes_and_catch_alls_are_never_probed() {
        let mut catchall = route("/api/whatever", "GET", 200);
        catchall.catch_all = true;
        let d = disc_with(vec![
            route("/login", "GET", 401),
            route("/api/token/refresh", "GET", 200),
            route("/api/orders", "POST", 401),
            route("/api/orders", "DELETE", 401),
            catchall,
            route("/api/config", "GET", 403),
        ]);
        let ps = plan_probes(&d, 3);
        assert_eq!(ps.len(), 1, "only the served non-credential GET survives");
        assert_eq!(ps[0].case.component, "/api/config");
    }

    #[test]
    fn auth_walled_routes_are_picked_first() {
        let mut public = route("/api/catalog", "GET", 200);
        public.is_api = true;
        let mut walled = route("/api/users", "GET", 401);
        walled.is_api = true;
        walled.auth_wall = true;
        let d = disc_with(vec![public, walled]);
        let ps = plan_probes(&d, 1);
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].case.component, "/api/users");
    }

    #[test]
    fn quick_plans_nothing_and_cap_bounds_the_batch() {
        let d = disc_with(vec![
            route("/a", "GET", 401),
            route("/b", "GET", 401),
            route("/c", "GET", 401),
            route("/d", "GET", 401),
        ]);
        assert_eq!(case_cap(Depth::Quick), 0);
        assert!(plan_probes(&d, case_cap(Depth::Quick)).is_empty());
        assert_eq!(plan_probes(&d, case_cap(Depth::Standard)).len(), 2);
        assert_eq!(plan_probes(&d, case_cap(Depth::Deep)).len(), 3);
    }

    #[test]
    fn round_robin_spreads_both_candidates_over_two_routes() {
        let d = disc_with(vec![
            route("/api/a", "GET", 401),
            route("/api/b", "GET", 401),
        ]);
        let ps = plan_probes(&d, 2);
        assert_eq!(ps.len(), 2);
        let headers: Vec<_> = ps.iter().map(|p| p.candidate.header).collect();
        assert!(
            headers.contains(&"serverIdentity") && headers.contains(&"X-API-key"),
            "a two-route run must exercise both products: {headers:?}"
        );
    }

    #[test]
    fn template_placeholders_fill_benignly() {
        assert_eq!(component_for("/nodes/{id}/pods"), "/nodes/1/pods");
        assert_eq!(component_for("/plain"), "/plain");
    }

    #[test]
    fn probe_cases_serde_round_trip_for_k_replay() {
        // Replay honesty: k-replay loads plan.json back and re-sends through Plan::Http. If the
        // new oracle variant did not survive serialization, verification would silently test
        // something else than exploration did.
        let r = route("/x", "GET", 401);
        let p = build_probe(&r, NACOS, 1);
        let j = serde_json::to_value(&p.case).unwrap();
        let back: PlannedCase = serde_json::from_value(j).unwrap();
        assert_eq!(back, p.case);
    }

    // ------------------------------------------------------------- stage behaviour

    /// The eval harness's own shape: loopback listed nonprod => intrusive probes allowed. Scope
    /// hosts match on the URL *host* (no port), and `127.0.0.1` is internal, so an empty host
    /// list means the intrusive guard must refuse — that symmetry is what the two stage tests
    /// below exploit.
    fn scope(allow: bool) -> Scope {
        serde_json::from_value(json!({
            "hosts": if allow {
                vec![json!({"host": "127.0.0.1", "env": "nonprod"})]
            } else {
                vec![]
            }
        }))
        .unwrap()
    }

    /// One-process HTTP responder shaped to the doctrine, so the stage's wiring can be asserted
    /// with no LLM, offline. Wire header names arrive lower-cased (the HTTP layer normalizes
    /// them), which is what the assertions below account for. `mode`:
    /// - `"vuln"`: GET /api/admin answers 200 ONLY with `serveridentity: security`.
    /// - `"public"`: 200 for everything (baseline opens => Inconclusive, never Fail).
    /// - `"clean"`: 401 for everything (the default refused => Pass).
    /// - `"any-value"`: 401 when the header is absent, 200 for **any** value of it. An open door
    ///   with a name: baseline refuses and the default "works", so only the wrong-value control can
    ///   expose it, and the doctrine demands Inconclusive there, never a finding.
    fn spawn_fixture(mode: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let log = log.clone();
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                log.lock().unwrap().push(req.clone());
                let has_header = req.contains("serveridentity:");
                let opens = req.contains("serveridentity: security");
                let status = match mode {
                    "public" => "200 OK",
                    "clean" => "401 Unauthorized",
                    "any-value" if has_header => "200 OK",
                    _ if opens => "200 OK",
                    _ => "401 Unauthorized",
                };
                let body = if status.starts_with("200") {
                    r#"{"nodes":[{"id":"n1","role":"operator"}]}"#
                } else {
                    r#"{"error":"unauthorized"}"#
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes());
                let _ = s.flush();
            }
        });
        (port, seen)
    }

    fn stage_opts() -> ExecOptions {
        ExecOptions {
            dry_run: false,
            is_spa_target: false,
            credentials: Default::default(),
            // keeps request accounting at exactly 3 per probe for the assertions below
            reruns: 0,
            timeout: Duration::from_secs(5),
        }
    }

    fn run_stage(mode: &'static str, allow: bool) -> (DefaultSecretOutcome, Vec<String>) {
        let (port, seen) = spawn_fixture(mode);
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/api/admin", "GET", 401)]);
        let out = run_default_secret_probes(
            &target,
            &d,
            Depth::Standard,
            Some(&scope(allow)),
            &stage_opts(),
            &mut b,
        );
        (out, seen.lock().unwrap().clone())
    }

    fn check<'a>(out: &'a CaseExecutionResult, code: &str) -> &'a OracleCheck {
        out.oracle
            .as_ref()
            .unwrap_or_else(|| panic!("row has no oracle"))
            .checks
            .iter()
            .find(|c| c.code == code)
            .unwrap_or_else(|| panic!("no `{code}` check in {:?}", out.oracle))
    }

    #[test]
    fn stage_sends_three_requests_and_the_completed_differential_fails() {
        let (out, reqs) = run_stage("vuln", true);
        assert_eq!(out.planned, 1);
        assert_eq!(out.carried, 1, "{}", out.note);
        assert_eq!(out.results.len(), 1);
        let row = &out.results[0];
        let c = check(row, DEFAULT_SECRET_CODE);
        assert_eq!(
            c.verdict,
            Verdict::Fail,
            "refuse/opens/refuses is the defect: {}",
            c.detail
        );
        assert!(c.detail.contains("serverIdentity"), "{}", c.detail);
        assert!(c.detail.contains("401"), "{}", c.detail);
        // The co-emitted denial check must stay informational — never a second (Critical) defect
        // stacked on this one. That is what keeping `secured`/`route_status` None buys, and the
        // finding's rule identity in the ledger depends on it.
        if let Some(a) = row
            .oracle
            .as_ref()
            .unwrap()
            .checks
            .iter()
            .find(|c| c.code == "authz")
        {
            assert_ne!(
                a.verdict,
                Verdict::Fail,
                "authz must not co-fail: {}",
                a.detail
            );
        }
        assert_eq!(row.status_code, Some(200));
        // Exactly three requests. Both reference measurements (baseline with the header absent,
        // control with the wrong value) go out BEFORE the credential-bearing primary, so the
        // comparison exists even if the primary attempt is later rerun or truncated.
        let admin: Vec<_> = reqs
            .iter()
            .filter(|r| r.contains("get /api/admin"))
            .collect();
        assert_eq!(admin.len(), 3, "{admin:#?}");
        assert!(
            !admin[0].contains("serveridentity"),
            "baseline must carry no candidate header: {admin:?}"
        );
        assert!(
            admin[1].contains("serveridentity: securit~"),
            "control carries the mutated value before the primary: {admin:?}"
        );
        assert!(
            admin[2].contains("serveridentity: security\r\n")
                || admin[2].ends_with("serveridentity: security"),
            "primary carries the published pair last: {admin:?}"
        );
        assert_eq!(
            out.cases.len(),
            1,
            "cases pair 1:1 with results for the stage"
        );
    }

    #[test]
    fn a_baseline_that_answers_200_unauthenticated_is_never_a_finding() {
        // The doctrine's core restraint, proved at the stage level: public route => Inconclusive.
        let (out, reqs) = run_stage("public", true);
        assert_eq!(out.results.len(), 1);
        assert_eq!(reqs.len(), 3, "the measurement still happened");
        let c = check(&out.results[0], DEFAULT_SECRET_CODE);
        assert_eq!(c.verdict, Verdict::Inconclusive);
        assert!(c.detail.contains("no access control"), "{}", c.detail);
        assert_eq!(
            out.results[0].oracle.as_ref().unwrap().verdict,
            Verdict::Inconclusive
        );
        assert!(!out.class_not_evaluated);
    }

    #[test]
    fn a_deployment_that_refuses_the_default_is_a_pass() {
        let (out, reqs) = run_stage("clean", true);
        assert_eq!(reqs.len(), 3);
        let c = check(&out.results[0], DEFAULT_SECRET_CODE);
        assert_eq!(c.verdict, Verdict::Pass, "{}", c.detail);
    }

    #[test]
    fn a_route_that_opens_for_any_value_is_never_attributed_to_the_default() {
        // The wrong-value control's whole purpose, measured on a live socket rather than argued:
        // this fixture refuses when the header is absent and answers 200 for EVERY value of it. So
        // the baseline refuses (rule 1 holds), the default "works" -- and the control "works" too.
        // Reporting that as a vendor-default bypass would claim an effect the evidence cannot
        // support: the route was never checking the value. `Inconclusive`, naming that it cannot be
        // attributed, is the only honest verdict, and it must not be counted as clean either.
        let (out, reqs) = run_stage("any-value", true);
        assert_eq!(reqs.len(), 3, "all three observations were still taken");
        let c = check(&out.results[0], DEFAULT_SECRET_CODE);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(
            c.detail.contains("attribut"),
            "the Inconclusive must say why: {}",
            c.detail
        );
        assert_eq!(
            out.results[0].oracle.as_ref().unwrap().verdict,
            Verdict::Inconclusive
        );
        assert!(
            !out.class_not_evaluated,
            "the differential ran; only the verdict is honest"
        );
        assert_eq!(
            out.carried, 1,
            "a measurement happened, even a negative one"
        );
    }

    #[test]
    fn a_scope_refusal_sends_nothing_and_says_not_evaluated_instead_of_adding_rows() {
        // Scope says prod for this host: intrusive probes refused, and NOTHING may reach the
        // socket. And deliberately no rows either -- CRLF's rule, adopted here: a row is a record
        // about a probe, and rows bolted on after the plan's truncation would corrupt the count
        // the `plan truncated` note publishes. The class is disclosed as NOT EVALUATED.
        let (port, seen) = spawn_fixture("vuln");
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/api/admin", "GET", 401)]);
        let out = run_default_secret_probes(
            &target,
            &d,
            Depth::Standard,
            Some(&scope(false)),
            &stage_opts(),
            &mut b,
        );
        assert_eq!(out.planned, 1, "the plan number stays honest");
        assert_eq!(out.carried, 0);
        assert!(
            out.results.is_empty() && out.cases.is_empty(),
            "no phantom rows"
        );
        assert!(out.class_not_evaluated);
        assert!(out.note.contains("NOT EVALUATED"), "{}", out.note);
        assert!(out.note.contains("not a clean result"), "{}", out.note);
        assert!(
            seen.lock().unwrap().is_empty(),
            "the guard runs before any socket opens"
        );
        assert_eq!(b.requests_used(), 0, "a refusal charges the budget nothing");
    }

    #[test]
    fn an_exhausted_budget_reports_not_evaluated_instead_of_testing_anything() {
        let (port, _seen) = spawn_fixture("vuln");
        let target = format!("http://127.0.0.1:{port}/");
        // requests_left / per(3) == 0: the class refuses to start with less than one full trio.
        let mut b = RunBudget::new(15, 2, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/api/admin", "GET", 401)]);
        let out = run_default_secret_probes(
            &target,
            &d,
            Depth::Standard,
            Some(&scope(true)),
            &stage_opts(),
            &mut b,
        );
        assert!(out.class_not_evaluated);
        assert!(out.results.is_empty() && out.cases.is_empty());
        assert!(out.note.contains("budget"), "{}", out.note);
        assert_eq!(
            out.planned, 1,
            "an honest plan number even when nothing ran"
        );
    }

    #[test]
    fn quick_depth_never_touches_the_network() {
        let (port, seen) = spawn_fixture("vuln");
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/api/admin", "GET", 401)]);
        let out = run_default_secret_probes(
            &target,
            &d,
            Depth::Quick,
            Some(&scope(true)),
            &stage_opts(),
            &mut b,
        );
        assert!(out.class_not_evaluated);
        assert!(seen.lock().unwrap().is_empty());
        assert!(out.note.contains("quick profile"));
    }

    #[test]
    fn budget_charges_the_parent_exactly_the_trio() {
        let (port, _seen) = spawn_fixture("vuln");
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let before = b.usage().requests;
        let d = disc_with(vec![route("/api/admin", "GET", 401)]);
        let out = run_default_secret_probes(
            &target,
            &d,
            Depth::Standard,
            Some(&scope(true)),
            &stage_opts(),
            &mut b,
        );
        assert_eq!(out.carried, 1);
        assert_eq!(b.usage().requests - before, 3, "slice usage was absorbed");
    }

    #[test]
    fn disclosures_name_every_shipped_pair_with_its_citation() {
        let note = plan_note();
        assert!(note.contains("serverIdentity"));
        assert!(note.contains("never a brute-forcer"));
        let (out, _) = run_stage("clean", true);
        for c in CANDIDATES {
            assert!(out.note.contains(c.header), "note names every candidate");
            assert!(out.note.contains(c.default), "note shows the literal");
        }
    }

    #[test]
    fn no_candidate_is_an_authorization_or_cookie_header() {
        // Belt for the safety rule: the candidate list itself must never need the sanitizer's
        // exception path, no matter what the shipped pairs become later.
        for c in CANDIDATES {
            let h = c.header.to_ascii_lowercase();
            assert_ne!(h, "authorization");
            assert_ne!(h, "proxy-authorization");
            assert_ne!(h, "cookie");
            assert_ne!(h, "set-cookie");
        }
    }
}
