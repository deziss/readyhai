//! Cache key-scope differential: does the cache in front of this target key on the *whole URL*,
//! or does it answer a query string nobody ever requested from an entry created by a different
//! one? This module plans the three deliberate GETs that measure it; `oracle::cache` judges them.
//!
//! # The defect this measures — and the exact size of the claim
//!
//! Web-cache poisoning is built on one precondition, shared by essentially every advisory in the
//! PortSwigger web-cache-deception corpus and the CDN advisories it seeded: the edge's cache key is
//! *narrower* than the URL, so a parameter the origin honours (or ignores) is absent from the key,
//! and an entry created under one URL answers under another. This module proves or refutes **that
//! precondition and nothing beyond it**:
//!
//! * three ordinary anonymous GETs — the resource with random buster `?q=rh<a>` (a bare-token
//!   payload, which `exec::builder::payload_pairs` puts behind `q=`), the same resource with a
//!   *different* random buster `?q=rh<b>`, and the same resource with no buster at all;
//! * the finding fires only when the second buster is answered **from a cache entry** (a real hit
//!   reading per `oracle::cache::interpret_headers` — never a header that merely says a cache
//!   exists) *and* its bytes are identical to the first buster's. A hit on a URL that was never
//!   requested is physically impossible under correct keying, which is the whole argument, why it
//!   kills the "static page always returns the same bytes" confound, and why the judge refuses at
//!   the first miss; see `oracle::cache::key_scope_verdict`;
//! * nothing here **poisons anything**. No request writes attacker-chosen content into an entry,
//!   no follow-up fetch checks whether a victim sees it, and the emitted code
//!   (`cache_key_ignores_query`, Medium) says "the key excludes this parameter", never "the cache
//!   can be poisoned". Proving the latter needs an attacker-controlled input shown to change what
//!   later visitors receive — an active write, out of this build's read-only doctrine, and a claim
//!   this module will never make from a precondition. An oversold "cache poisoning" headline
//!   based on unkeyed parameters is precisely the false-positive pattern the surveyed tools ship;
//!   this module ships the honest weaker half with its name intact.
//!
//! The negative is equally real: different bytes under different busters prove the query reached
//! the origin and is part of the key (`KeyScope::QueryKeyed` reported as a named **Pass**, not a
//! shrug). Everything else — no hit, error pages, truncation, a refused leg — is Inconclusive with
//! the reason, and never clean.
//!
//! # Why three requests, and why in this order
//!
//! `exec::probe::send_with_probe_oracle` sends buster `a` as the ordinary case request (so k-replay
//! repeats it byte-exactly from plan.json), then the second buster, then the bare-path control —
//! that order is load-bearing: buster `b` is only meaningful *after* `a` has had the chance to
//! populate the entry, so a transport that reordered them would test nothing and the judge cannot
//! see the difference. A leg that fails becomes a `transport` note that blocks every byte
//! comparison (`key_scope_verdict` refuses to read placeholder bytes), which is Ghostcat's rule
//! for refused AJP legs applied to HTTP.
//!
//! # Why the buster values are not planned data
//!
//! Only buster `a` lives in the plan (`payload`), because that is the request replay must repeat
//! byte-for-byte. Buster `b` and the bare-path control are re-rolled per attempt: they have no
//! identity worth replaying — the measurement is "a *fresh* never-requested URL", and a replay that
//! draws a fresh one replicates the conclusion rather than restating it (a replay that re-sent the
//! original `b` would be re-reading the entry the first run populated, which is a *weaker*
//! reproduction). The values the run actually sent are in the evidence, not the plan.
//!
//! # What this does NOT buy
//!
//! No cache-poisoning payloads, no param-brute-forcing (no param-miner, no colliding-list
//! mining), no cache-deception path tricks, no PUT/POST flush probes (`X-HTTP-Method-Override`
//! and friends mutate state — this class plans GET only), no claim about any CDN or vendor.
//! Ordinary served GET routes with real content are eligible; credential flows and soft-404
//! catch-alls are not. One probe per route, three requests each, caps 0/2/3 by depth, like its sibling oracle-stage classes.
//! Quick sends none.
//!
//! GET-only for a measurement reason too: the legs are compared by *bytes*, and a HEAD has no
//! body to compare — see `route_eligible`.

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

/// The failure code these rows report under (severity in `triage/rules.rs`, owned in
/// `exploit/coverage.rs`, judged in `oracle/probes.rs::cache_key_scope_check`).
pub const CACHE_KEY_CODE: &str = crate::agent::oracle::cache::CACHE_KEY_IGNORES_QUERY_CODE;

/// `PlannedCase::technique` for these rows. `authz` for the same structural reasons the
/// default-secret class uses it: `auth_for` answers `Auth::None` (an operator cookie would make
/// the answer per-user and take the resource out of any shared-cache key by design, poisoning
/// the measurement), redirect following stays off so the raw status is preserved, and with
/// `secured`/`route_status` left `None` the co-emitted `denied_check` stays informational — this
/// class makes no "the route should be protected" claim, so it must not inherit one.
const TECHNIQUE: &str = "authz";

/// Requests per probe: buster `a` (primary) + buster `b` + unparameterised control.
pub const REQUESTS_PER_PROBE: usize = 3;

/// The buster parameter's name. Short, lowercase, no meaning in any vendor's API; the value is
/// always a fresh `rh<8 hex>` token (crlf.rs's marker idiom, which no fixture accidentally
/// reflects).
const BUSTER: &str = "rh";

/// Probes per run: each is three deliberate requests against a route whose edge is now being
/// asked a pointed question. `Quick` sends none — same 0/2/3 ladder as the other oracle-stage
/// classes, so `standard` can cover a pair of cacheable surfaces and one claim per route stays
/// separately reported.
fn case_cap(depth: Depth) -> usize {
    match depth {
        Depth::Quick => 0,
        Depth::Standard => 2,
        Depth::Deep => 3,
    }
}

/// Copied from `crlf.rs`/`defaultsecret.rs` (private there): a login or token endpoint is public
/// by design and usually `no-store`; probing its cache key is noise, not coverage.
fn is_credential_flow(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "login", "logout", "signin", "signup", "register", "auth", "token", "password", "reset",
        "verify", "otp",
    ]
    .iter()
    .any(|k| p.contains(k))
}

/// Served 2xx, **GET specifically**, not a credential flow, not a soft-404 catch-all.
///
/// GET-only is a doctrine point, not a slip: the entire differential is a *byte* comparison, and a
/// HEAD response has no body by definition — three HEAD legs would produce three empty strings,
/// the judge would (correctly) answer `unevaluable`, and the run would have spent three requests
/// proving it can format a URL. HEAD also has its own cache-semantics argument (RFC 9110 §9.3.2:
/// headers must match GET's, but a front end is free to key them separately), which this class has
/// no measurement for. Same refusal of 204-shaped GETs for the same bytes reason.
fn route_eligible(r: &DiscoveredRoute) -> bool {
    r.method.trim().eq_ignore_ascii_case("GET")
        && !r.catch_all
        && (200..=299).contains(&r.status_code)
        && !is_credential_flow(&r.path)
}

/// Priority when the cap forces a choice: a page is likelier than an API to sit behind a CDN with
/// a hand-rolled key rule, and an API is still worth it; higher plans first. (This inverts the
/// other classes' `is_api` preference on purpose — those ask "is there a guard", this asks "is
/// there a cache in front", and that question is most productive on the big cacheable surface.)
fn route_priority(r: &DiscoveredRoute) -> u8 {
    if r.status_code == 200 && !r.is_api {
        2
    } else if r.status_code == 200 {
        1
    } else {
        0
    }
}

/// The component (path) a probe requests, with template placeholders filled benignly
/// (`{id}` -> `1`), mirroring `defaultsecret::component_for`.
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

/// A fresh buster token. 8 hex characters under a short neutral name: no fixture reflects it by
/// accident, and "someone requested this URL before" has probability bounded by the calendar.
fn fresh_buster() -> String {
    format!("rh{:08x}", rand::random::<u32>())
}

/// Builds the case for one route. The case *is* the first-buster primary: `payload` carries the
/// plan-time buster so plan.json, the reproduction curl and k-replay all show the exact request
/// that populated (or failed to populate) the entry. The oracle is the unit variant: legs `b` and
/// control are transport-time companions whose values have no replay identity — see the module
/// doc's "why the buster values are not planned data".
fn build_probe(r: &DiscoveredRoute, ordinal: usize) -> PlannedCase {
    let component = component_for(&r.path);
    let buster = fresh_buster();
    PlannedCase {
        id: format!("CKEY-{ordinal}"),
        title: format!(
            "cache key-scope differential on GET {} (two fresh buster params + unparameterised \
             control; proves the key excludes a parameter, never that content can be poisoned)",
            component
        ),
        component,
        method: r.method.trim().to_ascii_uppercase(),
        technique: TECHNIQUE.into(),
        input_hint: format!(
            "three GET legs: `?{BUSTER}=<a>`, `?{BUSTER}=<b>` and the bare path; the finding \
             requires a cache hit on leg b with leg a's bytes"
        ),
        payload: Some(buster),
        headers: Vec::new(),
        content_type: None,
        probe_oracle: Some(ProbeOracle::CacheKeyScope),
        // Empty, and `secured`/`route_status` stay `None`: same denied_check reasoning as
        // `defaultsecret::build_probe` — this class claims nothing about whether the route should
        // be protected, and must not have a protection claim derived from discovery status.
        expected_behavior: String::new(),
        expected_status: None,
        risk_level: "medium".into(),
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
    }
}

/// Picks routes deterministically (priority, then path, then method — no hash iteration, so two
/// runs over the same discovery plan the same routes). Spec operations are *not* preferred the way
/// the secret-bypass class prefers them: this class does not need a declared guard, it needs a
/// served cacheable surface, and a spec route that was never successfully served answers the key
/// question not at all.
pub fn plan_probes(disc: &Discovery, cap: usize) -> Vec<PlannedCase> {
    if cap == 0 {
        return Vec::new();
    }
    let mut routes: Vec<DiscoveredRoute> = disc
        .routes
        .iter()
        .filter(|r| route_eligible(r) && r.source != "probe")
        .cloned()
        .collect();
    routes.sort_by(|a, b| {
        route_priority(b)
            .cmp(&route_priority(a))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.method.cmp(&b.method))
    });
    routes
        .into_iter()
        .take(cap)
        .enumerate()
        .map(|(i, r)| build_probe(&r, i + 1))
        .collect()
}

/// Outcome of the stage, shaped exactly like `defaultsecret::DefaultSecretOutcome` so the
/// pipeline splices rows the same way.
pub struct CacheKeyOutcome {
    /// Probe cases, paired 1:1 with [`CacheKeyOutcome::results`] in plan order.
    pub cases: Vec<PlannedCase>,
    pub results: Vec<CaseExecutionResult>,
    /// One disclosure sentence: what was measured, or exactly why nothing was.
    pub note: String,
    /// Probes that received an actual key-scope judgement (any verdict), out of `planned`.
    pub carried: usize,
    pub planned: usize,
    /// True when the class could not run at all (no eligible route, Quick, no budget, scope
    /// refusal): then rows are empty and the note says the class was *not evaluated*.
    pub class_not_evaluated: bool,
}

/// The judgement path we did not take, as an Inconclusive under the class's own code: a probe that
/// never reached the target refutes nothing (`defaultsecret::unevaluated_check`'s rule).
fn unevaluated_check(reason: &str) -> OracleCheck {
    OracleCheck {
        code: CACHE_KEY_CODE.into(),
        verdict: Verdict::Inconclusive,
        severity: None,
        detail: reason.chars().take(240).collect(),
    }
}

/// Plans and runs this run's key-scope probes through the ordinary transport. Never fails the run.
/// The same gates as every oracle-stage class: `egress_guard(intrusive = true)` before any socket,
/// a budget slice with headroom for reruns, rows grafted with an honest Inconclusive when the
/// transport skipped the judgement.
pub fn run_cache_key_probes(
    target: &str,
    disc: &Discovery,
    depth: Depth,
    scope: Option<&Scope>,
    exec_opts: &ExecOptions,
    budget: &mut RunBudget,
) -> CacheKeyOutcome {
    let cap = case_cap(depth);
    let cases_all = plan_probes(disc, cap);
    let planned = cases_all.len();
    if planned == 0 {
        let note = match depth {
            Depth::Quick => "cache key scope: not attempted at the quick profile, where the class \
                             plans no probe; class not evaluated (not a clean result)."
                .to_string(),
            _ => "cache key scope: no served 2xx GET/HEAD route outside credential flows was \
                  eligible, so no key differential ran; class not evaluated (not a clean \
                  result)."
                .to_string(),
        };
        return CacheKeyOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note,
            carried: 0,
            planned: 0,
            class_not_evaluated: true,
        };
    }

    if let Err(e) = egress_guard(target, scope, true) {
        // CRLF/defaultsecret rule: a refusal sends nothing and produces NO rows — a row is a
        // record about a probe, and bolted-on rows land after the plan's truncation arithmetic.
        return CacheKeyOutcome {
            carried: 0,
            planned,
            class_not_evaluated: true,
            cases: Vec::new(),
            results: Vec::new(),
            note: format!(
                "cache key scope: NOT EVALUATED, 0 of {planned} probe(s) sent: scope refused the \
                 differential before any request left ({e:#}). This is not a clean result and \
                 must not be read as one; rows only appear for probes actually attempted."
            ),
        };
    }

    let per = REQUESTS_PER_PROBE * (1 + exec_opts.reruns as usize);
    let keep = planned
        .min(budget.steps_left())
        .min(budget.requests_left() / per);
    if keep == 0 {
        return CacheKeyOutcome {
            cases: Vec::new(),
            results: Vec::new(),
            note: format!(
                "cache key scope: {planned} probe(s) planned but the remaining budget cannot cover \
                 one {per}-request differential; class not evaluated (not a clean result)."
            ),
            carried: 0,
            planned,
            class_not_evaluated: true,
        };
    }
    let cases: Vec<PlannedCase> = cases_all[..keep].to_vec();
    let mut slice = budget.slice(
        "cache_key",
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
            .is_some_and(|o| o.checks.iter().any(|c| c.code == CACHE_KEY_CODE));
        if measured {
            carried += 1;
        } else {
            let reason = row
                .failure_reason
                .clone()
                .unwrap_or_else(|| "the probe produced no key-scope judgement".into());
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
        "cache key scope: {carried} of {planned} planned probe(s) ran the three-leg differential \
         (two fresh buster params + unparameterised control) on served GET routes. A finding \
         means the cache key excludes the buster parameter — the precondition web-cache poisoning \
         is built on — and never that content was poisoned; differing bytes are a real negative."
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
    CacheKeyOutcome {
        cases,
        results,
        note,
        carried,
        planned,
        class_not_evaluated: false,
    }
}

/// The plan-time disclosure sentence, next to CRLF's and defaultsecret's, so a plan that promises
/// no cache probe is visibly a *decision* and not a silent absence.
pub fn plan_note() -> String {
    "Cache key scope: three ordinary anonymous GETs per eligible served route (two fresh buster \
     params, one bare path) measure whether the cache key excludes the query string. The emitted \
     finding is the poisoning *precondition* only — never a demonstration of poisoning, which \
     would require writing attacker-chosen content into an entry this build never does. Differing \
     bytes are reported as a proven negative; anything short of a cache hit on a never-requested \
     URL is reported as not-measured."
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::exec::Auth;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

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

    // ------------------------------------------------------------------ planning

    #[test]
    fn planned_case_is_anonymous_get_with_a_fresh_buster_payload() {
        let c = build_probe(&route("/pricing", "GET", 200), 1);
        assert_eq!(c.method, "GET");
        assert_eq!(c.role.as_deref(), Some("anon"));
        assert_eq!(
            crate::agent::exec::auth_for(&c),
            Auth::None,
            "a per-user cookie would take the response out of every shared-cache key and \
             unmake the measurement"
        );
        assert!(!crate::agent::exec::follows_redirects(&c));
        assert!(c.secured.is_none() && c.route_status.is_none());
        assert!(c.expected_behavior.is_empty());
        assert!(matches!(c.probe_oracle, Some(ProbeOracle::CacheKeyScope)));
        let p = c.payload.clone().unwrap();
        assert!(p.starts_with("rh") && p.len() == 10, "fresh token: {p}");
        // The *only* place a buster is planned is the primary payload; legs b and control are
        // transport-time. If this ever serializes a second buster, the replay-identity argument
        // in the module doc needs rewriting, not this assertion relaxed.
        assert!(!c.title.contains(&p));

        let j = serde_json::to_value(&c).unwrap();
        let back: PlannedCase = serde_json::from_value(j).unwrap();
        assert_eq!(back, c, "k-replay must see exactly this case");
    }

    #[test]
    fn eligibility_rules_out_credit_flows_catch_alls_redirects_and_writes() {
        let mut catchall = route("/api/whatever", "GET", 200);
        catchall.catch_all = true;
        let d = disc_with(vec![
            route("/login", "GET", 200),
            route("/api/token/refresh", "GET", 200),
            route("/api/orders", "POST", 200),
            route("/redirect", "GET", 301),
            route("/missing", "GET", 404),
            route("/empty-ish", "HEAD", 204),
            catchall,
            route("/pricing", "GET", 200),
        ]);
        let ps = plan_probes(&d, 5);
        assert_eq!(ps.len(), 1, "only the served 2xx GET survives");
        assert_eq!(ps[0].component, "/pricing");
    }

    #[test]
    fn pages_outrank_apis_and_caps_are_0_2_3() {
        let mut api = route("/api/catalog", "GET", 200);
        api.is_api = true;
        let page = route("/pricing", "GET", 200);
        let d = disc_with(vec![api.clone(), page.clone()]);
        assert_eq!(case_cap(Depth::Quick), 0);
        assert!(plan_probes(&d, case_cap(Depth::Quick)).is_empty());
        let std = plan_probes(&d, case_cap(Depth::Standard));
        assert_eq!(std.len(), 2);
        assert_eq!(
            std[0].component, "/pricing",
            "the big cacheable surface gets asked first"
        );
        assert_eq!(std[1].component, "/api/catalog");
        let deep = plan_probes(
            &disc_with(vec![
                api.clone(),
                page.clone(),
                route("/about", "GET", 200),
                route("/contact", "GET", 200),
            ]),
            case_cap(Depth::Deep),
        );
        assert_eq!(deep.len(), 3, "the ladder is 0/2/3 like its siblings");
    }

    #[test]
    fn placeholders_fill_benignly() {
        assert_eq!(component_for("/docs/{id}/page"), "/docs/1/page");
        assert_eq!(component_for("/plain"), "/plain");
    }

    // --------------------------------------------------------------------- stage

    /// Loopback listed nonprod => intrusive probes allowed (same harness shape as
    /// `defaultsecret`'s scope tests).
    fn scope(allow: bool) -> Scope {
        serde_json::from_value(json!({
            "hosts": if allow {
                vec![json!({"host": "127.0.0.1", "env": "nonprod"})]
            } else { vec![] }
        }))
        .unwrap()
    }

    /// The edge simulator. `mode`:
    /// - `"whole-query-excluded"`: one path-only entry caches forever; every request for
    ///   /docs/1/page (with or without any query) gets the FIRST body served **with an
    ///   `x-cache: HIT` on second and later responses**. This is the defect, including its most
    ///   common shape where the bare path agrees too (control_agrees=true).
    /// - `"query-keyed"`: the full query string is the key; repeated exact URLs HIT, distinct
    ///   query strings MISS with bodies that differ by the query value. The real negative.
    /// - `"uncached-static"`: byte-identical busters, `x-cache: MISS` on every leg, no
    ///   `Cache-Control` at all (so storable by RFC 9111 §3 heuristics). Identical bytes with no
    ///   hit ever shown -> Unevaluable naming "the key was not measured": an origin that ignores
    ///   unknown parameters looks exactly like this.
    /// - `"no-store-hit"`: the exact false positive this repo's own `tests/fixtures/cache` server
    ///   serves on `/health` — `x-cache: HIT` and `age:` furniture worn by a `no-store` response,
    ///   with byte-identical busters. Without the storability gate this emits a shared-cache
    ///   finding from a response the origin declared uncacheable; it is the mutant-killer for a
    ///   deleted gate.
    /// - any other string: bytes identical, `cache-control: no-store`, no hit words — the shape
    ///   every over-eager "same bytes => poisoning" tool gets wrong; the storability gate fires
    ///   before the byte arms.
    ///
    /// The response *includes* the query string, so a query-keyed edge genuinely varies bytes;
    /// the cached edge genuinely does not.
    fn spawn_fixture(mode: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(Option::<String>::None));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                let line = req.lines().next().unwrap_or("").to_string();
                // Request line is `get /path?query HTTP/1.1` — the FULL target, query included,
                // is the cache key under the query-keyed mode. Taking only the path half would
                // make every distinct buster look like the same request and fake the negative.
                let path_q = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body_for = |full: bool| {
                    if full {
                        format!("<html>a page whose body echoes its url: {path_q}</html>")
                    } else {
                        "<html>a page whose body never varies at all here</html>".to_string()
                    }
                };
                let (body, extra) = match mode {
                    "query-keyed" => {
                        let body = body_for(true);
                        let mut st = state.lock().unwrap();
                        let hit = st.as_deref() == Some(path_q.as_str());
                        if !hit {
                            *st = Some(path_q.to_string());
                        }
                        let line = if hit { "x-cache: HIT" } else { "x-cache: MISS" };
                        (body, line.to_string())
                    }
                    "whole-query-excluded" => {
                        let mut st = state.lock().unwrap();
                        let first = st.is_none();
                        // Cached bytes: whatever arrived first wins, for every URL.
                        let body = st.get_or_insert_with(|| body_for(false)).clone();
                        let line = if first {
                            "x-cache: MISS"
                        } else {
                            "x-cache: HIT"
                        };
                        (body, line.to_string())
                    }
                    "no-store-hit" => (
                        body_for(false),
                        // The fixture-counterexample verbatim: hit furniture *and* a directive
                        // that forbids the storage the hit purports to show.
                        "x-cache: HIT\r\nage: 10800\r\ncache-control: no-store".to_string(),
                    ),
                    "uncached-static" => (body_for(false), "x-cache: MISS".to_string()),
                    _ => (body_for(false), "cache-control: no-store".to_string()),
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\n{extra}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes());
                let _ = s.flush();
            }
        });
        port
    }

    fn stage_opts() -> ExecOptions {
        ExecOptions {
            dry_run: false,
            is_spa_target: false,
            credentials: Default::default(),
            reruns: 0,
            timeout: Duration::from_secs(5),
        }
    }

    fn run_stage(mode: &'static str, depth: Depth, allow: bool) -> (CacheKeyOutcome, RunBudget) {
        let port = spawn_fixture(mode);
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/docs/{id}/page", "GET", 200)]);
        let out = run_cache_key_probes(
            &target,
            &d,
            depth,
            Some(&scope(allow)),
            &stage_opts(),
            &mut b,
        );
        (out, b)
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
    fn a_hit_on_a_never_requested_query_fails_medium_and_names_the_precondition() {
        let (out, b) = run_stage("whole-query-excluded", Depth::Standard, true);
        assert_eq!(out.planned, 1);
        assert_eq!(out.carried, 1, "{}", out.note);
        let c = check(&out.results[0], CACHE_KEY_CODE);
        assert_eq!(c.verdict, Verdict::Fail, "{}", c.detail);
        assert_eq!(
            c.severity,
            Some(crate::agent::oracle::Severity::Medium),
            "the precondition, at Medium, from the single severity table"
        );
        assert!(c.detail.contains("precondition"), "{}", c.detail);
        assert!(
            c.detail.contains("not a demonstration") && c.detail.contains("no content was swapped"),
            "the evidence text must say out loud what it does not claim: {}",
            c.detail
        );
        // A/B share body bytes by construction; the *bare path* also lands on the entry here, so
        // the narrowed wording (control_agrees) is what must appear — the "responds to its query
        // string" claim must NOT.
        assert!(c.detail.contains("whole-query exclusion"), "{}", c.detail);
        assert!(
            !c.detail.contains("demonstrably responds"),
            "control agrees => that claim is unavailable: {}",
            c.detail
        );
        assert_eq!(b.usage().requests, 3, "exactly the three legs");
        assert!(!out.class_not_evaluated);
    }

    #[test]
    fn a_query_keyed_edge_gets_a_named_pass() {
        let (out, _) = run_stage("query-keyed", Depth::Deep, true);
        assert_eq!(out.carried, 1, "{}", out.note);
        let c = check(&out.results[0], CACHE_KEY_CODE);
        assert_eq!(c.verdict, Verdict::Pass, "{}", c.detail);
        assert!(c.detail.contains("part of the cache key"), "{}", c.detail);
    }

    #[test]
    fn identical_bytes_without_a_hit_are_never_a_finding() {
        // A storable route (no Cache-Control at all) that answers identically but is *never*
        // reported from an entry: `x-cache: MISS` every leg. Identical bytes from an origin that
        // ignores unknown query parameters look exactly like this, so the only honest answer is
        // "the key was not measured".
        let (out, _) = run_stage("uncached-static", Depth::Standard, true);
        assert_eq!(out.carried, 1, "the differential ran");
        let c = check(&out.results[0], CACHE_KEY_CODE);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(c.detail.contains("key was not measured"), "{}", c.detail);
    }

    #[test]
    fn a_no_store_response_wearing_hit_furniture_is_never_a_finding() {
        // The false positive this repo's own cache fixture would otherwise manufacture:
        // `x-cache: HIT` + `age: 10800` on a `no-store` response (`tests/fixtures/cache`
        // `/health`), with byte-identical busters. The storability gate fires before the byte
        // arms, so the run says "not measurable" — not a finding, and deliberately *not* a
        // keyed-pass: a route this contradictory was never measured. Delete the gate in
        // `key_scope_verdict` and this test goes red.
        let (out, _) = run_stage("no-store-hit", Depth::Standard, true);
        assert_eq!(out.carried, 1, "the differential ran");
        let c = check(&out.results[0], CACHE_KEY_CODE);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(
            c.detail.contains("shared cache must not hold"),
            "the refusal must name storability, got {}",
            c.detail
        );
    }

    #[test]
    fn a_no_store_route_without_a_hit_refuses_before_comparing_bytes() {
        // The exact false positive the field ships: static body + no-store looks "ignored".
        // Even with no hit furniture, the storability gate answers first and says why.
        let (out, _) = run_stage("no-cache", Depth::Standard, true);
        assert_eq!(out.carried, 1, "the differential ran");
        let c = check(&out.results[0], CACHE_KEY_CODE);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(
            c.detail.contains("shared cache must not hold"),
            "{}",
            c.detail
        );
    }

    #[test]
    fn scope_refusal_sends_nothing_and_adds_no_rows() {
        let port = spawn_fixture("whole-query-excluded");
        let target = format!("http://127.0.0.1:{port}/");
        let mut b = RunBudget::new(15, 100, Duration::from_secs(30), 0.0);
        let d = disc_with(vec![route("/docs/{id}/page", "GET", 200)]);
        let out = run_cache_key_probes(
            &target,
            &d,
            Depth::Standard,
            Some(&scope(false)),
            &stage_opts(),
            &mut b,
        );
        assert!(out.class_not_evaluated);
        assert!(out.results.is_empty() && out.cases.is_empty());
        assert!(out.note.contains("NOT EVALUATED"), "{}", out.note);
        assert_eq!(b.usage().requests, 0);
    }

    #[test]
    fn quick_and_starved_budget_evaluate_neither_direction() {
        let (out, b) = run_stage("whole-query-excluded", Depth::Quick, true);
        assert!(out.class_not_evaluated && out.results.is_empty());
        assert!(out.note.contains("quick profile"));
        assert_eq!(b.usage().requests, 0);

        let port = spawn_fixture("whole-query-excluded");
        let mut b2 = RunBudget::new(15, 2, Duration::from_secs(30), 0.0);
        let out2 = run_cache_key_probes(
            &format!("http://127.0.0.1:{port}/"),
            &disc_with(vec![route("/docs/{id}/page", "GET", 200)]),
            Depth::Standard,
            Some(&scope(true)),
            &stage_opts(),
            &mut b2,
        );
        assert!(out2.class_not_evaluated);
        assert!(out2.note.contains("budget"), "{}", out2.note);
    }

    #[test]
    fn disclosure_says_precondition_never_poisoning() {
        let n = plan_note();
        assert!(n.contains("precondition") && n.contains("never a demonstration"));
    }
}
