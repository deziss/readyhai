//! White-box source-to-exploit bridge.
//!
//! When `--repo` is provided (even without `--diff-base`), consumes the native Tree-sitter AST
//! code inventory (`crate::code_audit`), injects hidden or undocumented backend routes into
//! discovery, synthesizes sink- and guard-targeted exploit probes, and links verified HTTP
//! defects back to exact `file:line` source locations.

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::discover::Discovery;
use super::exec::Credentials;
use super::plan::Depth;
use super::triage::{endpoint_template, path_of};
use super::types::{DiscoveredRoute, InputSurface, PlannedCase, ProbeOracle, TriagedDefect};
use crate::agent::types::StatefulStep;
use crate::code_audit::{DiscoveredEndpoint, SinkHit, SinkKind, audit_tree};
use crate::model::Severity;

/// How many code-derived routes one analysis may inject into discovery. Every injected route also
/// becomes a spec operation, so raising this spends plan and request budget as well.
pub const MAX_INJECTED_ROUTES: usize = 40;
/// How many routes' worth of sink evidence one analysis may carry into case planning.
pub const MAX_HYPOTHESES: usize = 64;
/// Canaries for the two probes that need a redirect target or a reflectable token. `.invalid` is
/// reserved by RFC 2606 and can never resolve, so a `Location` pointing there is evidence about the
/// redirect and never evidence of traffic that actually left the machine.
const REDIRECT_CANARY_HOST: &str = "readyhai-canary.invalid";
const XSS_CANARY: &str = "CANARY_readyhai9d1f4c";

#[derive(Debug, Clone)]
pub struct WhiteboxHypothesis {
    pub method: String,
    pub path: String,
    pub params: Vec<String>,
    pub sink_kind: Option<SinkKind>,
    pub missing_guard: bool,
    pub source_file: String,
    pub line: u32,
    pub handler: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Default)]
pub struct WhiteboxAnalysis {
    pub repo_root: PathBuf,
    pub endpoints_analyzed: usize,
    pub routes_injected: usize,
    pub hypotheses: Vec<WhiteboxHypothesis>,
    pub findings_count: usize,
    pub source_map: BTreeMap<(String, String), String>,
    /// What this step declined to do, in its own words: candidates the caps dropped (and which
    /// ones), sink kinds with no sound dynamic oracle, source the compiled grammars could not
    /// parse. Written whenever a negative result here would otherwise overstate coverage.
    pub notes: Vec<String>,
}

/// Normalize Express (`:id`) and Flask/FastAPI (`<int:id>`, `<id>`) path params to `{id}` template form.
pub fn normalize_route_path(raw: &str) -> String {
    let clean = raw.trim().split(['?', '#']).next().unwrap_or("/");
    let mut segs = Vec::new();
    for seg in clean.split('/') {
        if seg.is_empty() {
            continue;
        }
        if let Some(name) = seg.strip_prefix(':') {
            let p = name.trim();
            if !p.is_empty() {
                segs.push(format!("{{{p}}}"));
                continue;
            }
        }
        if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let p = inner.rsplit(':').next().unwrap_or(inner).trim();
            if !p.is_empty() {
                segs.push(format!("{{{p}}}"));
                continue;
            }
        }
        segs.push(seg.to_string());
    }
    if segs.is_empty() {
        "/".into()
    } else {
        format!("/{}", segs.join("/"))
    }
}

/// Substitute `{param}` placeholders in a normalized path with concrete probe values.
pub fn concrete_probe_path(normalized: &str) -> String {
    let mut segs = Vec::new();
    for seg in normalized.split('/').filter(|s| !s.is_empty()) {
        if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let low = inner.to_ascii_lowercase();
            let sample = if low.contains("file")
                || low.contains("path")
                || low.contains("doc")
                || low.contains("name")
                || low.contains("slug")
                || low.contains("key")
            {
                "report"
            } else {
                "1"
            };
            segs.push(sample.to_string());
        } else {
            segs.push(seg.to_string());
        }
    }
    if segs.is_empty() {
        "/".into()
    } else {
        format!("/{}", segs.join("/"))
    }
}

fn format_endpoint_source(ep: &DiscoveredEndpoint, norm_path: &str, missing_guard: bool) -> String {
    let mut parts = Vec::new();
    let mut sink_labels = BTreeSet::new();
    for s in &ep.sinks {
        let via = if s.via_fn != "<anon>" && s.via_fn != "<top>" && s.via_fn != ep.handler {
            format!(" via {}", s.via_fn)
        } else {
            String::new()
        };
        sink_labels.insert(format!(
            "{} `{}`{via} ({}:{})",
            s.kind.technique_hint(),
            s.callee,
            s.file,
            s.line
        ));
    }
    if !sink_labels.is_empty() {
        parts.push(format!(
            "sinks: {}",
            sink_labels.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if missing_guard {
        parts.push("missing auth guard vs sibling routes".into());
    }
    let detail = if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join("; "))
    };
    format!(
        "{}:{} handler `{}` for {} {}{}",
        ep.file, ep.line, ep.handler, ep.method, norm_path, detail
    )
}

/// Inspect `--repo` using native AST analysis, inject hidden routes into `Discovery`, and collect
/// sink/guard-targeted hypotheses for downstream exploitation and defect linking.
pub fn analyze_and_enrich(
    repo: &str,
    disc: &mut Discovery,
    depth: Depth,
) -> Result<WhiteboxAnalysis, String> {
    let root = super::change::resolve_repo(repo)?;
    if depth == Depth::Quick {
        return Ok(WhiteboxAnalysis {
            repo_root: root,
            ..Default::default()
        });
    }

    let inv = audit_tree(&root);
    let mut missing_guard_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for f in &inv.findings {
        if f.rule == "security.auth.missing_guard"
            && let Some(key) = f.fp_key.as_deref()
            && let Some(rest) = key.strip_prefix("missing_guard|")
            && let Some((m, p)) = rest.split_once('|')
        {
            missing_guard_keys.insert((m.to_ascii_uppercase(), normalize_route_path(p)));
        }
    }

    let mut known_routes: BTreeSet<(String, String)> = disc
        .routes
        .iter()
        .map(|r| (r.method.to_ascii_uppercase(), normalize_route_path(&r.path)))
        .collect();
    if let Some(spec) = &disc.spec {
        for op in &spec.ops {
            let full = format!("{}{}", spec.base_path, op.path);
            known_routes.insert((op.method.to_ascii_uppercase(), normalize_route_path(&full)));
        }
    }

    let mut analysis = WhiteboxAnalysis {
        repo_root: root,
        endpoints_analyzed: inv.endpoints.len(),
        findings_count: inv.findings.len(),
        ..Default::default()
    };
    let mut probeable_candidates = 0usize;
    let mut hypotheses_dropped = 0usize;
    let mut static_only_routes = 0usize;

    // Ranking happens before either cap, and both caps take from the *front* of the ranked list.
    // Insertion order is only ever a tiebreak inside an identical rank (see `rank_key`).
    let ranked = rank_routes(&inv.endpoints, &missing_guard_keys);

    let mut notes: Vec<String> = Vec::new();
    let mut seen_hyp = BTreeSet::new();
    // Cap accounting, measured rather than assumed: every route is still walked (its source context
    // and hypotheses still matter), only the *injection* is capped, and everything the cap refused is
    // named in the notes below.
    let mut inject_slots_left = MAX_INJECTED_ROUTES;
    let mut route_candidates = 0usize;
    let mut dropped_routes: Vec<String> = Vec::new();
    let mut routes_with_probeable_evidence = 0usize;
    let mut dropped_hypotheses: Vec<String> = Vec::new();
    for ep in ranked {
        let method = ep.method.to_ascii_uppercase();
        let norm_path = normalize_route_path(&ep.path);
        let probe_path = concrete_probe_path(&norm_path);
        let tpl_path = endpoint_template(&probe_path);
        let has_missing_guard = missing_guard_keys.contains(&(method.clone(), norm_path.clone()));

        let src_ctx = format_endpoint_source(ep, &norm_path, has_missing_guard);
        analysis
            .source_map
            .insert((method.clone(), tpl_path.clone()), src_ctx.clone());
        analysis
            .source_map
            .insert((method.clone(), norm_path.clone()), src_ctx.clone());
        analysis
            .source_map
            .entry(("*".into(), tpl_path.clone()))
            .or_insert_with(|| src_ctx.clone());

        let is_body_verb = matches!(method.as_str(), "POST" | "PUT" | "PATCH");
        let is_new = known_routes.insert((method.clone(), norm_path.clone()))
            && (probe_path == norm_path
                || known_routes.insert((method.clone(), probe_path.clone())));
        // The cap takes from the front of the ranked list, so what it refuses is by definition the
        // evidence-leanest tail. It says so below rather than quietly injecting fewer routes.
        let accepted = is_new && inject_slots_left > 0;
        if is_new {
            route_candidates += 1;
            if accepted {
                inject_slots_left -= 1;
            } else if dropped_routes.len() < 5 {
                dropped_routes.push(format!("{} {}", method, probe_path));
            }
        }
        if accepted {
            let surface = if is_body_verb {
                InputSurface::Json
            } else if !ep.params.is_empty()
                || !ep.sinks.is_empty()
                || ep.path.contains([':', '{', '<'])
            {
                InputSurface::Query
            } else {
                InputSurface::None
            };
            disc.routes.push(DiscoveredRoute {
                path: probe_path.clone(),
                method: method.clone(),
                status_code: 0,
                content_type: String::new(),
                is_spa_shell: false,
                is_api: true,
                title: Some(format!(
                    "AST handler `{}` ({}:{})",
                    ep.handler, ep.file, ep.line
                )),
                has_form: false,
                secured: if !ep.guards.is_empty() || has_missing_guard {
                    Some(true)
                } else {
                    None
                },
                has_body: is_body_verb,
                source: "code_audit".into(),
                final_url: None,
                redirect_chain: Vec::new(),
                auth_wall: false,
                catch_all: false,
                input_surface: surface,
            });
            analysis.routes_injected += 1;
        }

        // The budget limits how many routes the run tries to *measure*, so it counts only evidence
        // that can aim a probe. A static-only kind composes no case (pinned by
        // `probe_claim_matches_the_case_the_planner_actually_builds`) and costs no requests, so
        // charging it here let an unprobeable pile starve the probesable routes behind it -- measured
        // before this fix: 72 XXE routes ahead of one `eval(request.args[...])` route, and
        // `probeable kept: []`. Such findings are still recorded as code evidence below and disclosed
        // by `static_only_note`; they are only exempt from a budget they cannot spend.
        let probeable_evidence =
            has_missing_guard || ep.sinks.iter().any(|s| s.kind.has_dynamic_probe());
        if probeable_evidence {
            probeable_candidates += 1;
        } else if !ep.sinks.is_empty() {
            static_only_routes += 1;
        }
        if probeable_evidence && routes_with_probeable_evidence >= MAX_HYPOTHESES {
            hypotheses_dropped += 1;
            if dropped_hypotheses.len() < 5 {
                let kinds: BTreeSet<&str> = ep.sinks.iter().map(|s| s.kind.label()).collect();
                dropped_hypotheses.push(format!(
                    "{} {} [{}]",
                    method,
                    probe_path,
                    kinds.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
            continue;
        }
        if probeable_evidence {
            routes_with_probeable_evidence += 1;
        }

        let mut ep_sink_kinds = BTreeSet::new();
        for s in &ep.sinks {
            if ep_sink_kinds.insert(s.kind)
                && seen_hyp.insert((method.clone(), probe_path.clone(), Some(s.kind), false))
            {
                analysis.hypotheses.push(WhiteboxHypothesis {
                    method: method.clone(),
                    path: probe_path.clone(),
                    params: ep.params.clone(),
                    sink_kind: Some(s.kind),
                    missing_guard: false,
                    source_file: s.file.clone(),
                    line: s.line,
                    handler: ep.handler.clone(),
                    rationale: format!(
                        "AST sink `{}` ({}) reachable from {} {} at {}:{}",
                        s.callee,
                        s.kind.technique_hint(),
                        method,
                        norm_path,
                        s.file,
                        s.line
                    ),
                });
            }
        }

        if has_missing_guard && seen_hyp.insert((method.clone(), probe_path.clone(), None, true)) {
            analysis.hypotheses.push(WhiteboxHypothesis {
                method: method.clone(),
                path: probe_path.clone(),
                params: ep.params.clone(),
                sink_kind: None,
                missing_guard: true,
                source_file: ep.file.clone(),
                line: ep.line,
                handler: ep.handler.clone(),
                rationale: format!(
                    "Handler `{}` for {} {} lacks auth guard present on sibling routes ({}:{})",
                    ep.handler, method, norm_path, ep.file, ep.line
                ),
            });
        }
    }
    if route_candidates > analysis.routes_injected {
        let dropped = route_candidates - analysis.routes_injected;
        notes.push(format!(
            "whitebox route cap: {} code-derived route(s) were candidates for injection, {} were \
             injected, {} dropped ({}) \u{2014} dropped routes were ranked last on sink evidence, and \
             they are not probed and not covered by this run",
            route_candidates,
            analysis.routes_injected,
            dropped,
            dropped_routes.join(", ")
        ));
    }
    if hypotheses_dropped > 0 {
        notes.push(format!(
            "whitebox hypothesis budget: {} route(s) carried sink or guard evidence that can aim a \
             probe, {} fit the {}-route budget, {} dropped ({}) \u{2014} dropped hypotheses receive no \
             dynamic probe, so a clean result from this run is not coverage of them; ranking is the \
             severity of the strongest *probeable* sink, then a directly-parameterised sink argument, \
             then file and line",
            probeable_candidates,
            routes_with_probeable_evidence,
            MAX_HYPOTHESES,
            hypotheses_dropped,
            dropped_hypotheses.join(", ")
        ));
    }
    if static_only_routes > 0 {
        notes.push(format!(
            "whitebox static-only routes: {} route(s) carry sink evidence with no dynamic oracle \
             (see \"static-only sink evidence:\"); they are reported as code findings and were \
             deliberately not charged to the {}-route hypothesis budget, which only routes that can \
             be probed compete for",
            static_only_routes, MAX_HYPOTHESES
        ));
    }
    let all_sinks: Vec<SinkHit> = inv.endpoints.iter().flat_map(|e| e.sinks.clone()).collect();
    if let Some(n) = static_only_note(&all_sinks) {
        notes.push(n);
    }
    if let Some(n) = grammar_gap_note(&inv) {
        notes.push(n);
    }
    if let Some(n) = taxonomy_coverage_note(&inv) {
        notes.push(n);
    }
    analysis.notes = notes;
    Ok(analysis)
}

/// Deterministic ranking key for one candidate route; the smallest tuple is the most worthy of a
/// probe.
///
/// This is the moat claim made concrete: AST evidence chooses which dynamic probe is sent. Order is
/// (1) severity of the strongest *probeable* sink in the handler, (2) whether a sink argument is
/// *directly* a request parameter \u{2014} `via_fn: None` means the taint reached the sink inside the
/// handler itself, \u{2014} which is the difference between "probe this now" and "maybe reachable
/// through a helper", (3) a missing auth guard, then (4) file, (5) line and (6) method/path so that
/// identical evidence still produces one reproducible order. No HashMap is consulted anywhere, so the
/// same tree always yields the same plan.
///
/// The ranking is deliberately about *probeable* sinks (`SinkKind::has_dynamic_probe`), not raw
/// severity. This key spends the budget that decides which route gets a request, and a sink kind with
/// no sound dynamic oracle can compose no case, so letting a Critical static-only finding (XXE,
/// deserialisation) outrank a directly-parameterised SQLi would trade a probe that could be measured
/// for one that never existed. Severity of an unmeasurable finding is not evidence about probes. Such
/// sinks still rank above routes with no sinks at all \u{2014} the finding is real, it is just not
/// measurable here, and it is reported by `static_only_note` either way.
fn rank_key(ep: &DiscoveredEndpoint, unguarded: bool) -> (u8, u8, u8, &str, u32, &str, &str) {
    let severity = ep
        .sinks
        .iter()
        .filter(|s| s.kind.has_dynamic_probe())
        .map(|s| match s.kind.severity() {
            Severity::Critical => 0u8,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low | Severity::Info => 3,
        })
        .min()
        // Static-only evidence only: below any measurable sink, above no evidence.
        .unwrap_or(if ep.sinks.is_empty() { 5 } else { 4 });
    // "Directly parameterised": the sink call is in the handler body itself (not reached through a
    // helper) *and* the handler binds request parameters, so the taint path is one statement long.
    // A sink three call-graph hops away behind unnamed helpers ranks behind it, which is the right
    // order to probe in when the budget only buys one.
    let direct = if !ep.params.is_empty() && probeable_sink_in_handler(ep) {
        0u8
    } else {
        1
    };
    let guard = if unguarded { 0 } else { 1 };
    (
        severity,
        direct,
        guard,
        ep.file.as_str(),
        ep.line,
        ep.method.as_str(),
        ep.path.as_str(),
    )
}

/// Whether some *probeable* sink fires inside this endpoint's own handler body rather than being
/// reached through the call graph (`via_fn` names the function the walker found the sink in).
///
/// Static-only kinds are excluded because the caller uses this to decide whether a request argument
/// is directly reachable by a probe: a parameter that flows only into a log statement is not
/// "directly parameterised" in the sense that justifies spending the first slot on it.
fn probeable_sink_in_handler(ep: &DiscoveredEndpoint) -> bool {
    ep.sinks
        .iter()
        .filter(|s| s.kind.has_dynamic_probe())
        .any(|s| s.via_fn == ep.handler || s.via_fn == "<top>" || s.via_fn.starts_with("<anon"))
}

/// Candidates ordered by [`rank_key`]. A route with a Critical *probeable* sink whose argument is a
/// request parameter therefore outranks a route with no sink evidence at all \u{2014} and outranks a
/// Critical static-only finding \u{2014} regardless of the order the walkers happened to find them in.
fn rank_routes<'a>(
    endpoints: &'a [DiscoveredEndpoint],
    missing_guard_keys: &BTreeSet<(String, String)>,
) -> Vec<&'a DiscoveredEndpoint> {
    let mut v: Vec<&DiscoveredEndpoint> = endpoints.iter().collect();
    v.sort_by(|a, b| {
        let ua = missing_guard_keys
            .contains(&(a.method.to_ascii_uppercase(), normalize_route_path(&a.path)));
        let ub = missing_guard_keys
            .contains(&(b.method.to_ascii_uppercase(), normalize_route_path(&b.path)));
        rank_key(a, ua).cmp(&rank_key(b, ub))
    });
    v
}

/// Accounting for sink kinds that have no sound dynamic oracle. They stay static evidence, and the
/// run says so instead of letting a clean dynamic result read as coverage.
pub fn static_only_note(sinks: &[SinkHit]) -> Option<String> {
    let kinds: BTreeSet<SinkKind> = sinks
        .iter()
        .map(|s| s.kind)
        .filter(|k| !k.has_dynamic_probe())
        .collect();
    if kinds.is_empty() {
        return None;
    }
    Some(format!(
        "static-only sink evidence: {} kind(s) found in this code have no dynamic probe and were \
         never sent a request for: {}. Their findings are code evidence only ({}); nothing about them \
         was tested",
        kinds.len(),
        kinds
            .iter()
            .map(|k| k.label())
            .collect::<Vec<_>>()
            .join(", "),
        kinds
            .iter()
            .map(|k| k.static_only_reason())
            .collect::<Vec<_>>()
            .join("; ")
    ))
}

/// Code the compiled grammars could not parse. "No sinks" for those files would be a false negative,
/// so the gap is disclosed the way `grammar_skipped` discloses it per file.
/// What the audit looked *for*, so that "no sinks" is a measured statement about a known set
/// rather than an unexplained absence.
///
/// Every kind in `SinkKind::ALL` has a matcher that runs against every parsed node, so naming the
/// kinds with no evidence is honest: it says which bug classes were searched for and not found, in
/// the files that were actually parsed. Pairs with [`grammar_gap_note`], which says where nothing
/// could be searched at all.
fn taxonomy_coverage_note(inv: &crate::code_audit::CodeInventory) -> Option<String> {
    if inv.endpoints.is_empty() && inv.findings.is_empty() {
        // Nothing was parsed well enough to search, so there is no negative to report.
        return None;
    }
    let found: BTreeSet<SinkKind> = inv
        .endpoints
        .iter()
        .flat_map(|e| e.sinks.iter().map(|s| s.kind))
        .collect();
    let missing: Vec<&str> = SinkKind::ALL
        .iter()
        .filter(|k| !found.contains(k))
        .map(|k| k.technique_hint())
        .collect();
    if missing.is_empty() {
        return Some(format!(
            "sink taxonomy: all {} matched kinds were found at least once in this repo",
            SinkKind::ALL.len()
        ));
    }
    Some(format!(
        "sink taxonomy: {} kind(s) were searched for in the {} parsed endpoint(s) and no evidence \
         was found for: {}. That is a negative about those matchers on those files, not a claim the \
         code is free of them{}",
        SinkKind::ALL.len(),
        inv.endpoints.len(),
        missing.join(", "),
        if inv.grammar_skipped.is_empty() {
            String::new()
        } else {
            " (files with no compiled grammar are excluded, see the coverage gap note)".to_string()
        }
    ))
}

fn grammar_gap_note(inv: &crate::code_audit::CodeInventory) -> Option<String> {
    if inv.grammar_skipped.is_empty() {
        return None;
    }
    let langs: BTreeSet<&str> = inv
        .grammar_skipped
        .iter()
        .map(|s| match s.split_once(':') {
            Some((l, _)) => l,
            None => "unknown",
        })
        .collect();
    Some(format!(
        "static coverage gap: {} file(s) in {} had no compiled grammar ({}), so no sinks were looked \
         for in them; a sink-free result from this run does not cover that code",
        inv.grammar_skipped.len(),
        langs.iter().copied().collect::<Vec<_>>().join(", "),
        inv.grammar_skipped
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn default_param_for(kind: SinkKind) -> &'static str {
    match kind {
        SinkKind::SqlInjection => "q",
        SinkKind::CommandExec => "host",
        SinkKind::Ssrf => "url",
        SinkKind::PathTraversal => "file",
        SinkKind::ServerSideTemplate => "template",
        SinkKind::Xss => "q",
        SinkKind::OpenRedirect => "next",
        SinkKind::HeaderInjection => "value",
        SinkKind::LdapInjection | SinkKind::XPathInjection | SinkKind::NoSqlInjection => "q",
        SinkKind::Xxe => "xml",
        SinkKind::UnsafeDeserialization | SinkKind::CodeEvaluation => "data",
        SinkKind::InsecureRandom => "n",
        SinkKind::JwtAlgNone => "token",
        SinkKind::CorsWildcardCredentials => "origin",
        SinkKind::LogInjection => "msg",
        SinkKind::MassAssignment => "name",
        SinkKind::ReadModifyWrite => "id",
    }
}

fn choose_param(h: &WhiteboxHypothesis, kind: SinkKind) -> &str {
    let hint_match = h.params.iter().find(|p| {
        let l = p.to_ascii_lowercase();
        match kind {
            SinkKind::SqlInjection => matches!(
                l.as_str(),
                "q" | "query" | "search" | "filter" | "name" | "id" | "user" | "email" | "sort"
            ),
            SinkKind::CommandExec => {
                matches!(
                    l.as_str(),
                    "host" | "cmd" | "exec" | "command" | "target" | "ip"
                )
            }
            SinkKind::Ssrf => {
                matches!(
                    l.as_str(),
                    "url" | "uri" | "callback" | "webhook" | "dest" | "next"
                )
            }
            SinkKind::PathTraversal => {
                matches!(
                    l.as_str(),
                    "file" | "path" | "doc" | "template" | "name" | "dir"
                )
            }
            SinkKind::ServerSideTemplate => {
                matches!(
                    l.as_str(),
                    "template" | "tpl" | "name" | "msg" | "message" | "render"
                )
            }
            SinkKind::Xss => matches!(
                l.as_str(),
                "q" | "query" | "search" | "name" | "msg" | "message" | "comment" | "html"
            ),
            SinkKind::OpenRedirect => matches!(
                l.as_str(),
                "next"
                    | "url"
                    | "redirect"
                    | "redirect_uri"
                    | "returnto"
                    | "return_to"
                    | "to"
                    | "dest"
            ),
            SinkKind::HeaderInjection => matches!(
                l.as_str(),
                "value" | "v" | "name" | "redirect" | "next" | "filename" | "msg"
            ),
            SinkKind::LdapInjection | SinkKind::XPathInjection => matches!(
                l.as_str(),
                "q" | "query" | "user" | "username" | "name" | "filter" | "cn" | "uid"
            ),
            SinkKind::NoSqlInjection => {
                matches!(l.as_str(), "q" | "query" | "filter" | "where" | "search")
            }
            SinkKind::Xxe => matches!(l.as_str(), "xml" | "payload" | "doc" | "data" | "content"),
            SinkKind::UnsafeDeserialization => {
                matches!(
                    l.as_str(),
                    "data" | "blob" | "payload" | "object" | "state" | "b64"
                )
            }
            SinkKind::CodeEvaluation => {
                matches!(
                    l.as_str(),
                    "data" | "code" | "expr" | "exp" | "script" | "tpl"
                )
            }
            SinkKind::InsecureRandom => {
                matches!(l.as_str(), "n" | "len" | "length" | "size" | "count")
            }
            SinkKind::JwtAlgNone => matches!(l.as_str(), "token" | "jwt" | "access_token" | "t"),
            SinkKind::CorsWildcardCredentials => {
                matches!(l.as_str(), "origin" | "origin_header" | "host")
            }
            SinkKind::LogInjection => {
                matches!(
                    l.as_str(),
                    "msg" | "message" | "q" | "name" | "user" | "path"
                )
            }
            SinkKind::MassAssignment => matches!(
                l.as_str(),
                "name" | "email" | "profile" | "attrs" | "data" | "attributes" | "fields"
            ),
            SinkKind::ReadModifyWrite => matches!(l.as_str(), "id" | "key" | "account" | "item"),
        }
    });
    hint_match
        .map(String::as_str)
        .or_else(|| h.params.first().map(String::as_str))
        .unwrap_or_else(|| default_param_for(kind))
}

#[allow(clippy::too_many_arguments)]
fn build_case(
    title: String,
    method: &str,
    path: String,
    technique: &str,
    input_hint: String,
    payload: Option<String>,
    expected_behavior: &str,
    expected_status: Option<u16>,
    risk_level: &str,
    role: Option<String>,
    secured: Option<bool>,
    probe_oracle: Option<ProbeOracle>,
) -> PlannedCase {
    PlannedCase {
        id: String::new(),
        title,
        component: path,
        method: method.to_string(),
        technique: technique.to_string(),
        input_hint,
        payload,
        headers: Vec::new(),
        content_type: None,
        probe_oracle,
        expected_behavior: expected_behavior.to_string(),
        expected_status,
        risk_level: risk_level.to_string(),
        role,
        secured,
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

/// White-box cases one engagement plans, per depth. Deep already reaches every hypothesis the
/// analysis is allowed to carry, so more only spends request budget.
pub fn whitebox_case_cap(depth: Depth) -> usize {
    match depth {
        Depth::Quick => 0,
        Depth::Standard => 24,
        Depth::Deep => 48,
    }
}

/// Convert AST-backed sink and missing-guard hypotheses into prioritized `PlannedCase`s.
pub fn plan_whitebox_cases(
    wb: &WhiteboxAnalysis,
    creds: &Credentials,
    depth: Depth,
) -> Vec<PlannedCase> {
    plan_whitebox_cases_noting(wb, creds, depth, &mut Vec::new())
}

/// Same plan, reporting what the white-box case cap cost.
///
/// The cap is real (it protects the request budget), and like every other cap in this agent it has
/// to announce itself: a plan that was cut has to read differently from a plan that covered
/// everything, otherwise "no white-box finding" is silent about the probes that were never sent.
pub fn plan_whitebox_cases_noting(
    wb: &WhiteboxAnalysis,
    creds: &Credentials,
    depth: Depth,
    notes: &mut Vec<String>,
) -> Vec<PlannedCase> {
    if depth == Depth::Quick || wb.hypotheses.is_empty() {
        return Vec::new();
    }
    let cap = whitebox_case_cap(depth);
    let actor = creds.actor();
    let mut out = Vec::new();

    // No early break: every surviving hypothesis is composed first so the disclosure below can
    // state how many cases existed and how many the cap kept. `out` is bounded by the hypothesis
    // budget, so composing all of them is cheap; the requests are only sent for what survives.
    for h in &wb.hypotheses {
        if h.missing_guard {
            out.push(build_case(
                format!(
                    "White-box unguarded {} {} authz check ({}:{})",
                    h.method, h.path, h.source_file, h.line
                ),
                &h.method,
                h.path.clone(),
                "authz",
                h.rationale.clone(),
                None,
                "Endpoint missing authentication guard must reject unauthenticated requests with 401/403",
                Some(401),
                "high",
                Some("anon".into()),
                Some(true),
                None,
            ));
        }

        let Some(kind) = h.sink_kind else {
            continue;
        };
        let param = choose_param(h, kind);
        let mk_pl = |val: &str| json!({ param: val }).to_string();

        match kind {
            SinkKind::SqlInjection => {
                let baseline = mk_pl("test");
                let true_pl = mk_pl("test' OR '1'='1");
                let false_pl = mk_pl("test' AND '1'='2");
                out.push(build_case(
                    format!(
                        "White-box SQLi differential on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(true_pl),
                    "SQL sink must use parameterized queries rather than concatenating request input",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::BooleanDiff {
                        baseline_payload: baseline.clone(),
                        false_payload: false_pl,
                    }),
                ));
                if depth == Depth::Standard || depth == Depth::Deep {
                    out.push(build_case(
                        format!(
                            "White-box SQLi error/syntax probe on {} {} (`{}` @ {}:{})",
                            h.method, h.path, param, h.source_file, h.line
                        ),
                        &h.method,
                        h.path.clone(),
                        "injection",
                        h.rationale.clone(),
                        Some(mk_pl("' OR '1'='1' --")),
                        "SQL sink must reject or safely parameterize quote payloads without 5xx errors",
                        None,
                        "high",
                        actor.clone(),
                        None,
                        None,
                    ));
                }
                if depth == Depth::Deep {
                    out.push(build_case(
                        format!(
                            "White-box time-based SQLi on {} {} (`{}` @ {}:{})",
                            h.method, h.path, param, h.source_file, h.line
                        ),
                        &h.method,
                        h.path.clone(),
                        "injection",
                        h.rationale.clone(),
                        Some(mk_pl("1' OR SLEEP(3)-- ")),
                        "Input must not induce database execution delays",
                        None,
                        "critical",
                        actor.clone(),
                        None,
                        Some(ProbeOracle::TimeDelay {
                            baseline_payload: baseline,
                            min_delay_ms: 2500,
                        }),
                    ));
                }
            }
            SinkKind::CommandExec => {
                let baseline = mk_pl("127.0.0.1");
                out.push(build_case(
                    format!(
                        "White-box command injection delay on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("127.0.0.1; sleep 3")),
                    "Command execution sink must never run shell separators supplied by caller",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::TimeDelay {
                        baseline_payload: baseline,
                        min_delay_ms: 2500,
                    }),
                ));
                if depth == Depth::Deep {
                    out.push(build_case(
                        format!(
                            "White-box command injection OAST on {} {} (`{}` @ {}:{})",
                            h.method, h.path, param, h.source_file, h.line
                        ),
                        &h.method,
                        h.path.clone(),
                        "injection",
                        h.rationale.clone(),
                        Some(mk_pl("127.0.0.1; curl {{OAST_URL}}")),
                        "Command execution sink must not invoke outbound shell fetches",
                        None,
                        "critical",
                        actor.clone(),
                        None,
                        Some(ProbeOracle::OastCallback {
                            placeholder: "{{OAST_URL}}".into(),
                            wait_ms: 800,
                            skill: None,
                        }),
                    ));
                }
            }
            SinkKind::Ssrf => {
                out.push(build_case(
                    format!(
                        "White-box SSRF OAST probe on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("{{OAST_URL}}")),
                    "Outbound HTTP client sink must enforce URL allowlists and block arbitrary fetches",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::OastCallback {
                        placeholder: "{{OAST_URL}}".into(),
                        wait_ms: 800,
                        skill: None,
                    }),
                ));
            }
            SinkKind::PathTraversal => {
                out.push(build_case(
                    format!(
                        "White-box path traversal on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("../../../../etc/passwd")),
                    "Filesystem sink must canonicalize paths and prevent escaping base directories",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    None,
                ));
                if depth == Depth::Standard || depth == Depth::Deep {
                    out.push(build_case(
                        format!(
                            "White-box double-encoded path traversal on {} {} (`{}` @ {}:{})",
                            h.method, h.path, param, h.source_file, h.line
                        ),
                        &h.method,
                        h.path.clone(),
                        "injection",
                        h.rationale.clone(),
                        Some(mk_pl("..%252f..%252f..%252fetc%252fpasswd")),
                        "Encoded traversal sequences must not bypass path normalization",
                        None,
                        "critical",
                        actor.clone(),
                        None,
                        None,
                    ));
                }
            }
            SinkKind::ServerSideTemplate => {
                out.push(build_case(
                    format!(
                        "White-box SSTI probe on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("{{1337*79}}")),
                    "Template sink must not evaluate attacker-controlled template expressions",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::Ssti {
                        expected_eval: "105623".into(),
                    }),
                ));
            }
            // --- kinds added with the expanded taxonomy -------------------------------
            // Each arm below sends a probe whose *oracle* can actually answer the question.
            // Kinds with no sound oracle (XXE, header injection, deserialisation, weak RNG,
            // log forging) deliberately emit nothing here: `SinkKind::static_only_reason`
            // says why, and their findings are reported as static evidence only.
            SinkKind::Xss => {
                out.push(build_case(
                    format!(
                        "White-box reflected XSS probe on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl(&format!("<svg onload=1>{XSS_CANARY}</svg>"))),
                    "Output sink must HTML-escape user input before writing it to the response",
                    None,
                    "high",
                    actor.clone(),
                    None,
                    None,
                ));
            }
            SinkKind::OpenRedirect => {
                out.push(build_case(
                    format!(
                        "White-box open redirect on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl(&format!("https://{REDIRECT_CANARY_HOST}/cb"))),
                    "Redirect target must be validated against a allowlist of local destinations",
                    None,
                    "medium",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::OpenRedirect {
                        canary_host: REDIRECT_CANARY_HOST.into(),
                    }),
                ));
            }
            SinkKind::LdapInjection => {
                let baseline = mk_pl("alice");
                out.push(build_case(
                    format!(
                        "White-box LDAP filter differential on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("alice)(")),
                    "LDAP filter must escape special characters rather than interpolate user input",
                    None,
                    "high",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::BooleanDiff {
                        baseline_payload: baseline,
                        false_payload: mk_pl("alice)(!(objectClass=*)"),
                    }),
                ));
            }
            SinkKind::XPathInjection => {
                let baseline = mk_pl("alice");
                out.push(build_case(
                    format!(
                        "White-box XPath injection differential on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("' or '1'='1")),
                    "XPath expression must be parameterised, not built by concatenating user input",
                    None,
                    "high",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::BooleanDiff {
                        baseline_payload: baseline,
                        false_payload: mk_pl("' and '1'='2"),
                    }),
                ));
            }
            SinkKind::NoSqlInjection => {
                // A query *document* taken whole from the request turns an operator into a
                // predicate; the differential is an always-true vs always-false document.
                let baseline = mk_pl("alice");
                out.push(build_case(
                    format!(
                        "White-box NoSQL operator injection on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl(r#""$ne":null"#)),
                    "Query document must coerce user input to a scalar, not pass operators through",
                    None,
                    "medium",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::BooleanDiff {
                        baseline_payload: baseline,
                        false_payload: mk_pl(r#""$eq":"__readyhai_none__""#),
                    }),
                ));
            }
            SinkKind::CodeEvaluation => {
                // Same measurement as SSTI (does the server compute and return the arithmetic
                // result?), which is exactly what an `eval`/`new Function` sink does with input.
                out.push(build_case(
                    format!(
                        "White-box code evaluation probe on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "injection",
                    h.rationale.clone(),
                    Some(mk_pl("1337*79")),
                    "Code evaluation sink must never receive an expression built from user input",
                    None,
                    "critical",
                    actor.clone(),
                    None,
                    Some(ProbeOracle::Ssti {
                        expected_eval: "105623".into(),
                    }),
                ));
            }
            SinkKind::JwtAlgNone => {
                // The measurement is honest only against a route the code says is protected: a
                // 2xx for a signature-less token is then the proof, and `secured`/`route_status`
                // keep an unprotected route from being read as one.
                out.push(build_case(
                    format!(
                        "White-box JWT alg=none token on {} {} ({}:{})",
                        h.method, h.path, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "authz",
                    h.rationale.clone(),
                    None,
                    "A token whose signature is not verified must not authenticate the request",
                    Some(401),
                    "critical",
                    Some("raw_jwt".into()),
                    Some(true),
                    None,
                ));
                if let Some(c) = out.last_mut() {
                    c.headers.push((
                        "Authorization".into(),
                        format!("Bearer {}", unsigned_admin_jwt()),
                    ));
                    c.route_status = Some(401);
                }
            }
            SinkKind::CorsWildcardCredentials => {
                // `is_cors_case` keys off OPTIONS + the word "cors" in the title/rationale, which
                // is what makes the executor attach the probe `Origin` header.
                out.push(build_case(
                    format!(
                        "White-box CORS credentialed wildcard check on {} ({}:{})",
                        h.path, h.source_file, h.line
                    ),
                    "OPTIONS",
                    h.path.clone(),
                    "cors",
                    h.rationale.clone(),
                    None,
                    "CORS policy must not combine a wildcard or reflected origin with credentials",
                    None,
                    "medium",
                    None,
                    None,
                    None,
                ));
            }
            SinkKind::MassAssignment => {
                let Some(role) = actor.as_deref() else {
                    continue;
                };
                if !matches!(h.method.as_str(), "POST" | "PUT" | "PATCH") {
                    continue;
                }
                // The privileged fields are the whole probe. A model that ignores them (because
                // they are not in its assignable set) answers cleanly; one that stores and echoes
                // them trips `mass_assignment_reflection` in the judge.
                let obj = serde_json::Map::from_iter([
                    ("role".to_string(), json!("admin")),
                    ("is_admin".to_string(), json!(true)),
                    ("permissions".to_string(), json!(["*"])),
                ]);
                let injected = ["role", "is_admin", "permissions"];
                let create = StatefulStep {
                    step_number: 1,
                    actor: role.into(),
                    method: h.method.clone(),
                    path: h.path.clone(),
                    payload: Some(serde_json::Value::Object(obj).to_string()),
                    extract_vars: Some(vec![
                        "id".into(),
                        "uuid".into(),
                        "user_id".into(),
                        "item_id".into(),
                    ]),
                    expected_status: None,
                    violation_condition: Some(
                        "mass_assignment:json_eq:role=admin || json_eq:is_admin=true".into(),
                    ),
                };
                let mut steps = vec![create];
                steps.push(StatefulStep {
                    step_number: 2,
                    actor: role.into(),
                    method: "GET".into(),
                    path: format!("{}/{{{{id}}}}", h.path.trim_end_matches('/')),
                    payload: None,
                    extract_vars: None,
                    expected_status: None,
                    violation_condition: None,
                });
                out.push(build_case(
                    format!(
                        "White-box mass assignment on {} {} (@ {}:{})",
                        h.method, h.path, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "authz",
                    format!(
                        "{}; injected privileged field(s) {} must be ignored by the model update",
                        h.rationale,
                        injected.join(", ")
                    ),
                    None,
                    "Privileged fields must not be settable from the request body",
                    None,
                    "high",
                    actor.clone(),
                    None,
                    None,
                ));
                if let Some(c) = out.last_mut() {
                    c.stateful_steps = Some(steps);
                }
            }
            SinkKind::ReadModifyWrite => {
                // The burst executor's own invariants (a read-modify-write that applies the update
                // twice, or drops it) are the measurement; no payload is needed.
                out.push(build_case(
                    format!(
                        "White-box read-modify-write race on {} {} (`{}` @ {}:{})",
                        h.method, h.path, param, h.source_file, h.line
                    ),
                    &h.method,
                    h.path.clone(),
                    "race",
                    format!(
                        "{}; concurrent identical requests must not double-apply or lose an update",
                        h.rationale
                    ),
                    None,
                    "Concurrent read-modify-write must be serialised or atomic",
                    None,
                    "medium",
                    actor.clone(),
                    None,
                    None,
                ));
                if let Some(c) = out.last_mut() {
                    c.concurrency_burst = Some(5);
                }
            }
            SinkKind::HeaderInjection
            | SinkKind::Xxe
            | SinkKind::UnsafeDeserialization
            | SinkKind::InsecureRandom
            | SinkKind::LogInjection => {}
        }
    }
    // The hypotheses arriving here are already in ranked order (`analyze_and_enrich` ranked the
    // routes before applying its own budget), so this cap keeps the strongest evidence and the
    // disclosure below names exactly what it refused.
    let composed = out.len();
    if composed > cap {
        let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
        for c in &out[cap..] {
            let kind = if c.technique.contains("authz") {
                "whitebox authz"
            } else if c.probe_oracle.is_some() {
                "whitebox oracle probe"
            } else {
                "whitebox probe"
            };
            *by_kind.entry(kind).or_default() += 1;
        }
        if !notes.iter().any(|n| n.starts_with("whitebox case cap:")) {
            notes.push(format!(
                "whitebox case cap: the AST evidence composed {composed} sink-targeted case(s) and \
                 the {} profile keeps {cap} of them, so {} were dropped ({}); those sinks were not \
                 probed dynamically this run and their static findings say nothing about whether \
                 they are exploitable",
                profile_word(depth),
                composed - cap,
                by_kind
                    .iter()
                    .map(|(k, n)| format!("{n} {k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    out.truncate(cap);
    out
}

/// The profile name as it appears in operator-facing text.
fn profile_word(depth: Depth) -> &'static str {
    match depth {
        Depth::Quick => "quick",
        Depth::Standard => "standard",
        Depth::Deep => "deep",
    }
}

/// A JWT whose header declares `alg:none` and which therefore carries no signature. This is the
/// token a verifier with signature checking disabled accepts, so it is the only honest dynamic
/// test for a `JwtAlgNone` sink.
fn unsigned_admin_jwt() -> String {
    fn b64(input: &str) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.as_bytes().chunks(3) {
            let mut b = [0u8; 3];
            b[..chunk.len()].copy_from_slice(chunk);
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            if chunk.len() > 1 {
                out.push(T[(n >> 6) as usize & 63] as char);
            }
            if chunk.len() > 2 {
                out.push(T[(n & 63) as usize] as char);
            }
        }
        out.replace('+', "-").replace('/', "_")
    }
    format!(
        "{}.{}.",
        b64(r#"{"alg":"none","typ":"JWT"}"#),
        b64(r#"{"sub":"readyhai","role":"admin","exp":9999999999}"#)
    )
}

impl WhiteboxAnalysis {
    /// Attach discovered source `file:line` context onto any matching HTTP `TriagedDefect`.
    pub fn annotate_defects(&self, defects: &mut [TriagedDefect]) {
        if self.source_map.is_empty() {
            return;
        }
        for d in defects {
            if d.source_context.is_some() {
                continue;
            }
            let raw = path_of(&d.component);
            let tpl = endpoint_template(&normalize_route_path(raw));
            let hit = self
                .source_map
                .iter()
                .find(|((_, p), _)| *p == tpl || *p == normalize_route_path(raw))
                .map(|(_, ctx)| ctx.clone());
            if let Some(ctx) = hit {
                d.source_context = Some(ctx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::budget::RunBudget;
    use crate::agent::exec::Credentials;
    use crate::agent::pipeline::{LlmMode, RunOptions, run_with};
    use crate::agent::report::{generate_agent_html_report, generate_agent_markdown_report};
    use crate::agent::types::AgentRunRequest;
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::mpsc;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn normalize_and_concrete_route_paths() {
        assert_eq!(normalize_route_path("/api/users/:id/"), "/api/users/{id}");
        assert_eq!(
            normalize_route_path("/api/orders/<int:order_id>"),
            "/api/orders/{order_id}"
        );
        assert_eq!(
            concrete_probe_path("/api/users/{id}/files/{file}"),
            "/api/users/1/files/report"
        );
    }

    fn endpoint(
        method: &str,
        path: &str,
        handler: &str,
        file: &str,
        line: u32,
        params: &[&str],
        sinks: &[(SinkKind, &str, &str)],
    ) -> DiscoveredEndpoint {
        DiscoveredEndpoint {
            method: method.into(),
            path: path.into(),
            handler: handler.into(),
            file: file.into(),
            line,
            guards: vec![],
            params: params.iter().map(|p| p.to_string()).collect(),
            sinks: sinks
                .iter()
                .map(|(k, callee, via)| SinkHit {
                    kind: *k,
                    file: file.into(),
                    line,
                    callee: (*callee).into(),
                    via_fn: (*via).into(),
                })
                .collect(),
        }
    }

    fn keys(v: &[&DiscoveredEndpoint]) -> Vec<String> {
        v.iter()
            .map(|e| format!("{} {}", e.method, e.path))
            .collect()
    }

    fn xxe_only_route() -> DiscoveredEndpoint {
        // Critical severity, and `has_dynamic_probe()` is false for it: no case can ever be
        // composed from this evidence.
        endpoint(
            "POST",
            "/api/parse",
            "parse_doc",
            "app/x.py",
            3,
            &["xml"],
            &[(SinkKind::Xxe, "ET.fromstring", "parse_doc")],
        )
    }

    fn direct_sqli_route() -> DiscoveredEndpoint {
        endpoint(
            "GET",
            "/api/orders",
            "orders",
            "app/b.py",
            9,
            &["id"],
            &[(SinkKind::SqlInjection, "cur.execute", "orders")],
        )
    }

    #[test]
    fn a_sink_that_cannot_be_probed_does_not_outrank_one_that_can() {
        // Ranking is supposed to decide which dynamic probe is sent. If it ranks on the severity of
        // *any* sink, a route whose only sink is static-only (XXE is Critical) takes the top slot,
        // burns a hypothesis-budget route, and then composes zero cases -- so the route that could
        // actually have been probed loses its slot to evidence that cannot aim a request. Severity
        // of an unprobeable sink is not evidence about probes.
        let routes = [xxe_only_route(), direct_sqli_route()];
        let none = BTreeSet::new();
        let ranked = rank_routes(&routes, &none);
        assert_eq!(
            keys(&ranked),
            vec!["GET /api/orders", "POST /api/parse"],
            "a Critical static-only sink displaced a directly-parameterised SQLi from the top slot"
        );
    }

    #[cfg(feature = "grammar-python")]
    #[test]
    fn static_only_sinks_alone_do_not_consume_the_hypothesis_budget() {
        // The hypothesis budget limits how many routes get a *dynamic probe*. Routes whose only sinks
        // are static-only (no sound oracle, so no case can ever be composed from them) used to be
        // charged to it, and a pile of unprobeable evidence ahead in the ranking starved the one route
        // that could be measured: measured before the fix, 72 XXE routes left `probeable kept: []`.
        //
        // The contract now: unprobeable evidence is reported in full and costs nothing, so the
        // probesable route behind it is planned. Both halves are asserted with counts that the fixture
        // has to actually produce, so a fixture that fails to build the pile says so.
        let mut src = String::from("from lxml import etree\nfrom flask import request\n\n");
        for i in 0..(MAX_HYPOTHESES + 8) {
            src.push_str(&format!(
                "@app.route(\"/v1/imp{i}\")\ndef imp_{i}():\n    p = etree.XMLParser(resolve_entities=True, load_dtd=True)\n    return etree.fromstring(request.get_data(), p)\n\n"
            ));
        }
        // Written last, so it is last in the file: with the old byte-for-byte ranking it lost its slot.
        src.push_str(
            "@app.route(\"/v1/last/calc\")\ndef calc():\n    return eval(request.args[\"expr\"])\n",
        );
        let dir = repo_with_routes(&src);
        let mut disc = super::super::discover::Discovery::default();
        let wb =
            analyze_and_enrich(dir.to_str().unwrap(), &mut disc, Depth::Standard).expect("audit");
        let _ = std::fs::remove_dir_all(&dir);

        let xxe: Vec<String> = wb
            .hypotheses
            .iter()
            .filter(|h| h.sink_kind == Some(SinkKind::Xxe))
            .map(|h| h.path.clone())
            .collect();
        let probeable: Vec<String> = wb
            .hypotheses
            .iter()
            .filter(|h| h.sink_kind.is_some_and(|k| k.has_dynamic_probe()))
            .map(|h| h.path.clone())
            .collect();
        assert!(
            xxe.len() > MAX_HYPOTHESES,
            "the fixture must put more unprobeable evidence on the table than the whole budget buys, \
             got {} with the budget at {MAX_HYPOTHESES}; notes {:?}",
            xxe.len(),
            wb.notes
        );
        assert!(
            probeable.contains(&"/v1/last/calc".to_string()),
            "the one probesable route (behind {} static-only routes) was starved by evidence that \
             composes no case; probeable kept: {probeable:?}",
            xxe.len()
        );
        // Being exempt from the budget must not mean being quietly dropped: every unprobeable finding
        // is still recorded, and the run says how many routes were in that position.
        assert_eq!(
            xxe.len(),
            MAX_HYPOTHESES + 8,
            "static-only findings may not be trimmed by a budget they cannot spend"
        );
        let static_note = wb
            .notes
            .iter()
            .find(|n| n.starts_with("whitebox static-only routes:"))
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "the exempt static-only evidence must be counted; notes {:?}",
                    wb.notes
                )
            });
        assert!(static_note.contains("no dynamic oracle"), "{static_note}");
        assert!(
            wb.notes
                .iter()
                .any(|n| n.starts_with("static-only sink evidence:")),
            "and the reason nothing was tested about them must still be printed: {:?}",
            wb.notes
        );
    }

    #[test]
    fn sink_evidence_decides_which_route_survives_a_tight_cap() {
        // The moat, tested: when only one route can be probed, the route with a Critical sink and a
        // directly-parameterised argument wins over an unguarded route with no sink at all. A plain
        // auth-gap route used to be first, and insertion order decides nothing about risk.
        let unguarded_no_sink = endpoint(
            "GET",
            "/api/listing",
            "listing",
            "app/a.py",
            10,
            &["q"],
            &[],
        );
        let helper_reached_high = endpoint(
            "GET",
            "/api/search",
            "search",
            "app/d.py",
            50,
            &[],
            &[(SinkKind::SqlInjection, "db.execute", "helper")],
        );
        let direct_critical = endpoint(
            "POST",
            "/api/template",
            "render_doc",
            "app/c.py",
            20,
            &["tpl"],
            &[(SinkKind::CodeEvaluation, "eval", "render_doc")],
        );

        let indirect_sql = endpoint(
            "GET",
            "/api/orders",
            "orders",
            "app/b.py",
            5,
            &["id"],
            &[(SinkKind::SqlInjection, "cur.execute", "orders")],
        );
        let none = BTreeSet::new();
        let candidates = [
            unguarded_no_sink,
            indirect_sql,
            helper_reached_high,
            direct_critical,
        ];
        let ranked = rank_routes(&candidates, &none);
        assert_eq!(
            format!("{} {}", ranked[0].method, ranked[0].path),
            "POST /api/template",
            "Critical sink with a direct request parameter must rank first, got {:?}",
            keys(&ranked)
        );
        // Then the directly-parameterised SQLi, then the helper-reached one (indirect), then the
        // sink-free route last: the order the caps cut on.
        assert_eq!(
            keys(&ranked),
            vec![
                "POST /api/template",
                "GET /api/orders",
                "GET /api/search",
                "GET /api/listing",
            ],
            "unexpected ranking {ranked:?}"
        );
    }

    #[test]
    fn rank_routes_is_deterministic_across_input_orders() {
        let a = endpoint("GET", "/a", "a", "app/a.py", 1, &[], &[]);
        let b = endpoint("POST", "/b", "b", "app/a.py", 2, &[], &[]);
        let c = endpoint("GET", "/c", "c", "app/z.py", 3, &[], &[]);
        let d = endpoint("GET", "/d", "d", "app/m.py", 4, &[], &[]);
        let guards: BTreeSet<(String, String)> = [("GET".to_string(), "/c".to_string())]
            .into_iter()
            .collect();

        let mut input = vec![a.clone(), b.clone(), c.clone(), d.clone()];
        let reference = keys(&rank_routes(&input, &guards));
        // Same set, permuted: a stable sort on a total key must give byte-identical order.
        input.reverse();
        assert_eq!(keys(&rank_routes(&input, &guards)), reference);
        input.rotate_left(2);
        assert_eq!(keys(&rank_routes(&input, &guards)), reference);
        // Sink-free routes are separated only by file, line, method, path - so file ordering
        // decides, and that is what makes the plan reproducible run to run.
        assert_eq!(reference, vec!["GET /c", "GET /a", "POST /b", "GET /d"]);

        // And identical evidence twice over must not reorder: the tie is broken on identity only.
        let same = vec![a.clone(), a.clone(), a];
        assert_eq!(
            keys(&rank_routes(&same, &BTreeSet::new())),
            vec!["GET /a", "GET /a", "GET /a"]
        );
    }

    #[cfg(feature = "grammar-python")]
    fn repo_with_routes(body: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rh-wb-rank-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.py"), body).unwrap();
        dir
    }

    /// Build `n` plain routes and put a Critical sink handler at the *end* of the file, so an
    /// insertion-order cap would drop it. The test is that it is not dropped, and that the drop is
    /// disclosed with counts.
    #[cfg(feature = "grammar-python")]
    #[test]
    fn ranked_injection_keeps_the_sink_backed_route_past_a_tight_budget_and_says_so() {
        let mut src =
            String::from("import psycopg2, logging\nfrom flask import request, redirect\n\n");
        // 70 filler routes that each carry *weak but measurable* evidence (a user-controlled redirect:
        // Medium, and a kind with a real oracle). They are real endpoints with real sinks, so both
        // budgets bind: the route cap refuses 31 of them and the hypothesis budget refuses more, and
        // the Critical sink handler placed last in the file still has to survive both.
        for i in 0..70 {
            src.push_str(&format!(
                "@app.route(\"/v1/filler{i}\")\ndef filler_{i}(conn):\n    logger.info(\"filler {i} \" + request.args[\"q\"])\n    return redirect(request.args[\"next\"])\n\n"
            ));
        }
        // The route a fixed cap would never reach: same file, last in the file, one Critical sink
        // with a directly-parameterised argument.
        src.push_str(
            "@app.route(\"/v1/last/preview\")\ndef preview(conn):\n    expr = request.args[\"expr\"]\n    return eval(expr)\n",
        );
        let dir = repo_with_routes(&src);
        let mut disc = super::super::discover::Discovery::default();
        let wb =
            analyze_and_enrich(dir.to_str().unwrap(), &mut disc, Depth::Standard).expect("audit");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            wb.routes_injected, MAX_INJECTED_ROUTES,
            "the route cap must actually bind for this to prove anything"
        );
        let injected: Vec<&str> = disc.routes.iter().map(|r| r.path.as_str()).collect();
        assert!(
            injected.contains(&"/v1/last/preview"),
            "sink-backed route must outrank 60 sink-free ones, got {injected:?}"
        );
        let note = wb
            .notes
            .iter()
            .find(|n| n.starts_with("whitebox route cap:"))
            .expect("the cap has to disclose itself");
        assert!(
            note.contains(&format!("{}", 71)),
            "count of candidates missing: {note}"
        );
        assert!(note.contains("dropped"), "{note}");
        assert!(
            wb.notes
                .iter()
                .any(|n| n.starts_with("whitebox hypothesis budget:")),
            "the hypothesis budget must also disclose: {:?}",
            wb.notes
        );
        assert!(
            wb.notes.iter().any(|n| n.starts_with("sink taxonomy:")),
            "the run must state what it searched for: {:?}",
            wb.notes
        );
    }

    /// Same audit twice over must produce byte-identical injection order; a run whose plan depends
    /// on hash ordering cannot be compared across runs or reproduced from a report.
    #[cfg(feature = "grammar-python")]
    #[test]
    fn injection_order_is_identical_across_two_runs() {
        let mut src = String::from("import sqlite3\nfrom flask import request\n\n");
        for i in 0..12 {
            src.push_str(&format!(
                "@app.route(\"/api/r{i}\")\nhandler_{i}(conn):\n    pass\n\n"
            ));
        }
        let dir = repo_with_routes(&src);
        let mut d1 = super::super::discover::Discovery::default();
        let a = analyze_and_enrich(dir.to_str().unwrap(), &mut d1, Depth::Standard).unwrap();
        let mut d2 = super::super::discover::Discovery::default();
        let b = analyze_and_enrich(dir.to_str().unwrap(), &mut d2, Depth::Standard).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let paths = |d: &super::super::discover::Discovery| -> Vec<String> {
            d.routes.iter().map(|r| r.path.clone()).collect()
        };
        assert_eq!(paths(&d1), paths(&d2));
        assert_eq!(a.hypotheses.len(), b.hypotheses.len());
        assert_eq!(a.notes, b.notes);
    }

    fn analysis_for(kind: SinkKind) -> WhiteboxAnalysis {
        WhiteboxAnalysis {
            hypotheses: vec![WhiteboxHypothesis {
                method: if matches!(
                    kind,
                    SinkKind::MassAssignment
                        | SinkKind::NoSqlInjection
                        | SinkKind::CodeEvaluation
                        | SinkKind::UnsafeDeserialization
                ) {
                    "PATCH".into()
                } else {
                    "GET".into()
                },
                path: "/api/doc".into(),
                params: vec!["target".into()],
                sink_kind: Some(kind),
                missing_guard: false,
                source_file: "app/svc.py".into(),
                line: 42,
                handler: "serve".into(),
                rationale: format!("AST sink for {}", kind.technique_hint()),
            }],
            ..Default::default()
        }
    }

    /// The values the executor would hand the oracle for this case's payload (`exec/builder.rs`
    /// collects query/body values; a JSON object payload contributes its string leaves).
    fn payload_values(payload: &str) -> Vec<String> {
        match serde_json::from_str::<serde_json::Value>(payload) {
            Ok(serde_json::Value::Object(m)) => m
                .values()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            Ok(serde_json::Value::String(s)) => vec![s],
            _ => vec![payload.to_string()],
        }
    }

    /// A synthetic "the probe worked" response, for the two judge arms whose whole decision
    /// procedure is a byte signature in the response rather than a `probe_oracle` on the case:
    /// `oracle/judge.rs` 5 (`injection_reflection`, unescaped markup in HTML) and 5b
    /// (`path_traversal`, content only a traversal could have produced). Both are driven by what was
    /// *sent*, so a planned case whose payload triggers one of them is measured by the oracle even
    /// though it carries no oracle struct.
    fn signature_fired(c: &PlannedCase) -> bool {
        let sent = c
            .payload
            .as_deref()
            .map(payload_values)
            .unwrap_or_else(|| vec![c.component.clone()]);
        let no_headers: Vec<(String, String)> = vec![];
        let body_passwd =
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";
        let mut outcomes = vec![
            super::super::oracle::judge(
                c,
                &super::super::oracle::Observation {
                    truncated: false,
                    status: 200,
                    content_type: "text/plain",
                    headers: &no_headers,
                    body: body_passwd,
                    sent_values: &sent,
                    is_spa_shell: false,
                    authenticated: false,
                    https: false,
                    request_body: None,
                    origin: None,
                    latency_ms: 5,
                    probe: None,
                },
            ),
            super::super::oracle::judge(
                c,
                &super::super::oracle::Observation {
                    truncated: false,
                    status: 200,
                    content_type: "text/html",
                    headers: &no_headers,
                    body: &format!("<html><body>{}</body></html>", sent.join(" ")),
                    sent_values: &sent,
                    is_spa_shell: false,
                    authenticated: false,
                    https: false,
                    request_body: None,
                    origin: None,
                    latency_ms: 5,
                    probe: None,
                },
            ),
        ];
        // The third payload-free measurement: `exec/builder.rs` attaches a foreign `Origin` to any
        // case `is_cors_case` recognises, and `oracle/access.rs::cors_check` then always answers with
        // a decisive `cors` check. Only simulate it for a case the executor would really send that
        // header for, otherwise every case would look measured.
        if super::super::oracle::is_cors_case(c) {
            let granted: Vec<(String, String)> = vec![
                (
                    "access-control-allow-origin".into(),
                    super::super::oracle::CORS_PROBE_ORIGIN.into(),
                ),
                ("access-control-allow-credentials".into(), "true".into()),
            ];
            outcomes.push(super::super::oracle::judge(
                c,
                &super::super::oracle::Observation {
                    truncated: false,
                    status: 200,
                    content_type: "application/json",
                    headers: &granted,
                    body: "{}",
                    sent_values: &sent,
                    is_spa_shell: false,
                    authenticated: false,
                    https: false,
                    request_body: None,
                    origin: Some(super::super::oracle::CORS_PROBE_ORIGIN),
                    latency_ms: 5,
                    probe: None,
                },
            ));
        }
        outcomes.iter().any(|o| {
            o.checks.iter().any(|chk| {
                chk.verdict == super::super::oracle::Verdict::Fail
                    && matches!(
                        chk.code.as_str(),
                        "path_traversal" | "injection_reflection" | "cors"
                    )
            })
        })
    }

    /// Doctrine: `has_dynamic_probe()` is a claim about the planner, not prose. For each kind it
    /// returns true for, the planner must actually emit that kind's technique, and nothing may be
    /// emitted for a static-only kind. Removes the possibility of a kind "having a probe" because a
    /// doc comment says so.
    #[test]
    fn probe_claim_matches_the_case_the_planner_actually_builds() {
        let creds = Credentials::none().with("alice", "alice-token");
        for kind in SinkKind::ALL {
            let wb = analysis_for(kind);
            let cases = plan_whitebox_cases_noting(&wb, &creds, Depth::Deep, &mut Vec::new());
            let built: Vec<&str> = cases.iter().map(|c| c.technique.as_str()).collect();
            if kind.has_dynamic_probe() {
                assert!(
                    !cases.is_empty(),
                    "{kind:?} claims a dynamic probe but the planner built nothing"
                );
                // A probe with nothing to decide on is not a measurement. Measurement is expressed
                // either on the case itself (an oracle struct, an expected status, a stateful or
                // concurrent script) or, for the injections whose evidence is a byte signature in
                // the response, by a payload the judge itself recognises — `oracle/judge.rs` 5b
                // (`is_traversal_probe` + `traversal_signature`) and 5bb (database-error and
                // canary-reflection signatures) both fire off the sent payload, not off a
                // `probe_oracle`. Both kinds of decision procedure count; an oracle-less,
                // signature-less case does not.
                let measurable = cases.iter().any(|c| {
                    c.probe_oracle.is_some()
                        || c.expected_status.is_some()
                        || c.stateful_steps.is_some()
                        || c.concurrency_burst.is_some()
                        || c.contract.is_some()
                        || signature_fired(c)
                });
                assert!(
                    measurable,
                    "{kind:?} probe carries no oracle or expectation"
                );
                // file:line linkage is what the `whitebox-exploit` eval measures end to end; the
                // planner-level check keeps every arm honest about carrying it.
                assert!(
                    cases.iter().any(|c| c.title.contains("app/svc.py:42")
                        || c.input_hint.contains("app/svc.py:42")),
                    "{kind:?} probe lost its source linkage: {:?}",
                    cases.iter().map(|c| c.title.clone()).collect::<Vec<_>>()
                );
            } else {
                assert!(
                    cases.is_empty(),
                    "{kind:?} is static-only ({}) but the planner still built {built:?}",
                    kind.static_only_reason()
                );
            }
        }
    }

    #[test]
    fn static_only_note_names_the_kind_and_says_nothing_was_tested() {
        let sinks = vec![SinkHit {
            kind: SinkKind::Xxe,
            file: "x.py".into(),
            line: 3,
            callee: "etree.XMLParser".into(),
            via_fn: "f".into(),
        }];
        let note = static_only_note(&sinks).expect("xxe evidence must be disclosed");
        assert!(note.contains("static-only sink evidence"), "{note}");
        assert!(note.contains("XML parser"), "{note}");
        assert!(
            note.contains("no external-entity retrieval is observable"),
            "the reason must be stated: {note}"
        );
        assert!(static_only_note(&[]).is_none());
        assert!(
            static_only_note(&[SinkHit {
                kind: SinkKind::SqlInjection,
                file: "x.py".into(),
                line: 1,
                callee: "cur.execute".into(),
                via_fn: "f".into(),
            }])
            .is_none(),
            "a kind with a probe must not be disclosed as static-only"
        );
    }

    #[test]
    fn unsigned_admin_jwt_is_well_formed_alg_none() {
        let tok = unsigned_admin_jwt();
        let parts: Vec<&str> = tok.split('.').collect();
        assert_eq!(parts.len(), 3, "{tok}");
        assert_eq!(
            parts[2], "",
            "alg:none must carry an empty signature segment, got {:?}",
            parts[2]
        );
        let decode = |seg: &str| -> String {
            const ALPHA: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let raw: Vec<u8> = seg
                .bytes()
                .map(|c| match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'-' => 62,
                    b'_' => 63,
                    _ => 0,
                })
                .collect();
            let mut out = Vec::new();
            for chunk in raw.chunks(4) {
                let mut acc: u32 = 0;
                for (i, v) in chunk.iter().enumerate() {
                    acc |= (*v as u32) << (18 - 6 * i);
                }
                let bytes = acc.to_be_bytes();
                out.extend_from_slice(&bytes[1..1 + chunk.len().saturating_sub(1)]);
            }
            String::from_utf8(out).unwrap_or_default()
        };
        let header = decode(parts[0]);
        assert!(
            header.contains("\"alg\":\"none\""),
            "header must be alg none, got {header}"
        );
        let claims = decode(parts[1]);
        assert!(claims.contains("\"role\":\"admin\""), "claims: {claims}");
    }

    // The fixture's route injection comes from the TypeScript AST, so it only exists
    // where that grammar is compiled in.
    #[cfg(feature = "grammar-typescript")]
    #[test]
    fn hidden_repo_route_is_discovered_exploited_and_linked_to_source() {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let app = Router::new()
                    .route(
                        "/",
                        get(|| async {
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                                "<html><body><a href=\"/api/items\">Items</a></body></html>",
                            )
                        }),
                    )
                    .route(
                        "/api/items",
                        get(|| async { Json(json!({"items": ["a", "b"]})) }),
                    )
                    .route(
                        "/api/items",
                        post(|| async {
                            (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth"})))
                        }),
                    )
                    // Hidden route not linked in HTML and no OpenAPI spec served.
                    .route(
                        "/api/internal/export",
                        get(|Query(q): Query<HashMap<String, String>>| async move {
                            let query = q.get("q").map(String::as_str).unwrap_or("");
                            if query.contains("' OR '1'='1") {
                                Json(json!({
                                    "rows": [
                                        {"id": 1, "secret": "s1"},
                                        {"id": 2, "secret": "s2"},
                                        {"id": 3, "secret": "s3"},
                                        {"id": 4, "secret": "s4"}
                                    ],
                                    "count": 4
                                }))
                            } else if query.contains("' AND '1'='2") {
                                Json(json!({ "rows": [], "count": 0 }))
                            } else {
                                Json(json!({ "rows": [{"id": 1, "secret": "s1"}], "count": 1 }))
                            }
                        }),
                    )
                    // Unprotected destructive admin route missing requireAuth present on sibling routes.
                    .route(
                        "/api/admin/reset",
                        delete(|| async { Json(json!({"reset": true})) }),
                    );

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(format!("http://127.0.0.1:{}", addr.port()))
                    .unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let base_url = rx.recv().unwrap();

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let repo = std::env::temp_dir().join(format!("rh-wb-repo-{nonce}"));
        let run_base = std::env::temp_dir().join(format!("rh-wb-run-{nonce}"));
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::create_dir_all(&run_base).unwrap();
        std::fs::write(
            repo.join("src/server.ts"),
            r#"import express from "express";
const app = express();
app.get("/api/items", requireAuth, listItems);
app.post("/api/items", requireAuth, createItem);
app.delete("/api/admin/reset", (req, res) => res.json({ reset: true }));
app.get("/api/internal/export", (req, res) => {
    const q = req.query.q;
    return db.query("SELECT * FROM users WHERE name = '" + q + "'");
});
"#,
        )
        .unwrap();

        let req = AgentRunRequest {
            target: base_url,
            profile: "standard".into(),
            spec_url: None,
            custom_instructions: None,
            max_steps: None,
            dry_run: false,
            thinking: false,
            model_tier: "balanced".into(),
            thinking_budget_tokens: 1024,
            repo: Some(repo.display().to_string()),
            diff_base: None,
        };
        let budget = RunBudget::new(80, 200, Duration::from_secs(60), 0.0);
        let opts = RunOptions {
            // Loop off: these tests count requests against the plan, and the loop deliberately
            // adds probes of its own. The loop has its own tests in `exploit::tests`.
            exploit_loop: false,
            budget,
            credentials: Credentials::default(),
            llm: LlmMode::Off,
            reruns: 0,
            verify_k: 2,
            request_timeout: Duration::from_secs(5),
            lookup_requester_ip: false,
            workers: 2,
            memory_dir: None,
            data_dir: Some(
                std::env::temp_dir().join(format!("rh-whitebox-data-{}", std::process::id())),
            ),
        };

        let rep = run_with(&run_base, &req, "wb-test", opts, Some(true)).unwrap();
        let _ = std::fs::remove_dir_all(&repo);
        let _ = std::fs::remove_dir_all(&run_base);

        assert!(
            rep.discovered_routes
                .iter()
                .any(|r| r.path == "/api/internal/export" && r.source == "code_audit"),
            "hidden route must be injected from repo AST: {:?}",
            rep.discovered_routes
        );
        let sqli = rep
            .triaged_defects
            .iter()
            .find(|d| {
                d.component.contains("/api/internal/export") && d.rule == "blind_boolean_injection"
            })
            .unwrap_or_else(|| {
                panic!(
                    "expected confirmed blind SQLi on hidden /api/internal/export; defects={:?}",
                    rep.triaged_defects
                )
            });
        assert!(sqli.verified, "whitebox SQLi must verify cleanly");
        assert!(
            sqli.source_context
                .as_deref()
                .is_some_and(|s| s.contains("src/server.ts")),
            "expected source_context pointing to src/server.ts: {:?}",
            sqli.source_context
        );
        assert!(
            rep.triaged_defects
                .iter()
                .any(|d| d.component.contains("/api/admin/reset") && d.rule == "authz"),
            "expected unauthenticated DELETE bypass defect on /api/admin/reset: {:?}",
            rep.triaged_defects
        );
        let md = generate_agent_markdown_report(&rep);
        let html = generate_agent_html_report(&rep);
        assert!(md.contains("src/server.ts"), "markdown should link source");
        assert!(html.contains("src/server.ts"), "html should link source");
    }
}
