//! GraphQL QA Engine (`qa.graphql`): Schema introspection, query depth DoS fuzzing,
//! field-level authorization (FLA) checks, and robustness/error leak detection.
//!
//! The two rules this engine enforces, ported from the agent-side judge in
//! `crate::agent::oracle::graphql` (which was written first, against live servers):
//!
//! 1. **"Introspection closed" is unprovable from silence.** `{"data":{"__schema":null}}`, a
//!    `Schema is not configured for introspection.` refusal, a 400, a non-JSON body and a
//!    200-shaped login wall are all byte-compatible with each other. So concluding that
//!    introspection is not servable requires an *executability control*: a companion
//!    `{__typename}` request that actually resolved. Without one the result is not evaluated
//!    (`ResultStatus::Blocked`), never a Pass.
//! 2. **A validator rejection is not a measured limit.** `graphql-js`'s `MaxIntrospectionDepthRule`
//!    fires on every Node/Apollo server regardless of any depth limit it was configured with, so
//!    "errors present" neither proves a DoS nor proves protection. The depth case claims a defect
//!    only on an observable server failure (5xx / timeout) and otherwise states that no limit was
//!    measured.
use super::model::*;
use crate::checks::Check;
use crate::ctx::Ctx;
use crate::model::{Category, CheckOutput, CheckStatus, Finding, Profile, Severity, TargetKind};
use crate::qa::QaCtx;
use crate::qa::api::exec;
use anyhow::Result;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(1);

const INTROSPECTION_QUERY: &str = r#"query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          type { name kind ofType { name kind ofType { name kind } } }
        }
        type { name kind ofType { name kind } }
      }
    }
  }
}"#;

/// The executability control: the one document a GraphQL engine must answer even when introspection
/// is switched off (`__typename` is resolved by the executor, not by the introspection system).
/// Sending it is what makes "introspection is refused here" a claim instead of an inference from
/// silence; not sending it is what made the previous version of this file read a login wall, a 400
/// or a `null` as evidence of a hardened server.
const TYPENAME_CONTROL_QUERY: &str = "query ExecutabilityControl { __typename }";

const SENSITIVE_KEYWORDS: &[&str] = &[
    "admin",
    "users",
    "account",
    "token",
    "secret",
    "permission",
    "billing",
    "audit",
    "creditcard",
    "credential",
];

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "qa.graphql",
            "GraphQL QA: schema introspection, query depth DoS, field authz & error leaks",
            &[TargetKind::Web],
            Profile::Quick,
            run,
        )
        .qa(),
    ]
}

pub fn run(ctx: &Ctx) -> Result<CheckOutput> {
    let Some(qa) = &ctx.qa else {
        return Ok(CheckOutput::status(CheckStatus::Skipped(
            "only under readyhai qa".into(),
        )));
    };

    let target_url = ctx.target.raw.trim_end_matches('/');
    let Some(graphql_ep) = discover_endpoint(qa, target_url)? else {
        qa.with(|c| {
            c.notes
                .push("GraphQL check: no active GraphQL endpoint discovered on target".into());
        });
        return Ok(CheckOutput::status(CheckStatus::Skipped(
            "no GraphQL endpoint found".into(),
        )));
    };

    let mut findings = Vec::new();
    let mut cases_run = 0;

    // 1. Schema Introspection
    cases_run += 1;
    let intro_case_id = "graphql.introspection".to_string();
    qa.with(|c| {
        c.cases.push(TestCase {
            id: intro_case_id.clone(),
            area: Area::Api,
            technique: Technique::Contract,
            title: "GraphQL Schema Introspection Probe".into(),
            priority: Priority::P3,
            component: "POST GraphQL".into(),
            role: None,
            steps: vec![
                format!("Send standard introspection query to {graphql_ep}"),
                format!("If no schema comes back, send `{TYPENAME_CONTROL_QUERY}` to {graphql_ep}"),
            ],
            expected: "A schema the server returned, or a refusal gated by a `{__typename}` \
                       executability control that resolved"
                .into(),
            source: CaseSource::Deterministic,
        });
    });

    let intro_body = json!({ "query": INTROSPECTION_QUERY });
    let intro_resp = exec::send(
        qa,
        None,
        "POST",
        &graphql_ep,
        Some(&intro_body),
        &[("Content-Type", "application/json")],
    )?;

    // `{"data":{"__schema":null}}` — what a hardened server answers — is deliberately NOT a hit:
    // null is what a refusal, an absent schema and a never-executed query all look like. Only the
    // body carrying schema *content* is proof, exactly as the agent-side judge requires.
    let schema_data = returned_schema(&intro_resp);

    if let Some(schema) = &schema_data {
        qa.with(|c| {
            c.results.push(TestResult {
                case_id: intro_case_id.clone(),
                status: ResultStatus::Pass,
                actual: "Introspection query answered with valid GraphQL schema".into(),
                duration_ms: intro_resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
        });

        // Advisory: Introspection enabled in production
        if !qa.nonprod {
            let def_id = format!("D-GQ-{:03}", SEQ.fetch_add(1, Ordering::SeqCst));
            let d = Defect {
                id: def_id.clone(),
                rule: "qa.graphql.introspection_enabled".into(),
                category: Category::Quality,
                severity: Severity::Low,
                priority: Priority::P4,
                area: Area::Api,
                title: "GraphQL schema introspection enabled on production host".into(),
                component: "GraphQL".into(),
                environment: "prod".into(),
                expected: "Introspection disabled in production to prevent schema enumeration".into(),
                actual: format!("Server at {graphql_ep} returned complete __schema definition"),
                steps_to_reproduce: vec![
                    format!("curl -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"query {{ __schema {{ types {{ name }} }} }}\"}}' {graphql_ep}")
                ],
                evidence: vec![],
                reproduced: (1, 1),
                cases: vec![intro_case_id.clone()],
                remediation: "Disable schema introspection on production deployments (e.g., validation rules or server configuration).".into(),
                fp_key: format!("qa.graphql.introspection_enabled|{graphql_ep}"),
                fingerprint: String::new(),
                status: Default::default(),
                regression: false,
                ai_note: None,
            };
            findings.push(d.to_finding("qa.graphql"));
            qa.with(|c| c.defects.push(d));
        }

        // 2. Field-Level Authorization (FLA) Checks
        cases_run += check_field_authz(qa, &graphql_ep, schema, &mut findings)?;
    } else {
        // No schema came back. Whether that means "introspection is disabled" depends entirely on
        // whether this endpoint executes GraphQL at all, and silence cannot answer that: the same
        // bytes come from a hardened server, a wrong path, a 200-shaped login wall and a body that
        // was never JSON. So the executability control goes out now, and no Pass is recorded until
        // it resolves.
        let control = exec::send(
            qa,
            None,
            "POST",
            &graphql_ep,
            Some(&json!({ "query": TYPENAME_CONTROL_QUERY })),
            &[("Content-Type", "application/json")],
        )
        .ok();
        let gate = executability_gate(control.as_ref());
        // Resolved into (status, text) ahead of `qa.with`: both arms need the same two readings of
        // the introspection reply, and the status and text must come from one decision.
        let shape = graphql_shape(&intro_resp);
        let (status, actual) = match gate {
            Ok(()) => (
                ResultStatus::Pass,
                format!(
                    "Introspection Not Servable: `{TYPENAME_CONTROL_QUERY}` resolves (so this \
                     endpoint does execute queries) while the introspection query answers HTTP {} \
                     with {shape} and no schema content under it",
                    intro_resp.status
                ),
            ),
            Err(why) => (
                ResultStatus::Blocked,
                format!(
                    "Not Evaluated: no schema came back (HTTP {}, {shape}), and {why}. Without a \
                     companion request that demonstrably executed a query here, refusing to show a \
                     schema cannot be told apart from an endpoint that does not handle GraphQL, so \
                     this result does not claim that introspection is disabled on this server.",
                    intro_resp.status
                ),
            ),
        };
        qa.with(|c| {
            c.results.push(TestResult {
                case_id: intro_case_id.clone(),
                status,
                actual,
                duration_ms: intro_resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
        });
    }

    // 3. Query Depth / Circular Nesting DoS Fuzzing
    cases_run += check_query_depth_dos(qa, &graphql_ep, &mut findings)?;

    // 4. Malformed Query Robustness & Error Leak Fuzzing
    cases_run += check_malformed_syntax_robustness(qa, &graphql_ep, &mut findings)?;

    qa.with(|c| {
        c.notes.push(format!(
            "GraphQL QA completed on {graphql_ep} ({cases_run} cases executed)"
        ));
    });

    Ok(CheckOutput::findings(findings))
}

/// The schema the target actually returned, if any: a non-null `data` carrying a non-null `__schema`
/// whose content is real (`types[]` populated or a named `queryType`).
///
/// Status codes are not consulted, because the body is the proof: a schema the server handed over is
/// evidence whatever envelope it arrived in, and the previous version of this file inverted the
/// other half of that rule by accepting `{"data":{"__schema":null}}` — the null-shaped body a
/// hardened server returns — as "answered with valid GraphQL schema" and even raising the
/// introspection-enabled advisory on it.
fn returned_schema(resp: &exec::Exchange) -> Option<Value> {
    // Bound to a local first: `resp.json()` returns an owned value, and every borrow below goes
    // through it, so it has to outlive them rather than being a temporary in one `let` chain.
    let root = resp.json()?;
    let schema = root
        .pointer("/data/__schema")
        .filter(|s| !s.is_null())?
        .clone();
    let has_content = schema
        .get("types")
        .and_then(|t| t.as_array())
        .is_some_and(|t| !t.is_empty())
        || schema
            .pointer("/queryType/name")
            .and_then(|n| n.as_str())
            .is_some_and(|n| !n.is_empty());
    has_content.then_some(schema)
}

/// How a response is shaped relative to a GraphQL reply, in words for the `actual` field. A 200 from
/// a catch-all SPA shell or a login page is not one, and treating it as one is how this check starts
/// believing it tested an API that was never there.
fn graphql_shape(resp: &exec::Exchange) -> String {
    match resp.json() {
        None => format!("a non-JSON body ({} bytes)", resp.body_len),
        Some(v) => {
            if v.get("data").is_some() {
                "a `data` key".to_string()
            } else if v.get("errors").is_some() {
                "an `errors` key".to_string()
            } else {
                "a body carrying neither `data` nor `errors`".to_string()
            }
        }
    }
}

/// Whether the executability control resolved: `{"data":{"__typename":"Query"}}`. An errors-only body
/// or a null `data` does not count — an endpoint that refuses even `{__typename}` never proved it
/// parses GraphQL, so it earns no credit for refusing a schema too.
///
/// `Err(why)` phrases the missing signal in report text, which is the whole point of the gate: an
/// operator reading the row must be able to see *which* observation is absent, not just that the
/// check abstained.
fn executability_gate(control: Option<&exec::Exchange>) -> Result<(), String> {
    let Some(c) = control else {
        return Err(
            "no `{__typename}` executability control request could be sent or recorded \
                    (the request failed or the request budget was exhausted)"
                .to_string(),
        );
    };
    match c.json() {
        None => Err(format!(
            "the control's reply (HTTP {}) was not JSON, so no query is known to have executed here",
            c.status
        )),
        Some(v)
            if !v
                .pointer("/data/__typename")
                .and_then(|t| t.as_str())
                .is_some_and(|t| !t.is_empty()) =>
        {
            Err(format!(
                "the control's reply (HTTP {}) did not resolve `{{__typename}}` — an endpoint that \
                 refuses even that has not shown it executes queries",
                c.status
            ))
        }
        Some(_) => Ok(()),
    }
}

/// Discovers the active GraphQL endpoint by checking standard path candidates.
fn discover_endpoint(qa: &QaCtx, base: &str) -> Result<Option<String>> {
    let candidates = if base.ends_with("/graphql") || base.ends_with("/query") {
        vec![base.to_string()]
    } else {
        vec![
            format!("{base}/graphql"),
            format!("{base}/api/graphql"),
            format!("{base}/query"),
            format!("{base}/v1/graphql"),
        ]
    };

    let probe_body = json!({ "query": "query { __typename }" });
    for cand in candidates {
        if let Ok(resp) = exec::send(
            qa,
            None,
            "POST",
            &cand,
            Some(&probe_body),
            &[("Content-Type", "application/json")],
        ) {
            if resp.status == 200 && resp.body.contains("__typename") {
                return Ok(Some(cand));
            }
            if resp.status == 200 && resp.body.contains("errors") && resp.body.contains("GraphQL") {
                return Ok(Some(cand));
            }
        }
    }
    Ok(None)
}

/// Claims a nesting-DoS defect only on an observable server effect (5xx or timeout).
///
/// It is deliberately incapable of reporting "a depth limit is enforced". `graphql-js` rejects this
/// document with `MaxIntrospectionDepthRule` on every Node/Apollo server whether or not the operator
/// configured any depth limit, so `errors` present proves nothing about a limit — and the previous
/// version of this function turned that into a PASS. Nor does a clean 200 show one: the query is
/// answered, that is all that was observed. Establishing a limit needs a cost differential (equivalent
/// documents just under and just over one budget), which a single probe is not. Same discipline as
/// `crate::agent::oracle::graphql::capability_check`.
fn check_query_depth_dos(qa: &QaCtx, ep: &str, findings: &mut Vec<Finding>) -> Result<usize> {
    let case_id = "graphql.query_depth.nesting_dos".to_string();
    qa.with(|c| {
        c.cases.push(TestCase {
            id: case_id.clone(),
            area: Area::Api,
            technique: Technique::Negative,
            title: "GraphQL Deep Query Nesting / Complexity Limit Probe".into(),
            priority: Priority::P2,
            component: "GraphQL".into(),
            role: None,
            steps: vec![
                "Submit a 10-level-deep `__schema { types { fields { type { ofType { … } } } } }` query".into(),
                "Claim a defect only if the server fails (5xx) or the request times out".into(),
            ],
            expected: "No unhandled 5xx and no timeout. NOTE: this case cannot establish that a \
                       depth/complexity limit exists — a validator rejection is indistinguishable \
                       from graphql-js's built-in MaxIntrospectionDepthRule, which fires on every \
                       Node/Apollo server regardless of any configured limit."
                .into(),
            source: CaseSource::Deterministic,
        });
    });

    // Synthesize deeply nested query
    let deep_query = "query DeepNest { __schema { types { fields { type { ofType { ofType { ofType { ofType { ofType { ofType { name } } } } } } } } } } }";
    let body = json!({ "query": deep_query });
    let resp = exec::send(
        qa,
        None,
        "POST",
        ep,
        Some(&body),
        &[("Content-Type", "application/json")],
    )?;

    // Only an effect the server itself produced can carry the claim: a 5xx or an elapsed-out
    // request. Anything else — a 400 validation rejection, a 200, a non-JSON reply — is reported as
    // not evaluated rather than as protection.
    let is_fail = (500..=599).contains(&resp.status) || resp.timed_out;
    if is_fail {
        let def_id = format!("D-GQ-{:03}", SEQ.fetch_add(1, Ordering::SeqCst));
        let d = Defect {
            id: def_id.clone(),
            rule: "qa.graphql.deep_nesting_dos".into(),
            category: Category::Security,
            severity: Severity::High,
            priority: Priority::P2,
            area: Area::Api,
            title: "GraphQL query depth exhaustion leads to server error or timeout".into(),
            component: "GraphQL".into(),
            environment: if qa.nonprod { "nonprod".into() } else { "prod".into() },
            expected: "Server enforces max depth / complexity validation (HTTP 400)".into(),
            actual: format!("Server failed with status {} or timeout on depth 10 nesting query", resp.status),
            steps_to_reproduce: vec![
                format!("curl -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"{}\"}}' {}", deep_query, ep)
            ],
            evidence: vec![],
            reproduced: (1, 1),
            cases: vec![case_id.clone()],
            remediation: "Implement query depth limiting (e.g. max depth <= 6) and query complexity analysis middleware.".into(),
            fp_key: format!("qa.graphql.deep_nesting_dos|{ep}"),
            fingerprint: String::new(),
            status: Default::default(),
            regression: false,
            ai_note: None,
        };
        findings.push(d.to_finding("qa.graphql"));
        qa.with(|c| {
            c.defects.push(d);
            c.results.push(TestResult {
                case_id,
                status: ResultStatus::Fail,
                actual: format!("Deep query triggered HTTP {} on this server", resp.status),
                duration_ms: resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: Some(def_id),
            });
        });
    } else {
        // The surviving case: no 5xx and no timeout. This buys no claim in either direction, so it
        // says what was not measured instead of dressing an unmeasured thing up as a pass.
        let effect = if resp.status == 0 {
            "the request never reached the server"
        } else {
            "no server error and no timeout"
        };
        qa.with(|c| {
            c.results.push(TestResult {
                case_id,
                status: ResultStatus::Blocked,
                actual: format!(
                    "Not Evaluated: the depth-10 probe answered HTTP {} carrying {}; {} was \
                     observed. This is not a pass: no depth, complexity or token limit was \
                     measured by this request, so nothing is claimed either way. Neither a clean \
                     answer nor a validator rejection shows that a limit exists — graphql-js \
                     rejects this exact document via MaxIntrospectionDepthRule on every server, \
                     configured or not. Establishing a limit needs a cost differential (equivalent \
                     queries just under and just over one budget), which this probe is not.",
                    resp.status,
                    graphql_shape(&resp),
                    effect
                ),
                duration_ms: resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
        });
    }

    Ok(1)
}

/// Identifies sensitive schema fields and validates field-level authorization.
fn check_field_authz(
    qa: &QaCtx,
    ep: &str,
    schema: &Value,
    findings: &mut Vec<Finding>,
) -> Result<usize> {
    let mut cases = 0;
    let Some(types) = schema.get("types").and_then(|t| t.as_array()) else {
        return Ok(0);
    };

    // Find Query root type fields
    let query_type_name = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("Query");

    let query_fields = types
        .iter()
        .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(query_type_name))
        .and_then(|t| t.get("fields"))
        .and_then(|f| f.as_array());

    let Some(fields) = query_fields else {
        return Ok(0);
    };

    // Check for sensitive field names
    for field in fields {
        let Some(name) = field.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        let is_sensitive = SENSITIVE_KEYWORDS
            .iter()
            .any(|k| name.to_lowercase().contains(k));
        if !is_sensitive {
            continue;
        }

        cases += 1;
        let case_id = format!("graphql.authz.{name}");
        qa.with(|c| {
            c.cases.push(TestCase {
                id: case_id.clone(),
                area: Area::Api,
                technique: Technique::AuthMatrix,
                title: format!("GraphQL Field-Level Authz for `{name}`"),
                priority: Priority::P1,
                component: format!("GraphQL query.{name}"),
                role: Some("anonymous".into()),
                steps: vec![format!(
                    "Query sensitive field `{name}` without authentication token"
                )],
                expected: "HTTP 401/403 or GraphQL errors indicating access denied".into(),
                source: CaseSource::Deterministic,
            });
        });

        let query = format!("query {{ {name} {{ __typename }} }}");
        let body = json!({ "query": query });
        let resp = exec::send(
            qa,
            None,
            "POST",
            ep,
            Some(&body),
            &[("Content-Type", "application/json")],
        )?;

        // If anonymous caller got 200 OK with actual data and no auth errors, flag BFLA/Authz gap
        let has_data = resp
            .parsed
            .as_deref()
            .and_then(|p| p.get("data"))
            .and_then(|d| d.get(name))
            .map(|v| !v.is_null())
            .unwrap_or(false);

        let has_auth_error = resp.body.contains("Unauthorized")
            || resp.body.contains("Forbidden")
            || resp.body.contains("unauthenticated")
            || resp.body.contains("access denied");

        if has_data && !has_auth_error {
            let def_id = format!("D-GQ-{:03}", SEQ.fetch_add(1, Ordering::SeqCst));
            let d = Defect {
                id: def_id.clone(),
                rule: "qa.graphql.authz_missing".into(),
                category: Category::Security,
                severity: Severity::High,
                priority: Priority::P1,
                area: Area::Api,
                title: format!(
                    "Sensitive GraphQL query `{name}` accessible without authentication"
                ),
                component: format!("GraphQL query.{name}"),
                environment: if qa.nonprod {
                    "nonprod".into()
                } else {
                    "prod".into()
                },
                expected: "Sensitive fields require valid authenticated session and permissions"
                    .into(),
                actual: format!(
                    "Anonymous query returned HTTP 200 and data: {}",
                    resp.redacted_body().chars().take(200).collect::<String>()
                ),
                steps_to_reproduce: vec![format!(
                    "curl -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"{}\"}}' {}",
                    query, ep
                )],
                evidence: vec![],
                reproduced: (1, 1),
                cases: vec![case_id.clone()],
                remediation: format!(
                    "Enforce authentication and field-level authorization directives (@auth/@requires) on `{name}`."
                ),
                fp_key: format!("qa.graphql.authz_missing|{ep}|{name}"),
                fingerprint: String::new(),
                status: Default::default(),
                regression: false,
                ai_note: None,
            };
            findings.push(d.to_finding("qa.graphql"));
            qa.with(|c| {
                c.defects.push(d);
                c.results.push(TestResult {
                    case_id,
                    status: ResultStatus::Fail,
                    actual: "Sensitive data returned to anonymous caller".into(),
                    duration_ms: resp.ms,
                    attempts: 1,
                    evidence: vec![],
                    defect_id: Some(def_id),
                });
            });
        } else {
            qa.with(|c| {
                c.results.push(TestResult {
                    case_id,
                    status: ResultStatus::Pass,
                    actual: "Sensitive field correctly guarded or rejected".into(),
                    duration_ms: resp.ms,
                    attempts: 1,
                    evidence: vec![],
                    defect_id: None,
                });
            });
        }

        if cases >= 5 {
            break;
        } // Cap at 5 sensitive fields to conserve request budget
    }

    Ok(cases)
}

/// Sends malformed syntax and checks for proper error handling and stack trace leaks.
fn check_malformed_syntax_robustness(
    qa: &QaCtx,
    ep: &str,
    findings: &mut Vec<Finding>,
) -> Result<usize> {
    let case_id = "graphql.robustness.syntax_error".to_string();
    qa.with(|c| {
        c.cases.push(TestCase {
            id: case_id.clone(),
            area: Area::Api,
            technique: Technique::Negative,
            title: "GraphQL Malformed Syntax and Error Leak Probe".into(),
            priority: Priority::P3,
            component: "GraphQL".into(),
            role: None,
            steps: vec!["Submit malformed GraphQL query string `query { broken (`".into()],
            expected:
                "HTTP 400 with standard GraphQL error object, no stack trace or internal leak"
                    .into(),
            source: CaseSource::Deterministic,
        });
    });

    let malformed_body = json!({ "query": "query { broken (" });
    let resp = exec::send(
        qa,
        None,
        "POST",
        ep,
        Some(&malformed_body),
        &[("Content-Type", "application/json")],
    )?;

    // Check for stack trace leak
    let has_leak = crate::qa::api::contract::leak_kind(&resp.body).is_some();
    if has_leak || resp.status >= 500 {
        let def_id = format!("D-GQ-{:03}", SEQ.fetch_add(1, Ordering::SeqCst));
        let (rule, title, sev) = if has_leak {
            (
                "qa.graphql.error_leak",
                "GraphQL syntax error leaks internal stack trace or debug information",
                Severity::Medium,
            )
        } else {
            (
                "qa.graphql.server_error",
                "GraphQL malformed syntax triggers unhandled 5xx server error",
                Severity::High,
            )
        };

        let d = Defect {
            id: def_id.clone(),
            rule: rule.into(),
            category: if has_leak { Category::Security } else { Category::Quality },
            severity: sev,
            priority: Priority::P2,
            area: Area::Api,
            title: title.into(),
            component: "GraphQL".into(),
            environment: if qa.nonprod { "nonprod".into() } else { "prod".into() },
            expected: "Client syntax errors should return 400 Bad Request with sanitized message".into(),
            actual: format!("Server returned HTTP {} with body: {}", resp.status, resp.redacted_body().chars().take(200).collect::<String>()),
            steps_to_reproduce: vec![
                format!("curl -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"query {{ broken (\"}}' {}", ep)
            ],
            evidence: vec![],
            reproduced: (1, 1),
            cases: vec![case_id.clone()],
            remediation: "Ensure GraphQL parse errors return sanitized 400 responses and suppress internal exception stack traces.".into(),
            fp_key: format!("{rule}|{ep}"),
            fingerprint: String::new(),
            status: Default::default(),
            regression: false,
            ai_note: None,
        };
        findings.push(d.to_finding("qa.graphql"));
        qa.with(|c| {
            c.defects.push(d);
            c.results.push(TestResult {
                case_id,
                status: ResultStatus::Fail,
                actual: format!("HTTP {} / stack trace detected", resp.status),
                duration_ms: resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: Some(def_id),
            });
        });
    } else {
        qa.with(|c| {
            c.results.push(TestResult {
                case_id,
                status: ResultStatus::Pass,
                actual: "Syntax error safely rejected with sanitized error format".into(),
                duration_ms: resp.ms,
                attempts: 1,
                evidence: vec![],
                defect_id: None,
            });
        });
    }

    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Target;
    use crate::qa::Roles;

    #[test]
    fn test_sensitive_keywords_matching() {
        assert!(
            SENSITIVE_KEYWORDS
                .iter()
                .any(|k| "adminStats".to_lowercase().contains(k))
        );
        assert!(
            SENSITIVE_KEYWORDS
                .iter()
                .any(|k| "listUsers".to_lowercase().contains(k))
        );
        assert!(
            SENSITIVE_KEYWORDS
                .iter()
                .any(|k| "userToken".to_lowercase().contains(k))
        );
        assert!(
            !SENSITIVE_KEYWORDS
                .iter()
                .any(|k| "publicArticles".to_lowercase().contains(k))
        );
    }

    #[test]
    fn test_introspection_query_well_formed() {
        assert!(INTROSPECTION_QUERY.contains("__schema"));
        assert!(INTROSPECTION_QUERY.contains("queryType"));
        assert!(INTROSPECTION_QUERY.contains("types"));
    }

    #[test]
    fn test_schema_field_extraction() {
        let schema_json = json!({
            "queryType": { "name": "Query" },
            "types": [
                {
                    "name": "Query",
                    "fields": [
                        { "name": "publicPosts" },
                        { "name": "adminUsers" },
                        { "name": "secretTokens" }
                    ]
                }
            ]
        });

        let query_fields = schema_json
            .get("types")
            .and_then(|t| t.as_array())
            .unwrap()
            .iter()
            .find(|t| t.get("name").and_then(|n| n.as_str()) == Some("Query"))
            .and_then(|t| t.get("fields"))
            .and_then(|f| f.as_array())
            .unwrap();

        let sensitive_fields: Vec<&str> = query_fields
            .iter()
            .filter_map(|f| f.get("name").and_then(|n| n.as_str()))
            .filter(|name| {
                SENSITIVE_KEYWORDS
                    .iter()
                    .any(|k| name.to_lowercase().contains(k))
            })
            .collect();

        assert_eq!(sensitive_fields, vec!["adminUsers", "secretTokens"]);
    }

    // ---- the two soundness gates: silence and validator errors buy no claim ------------------

    fn exchange(status: u16, body: &str) -> exec::Exchange {
        exec::Exchange {
            method: "POST".into(),
            url: "http://127.0.0.1:1/graphql".into(),
            status,
            ..Default::default()
        }
        .with_body(body.as_bytes())
    }

    /// What the QA engine used to accept as `Pass`: the reply a hardened server and a wrong-path
    /// HTML page, a `null` schema and a never-executed query all produce.
    const SILENCE_BODIES: &[(&str, u16, &str)] = &[
        (
            "schema-not-configured refusal",
            400,
            r#"{"errors":[{"message":"Schema is not configured for introspection."}]}"#,
        ),
        ("null schema", 200, r#"{"data":{"__schema":null}}"#),
        (
            "introspection disabled by rule",
            400,
            r#"{"errors":[{"message":"GraphQL introspection is not allowed by Apollo Server, but the query contained __schema or __type. To enable, please see https://docs.apollo.dev/"}]}"#,
        ),
        ("login wall", 200, "<!doctype html><title>Sign in</title>"),
    ];

    #[test]
    fn silence_never_proves_introspection_disabled() {
        for (label, status, body) in SILENCE_BODIES {
            let intro = exchange(*status, body);
            assert!(
                returned_schema(&intro).is_none(),
                "{label}: this body must not be read as a returned schema — {body}"
            );
            // No control was sent (the whole point of the old code): nothing here can support a
            // conclusion, so the gate must refuse rather than guess.
            let gate = executability_gate(None);
            let Err(why) = gate else {
                panic!(
                    "{label}: a missing `{{__typename}}` control must not resolve the gate; it is \
                     exactly the inference-from-silence that made this check report a hardened \
                     server it never proved existing"
                );
            };
            assert!(
                why.contains("{__typename}"),
                "{label}: the abstention has to name the missing signal, got: {why}"
            );
        }
    }

    /// The gate's three negative shapes, each of which the old code never even looked at: an
    /// errors-only control, a `null`-`data` control, and a control whose reply was never JSON. None
    /// of them shows a query executing, so none of them may unlock a conclusion about introspection.
    #[test]
    fn only_a_resolved_typename_opens_the_gate() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "errors-only control",
                r#"{"errors":[{"message":"Cannot query field \"__typename\" on type \"Query\""}]}"#,
                "did not resolve",
            ),
            ("null data control", r#"{"data":null}"#, "did not resolve"),
            (
                "login wall control",
                "<!doctype html><title>Sign in</title>",
                "was not JSON",
            ),
        ];
        for (label, body, expect) in cases {
            let ctl = exchange(200, body);
            let Err(why) = executability_gate(Some(&ctl)) else {
                panic!("{label}: must not resolve the gate — it proves no query executed here");
            };
            assert!(
                why.contains(expect),
                "{label}: abstention should mention {expect:?}, got: {why}"
            );
        }
        let ctl = exchange(200, r#"{"data":{"__typename":"Query"}}"#);
        assert_eq!(
            executability_gate(Some(&ctl)),
            Ok(()),
            "`__typename` is resolved by the executor, not by the introspection system: this is \
             the one reply that proves the endpoint parses and runs a document"
        );
        // And the shape text the report shows for a non-GraphQL body, so a wall is described as one.
        let wall = exchange(200, "<!doctype html><title>Sign in</title>");
        assert!(
            graphql_shape(&wall).contains("non-JSON"),
            "got: {}",
            graphql_shape(&wall)
        );
    }

    // ---- fixture-driven end-to-end: what actually lands in the report ------------------------

    /// Local server that replies to every GraphQL document through `reply`, and records the query
    /// text of each request so a test can assert which probes actually went out.
    ///
    /// Boxed in an `Arc<dyn Fn>` (rather than the `impl Fn` of `crate::agent::exec::tests`) because
    /// the worker thread each connection spawns needs to share it across threads. `reply` decides
    /// *everything*, including what the executability control answers: a fixture that auto-resolved
    /// `{__typename}` could not express the one case that matters — an endpoint that refuses it too.
    fn gql_srv(
        reply: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let reply: Arc<dyn Fn(&str) -> (u16, String) + Send + Sync> = Arc::new(reply);
        // The accept loop owns its own handles: the caller keeps `log` to read afterwards.
        let (loop_log, loop_reply) = (log.clone(), reply.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (log, reply) = (loop_log.clone(), loop_reply.clone());
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len: usize = head
                        .lines()
                        .find_map(|x| {
                            x.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let n = s.read(&mut tmp).unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    // `min(len)`: a short read can leave fewer bytes buffered than the declared
                    // content length, and a fixture that panics on a torn write is not a verdict.
                    let have = (buf.len() - head_end).min(len);
                    let body = String::from_utf8_lossy(&buf[head_end..head_end + have]).to_string();
                    let query = serde_json::from_str::<Value>(&body)
                        .ok()
                        .and_then(|v| v.get("query").and_then(|q| q.as_str().map(str::to_string)))
                        .unwrap_or_default();
                    log.lock().unwrap().push(query.clone());
                    let (status, payload) = reply(&query);
                    let reason = if status == 200 { "OK" } else { "Bad Request" };
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = s.flush();
                });
            }
        });
        (base, log)
    }

    fn ctx_for(base: &str, nonprod: bool) -> Ctx {
        let mut qa = QaCtx::new(Roles::default(), None, None, nonprod);
        qa.rps = 100_000.0;
        Ctx {
            run_id: "graphql-test".into(),
            target: Target {
                kind: TargetKind::Web,
                raw: base.into(),
                path: None,
                image: None,
                url: Some(base.into()),
                openapi: None,
                host: None,
                apk: None,
                device: None,
            },
            profile: Profile::Standard,
            run_dir: std::env::temp_dir().join(format!("rh-gqltest-{}", std::process::id())),
            snapshot: None,
            facts: Default::default(),
            docker: crate::tools::Docker {
                available: false,
                mode: crate::tools::MountMode::Bind,
                cache_dir: std::env::temp_dir(),
            },
            cfg: Default::default(),
            error_lines: Default::default(),
            nonprod,
            qa: Some(qa),
        }
    }

    fn result_of(ctx: &Ctx, case_id: &str) -> TestResult {
        ctx.qa
            .as_ref()
            .unwrap()
            .with(|c| c.results.iter().find(|r| r.case_id == case_id).cloned())
            .unwrap_or_else(|| panic!("no result recorded for {case_id}"))
    }

    /// The decisive case: a refusal-shaped body and **no resolved executability control**. The
    /// pre-change code recorded `ResultStatus::Pass` here — that single status is what this asserts.
    /// The decisive case: a refusal-shaped body and **no resolved executability control**. The
    /// pre-change code recorded `ResultStatus::Pass` here — that single status is what this asserts.
    ///
    /// The fixture is a route discovery accepts as GraphQL (its body mentions `__typename`) whose
    /// executor resolves nothing: `{__typename}` comes back `null`. That is precisely the situation
    /// the old wording called "introspection is gracefully disabled", and it is also what an
    /// API-gateway 404 page, a `null`-body proxy timeout and a hardened server all look like.
    #[test]
    fn refusal_without_executability_control_is_not_evaluated_not_pass() {
        let (base, log) = gql_srv(|query| {
            if query.contains("IntrospectionQuery") {
                (
                    400,
                    r#"{"errors":[{"message":"Schema is not configured for introspection."}]}"#
                        .to_string(),
                )
            } else {
                (
                    200,
                    r#"{"data":{"__typename":null},"errors":[{"message":"context not available"}]}"#
                        .to_string(),
                )
            }
        });
        let ctx = ctx_for(&base, true);
        run(&ctx).unwrap();

        let r = result_of(&ctx, "graphql.introspection");
        assert_ne!(
            r.status,
            ResultStatus::Pass,
            "a refusal with no `{{__typename}}` control that resolved must never be a Pass; the \
             pre-change code reached its only no-schema branch and hardcoded Pass: actual was {:?}",
            r.actual
        );
        assert_eq!(r.status, ResultStatus::Blocked);
        assert!(
            r.actual.contains("Not Evaluated"),
            "the row must say it abstained, got: {}",
            r.actual
        );
        assert!(
            r.actual.contains("{__typename}"),
            "and name the signal that was missing, got: {}",
            r.actual
        );
        let asked = log.lock().unwrap().clone();
        assert!(
            asked.iter().any(|q| q.contains("IntrospectionQuery")),
            "the introspection probe did go out: {asked:?}"
        );
        assert_eq!(
            asked
                .iter()
                .filter(|q| q.contains("ExecutabilityControl"))
                .count(),
            1,
            "the control went out and failed to resolve — the abstention must be 'unresolved', \
             never 'never attempted': {asked:?}"
        );
    }

    /// Same refusal, but now the control resolves — and it is the *same body*, which is precisely
    /// why the control was obligatory: only the control separates a hardened server from a wrong
    /// path. With it, the conclusion is allowed, and it names the request that earned it.
    #[test]
    fn resolved_control_lets_the_engine_conclude_introspection_is_not_servable() {
        let (base, log) = gql_srv(|query| {
            if query.contains("IntrospectionQuery") {
                (
                    400,
                    r#"{"errors":[{"message":"Schema is not configured for introspection."}]}"#
                        .to_string(),
                )
            } else {
                (200, r#"{"data":{"__typename":"Query"}}"#.to_string())
            }
        });
        let ctx = ctx_for(&base, true);
        run(&ctx).unwrap();

        let r = result_of(&ctx, "graphql.introspection");
        assert_eq!(
            r.status,
            ResultStatus::Pass,
            "the control resolved, so this endpoint does execute queries; refusing the schema is \
             now an observation: {}",
            r.actual
        );
        assert!(r.actual.contains("Introspection Not Servable"));
        assert!(
            r.actual.contains("ExecutabilityControl"),
            "the claim has to cite the request that proved executability: {}",
            r.actual
        );
        let asked = log.lock().unwrap().clone();
        assert_eq!(
            asked
                .iter()
                .filter(|q| q.contains("ExecutabilityControl"))
                .count(),
            1,
            "one control per check, after the schema failed to arrive: {asked:?}"
        );
    }

    /// A server that hands over a schema keeps its existing behaviour byte for byte: pass, plus the
    /// production advisory. It must not be pushed into "not evaluated" by the new gate — doctrine
    /// forbids softening an observation into an abstention as much as the reverse.
    #[test]
    fn returned_schema_behaviour_is_unchanged_and_control_is_not_sent() {
        let schema = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"adminUsers"}]}]}}}"#;
        let (base, log) = gql_srv(|query| {
            if query.contains("IntrospectionQuery") {
                (200, schema.to_string())
            } else {
                // `__typename` in the reply is what makes discovery accept this route at all.
                (
                    200,
                    r#"{"data":{"__typename":"Query","adminUsers":[{"email":"a@b.c"}]}}"#
                        .to_string(),
                )
            }
        });
        let ctx = ctx_for(&base, true);
        run(&ctx).unwrap();

        let r = result_of(&ctx, "graphql.introspection");
        assert_eq!(r.status, ResultStatus::Pass);
        assert_eq!(
            r.actual, "Introspection query answered with valid GraphQL schema",
            "the text an operator compares across runs is the same one the schema branch always \
             wrote"
        );
        let asked = log.lock().unwrap().clone();
        assert_eq!(
            asked
                .iter()
                .filter(|q| q.contains("ExecutabilityControl"))
                .count(),
            0,
            "a schema is proof on its own; the control is only for silence: {asked:?}"
        );
    }

    /// MaxIntrospectionDepthRule-shaped 400: not a DoS, and not proof of a limit either. The old
    /// code's "Deep nesting handled safely: server correctly enforces query depth validation" PASS
    /// is the assertion that fails without this fix.
    #[test]
    fn depth_probe_claims_only_observable_effects() {
        let (base, _) = gql_srv(|query| {
            if query.contains("IntrospectionQuery") {
                (
                    200,
                    r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"kind":"OBJECT","name":"Query","fields":[{"name":"things"}]}]}}}"#
                        .to_string(),
                )
            } else if query.contains("ofType") {
                (
                    400,
                    r#"{"errors":[{"message":"Do not traverse an introspection query more than 10 levels. This is prevented to avoid potential cycle errors."}]}"#
                        .to_string(),
                )
            } else {
                (
                    200,
                    r#"{"data":{"__typename":"Query","things":[{"id":1},{"id":2}]}}"#.to_string(),
                )
            }
        });
        let ctx = ctx_for(&base, true);
        run(&ctx).unwrap();

        let r = result_of(&ctx, "graphql.query_depth.nesting_dos");
        assert_ne!(
            r.status,
            ResultStatus::Pass,
            "a validator rejection must not be scored as protection; the pre-change code recorded \
             Pass with \"Deep nesting handled safely\" here"
        );
        assert_eq!(r.status, ResultStatus::Blocked);
        assert!(r.actual.contains("Not Evaluated"), "{}", r.actual);
        assert!(
            r.actual
                .contains("no depth, complexity or token limit was measured"),
            "the row must say the limit was never measured, got: {}",
            r.actual
        );
        assert!(
            !r.actual.contains("correctly enforces"),
            "no leftover wording claiming a limit, got: {}",
            r.actual
        );
        assert!(
            !ctx.qa.as_ref().unwrap().with(|c| c
                .defects
                .iter()
                .any(|d| d.rule == "qa.graphql.deep_nesting_dos")),
            "abstention must not manufacture a defect either way"
        );
    }
}
