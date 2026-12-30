use std::time::Duration;

use super::auth::ResolvedAuth;
use super::builder::{RequestSpec, build_request};
use super::clients::{Clients, Followed, MAX_REDIRECTS, Seen};
use super::delete::{note_creation, out_req};
use crate::agent::budget::RunBudget;
use crate::agent::oracle;
use crate::agent::types::{PlannedCase, ProbeOracle, RedirectHop};

/// Output of sending one primary case along with any companion baseline/control/OAST probes.
pub struct ProbeOutcome {
    pub seen: Seen,
    pub chain: Vec<RedirectHop>,
    pub final_url: String,
    pub evidence: oracle::ProbeEvidence,
}

fn send_companion(
    clients: &Clients,
    target: &str,
    host: &str,
    budget: &mut RunBudget,
    template: &PlannedCase,
    payload: &str,
    auth: &ResolvedAuth,
) -> Result<oracle::ProbeSnapshot, String> {
    budget.take_request(host)?;
    let mut comp = template.clone();
    comp.payload = Some(payload.to_string());
    comp.probe_oracle = None;
    let spec = build_request(&comp, target)?;
    let req = out_req(&spec, auth.bearer.as_ref());
    let seen = clients.send_resolved(&req, auth)?;
    note_creation(&template.id, &spec, &seen);
    Ok(oracle::ProbeSnapshot {
        status: seen.status,
        body: seen.body,
        latency_ms: seen.latency_ms,
    })
}

/// Send a companion request whose **request headers** differ from the primary case's, everything
/// else identical.
///
/// [`send_companion`] varies the payload only, which is the right shape for every payload-driven
/// oracle and the wrong one for a header-driven class: the thing under test *is* a header, so the
/// baseline (header absent) and the wrong-value control must differ in their header block and not
/// in their body. Nothing else is re-derived — same component, same method, same transport, same
/// budget accounting — so the three requests are comparable in the only way the judgement needs.
/// The clone never carries the oracle: companions are evidence, never candidates for a verdict.
fn send_companion_headers(
    clients: &Clients,
    target: &str,
    host: &str,
    budget: &mut RunBudget,
    template: &PlannedCase,
    headers: Vec<(String, String)>,
    auth: &ResolvedAuth,
) -> Result<oracle::ProbeSnapshot, String> {
    budget.take_request(host)?;
    let mut comp = template.clone();
    comp.headers = headers;
    comp.probe_oracle = None;
    let spec = build_request(&comp, target)?;
    let req = out_req(&spec, auth.bearer.as_ref());
    let seen = clients.send_resolved(&req, auth)?;
    note_creation(&template.id, &spec, &seen);
    Ok(oracle::ProbeSnapshot {
        status: seen.status,
        body: seen.body,
        latency_ms: seen.latency_ms,
    })
}

/// Replace every callback placeholder in `spec` with a live OAST token URL.
///
/// The same placeholder legitimately appears in two different encodings: raw in a body or
/// header, and percent-encoded once it has been spliced into a query string by the case
/// builder. Both have to be rewritten, otherwise the token never leaves this process and
/// the "no callback" answer the judge turns into a confident *Refuted* is an artefact of
/// this function rather than evidence about the target. The second return value is `true`
/// when the placeholder is still present afterwards — the caller reports that honestly
/// instead of letting it pose as a clean result.
pub(super) fn substitute_oast_spec(
    spec: &RequestSpec,
    placeholder: &str,
    cb_url: &str,
) -> (RequestSpec, bool) {
    let mut s = spec.clone();
    let mut residual = false;
    if !placeholder.is_empty() {
        let mut encoded = reqwest::Url::parse("http://localhost/").ok();
        let cb_enc = if let Some(ref mut u) = encoded {
            u.query_pairs_mut().append_pair("u", cb_url);
            u.query()
                .and_then(|q| q.strip_prefix("u="))
                .unwrap_or(cb_url)
                .to_string()
        } else {
            cb_url.to_string()
        };
        // `urlencode` is the exact encoding the builder applied to query payloads, so
        // re-deriving the placeholder under it finds markers hiding inside the URL.
        let ph_enc = crate::agent::exploit::probe::urlencode(placeholder);
        s.url = s.url.replace(placeholder, &cb_enc);
        if ph_enc != placeholder {
            s.url = s.url.replace(&ph_enc, &cb_enc);
        }
        if let Some((_, ref mut b)) = s.body {
            *b = b.replace(placeholder, cb_url);
        }
        for (_, v) in &mut s.extra_headers {
            *v = v.replace(placeholder, cb_url);
        }
        // The honest test is about the token, not the placeholder: if no part of the
        // request that goes out carries the callback URL, nothing armed will ever ring.
        residual = !(s.url.contains(&cb_enc)
            || s.body.as_ref().is_some_and(|(_, b)| b.contains(cb_url))
            || s.extra_headers.iter().any(|(_, v)| v.contains(cb_url)));
    }
    (s, residual)
}

/// Send the primary request for `case` plus any companion baseline, control, or OAST wait required
/// by `case.probe_oracle`. Assumes the caller already budgeted the primary request.
pub fn send_with_probe_oracle(
    clients: &Clients,
    target: &str,
    host: &str,
    budget: &mut RunBudget,
    case: &PlannedCase,
    spec: &RequestSpec,
    auth: &ResolvedAuth,
    follow_redirects: bool,
    oast: Option<&crate::agent::oast::OastCollector>,
) -> Result<ProbeOutcome, String> {
    let mut evidence = oracle::ProbeEvidence::default();
    let mut active_spec_owned: Option<RequestSpec> = None;
    let mut oast_token: Option<(String, u64)> = None;

    match &case.probe_oracle {
        Some(ProbeOracle::BooleanDiff {
            baseline_payload, ..
        })
        | Some(ProbeOracle::TimeDelay {
            baseline_payload, ..
        }) => {
            if let Ok(snap) =
                send_companion(clients, target, host, budget, case, baseline_payload, auth)
            {
                evidence.baseline = Some(snap);
            }
        }
        Some(ProbeOracle::GraphqlIntrospection
        | ProbeOracle::GraphqlSchemaDisclosure { .. }
        | ProbeOracle::GraphqlFieldAuthority) => {
            // Executability control, sent *before* the probe so it cannot be influenced by it: an
            // endpoint that answers `{__typename}` with a non-null `data` has demonstrated that it
            // parses GraphQL here, which is the only thing that turns "no schema came back" into
            // evidence about introspection rather than silence. Sent through the normal transport so
            // verification replays it byte-for-byte.
            if let Ok(snap) = send_companion(
                clients,
                target,
                host,
                budget,
                case,
                r#"{"query":"{__typename}"}"#,
                auth,
            ) {
                evidence.control = Some(snap);
            }
        }
        Some(ProbeOracle::DefaultSecretDifferential {
            header_name,
            wrong_value,
            ..
        }) => {
            // The three observations, in the order that cannot be influenced by the credential:
            // first the unauthenticated baseline (case headers minus the candidate header), then
            // the wrong-value control (same header, mutated literal). Both go through the normal
            // transport, so k-replay can repeat the exact pair byte-for-byte. The primary request
            // — sent by the shared path below — is the one carrying the vendor's published default.
            let others: Vec<(String, String)> = case
                .headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case(header_name))
                .cloned()
                .collect();
            if let Ok(snap) =
                send_companion_headers(clients, target, host, budget, case, others.clone(), auth)
            {
                evidence.baseline = Some(snap);
            }
            let mut control_headers = others;
            control_headers.push((header_name.clone(), wrong_value.clone()));
            if let Ok(snap) =
                send_companion_headers(clients, target, host, budget, case, control_headers, auth)
            {
                evidence.control = Some(snap);
            }
        }
        Some(ProbeOracle::OastCallback {
            placeholder,
            wait_ms,
            ..
        }) => {
            if let Some(col) = oast {
                let (tok, cb_url) = col.issue_token();
                let (substituted, residual) = substitute_oast_spec(spec, placeholder, &cb_url);
                active_spec_owned = Some(substituted);
                if residual {
                    // The token never reached the wire, so sitting around waiting for a
                    // callback would only be theatre. Say so instead of answering.
                    evidence.oast_placeholder_unsubstituted = true;
                } else if !col.target_can_reach(host) {
                    // Same reasoning one level up: we advertised a listener the target cannot
                    // dial, so waiting is theatre and "no callback" would be a false negative.
                    // The request is still sent with a real token (the response itself is
                    // evidence), but the callback oracle is reported as not evaluated.
                    evidence.oast_unreachable = Some(format!(
                        "callback was advertised at `{}`, which `{host}` cannot reach: an \
                         outbound request from this target could not have been observed",
                        col.base_url()
                    ));
                } else if !col.channel_healthy() {
                    // A remote collector we cannot read: silence says nothing about the target, so it
                    // must not turn into "no callback received". Same rule as an unreachable address,
                    // one layer up the stack. No token is armed -- there is nothing to listen with,
                    // so the issued token is dropped rather than waited on.
                    let _ = tok;
                    evidence.oast_unavailable = true;
                } else {
                    oast_token = Some((tok, (*wait_ms).min(2000)));
                }
            } else {
                evidence.oast_unavailable = true;
            }
        }
        _ => {}
    }

    let send_spec = active_spec_owned.as_ref().unwrap_or(spec);
    let req = out_req(send_spec, auth.bearer.as_ref());
    let Followed {
        seen,
        chain,
        final_url,
    } = if follow_redirects {
        clients
            .send_following_resolved(&req, auth, MAX_REDIRECTS, &mut || budget.take_request(host))?
    } else {
        clients.send_resolved(&req, auth).map(|seen| Followed {
            seen,
            chain: vec![],
            final_url: send_spec.url.clone(),
        })?
    };

    if let Some(ProbeOracle::BooleanDiff { false_payload, .. }) = &case.probe_oracle
        && let Ok(snap) = send_companion(clients, target, host, budget, case, false_payload, auth)
    {
        evidence.control = Some(snap);
    }
    if let Some(ProbeOracle::GraphqlSchemaDisclosure {
        resolve_template, ..
    }) = &case.probe_oracle
    {
        // The second half of the proof, sent *because of* what the primary response leaked. One
        // request per suggested name rather than one query asking for all of them: GraphQL validates
        // a whole document before executing any of it, so a single name that needs a sub-selection
        // would null the entire combined query and erase a proof that was actually available. The
        // cap keeps a chatty diagnostic from spending the run's budget on guesses.
        for name in oracle::graphql::suggested_fields(&seen.body)
            .into_iter()
            .take(oracle::graphql::RESOLVE_MAX_ATTEMPTS)
        {
            let Some(payload) = oracle::graphql::resolve_payload(resolve_template, &name) else {
                continue;
            };
            // Budget exhaustion is not a verdict, so it is simply not recorded: the oracle reports
            // "no resolve request was built or recorded", which is the truth the reader needs.
            if let Ok(snap) = send_companion(clients, target, host, budget, case, &payload, auth) {
            if let Ok(snap) = send_companion(clients, target, host, budget, case, &payload, auth) {
                evidence.graphql_resolve.push((name, snap));
            }
        }
    }
    if let Some(ProbeOracle::GraphqlFieldAuthority) = &case.probe_oracle {
        // The field-authority probe rewrites the primary case's payload to a batch containing
        // one opener field (F_ok) and one gated field (F_no) discovered from the target's own
        // introspection schema. The executor sends:
        // 1. evidence.baseline = send_companion {"query":"{__schema{queryType{fields{name}}}}"}
        // 2. Solo probes for each field name until F_ok (non-null data) and F_no (authz refusal)
        // 3. evidence.control = the F_no solo companion (the refusal evidence)
        // 4. Primary body (active_spec_owned): JSON ARRAY [{"query":"{rhA:F_ok}"},{query:"{rhB:F_no}"}]
        
        // Step 1: Get field names from introspection baseline
        let field_names = {
            let mut names = Vec::new();
            if let Some(baseline) = &evidence.baseline {
                if let Some(value) = oracle::graphql::parse(&baseline.body) {
                    // Try __schema.queryType.fields
                    if let Some(fields) = value.pointer("/data/__schema/queryType/fields").and_then(|f| f.as_array()) {
                        for field in fields {
                            if let Some(name) = field.get("name").and_then(|n| n.as_str()) {
                                if !names.contains(&name.to_string()) {
                                    names.push(name.to_string());
                                }
                            }
                        }
                    }
                    // Try __type.fields (for __type queries)
                    if let Some(fields) = value.pointer("/data/__type/fields").and_then(|f| f.as_array()) {
                        for field in fields {
                            if let Some(name) = field.get("name").and_then(|n| n.as_str()) {
                                if !names.contains(&name.to_string()) {
                                    names.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
            names
        };
        
        // Step 2: If we have <2 names, send executability control and leave primary un-rewritten
        if field_names.len() < 2 {
            // The executability control was already sent in the match above
            // Leave primary un-rewritten - judge will return Inconclusive
        } else {
            // Step 3: Solo probes until we find F_ok and F_no
            let mut f_ok: Option<String> = None;
            let mut f_no: Option<String> = None;
            let mut f_no_snap: Option<ProbeSnapshot> = None;
            
            // Cap at 4 total solo probes (as per GRAPHQL_ENDPOINT_CAP)
            let max_probes = 4;
            let mut probes_sent = 0;
            
            for name in field_names.iter().take(max_probes) {
                if probes_sent >= max_probes {
                    break;
                }
                
                let payload = format!(r#"{{"query":"{{ {} }}"}}"#, name);
                if let Ok(snap) = send_companion(clients, target, host, budget, case, &payload, auth) {
                    probes_sent += 1;
                    
                    // Check if this is F_ok (non-null data)
                    if f_ok.is_none() {
                        if let Some(value) = oracle::graphql::parse(&snap.body) {
                            if value.get("data").and_then(|d| d.get(name)).is_some_and(|v| !v.is_null()) {
                                f_ok = Some(name.clone());
                            }
                        }
                    }
                    
                    // Check if this is F_no (authz refusal with null data)
                    if f_no.is_none() && f_ok.is_some() {
                        if let Some(value) = oracle::graphql::parse(&snap.body) {
                            let data_null = value.get("data").is_some_and(|d| d.is_null());
                            let has_authz_error = value.get("errors")
                                .and_then(|e| e.as_array())
                                .is_some_and(|errs| {
                                    errs.iter().any(|err| {
                                        err.get("message")
                                            .and_then(|m| m.as_str())
                                            .is_some_and(|msg| {
                                                let lower = msg.to_ascii_lowercase();
                                                lower.contains("missing scope")
                                                    || lower.contains("unauthorized")
                                                    || lower.contains("forbidden")
                                                    || lower.contains("not authorized")
                                            })
                                    })
                                });
                            
                            if data_null && has_authz_error {
                                f_no = Some(name.clone());
                                f_no_snap = Some(snap);
                            }
                        }
                    }
                }
            }
            
            // Step 4: If we found both F_ok and F_no, rewrite the primary
            if let (Some(ok_name), Some(no_name), Some(no_snap)) = (f_ok, f_no, f_no_snap) {
                evidence.control = Some(no_snap);
                
                // Build the batch payload
                let batch_payload = format!(
                    r#"[{{"query":"{{ rhA: {} }}"}},{{"query":"{{ rhB: {} }}"}}]"#,
                    ok_name, no_name
                );
                active_spec_owned = Some(batch_payload);
            }
            // Otherwise leave primary un-rewritten - judge will return Inconclusive
        }
    }
    if let (Some((tok, wait_ms)), Some(col)) = (oast_token, oast)
            }
        }
    }
    if let (Some((tok, wait_ms)), Some(col)) = (oast_token, oast)
        && let Some(hit) = col.wait_for_hit(&tok, Duration::from_millis(wait_ms))
    {
        evidence.oast_hit = true;
        evidence.oast_detail = Some(hit.summary());
    }

    Ok(ProbeOutcome {
        seen,
        chain,
        final_url,
        evidence,
    })
}
