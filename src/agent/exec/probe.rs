use std::time::Duration;

use super::auth::ResolvedAuth;
use super::builder::{RequestSpec, build_request};
use super::clients::{Clients, Followed, MAX_REDIRECTS, Seen};
use super::delete::{note_creation, out_req};
use crate::agent::budget::RunBudget;
use crate::agent::exec::ajp;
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

/// One captured leg of the key-scope differential: everything `oracle::cache::KeyScopeProbe` needs
/// per leg, assembled from a live response. `Default` is the shape of a leg that never completed —
/// status 0, empty body, `Silent` hit — which the judge never reads, because a `Some` `transport`
/// on the assembled probe blocks every byte comparison first.
#[derive(Debug, Clone, Default)]
struct CacheLeg {
    status: u16,
    body: String,
    hit: oracle::cache::CacheHit,
    truncated: bool,
    /// Whether this leg's own `Cache-Control` permits a *shared* cache to hold it. The key-scope
    /// claim is about what the next visitor is served, so a leg that says `private`/`no-store`/
    /// `no-cache` cannot carry it whatever its headers claimed about a hit.
    storable: bool,
}

/// Send a companion request and keep what a *cache* judgement needs: status, body, the
/// header-derived [`oracle::CacheHit`], and whether the transport truncated the body.
///
/// [`send_companion`] returns a `ProbeSnapshot`, which deliberately carries no headers — every
/// other oracle judges status and body alone. The key-scope differential cannot work that way: the
/// whole question is whether an identical answer arrived *from a cache entry*, and the only place
/// that is written is the header block (`x-cache`, `age`, `x-cache-hits`). So this leg helper
/// reduces the headers through [`oracle::cache::interpret_headers`] at capture time and keeps a
/// dedicated leg record, rather than widening `ProbeSnapshot` for one class's benefit.
///
/// `payload` of `None` sends the route exactly as planned with no buster at all, which is the
/// differential's negative control: for a case whose component carries no query string,
/// `build_request` appends nothing, so the control is a bare path.
fn send_cache_leg(
    clients: &Clients,
    target: &str,
    host: &str,
    budget: &mut RunBudget,
    template: &PlannedCase,
    payload: Option<&str>,
    auth: &ResolvedAuth,
) -> Result<CacheLeg, String> {
    budget.take_request(host)?;
    let mut comp = template.clone();
    comp.payload = payload.map(str::to_string);
    comp.probe_oracle = None;
    let spec = build_request(&comp, target)?;
    let req = out_req(&spec, auth.bearer.as_ref());
    let seen = clients.send_resolved(&req, auth)?;
    note_creation(&template.id, &spec, &seen);
    let hit = oracle::cache::interpret_headers(
        seen.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    );
    let storable = oracle::cache::shared_storage_permitted(
        seen.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    );
    Ok(CacheLeg {
        status: seen.status,
        body: seen.body,
        hit,
        truncated: seen.truncated,
        storable,
    })
}

/// Copy `spec` with a different request body, everything else byte-identical.
///
/// The field-authority arm has to send the *same* request the planner built — same URL, same method,
/// same headers, same auth scheme — with one different payload. Rebuilding the spec from the case
/// would re-derive the query string and the content type from the case's fields, so the request the
/// judge grades would not be the one discovery armed; cloning and swapping the body is the only way
/// to keep the two identical. A method with no body slot cannot carry a batch, which is reported as
/// "not rewritable" rather than silently sending nothing.
fn rewrite_payload(spec: &RequestSpec, body: &str) -> Option<RequestSpec> {
    let mut s = spec.clone();
    let (content_type, _) = s.body.take()?;
    s.body = Some((content_type, body.to_string()));
    Some(s)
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
        Some(ProbeOracle::GraphqlIntrospection | ProbeOracle::GraphqlSchemaDisclosure { .. }) => {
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
        Some(ProbeOracle::GraphqlFieldAuthority) => {
            // The one arm that rewrites the case's own payload before it is sent, so everything it
            // learns has to be gathered here — the shared primary send a few lines below is what
            // carries the batch. An arm placed *after* that send would compose a body that never
            // reaches the wire and the judge would grade the planner's placeholder instead of a
            // batch, which is precisely the bug this rewrite fixes.
            //
            // Leg 0 — executability, sent first and never overwritten below: an endpoint that
            // resolves `{__typename}` proved it runs GraphQL, which is the only thing that turns a
            // later refusal into an *authorization* decision rather than "nothing executes here".
            // (`{__typename}` is queried as a field of the root type, so the document is valid on a
            // schema whose fields are all objects — unlike a bare `{}`, which fails validation.)
            if let Ok(snap) = send_companion(
                clients,
                target,
                host,
                budget,
                case,
                r#"{"query":"{ __typename }"}"#,
                auth,
            ) {
                evidence.control = Some(snap);
            }

            // Leg 1 — the field names, from the target's own schema. Hard-coding them would measure
            // the fixture rather than the class, so discovery is the only source.
            'discovery: {
                let names = send_companion(
                    clients,
                    target,
                    host,
                    budget,
                    case,
                    oracle::graphql::FIELD_AUTHORITY_SCHEMA_QUERY,
                    auth,
                )
                .ok()
                .and_then(|snap| {
                    // The schema answer is recorded as the baseline whatever it contains: the judge
                    // reports "schema exposes <2 names" from this very snapshot, so an empty schema that
                    // was never recorded would be indistinguishable from a run that never asked.
                    let names = oracle::graphql::parse(&snap.body)
                        .map(|v| oracle::graphql::schema_field_names(&v));
                    evidence.baseline = Some(snap);
                    names
                });
                let Some(names) = names.filter(|n| n.len() >= 2) else {
                    // Fewer than two names, or no schema at all: nothing to pair, so the primary payload
                    // is left exactly as planned and the judge reports "schema exposes <2 names".
                    break 'discovery;
                };

                // Leg 2 — one solo request per candidate name, in schema order, capped: each answer is
                // classified by the oracle's own function so the executor and the judge can never
                // disagree about what "readable" and "refused" mean. Entries land in `graphql_resolve`
                // because that is where the judge reads the pair (and its refusal text) from.
                let mut probed: Vec<(String, oracle::graphql::FieldProbe)> = Vec::new();
                for name in names
                    .iter()
                    .take(oracle::graphql::FIELD_AUTHORITY_PROBE_CAP)
                {
                    // A budget refused here is not a verdict: whatever pair the run did manage to
                    // probe is still judged, and the missing legs are reported as missing.
                    let Some(payload) = oracle::graphql::field_authority_solo_payload(name) else {
                        continue;
                    };
                    let Ok(snap) =
                        send_companion(clients, target, host, budget, case, &payload, auth)
                    else {
                        continue;
                    };
                    // Responses are keyed BY FIELD NAME because these queries send no alias — reading
                    // them under some other key is the mismatch that made the previous revision blind.
                    let seen = oracle::graphql::classify_field_probe(name, &snap.body);
                    probed.push((name.clone(), seen));
                    evidence.graphql_resolve.push((name.clone(), snap));
                }

                // Leg 3 — choose the pair. Schema order is *not* the batch order and must not be
                // allowed to veto the test: the opener goes first because that is what the defect
                // depends on, whatever position either field had in the introspection answer. So: the
                // first readable name, and the first gated name anywhere after it, falling back to the
                // first gated name before it.
                let readable_at = probed
                    .iter()
                    .position(|(_, v)| *v == oracle::graphql::FieldProbe::Readable);
                let gated_at = readable_at.and_then(|r| {
                    (r + 1..probed.len())
                        .find(|&i| matches!(probed[i].1, oracle::graphql::FieldProbe::Gated(_)))
                        .or_else(|| {
                            (0..r).find(|&i| {
                                matches!(probed[i].1, oracle::graphql::FieldProbe::Gated(_))
                            })
                        })
                });
                // A pair exists => compose it and let the shared primary send below carry it.
                let pair = readable_at.zip(gated_at).and_then(|(r, g)| {
                    oracle::graphql::field_authority_batch_payload(&probed[r].0, &probed[g].0)
                });
                if let Some(batch) = pair {
                    active_spec_owned = rewrite_payload(spec, &batch);
                }
                // Any other combination leaves the primary un-rewritten on purpose: sending a batch the
                // evidence cannot attribute would invite the judge to read an unrelated reply as a
                // bypass, and `spec` is the planner's `{__typename}` placeholder, which cannot leak.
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
        // Ghostcat (CVE-2020-1938): AJP is a raw side channel on a different port than the HTTP
        // target, so the three legs go over a bare TCP socket, not this function's HTTP clients.
        // The case still names the HTTP URL (budgeting, logging, and the transport's own primary
        // request), but the differential itself is three AJP forward requests to
        // `<target's host>:port`. Each leg is exactly one request, charged like
        // `send_companion`, and is never re-sent. The forward request's `uri`/`query` are the
        // case's serve path for every leg, so the include attribute is the only variable:
        // baseline carries none, the control carries the serve path itself (it must NOT leak —
        // it pins that the probe shape, not the endpoint, is what differs), and the primary
        // carries `probe_path`, the protected resource. Budget-exhausted legs are recorded as
        // such (transport note) rather than left `None`: the judge refuses to attribute a
        // differential it only half-measured.
        Some(ProbeOracle::GhostcatDifferential { probe_path, port }) => {
            let Ok(url) = reqwest::Url::parse(target) else {
                return Err(
                    "ghostcat probe: the target is not an http(s) URL; no host to connect to"
                        .into(),
                );
            };
            let host = url.host_str().unwrap_or("").to_string();
            // Serve path: the primary URL's path (query stripped) — the forward's `uri`.
            let serve = reqwest::Url::parse(&spec.url)
                .map(|u| u.path().to_string())
                .ok()
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| {
                    spec.path
                        .split('?')
                        .next()
                        .filter(|p| !p.is_empty())
                        .map(std::string::ToString::to_string)
                        .unwrap_or_else(|| "/".to_string())
                });
            let mut ev = ajp::AjpEvidence::default();
            let mut legs = |attributes: Vec<(String, String)>| {
                send_ghostcat_leg(budget, host.clone(), *port, &serve, attributes)
            };
            ev.baseline = Some(legs(vec![]).unwrap_or(ajp::AjpLeg {
                transport: Some("baseline leg not recorded".into()),
                ..Default::default()
            }));
            ev.control = Some(
                legs(ajp::include_attrs(&serve, &serve)).unwrap_or(ajp::AjpLeg {
                    transport: Some("control leg not recorded".into()),
                    ..Default::default()
                }),
            );
            ev.primary = Some(legs(ajp::include_attrs(&serve, probe_path)).unwrap_or(
                ajp::AjpLeg {
                    transport: Some("primary leg not recorded".into()),
                    ..Default::default()
                },
            ));
            evidence.ghostcat = Some(ev);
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
                evidence.graphql_resolve.push((name, snap));
            }
        }
    }
    if let Some(ProbeOracle::CacheKeyScope) = &case.probe_oracle {
        // The primary request *is* buster leg A. The two companion legs can only be sent after it:
        // buster B is the leg that must be answered *from the entry A just populated*, so sending
        // it first (or concurrently) would test nothing. A failed leg becomes a `transport` note
        // rather than a placeholder — `key_scope_verdict` refuses to read byte fields under one.
        let buster_b = format!("rh{:08x}", rand::random::<u32>());
        let leg_b = send_cache_leg(clients, target, host, budget, case, Some(&buster_b), auth);
        let leg_c = send_cache_leg(clients, target, host, budget, case, None, auth);
        let transport = match (&leg_b, &leg_c) {
            (Ok(_), Ok(_)) => None,
            (Err(a), Ok(_)) => Some(format!(
                "the second cache-buster leg did not complete: {a}; a key claim needs both \
                 busters and the control"
            )),
            (Ok(_), Err(b)) => Some(format!(
                "the unparameterised control leg did not complete: {b}; the buster pair alone \
                 cannot say what a key excludes"
            )),
            (Err(a), Err(b)) => Some(format!(
                "neither companion leg completed: buster: {a}; control: {b}"
            )),
        };
        let (leg_b, leg_c) = (leg_b.unwrap_or_default(), leg_c.unwrap_or_default());
        evidence.key_scope = Some(oracle::cache::KeyScopeProbe {
            buster_a_body: seen.body.clone(),
            buster_a_hit: oracle::cache::interpret_headers(
                seen.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            ),
            buster_a_status: seen.status,
            buster_b_body: leg_b.body,
            buster_b_hit: leg_b.hit,
            buster_b_status: leg_b.status,
            unparameterised_body: leg_c.body,
            unparameterised_hit: leg_c.hit,
            unparameterised_status: leg_c.status,
            legs_truncated: seen.truncated || leg_b.truncated || leg_c.truncated,
            b_shared_storable: leg_b.storable,
            transport,
        });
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

/// One leg of the Ghostcat differential, sent over a raw TCP socket and recorded.
/// A leg the budget refused is still recorded, with its own note: the judge must be able
/// to tell "the budget refused this leg" from "the target refused the request" — conflating
/// the two turns a budget refusal into a false "patched default" reading.
fn send_ghostcat_leg(
    budget: &mut RunBudget,
    host: String,
    port: u16,
    serve: &str,
    attributes: Vec<(String, String)>,
) -> Option<ajp::AjpLeg> {
    if let Err(m) = budget.take_request(&host) {
        return Some(ajp::AjpLeg {
            transport: Some(format!("budget refused: {m} (this leg was not sent)")),
            ..Default::default()
        });
    }
    let req = ajp::ForwardRequest {
        method: 0x02, // GET
        uri: serve.to_string(),
        query_string: serve.to_string(),
        port,
        attributes,
        secret: None,
    };
    Some(ajp::leg_from_io(&ajp::send_forward(&host, port, &req)))
}
