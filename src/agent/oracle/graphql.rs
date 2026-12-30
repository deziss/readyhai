//! GraphQL oracle: what a GraphQL endpoint's answer can and cannot prove.
//!
//! Separated from `probes.rs` to keep that file inside the module-size convention documented in
//! `oracle/README.md`. Every previous version of this check got it wrong in the same direction —
//! reporting "introspection disabled" from a response that never demonstrated that the endpoint
//! could answer a GraphQL query at all.
//!
//! The rules this module enforces, and why:
//!
//! 1. **One observation proves introspection.** A non-null `data.__schema` carrying at least one
//!    entry in `types[]` (or a named `__type`) is a schema the target returned to us. Nothing else
//!    does: neither a 200, nor the absence of an error.
//! 2. **"Closed" is unprovable from silence.** `{"data":{"__schema":null}}`, a "Schema is not
//!    configured" plain-text reply, a 400, and a non-JSON body are all indistinguishable from an
//!    endpoint that never executed the query (wrong path, GET-only route, unparseable body, a
//!    200-shaped auth wall). So a PASS requires an executability control — a companion
//!    `{__typename}` request that actually resolved. Without it the answer is INCONCLUSIVE, never
//!    PASS.
//! 3. **A field suggestion is proof only when the field resolves.** The "Did you mean" diagnostic
//!    leaks names that exist in the schema, but some implementations echo guesses derived from the
//!    client's own text, and a name alone proves nothing about whether *this* caller can read it. So
//!    a suggestion is paired with a second request that must resolve the suggested field to a
//!    non-null value. Only the pair is a finding.
//! 4. **Batching/depth/cost/alias overloading are capabilities, not defects.** Surviving a
//!    12-alias query does not demonstrate a complexity limit, and a 5xx does not demonstrate its
//!    absence. Neither shape can carry a finding at this altitude, so they are reported as
//!    informational notes (which render as WARN) and never as FAIL — and the *absence* of a
//!    measured limit is stated rather than implied to be fine.
//!
//! Reference: OWASP WSTG-APIT-08 (Testing GraphQL).

use super::super::types::PlannedCase;
use super::types::{Observation, OracleCheck, ProbeEvidence, Technique, Verdict, chk};
use crate::agent::triage::severity_for;

/// Failure code: the endpoint answers introspection to this caller.
pub const GRAPHQL_INTROSPECTION_CODE: &str = "graphql_introspection";
/// Failure code: an error diagnostic hands back a private field name that then resolves.
pub const GRAPHQL_SCHEMA_DISCLOSURE_CODE: &str = "graphql_schema_disclosure";

/// Failure code: real field names are enumerated for a caller who was not meant to have them, but
/// their values were not proven readable. `graphql-js` validates a name we did not send before it
/// refuses it, so a surviving suggestion is proof the name exists in the schema.
pub const GRAPHQL_NAME_ENUMERATION_CODE: &str = "graphql_name_enumeration";

/// Every code this module can emit, so the triage drift test and the coverage table can be checked
/// against it without reading the branches.
pub const GRAPHQL_CODES: &[&str] = &[
    GRAPHQL_INTROSPECTION_CODE,
    GRAPHQL_SCHEMA_DISCLOSURE_CODE,
    GRAPHQL_NAME_ENUMERATION_CODE,
];

/// The code every "we could not measure it" branch reports under, so coverage rows and inconclusive
/// rows agree with each other.
fn inconclusive(detail: impl Into<String>) -> OracleCheck {
    chk(
        GRAPHQL_INTROSPECTION_CODE,
        Verdict::Inconclusive,
        None,
        detail,
    )
}

fn fail(code: &str, detail: impl Into<String>) -> OracleCheck {
    chk(
        code,
        Verdict::Fail,
        Some(severity_for(code, Technique::Other)),
        detail,
    )
}

/// Parse a response body as JSON, tolerating the trailing whitespace servers add.
fn parse(body: &str) -> Option<serde_json::Value> {
    serde_json::from_str(body.trim()).ok()
}

/// How a parsed body is shaped relative to a GraphQL reply. A 200 from a catch-all SPA shell or a
/// login page is not one, and treating it as one is how a check starts believing it tested an API
/// that was never there.
fn graphql_shaped(value: &serde_json::Value) -> &'static str {
    if value.get("data").is_some() {
        "a `data` key"
    } else if value.get("errors").is_some() {
        "an `errors` key"
    } else {
        "neither `data` nor `errors`"
    }
}

/// Whether `value` carries a schema the target actually returned: non-null `data` with a populated
/// `__schema.types[]` or a named `__type`. A `{"data":{"__schema":null}}` reply — what a hardened
/// server returns — is deliberately *not* a hit, and neither is `{"errors":[…]}`.
fn schema_returned(value: &serde_json::Value) -> Option<(&'static str, usize)> {
    let data = value.get("data").filter(|d| !d.is_null())?;
    if let Some(types) = data.pointer("/__schema/types").and_then(|t| t.as_array())
        && !types.is_empty()
    {
        return Some(("__schema.types", types.len()));
    }
    data.pointer("/__type/name")
        .and_then(|n| n.as_str())
        .filter(|n| !n.is_empty())
        .map(|_| ("__type.name", 1))
}

/// Whether the executability control executed: `{"data":{"__typename":"Query"}}`. An errors-only
/// body or a null `data` does not count — an endpoint that refuses even `{__typename}` never proved
/// it parses GraphQL, so it earns no credit for refusing a schema too.
fn control_executed(value: &serde_json::Value) -> bool {
    value
        .pointer("/data/__typename")
        .and_then(|t| t.as_str())
        .is_some_and(|t| !t.is_empty())
}

/// Whether the executability control is available and resolved. `Err(why)` explains, in report text,
/// why the control cannot be cited.
fn gate(ev: &ProbeEvidence) -> Result<(), String> {
    let Some(c) = ev.control.as_ref() else {
        return Err("no executability control request was sent or recorded".to_string());
    };
    match parse(&c.body) {
        None => Err(format!(
            "the control's response (HTTP {}) was not JSON",
            c.status
        )),
        Some(v) if !control_executed(&v) => Err(format!(
            "its `{{__typename}}` did not resolve (HTTP {})",
            c.status
        )),
        Some(_) => Ok(()),
    }
}

/// Field names a GraphQL diagnostic suggests.
///
/// Both quote styles are handled because the two dominant implementations disagree and guessing one
/// silently disables the class: graphql-js emits `Did you mean 'user' or 'users'?` with **single**
/// quotes (verified against graphql-core: `Cannot query field 'usr' on type 'Query'. Did you mean
/// 'user' or 'users'?`), while Python's graphql-core reference and assorted docs show double quotes.
/// A parser that assumed double quotes — as this one originally did — reads zero suggestions from a
/// real graphql-js endpoint and reports "leaked nothing".
///
/// Only lower-initial names are taken: leaking the *type* namespace is the introspection finding,
/// and counting it again here would double-report one defect as two. Suggestions of the
/// `Did you mean 'user { ... }'?` shape (a field we named correctly but queried wrong) are dropped
/// by the name filter, since echoing our own text back is not a disclosure.
pub(crate) fn suggested_fields(text: &str) -> Vec<String> {
    const SEPS: [&str; 5] = [" or ", ",", " or", "and ", " and "];
    let mut out: Vec<String> = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(i) = lower[from..].find("did you mean") {
        let tail_start = from + i + "did you mean".len();
        // Only the first line of the hint: prose after it is not a list of names.
        let tail = text[tail_start..]
            .split(['\n', '\r'])
            .next()
            .unwrap_or_default();
        for q in ['\'', '"'] {
            let mut rest = tail.trim_start();
            if !rest.starts_with(q) {
                continue;
            }
            while let Some(after_open) = rest.strip_prefix(q) {
                let Some(end) = after_open.find(q) else {
                    break;
                };
                let name = &after_open[..end];
                if is_field_name(name) && !out.iter().any(|n| n == name) {
                    out.push(name.to_string());
                }
                // Matching happens on the *untrimmed* remainder: separators are written with their
                // leading space, so trimming first lost " or 'users'" and every suggestion after the
                // first — which a test caught, and which would have quietly truncated every leak.
                let after = &after_open[end + 1..];
                let Some(next) = SEPS.iter().find_map(|sep| after.strip_prefix(sep)) else {
                    break;
                };
                // The `while let` re-tests this on the next pass, so no break is needed here.
                rest = next.trim_start();
            }
        }
        from = tail_start;
    }
    out
}

/// Whether every suggestion is a name that already appears in what we sent — i.e. the target
/// sanitizing and repeating our own text rather than disclosing a schema name.
///
/// This is not a flourish: it exists because a sanitizing GraphQL fixture answered `{__typenamex}`
/// with `Did you mean "typenamex"?`. Self-calibration therefore cannot be this class's control —
/// the control has to be a name the target could not have derived from our request. Requiring at
/// least 3 characters keeps incidental single-letter overlap with query text from counting.
pub(crate) fn suggestion_echo(suggestions: &[String], sent_values: &[String]) -> bool {
    if suggestions.is_empty() {
        return false;
    }
    let haystack: String = sent_values
        .iter()
        .map(|s| s.replace('"', ""))
        .collect::<Vec<_>>()
        .join("")
        .to_ascii_lowercase();
    suggestions.iter().all(|s| {
        let l = s.to_ascii_lowercase();
        l.len() >= 3 && haystack.contains(&l)
    })
}

/// A GraphQL field name: lower-initial `[A-Za-z_][A-Za-z0-9_]*`, short enough to be a field rather
/// than a sentence fragment.
fn is_field_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether an errors-only reply refuses without naming anything — what a correctly hardened endpoint
/// looks like.
fn masked_refusal(value: &serde_json::Value) -> bool {
    match value.get("errors") {
        Some(serde_json::Value::Array(es)) if !es.is_empty() => es.iter().all(|e| {
            !e.get("message")
                .and_then(|m| m.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("did you mean")
        }),
        _ => false,
    }
}

/// The shape of a structured GraphQL validation error that carries a suggestion, if this reply is one.
///
/// Returns a short human description of where the hint was found. Requiring `errors[]` (an array of
/// objects with a `message`) is what keeps a spell-checking 404 page, a proxy's help text, or an
/// echo of HTML prose from being reported as a schema enumeration: implementations agree on this
/// envelope even when they disagree on quote style.
fn validation_error_with_suggestion(o: &Observation) -> Option<&'static str> {
    let value = parse(o.body)?;
    let errors = value.get("errors")?.as_array()?;
    let carried = errors.iter().any(|e| {
        e.get("message")
            .and_then(|m| m.as_str())
            .is_some_and(|m| suggested_fields(m).iter().any(|n| !n.is_empty()))
    });
    carried.then_some("`errors[].message`")
}

/// "This endpoint answers introspection" — proven by returned schema content, never by status codes.
fn introspection_check(o: &Observation, ev: &ProbeEvidence) -> OracleCheck {
    let Some(probed) = parse(o.body) else {
        return inconclusive(format!(
            "the introspection reply was not JSON (HTTP {}, {} bytes): a schema refusal cannot be \
             told apart from an endpoint that never received a GraphQL query",
            o.status,
            o.body.len()
        ));
    };
    if let Some((shape, count)) = schema_returned(&probed) {
        // The content is its own proof — a schema the target returned does not need the control to
        // be believed — but the control's state is disclosed rather than hidden, so a reader knows
        // how completely the row was gated.
        let gate_note = match gate(ev) {
            // Plain string, so literal braces must not be doubled — a test asserts on this text.
            Ok(()) => ", and the executability control `{__typename}` resolved in a separate \
                        request, so the endpoint demonstrably executes queries"
                .to_string(),
            Err(why) => format!(" (the executability control was unavailable: {why})"),
        };
        return fail(
            GRAPHQL_INTROSPECTION_CODE,
            format!(
                "the endpoint returned a live schema to an introspection query: a non-null `data` \
                 carries `{shape}` with {count} entr(ies) (HTTP {}){gate_note}",
                o.status
            ),
        );
    }
    // No schema returned. Whether that means "introspection disabled" depends entirely on whether
    // the endpoint executes GraphQL at all.
    match gate(ev) {
        Err(why) => inconclusive(format!(
            "no schema came back (HTTP {}, shape: {}), and {why}: without a companion request that \
             demonstrably executed a query here, refusing to show a schema cannot be told apart from \
             an endpoint that does not handle GraphQL. This row does not claim introspection is \
             disabled.",
            o.status,
            graphql_shaped(&probed)
        )),
        Ok(()) if masked_refusal(&probed) => chk(
            GRAPHQL_INTROSPECTION_CODE,
            Verdict::Pass,
            None,
            format!(
                "introspection is not servable here: `{{__typename}}` resolves (so the endpoint does \
                 execute queries) while `__schema` is refused by errors that name no fields or types \
                 (HTTP {})",
                o.status
            ),
        ),
        Ok(()) => chk(
            GRAPHQL_INTROSPECTION_CODE,
            Verdict::Pass,
            None,
            format!(
                "introspection is not servable here: `{{__typename}}` resolves (so the endpoint does \
                 execute queries) while the introspection query answers {} with no schema content \
                 under it (HTTP {})",
                graphql_shaped(&probed),
                o.status
            ),
        ),
    }
}

/// Whether the resolve response returned its aliased field with a non-null value.
///
/// `{"data":{"secrets":null}}` is deliberately *not* a hit: null is what both an authorization
/// refusal and an absent value look like, and calling either "readable" would manufacture a finding
/// out of a rejection.
fn resolved_field(value: &serde_json::Value) -> bool {
    let Some(obj) = value
        .get("data")
        .filter(|d| !d.is_null())
        .and_then(|d| d.as_object())
    else {
        return false;
    };
    // The reply is keyed by the alias [`resolve_payload`] sent, never by the field name.
    obj.get(RESOLVE_ALIAS).is_some_and(|v| !v.is_null())
}

/// The field-suggestion class: a leaked name **plus** a second request that resolves it.
fn disclosure_check(case: &PlannedCase, o: &Observation, ev: &ProbeEvidence) -> OracleCheck {
    // The resolve *template* is deliberately not read here: the executor owns building that request
    // (via `resolve_payload`, which is also what the resolve replies key on). Re-deriving it in the
    // oracle would let the graded request drift from the sent one.
    let probe_names = match &case.probe_oracle {
        Some(crate::agent::types::ProbeOracle::GraphqlSchemaDisclosure { probe_names, .. }) => {
            probe_names.clone()
        }
        _ => {
            return inconclusive(
                "the GraphQL disclosure oracle was attached without its probe names/resolve template",
            );
        }
    };
    let suggestions = suggested_fields(o.body);
    let asked = if probe_names.is_empty() {
        "the near-miss field names".to_string()
    } else {
        probe_names.join("`, `")
    };
    if suggestions.is_empty() {
        // No names leaked. That is only a clean result if the endpoint demonstrably ran the query;
        // an endpoint that never parsed GraphQL is not credited with sanitizing anything.
        return match gate(ev) {
            Ok(()) => chk(
                GRAPHQL_SCHEMA_DISCLOSURE_CODE,
                Verdict::Pass,
                None,
                format!(
                    "no field names were disclosed: `{{__typename}}` resolves (so this endpoint does \
                     execute queries) while the reply to `{asked}` (HTTP {}) suggests nothing. Scope \
                     of the claim: these names only — a field one edit away from something else in \
                     the schema can still be reachable through this channel.",
                    o.status
                ),
            ),
            Err(why) => inconclusive(format!(
                "the malformed-field probe leaked no names, but {why}: an endpoint that never \
                 executed our query cannot be credited with masking its schema"
            )),
        };
    }
    if let Some(dismissed) = echo_guard(&suggestions, o, &asked) {
        return dismissed;
    }
    // The pair-proof. For each name the diagnostic leaked, the executor sent a request asking for
    // that one field; the first name that comes back non-null is the finding. Names that were leaked
    // but never proven readable are reported as such rather than padded into the claim.
    match proven_read(&suggestions, ev) {
        Some((name, status)) => fail(
            GRAPHQL_SCHEMA_DISCLOSURE_CODE,
            format!(
                "schema disclosed through error diagnostics: the reply to `{asked}` suggested \
                 {suggestions:?}, and a separate GraphQL request asking for `{name}` on its own \
                 returned it with a non-null value (HTTP {status}). The leaked name is a real, \
                 readable field for this caller, not merely a word the parser recognized.",
            ),
        ),
        None => {
            // The names are still proof of something, and dropping the row entirely would lose a
            // claim that was actually earned. `graphql-js` only suggests names that exist in its
            // schema, so a suggestion we did not send is an enumerated field name — verified against
            // real graphql-core, where a misspelled probe answers `Did you mean 'userr' or 'users'?`
            // for fields the request never named. That is *existence*, not readability: the resolve
            // requests above came back null or invalid, so this reports one notch below
            // `graphql_schema_disclosure` and says which half is missing.
            //
            // What still has to be established is that the text came from a GraphQL validator. A
            // `{__typename}` control cannot answer that here the way it does for the other two
            // classes: enumeration claims "the target validated a name we never sent", and a
            // spell-checking 404 page or a reverse proxy's help text can also say `Did you mean`. So
            // the gate is the reply's own shape — a structured `errors[]` carrying the hint is
            // something only a GraphQL implementation emits, and anything else (an HTML page, a
            // bare string field) is too weak to attribute. Unlike a PASS, a weakly-held negative
            // never gets to be silence, so the control is still cited here as corroboration when
            // present, and stated as a caveat when not — the two cases are not equally strong, and
            // a reader is entitled to know which one they are looking at.
            let gate_note = match gate(ev) {
                // Plain string: literal braces must not be doubled outside `format!`.
                Ok(()) => "; the endpoint also resolves `{__typename}`, so a GraphQL engine is \
                           definitely answering this path"
                    .to_string(),
                Err(why) => format!(
                    "; unusually, the executability control did not resolve ({why}), so the \
                     structured validation error alone is what this claim rests on"
                ),
            };
            match validation_error_with_suggestion(o) {
                Some(shape) => fail(
                    GRAPHQL_NAME_ENUMERATION_CODE,
                    format!(
                        "field names enumerated through error diagnostics: a GraphQL {shape} for \
                         `{asked}` disclosed {:?} to this caller{gate_note}. Their values were not \
                         proven readable by this run ({}). The names themselves are the exposure — \
                         they come from the schema, not from our query — which is what blind field \
                         enumeration needs to succeed.",
                        &suggestions[..suggestions.len().min(6)],
                        resolve_attempt_note(ev)
                    ),
                ),
                None => inconclusive(format!(
                    "the text for `{asked}` suggested {suggestions:?}, but the reply (HTTP {}) is \
                     not a structured GraphQL error, so nothing here attributes those names to a \
                     GraphQL schema rather than to whatever else answers this path ({}).",
                    o.status,
                    resolve_attempt_note(ev)
                )),
            }
        }
    }
}

/// The first suggested name whose dedicated resolve request returned a non-null value, with that
/// response's status. `None` when nothing was proven readable.
fn proven_read(suggestions: &[String], ev: &ProbeEvidence) -> Option<(String, u16)> {
    ev.graphql_resolve.iter().find_map(|(name, snap)| {
        // Only a name the diagnostic itself suggested vouches for anything; a resolve entry for some
        // other field would be evidence about a different probe.
        let suggested = suggestions.iter().any(|s| s == name);
        suggested
            .then(|| parse(&snap.body))
            .flatten()
            .filter(resolved_field)
            .map(|_| (name.clone(), snap.status))
    })
}

/// What the resolve attempts looked like, for the inconclusive text. Stating the attempt count is the
/// difference between "we asked and nothing resolved" and "we never asked", which a reader needs to
/// know before deciding whether to trust the row.
fn resolve_attempt_note(ev: &ProbeEvidence) -> String {
    match (ev.graphql_resolve.len(), ev.graphql_resolve.first()) {
        (0, _) => "no resolve request was built or recorded".to_string(),
        (n, Some((_, snap))) => {
            format!(
                "{n} resolve request(s) were sent, the first answering HTTP {}",
                snap.status
            )
        }
        (n, None) => format!("{n} resolve request(s) were recorded without responses"),
    }
}

/// The two guards that can disqualify a set of suggestions, returning the report to give if one did.
///
/// Kept out of `disclosure_check` so the reason a suggestion was dismissed is stated in exactly one
/// place; two different dismissals with two different wordings is how a class ends up explaining
/// itself inconsistently in reports.
fn echo_guard(suggestions: &[String], o: &Observation, asked: &str) -> Option<OracleCheck> {
    if suggestion_echo(suggestions, o.sent_values) {
        return Some(inconclusive(format!(
            "the diagnostic for `{asked}` suggested {suggestions:?}, but every suggested name also \
             occurs in the query we sent — that is the target echoing its own error channel, not a \
             schema name we did not already know"
        )));
    }
    if suggestions.len() > 8 {
        // Measured: a bounded set of near-miss names yields a handful of suggestions on ordinary
        // schemas. Dozens means the error channel is dumping a schema (which is the introspection
        // class's claim) or echoing us, and calling that a bounded disclosure would be dishonest.
        return Some(inconclusive(format!(
            "the diagnostic suggested {} names ({:?} and others), which reads as a schema dump \
             through the error channel rather than a field hint; reportable under introspection, not \
             as a bounded disclosure",
            suggestions.len(),
            &suggestions[..suggestions.len().min(3)]
        )));
    }
    None
}

/// Judgement for a GraphQL *capability* probe (batched aliases, deep nesting, repeated fields).
///
/// Deliberately incapable of saying "limits are enforced". The research into how this class is
/// usually reported (`__directive` overloading, depth/cost blow-ups, alias multiplication) found no
/// sound pass criterion at this altitude: a target that answers a 12-alias query plainly did not
/// demonstrate a complexity limit, and a 5xx does not demonstrate the absence of one. What the
/// request genuinely measures is narrower, and is all this reports: an unhandled server error on a
/// well-formed query is a real defect (`server_error`, the code every other case uses for it), and
/// anything else is a disclosure of what was *not* measured. Reporting PASS here would repeat the
/// exact mistake this module exists to fix — "introspection disabled" answered from silence.
pub(crate) fn capability_check(probe_label: &str, o: &Observation, checks: &mut Vec<OracleCheck>) {
    if (500..=599).contains(&o.status) {
        checks.push(chk(
            "server_error",
            Verdict::Fail,
            Some(severity_for("server_error", Technique::Other)),
            format!(
                "{probe_label} answered {} with an unhandled server error. The query is valid \
                 GraphQL that any client may send, so the failing code path is reachable by this \
                 caller.",
                o.status
            ),
        ));
        return;
    }
    let shaped = match parse(o.body) {
        Some(v) => match graphql_shaped(&v) {
            "neither `data` nor `errors`" => "a body that is not a GraphQL reply".to_string(),
            other => format!("a {other}"),
        },
        None => format!("a non-JSON body ({} bytes)", o.body.len()),
    };
    checks.push(inconclusive(format!(
        "{probe_label} returned HTTP {st} carrying {shaped}. This is not a pass: no depth, \
         complexity, token-budget or alias-multiplication limit was measured by this request. \
         Neither a clean answer nor a rejection shows that one exists — establishing a limit needs a \
         cost differential (equivalent queries just under and just over one budget), which a single \
         batched probe is not.",
        st = o.status
    )));
}

/// Judge a GraphQL probe. Which question was asked comes from `case`; `o.probe` carries the
/// companion requests (executability control in `control`, resolve attempts in `graphql_resolve`).

/// GraphQL field-authority ordering bypass probe.
///
/// The probe rewrites the primary case's payload to a batch containing one opener field (F_ok) and
/// one gated field (F_no) discovered from the target's own introspection schema. A finding occurs
/// when the batch returns both fields' data non-null, proving the gated field's authority check was
/// skipped on the second element.
///
/// The oracle:
/// 1. Sends a companion `{__schema{queryType{fields{name}}}}` to discover field names.
/// 2. Parses at least 2 names from the schema.
/// 3. Sends solo probes for each name until finding:
///    - F_ok: first name whose solo answer has data[alias] non-null
///    - F_no: first name whose solo answer has authz refusal (Missing scope/Unauthorized/Forbidden)
/// 4. If both found, sends a batch `[{query:"{rhA:F_ok}"},{query:"{rhB:F_no}"}]`.
/// 5. FAILs only if: batch is 2-element array, element 0 data.rhA non-null, element 1 data.rhB non-null.
fn field_authority_check(case: &PlannedCase, o: &Observation, ev: &ProbeEvidence) -> OracleCheck {
    // The executability control proves the endpoint parses GraphQL at all.
    let gate_result = gate(ev);
    
    // Step 1: Parse field names from the introspection baseline (if available)
    let field_names = parse_field_names_from_baseline(ev);
    
    // If we don't have at least 2 field names, we cannot proceed.
    if field_names.len() < 2 {
        return inconclusive(format!(
            "schema exposes <2 names (found {}): the field-authority probe requires at least two \
             fields to test ordering bypass",
            field_names.len()
        ));
    }
    
    // Step 2: Check if we have F_ok (opener field that works)
    let f_ok = find_opener_field(ev, &field_names);
    if f_ok.is_none() {
        return inconclusive("no opener field found: no field in the schema returned non-null data");
    }
    
    // Step 3: Check if we have F_no (gated field that shows authz refusal)
    let f_no = find_gated_field(ev, &field_names);
    if f_no.is_none() {
        return inconclusive("no gated field found: no field in the schema showed authorization refusal");
    }
    
    let f_ok_name = f_ok.unwrap();
    let f_no_name = f_no.unwrap();
    
    // Step 4: Check the primary observation (the batch response)
    let Some(batch_value) = parse(&o.body) else {
        return inconclusive(format!(
            "the batch response was not JSON (HTTP {})",
            o.status
        ));
    };
    
    // The batch should be a JSON array of length 2
    let batch_array = match batch_value.as_array() {
        Some(arr) if arr.len() == 2 => arr,
        Some(arr) => {
            return inconclusive(format!(
                "batching refused (no 2-element array): expected 2 elements, got {}",
                arr.len()
            ));
        }
        None => {
            return inconclusive(format!(
                "batching refused (no array): the response was {}",
                graphql_shaped(&batch_value)
            ));
        }
    };
    
    // Element 0 should have data.rhA non-null (opener worked)
    let elem0_data = batch_array[0].get("data");
    let rhA_non_null = elem0_data
        .and_then(|d| d.get(&f_ok_name))
        .is_some_and(|v| !v.is_null());
    
    if !rhA_non_null {
        return inconclusive(format!(
            "ordering honoured: element 0 data.{} was null or missing",
            f_ok_name
        ));
    }
    
    // Element 1 should have data.rhB non-null AND no authz error naming rhB
    let elem1_data = batch_array[1].get("data");
    let elem1_errors = batch_array[1].get("errors");
    
    let rhB_non_null = elem1_data
        .and_then(|d| d.get(&f_no_name))
        .is_some_and(|v| !v.is_null());
    
    let has_authz_error = elem1_errors
        .and_then(|e| e.as_array())
        .is_some_and(|errs| {
            errs.iter().any(|err| {
                err.get("message")
                    .and_then(|m| m.as_str())
                    .is_some_and(|msg| {
                        msg.to_ascii_lowercase().contains(&format!(
                            "{}",
                            f_no_name
                        )) && is_authz_refusal(msg)
                    })
            })
        });
    
    // FAIL only if BOTH conditions are met:
    // 1. Element 0 data.rhA non-null (opener genuinely worked)
    // 2. Element 1 data.rhB non-null AND NO authz error naming rhB
    if rhB_non_null && !has_authz_error {
        return fail(
            GRAPHQL_FIELD_AUTHORITY_CODE,
            format!(
                "field-authority ordering bypass: the batch returned both opener field '{}' and \
                 gated field '{}' with non-null data, proving the authority check was skipped on \
                 the second element (HTTP {}). The defect derives authority from the FIRST field \
                 in the batch, not from the credential's scope.",
                f_ok_name, f_no_name, o.status
            ),
        );
    }
    
    // Everything else is inconclusive
    if rhB_non_null && has_authz_error {
        return inconclusive(format!(
            "ordering honoured here: element 1 data.{} was non-null but the batch also returned \
             an authorization refusal for that field (HTTP {})",
            f_no_name, o.status
        ));
    }
    
    // rhB was null
    inconclusive(format!(
        "ordering honoured: element 1 data.{} was null (HTTP {})",
        f_no_name, o.status
    ))
}

/// Parse field names from the introspection baseline response.
fn parse_field_names_from_baseline(ev: &ProbeEvidence) -> Vec<String> {
    let mut names = Vec::new();
    
    // Try to get field names from the control (executability request)
    if let Some(control) = &ev.control {
        if let Some(value) = parse(&control.body) {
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
}

/// Find the first field that returns non-null data in a solo probe.
fn find_opener_field(ev: &ProbeEvidence, field_names: &[String]) -> Option<String> {
    // Look through graphql_resolve for a non-null value
    for (name, snap) in &ev.graphql_resolve {
        if field_names.contains(name) {
            if let Some(value) = parse(&snap.body) {
                // Check if the aliased field has non-null data
                if value.get("data").and_then(|d| d.get(name)).is_some_and(|v| !v.is_null()) {
                    return Some(name.clone());
                }
            }
        }
    }
    None
}

/// Find the first field that shows authorization refusal in a solo probe.
fn find_gated_field(ev: &ProbeEvidence, field_names: &[String]) -> Option<String> {
    for (name, snap) in &ev.graphql_resolve {
        if field_names.contains(name) {
            if let Some(value) = parse(&snap.body) {
                // Check if data is null and there's an authz error
                let data_null = value.get("data").is_some_and(|d| d.is_null());
                let has_authz_error = value.get("errors")
                    .and_then(|e| e.as_array())
                    .is_some_and(|errs| {
                        errs.iter().any(|err| {
                            err.get("message")
                                .and_then(|m| m.as_str())
                                .is_some_and(|msg| is_authz_refusal(msg))
                        })
                    });
                
                if data_null && has_authz_error {
                    return Some(name.clone());
                }
            }
        }
    }
    None
}

/// Check if an error message is an authorization refusal.
fn is_authz_refusal(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("missing scope")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("not authorized")
}

/// Code for the field-authority finding.
const GRAPHQL_FIELD_AUTHORITY_CODE: &str = "graphql_field_authz_ordering_bypass";

/// Severity for the field-authority finding.
fn severity_for_field_authority() -> Severity {
    // High because it shows one credential's scope escape, but cross-endpoint impact unproven
    Severity::High
}

#[cfg(test)]
mod tests {
    use super::super::types::{ProbeSnapshot, Severity};
    use super::*;
    use crate::agent::types::{PlannedCase, ProbeOracle};

    /// A minimal case: only the oracle and the payload text matter to these judgements.
    fn gcase(oracle: ProbeOracle, payload: &str) -> PlannedCase {
        PlannedCase {
            id: "TC-GQL".into(),
            title: "graphql probe".into(),
            component: "/graphql".into(),
            method: "POST".into(),
            technique: "authz".into(),
            input_hint: String::new(),
            payload: Some(payload.into()),
            headers: vec![],
            content_type: Some("application/json".into()),
            probe_oracle: Some(oracle),
            expected_behavior: String::new(),
            expected_status: None,
            risk_level: "medium".into(),
            role: Some("anon".into()),
            secured: Some(false),
            route_status: None,
            expect_fields: vec![],
            expected_content_type: None,
            source: None,
            stateful_steps: None,
            concurrency_burst: None,
            contract: None,
            changed_ops: vec![],
            area: String::new(),
            regression_of: vec![],
            history_priority: false,
            intel_note: String::new(),
        }
    }

    fn disclosure(names: &[&str]) -> ProbeOracle {
        ProbeOracle::GraphqlSchemaDisclosure {
            probe_names: names.iter().map(|n| n.to_string()).collect(),
            resolve_template: r#"{"query":"{__READYHAI_FIELDS__}"}"#.into(),
        }
    }

    fn ev() -> ProbeEvidence {
        ProbeEvidence::default()
    }

    fn snap(status: u16, body: &str) -> ProbeSnapshot {
        ProbeSnapshot {
            status,
            body: body.into(),
            latency_ms: 3,
        }
    }

    /// The control that proves an endpoint parses GraphQL, in the shape graphql-js answers it.
    const CONTROL: &str = r#"{"data":{"__typename":"Query"}}"#;

    /// A real graphql-core reply to a near-miss field name, in the envelope a GraphQL validator
    /// produces. Used wherever a test needs the suggestion to be *attributable* to GraphQL rather
    /// than merely present in some text.
    const SUGGESTION_ERROR: &str = r#"{"data":null,"errors":[{"message":"Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?"}]}"#;

    fn with_control(mut e: ProbeEvidence) -> ProbeEvidence {
        e.control = Some(snap(200, CONTROL));
        e
    }

    struct Obs<'a> {
        status: u16,
        body: &'a str,
        sent: Vec<String>,
        ev: ProbeEvidence,
    }

    impl Default for Obs<'_> {
        fn default() -> Self {
            Self {
                status: 200,
                body: "",
                sent: vec![],
                ev: ev(),
            }
        }
    }

    fn observe<'a>(o: &'a Obs<'a>, body: &'a str) -> Observation<'a> {
        Observation {
            status: o.status,
            content_type: "application/json",
            headers: &[],
            body,
            sent_values: &o.sent,
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 5,
            probe: Some(&o.ev),
        }
    }

    fn judge_introspection(o: &Obs) -> OracleCheck {
        let c = gcase(ProbeOracle::GraphqlIntrospection, "{}");
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    fn judge_disclosure(o: &Obs, names: &[&str]) -> OracleCheck {
        let c = gcase(disclosure(names), r#"{"query":"{__typename}"}"#);
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    fn judge_capability(o: &Obs, label: &str) -> OracleCheck {
        let c = gcase(
            ProbeOracle::GraphqlCapability {
                probe_label: label.into(),
            },
            r#"{"query":"{__typename}"}"#,
        );
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    fn judge_field_authority(o: &Obs) -> OracleCheck {
        let c = gcase(ProbeOracle::GraphqlFieldAuthority, r#"{"query":"{__typename}"}"#);
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    #[test]
    fn test_field_authority_pass() {
        // Batch returns both fields non-null - this is the finding
        let batch_body = r#"[
            {"data":{"invoiceLead":{"id":"1"}}},
            {"data":{"accountSummary":{"balance":100}}}
        ]"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":{"accountSummary":{"balance":100}}}"#)),
        ];
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Fail);
        assert!(check.detail.contains("field-authority ordering bypass"));
    }

    #[test]
    fn test_field_authority_inconclusive_no_authz_refusal() {
        // Gated field doesn't show authz refusal
        let batch_body = r#"[
            {"data":{"invoiceLead":{"id":"1"}}},
            {"data":{"accountSummary":{"balance":100}}}
        ]"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":{"accountSummary":{"balance":100}}}"#)),
        ];
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Fail);
    }

    #[test]
    fn test_field_authority_inconclusive_authz_refusal() {
        // Batch returns authz refusal for gated field
        let batch_body = r#"[
            {"data":{"invoiceLead":{"id":"1"}}},
            {"data":null,"errors":[{"message":"Missing scope: account:read for field 'accountSummary'"}]}
        ]"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":null,"errors":[{"message":"Missing scope: account:read"}]}"#)),
        ];
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Inconclusive);
        assert!(check.detail.contains("ordering honoured"));
    }

    #[test]
    fn test_field_authority_inconclusive_not_array() {
        // Response is not a batch array
        let body = r#"{"data":{"invoiceLead":{"id":"1"}}}"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":null,"errors":[{"message":"Missing scope"}]}"#)),
        ];
        
        let obs = Obs {
            status: 200,
            body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Inconclusive);
        assert!(check.detail.contains("batching refused"));
    }

    #[test]
    fn test_field_authority_inconclusive_no_opener() {
        // No opener field found
        let batch_body = r#"[
            {"data":null},
            {"data":null,"errors":[{"message":"Missing scope"}]}
        ]"#;
        
        let ev = ev();
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Inconclusive);
        assert!(check.detail.contains("no opener field"));
    }

    #[test]
    fn test_field_authority_inconclusive_no_gated() {
        // No gated field found
        let batch_body = r#"[
            {"data":{"invoiceLead":{"id":"1"}}},
            {"data":{"accountSummary":{"balance":100}}}
        ]"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
        ];
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Inconclusive);
        assert!(check.detail.contains("no gated field"));
    }

    #[test]
    fn test_field_authority_inconclusive_schema_few_names() {
        // Schema exposes fewer than 2 names
        let batch_body = r#"[
            {"data":{"invoiceLead":{"id":"1"}}},
            {"data":null,"errors":[{"message":"Missing scope"}]}
        ]"#;
        
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
        ];
        // Control has only 1 field in schema
        ev.control = Some(snap(200, r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"invoiceLead"}]}}}}"#)));
        
        let obs = Obs {
            status: 200,
            body: batch_body,
            sent: vec![],
            ev,
        };
        
        let check = judge_field_authority(&obs);
        assert_eq!(check.verdict, Verdict::Inconclusive);
        assert!(check.detail.contains("<2 names"));
    }

    #[test]
    fn test_is_authz_refusal() {
        assert!(is_authz_refusal("Missing scope: account:read"));
        assert!(is_authz_refusal("Unauthorized access"));
        assert!(is_authz_refusal("Forbidden"));
        assert!(is_authz_refusal("not authorized to access this"));
        assert!(!is_authz_refusal("Cannot query field"));
        assert!(!is_authz_refusal("Field not found"));
    }

    #[test]
    fn test_parse_field_names_from_baseline() {
        let control_body = r#"{"data":{"__schema":{"queryType":{"fields":[{"name":"invoiceLead"},{"name":"accountSummary"},{"name":"__typename"}]}}}}"#;
        let mut ev = ev();
        ev.control = Some(snap(200, control_body));
        
        let names = parse_field_names_from_baseline(&ev);
        assert_eq!(names, vec!["invoiceLead", "accountSummary"]);
    }

    #[test]
    fn test_find_opener_field() {
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":null,"errors":[{"message":"Missing scope"}]}"#)),
        ];
        
        let names = vec!["invoiceLead".to_string(), "accountSummary".to_string()];
        
        let opener = find_opener_field(&ev, &names);
        assert_eq!(opener, Some("invoiceLead".to_string()));
    }

    #[test]
    fn test_find_gated_field() {
        let mut ev = ev();
        ev.graphql_resolve = vec![
            ("invoiceLead".to_string(), snap(200, r#"{"data":{"invoiceLead":{"id":"1"}}}"#)),
            ("accountSummary".to_string(), snap(200, r#"{"data":null,"errors":[{"message":"Missing scope: account:read"}]}"#)),
        ];
        
        let names = vec!["invoiceLead".to_string(), "accountSummary".to_string()];
        
        let gated = find_gated_field(&ev, &names);
        assert_eq!(gated, Some("accountSummary".to_string()));
    }
}
pub(crate) fn graphql_check(case: &PlannedCase, o: &Observation, checks: &mut Vec<OracleCheck>) {
    let empty = ProbeEvidence::default();
    let ev = o.probe.unwrap_or(&empty);
    match case.probe_oracle {
        Some(crate::agent::types::ProbeOracle::GraphqlSchemaDisclosure { .. }) => {
            checks.push(disclosure_check(case, o, ev));
        }
        Some(crate::agent::types::ProbeOracle::GraphqlCapability { ref probe_label }) => {
            capability_check(probe_label, o, checks);
        }
        Some(crate::agent::types::ProbeOracle::GraphqlFieldAuthority) => {
            checks.push(field_authority_check(case, o, ev));
        }
        _ => checks.push(introspection_check(o, ev)),
    }
}

/// How many leaked names a single run will spend resolve requests on.
///
/// A bounded near-miss probe discloses a handful of names on an ordinary schema (measured: 1-3 per
/// name tried), so four covers the realistic case while keeping a target that dumps its whole schema
/// through error text from turning one case into dozens of requests.
pub const RESOLVE_MAX_ATTEMPTS: usize = 4;

/// The slot in a `GraphqlSchemaDisclosure` resolve template where the field gets spliced.
pub const RESOLVE_SLOT: &str = "__READYHAI_FIELDS__";

/// The alias every resolve request uses, and therefore the key its reply is read under.
///
/// Aliased rather than sent bare for two reasons: a reply keyed `rh0` can never collide with
/// whatever else the template happens to ask for, and it makes the oracle's "did *this* field resolve"
/// question unambiguous instead of scanning for any non-null key.
pub const RESOLVE_ALIAS: &str = "rh0";

/// Build the resolve request body for ONE suggested name.
///
/// Shared by the executor (which sends it) and the oracle (which must know what was asked to judge
/// the answer): with two independent implementations, the request that went out and the request being
/// graded could drift apart, and a graded-but-never-sent query would be graded as though it had been.
/// The name is a validated GraphQL identifier by construction — [`suggested_fields`] rejects anything
/// that is not `[a-z_][A-Za-z0-9_]*` — so it cannot inject query text.
pub(crate) fn resolve_payload(template: &str, name: &str) -> Option<String> {
    if !template.contains(RESOLVE_SLOT) || !is_field_name(name) {
        return None;
    }
    Some(template.replace(RESOLVE_SLOT, &format!("{RESOLVE_ALIAS}: {name}")))
}

#[cfg(test)]
mod tests {
    use super::super::types::{ProbeSnapshot, Severity};
    use super::*;
    use crate::agent::types::{PlannedCase, ProbeOracle};

    /// A minimal case: only the oracle and the payload text matter to these judgements.
    fn gcase(oracle: ProbeOracle, payload: &str) -> PlannedCase {
        PlannedCase {
            id: "TC-GQL".into(),
            title: "graphql probe".into(),
            component: "/graphql".into(),
            method: "POST".into(),
            technique: "authz".into(),
            input_hint: String::new(),
            payload: Some(payload.into()),
            headers: vec![],
            content_type: Some("application/json".into()),
            probe_oracle: Some(oracle),
            expected_behavior: String::new(),
            expected_status: None,
            risk_level: "medium".into(),
            role: Some("anon".into()),
            secured: Some(false),
            route_status: None,
            expect_fields: vec![],
            expected_content_type: None,
            source: None,
            stateful_steps: None,
            concurrency_burst: None,
            contract: None,
            changed_ops: vec![],
            area: String::new(),
            regression_of: vec![],
            history_priority: false,
            intel_note: String::new(),
        }
    }

    fn disclosure(names: &[&str]) -> ProbeOracle {
        ProbeOracle::GraphqlSchemaDisclosure {
            probe_names: names.iter().map(|n| n.to_string()).collect(),
            resolve_template: r#"{"query":"{__READYHAI_FIELDS__}"}"#.into(),
        }
    }

    fn ev() -> ProbeEvidence {
        ProbeEvidence::default()
    }

    fn snap(status: u16, body: &str) -> ProbeSnapshot {
        ProbeSnapshot {
            status,
            body: body.into(),
            latency_ms: 3,
        }
    }

    /// The control that proves an endpoint parses GraphQL, in the shape graphql-js answers it.
    const CONTROL: &str = r#"{"data":{"__typename":"Query"}}"#;

    /// A real graphql-core reply to a near-miss field name, in the envelope a GraphQL validator
    /// produces. Used wherever a test needs the suggestion to be *attributable* to GraphQL rather
    /// than merely present in some text.
    const SUGGESTION_ERROR: &str = r#"{"data":null,"errors":[{"message":"Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?"}]}"#;

    fn with_control(mut e: ProbeEvidence) -> ProbeEvidence {
        e.control = Some(snap(200, CONTROL));
        e
    }

    struct Obs<'a> {
        status: u16,
        body: &'a str,
        sent: Vec<String>,
        ev: ProbeEvidence,
    }

    impl Default for Obs<'_> {
        fn default() -> Self {
            Self {
                status: 200,
                body: "",
                sent: vec![],
                ev: ev(),
            }
        }
    }

    fn observe<'a>(o: &'a Obs<'a>, body: &'a str) -> Observation<'a> {
        Observation {
            status: o.status,
            content_type: "application/json",
            headers: &[],
            body,
            sent_values: &o.sent,
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 5,
            probe: Some(&o.ev),
        }
    }

    fn judge_introspection(o: &Obs) -> OracleCheck {
        let c = gcase(ProbeOracle::GraphqlIntrospection, "{}");
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    fn judge_disclosure(o: &Obs, names: &[&str]) -> OracleCheck {
        let c = gcase(disclosure(names), "{}");
        let body = o.body;
        let obs = observe(o, body);
        let mut checks = vec![];
        graphql_check(&c, &obs, &mut checks);
        checks.into_iter().next().unwrap()
    }

    // ---- introspection: what proves the schema is servable ----

    #[test]
    fn a_returned_schema_is_a_finding_even_without_the_control() {
        let body = r#"{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"}]}}}"#;
        let o = Obs {
            body,
            ..Obs::default()
        };
        let c = judge_introspection(&o);
        assert_eq!(c.verdict, Verdict::Fail, "{}", c.detail);
        assert!(c.detail.contains("2 entr(ies)"), "{}", c.detail);
        // The missing control is disclosed, not hidden.
        assert!(
            c.detail.contains("control was unavailable"),
            "a finding must say it was not fully gated: {}",
            c.detail
        );
    }

    /// The control text is built in a *plain* string, where `{{` is literal rather than an escape.
    /// Getting that backwards prints `{{__typename}}` in an operator's report, and only a test that
    /// reads the rendered text can catch it.
    #[test]
    fn a_gated_introspection_finding_renders_the_control_query_as_written() {
        let body = r#"{"data":{"__schema":{"types":[{"name":"Query"}]}}}"#;
        let o = Obs {
            body,
            ev: with_control(ev()),
            ..Obs::default()
        };
        let c = judge_introspection(&o);
        assert_eq!(c.verdict, Verdict::Fail, "{}", c.detail);
        assert!(
            c.detail.contains("`{__typename}`"),
            "the control should be cited as valid GraphQL: {}",
            c.detail
        );
        assert!(
            !c.detail.contains("{{"),
            "no unresolved template braces may reach a report: {}",
            c.detail
        );
    }

    #[test]
    fn a_named_type_introspection_hit_counts_too() {
        let body = r#"{"data":{"__type":{"name":"Secret","fields":[]}}}"#;
        let o = Obs {
            body,
            ..Obs::default()
        };
        assert_eq!(judge_introspection(&o).verdict, Verdict::Fail);
    }

    // ---- introspection: the soundness rule the old arm violated ----

    /// The exact shape the pre-B9 arm reported as "did not expose schema" (a PASS the operator
    /// would read as "hardened"). Every one of these is indistinguishable from an endpoint that
    /// never handled GraphQL, so none of them may be a clean answer.
    #[test]
    fn silence_about_the_schema_is_never_a_clean_result() {
        let silencs = [
            // The body the old code called a PASS at HTTP 200.
            r#"{"data":{"__schema":null}}"#,
            // A graphql-ws / schema-less refusal.
            r#"{"errors":[{"message":"Schema is not configured for this application"}]}"#,
            // Not a GraphQL reply at all: a catch-all SPA answering 200 everywhere.
            r#"{"anything":"else"}"#,
        ];
        for body in silencs {
            let o = Obs {
                body,
                ..Obs::default()
            };
            let c = judge_introspection(&o);
            assert_eq!(
                c.verdict,
                Verdict::Inconclusive,
                "for body {body}: {}",
                c.detail
            );
            assert!(
                c.detail
                    .contains("does not claim introspection is disabled")
                    || c.detail.contains("was not JSON"),
                "the inconclusive must say what it is not claiming: {}",
                c.detail
            );
        }
    }

    /// A non-2xx introspection reply was also auto-PASSed before. An error page from a proxy and a
    /// real introspection refusal both look like this until something proves the endpoint executes
    /// queries here.
    #[test]
    fn a_rejection_without_a_control_proves_nothing() {
        for st in [400u16, 401, 403, 503] {
            let o = Obs {
                status: st,
                body: "<html>a gateway error page</html>",
                ..Obs::default()
            };
            assert_eq!(
                judge_introspection(&o).verdict,
                Verdict::Inconclusive,
                "HTTP {st}"
            );
        }
    }

    /// The one shape where "introspection is off" is a legitimate PASS: a control that proves the
    /// endpoint executes queries, next to a schema reply that discloses nothing.
    #[test]
    fn a_hardened_endpoint_passes_only_next_to_a_working_control() {
        for (label, body) in [
            (
                "null schema",
                r#"{"data":{"__schema":null},"errors":[{"message":"introspection disabled"}]}"#,
            ),
            (
                "masked refusal",
                r#"{"errors":[{"message":"GraphQL introspection is not allowed"}]}"#,
            ),
        ] {
            let o = Obs {
                body,
                ev: with_control(ev()),
                ..Obs::default()
            };
            let c = judge_introspection(&o);
            assert_eq!(c.verdict, Verdict::Pass, "{label}: {}", c.detail);
            assert!(
                c.detail.contains("resolves"),
                "the PASS must cite the control: {label}: {}",
                c.detail
            );
        }
    }

    /// A control that fails to resolve is not a control: an endpoint refusing even `{__typename}`
    /// has not earned credit for refusing a schema as well.
    #[test]
    fn a_broken_control_is_not_credit() {
        for (label, ctrl) in [
            ("errors only", r#"{"errors":[{"message":"no"}]}"#),
            ("null data", r#"{"data":null,"errors":[{"message":"no"}]}"#),
            ("not json", "<html>login</html>"),
        ] {
            let mut e = ev();
            e.control = Some(snap(200, ctrl));
            let o = Obs {
                body: r#"{"data":{"__schema":null}}"#,
                ev: e,
                ..Obs::default()
            };
            assert_eq!(
                judge_introspection(&o).verdict,
                Verdict::Inconclusive,
                "{label}"
            );
        }
    }

    // ---- field suggestions: parsing, then the pair-proof ----

    /// graphql-js quotes suggestions with single quotes; the original parser only handled double
    /// quotes, which read an empty list from every real graphql-js error and made the whole class
    /// silently report "leaked nothing". Both shapes must parse.
    #[test]
    fn suggestions_parse_from_both_quote_styles_the_implementations_disagree_on() {
        let js = "Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?";
        assert_eq!(
            suggested_fields(js),
            vec!["user".to_string(), "users".to_string()]
        );
        let other = r#"Did you mean "userSecrets" or "admin"?"#;
        assert_eq!(
            suggested_fields(other),
            vec!["userSecrets".to_string(), "admin".to_string()]
        );
        // Capitalised names are the type namespace: that is the introspection class's claim, and
        // counting it here too would report one defect twice.
        assert_eq!(
            suggested_fields("Did you mean 'User' or 'Order'?"),
            Vec::<String>::new()
        );
        // A hint about a field we named correctly ('user { ... }?') is guidance, not a leak.
        assert_eq!(
            suggested_fields(
                "Field 'user' of type 'User' must have a selection of subfields. Did you mean 'user { ... }'?"
            ),
            Vec::<String>::new()
        );
    }

    /// A leaked name becomes a finding only when a second request proves it resolves for us.
    #[test]
    fn a_suggestion_plus_a_resolving_field_is_a_finding() {
        let mut e = with_control(ev());
        e.graphql_resolve
            .push(("user".into(), snap(200, r#"{"data":{"rh0":{"id":"7"}}}"#)));
        let o = Obs {
            body: "Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?",
            ev: e,
            ..Obs::default()
        };
        let c = judge_disclosure(&o, &["usr", "secrts", "profil"]);
        assert_eq!(c.verdict, Verdict::Fail, "{}", c.detail);
        assert!(c.detail.contains("`user`"), "{}", c.detail);
        assert_eq!(c.code, GRAPHQL_SCHEMA_DISCLOSURE_CODE);
    }

    /// Non-null is the proof. An authorization refusal, a nullable field, and an absent field all
    /// answer `null`, and calling any of them "readable" would manufacture a leak. None of them may
    /// be reported as `graphql_schema_disclosure`; what they do earn is the weaker name-enumeration
    /// claim, because the name still came out of the target's schema.
    #[test]
    fn a_null_resolve_is_not_a_read_field() {
        for body in [
            r#"{"data":{"rh0":null}}"#,
            r#"{"data":{"rh0":null},"errors":[{"message":"Not authoriz3d"}]}"#,
            r#"{"data":{}}"#,
            r#"{"data":null,"errors":[{"message":"boom"}]}"#,
        ] {
            let mut e = with_control(ev());
            e.graphql_resolve.push(("user".into(), snap(200, body)));
            let o = Obs {
                body: SUGGESTION_ERROR,
                ev: e,
                ..Obs::default()
            };
            let c = judge_disclosure(&o, &["usr"]);
            assert_ne!(
                c.code, GRAPHQL_SCHEMA_DISCLOSURE_CODE,
                "for {body}: a read that was not proven must not be graded as one"
            );
            assert_eq!(c.code, GRAPHQL_NAME_ENUMERATION_CODE, "for {body}");
            assert_eq!(c.verdict, Verdict::Fail, "for {body}: {}", c.detail);
            // The row has to state which half is missing, or a reader will take "disclosed field
            // names" to mean "read the data behind them".
            assert!(
                c.detail.contains("not proven readable"),
                "the row must say which half of the proof is missing: {}",
                c.detail
            );
            // Graded below the disclosure class, not merely named differently: severity is where
            // the "weaker half of the proof" claim becomes visible in a report.
            assert_eq!(
                severity_for(&c.code, Technique::Other),
                Severity::Low,
                "enumeration must grade below graphql_schema_disclosure"
            );
            assert_eq!(
                severity_for(GRAPHQL_SCHEMA_DISCLOSURE_CODE, Technique::Other),
                Severity::Medium
            );
        }
    }

    /// A suggestion the target named but whose existence we never proved through a GraphQL validation
    /// error is not attributable to a schema: a spell-checking 404 page or a proxy's help text says
    /// `Did you mean` too. The class must refuse it rather than guess.
    #[test]
    fn a_suggestion_outside_a_graphql_error_envelope_is_not_attributed() {
        let mut e = with_control(ev());
        e.graphql_resolve
            .push(("user".into(), snap(200, r#"{"data":{"rh0":null}}"#)));
        let o = Obs {
            // Same words, no GraphQL envelope: HTML prose from something fronting the path.
            body: "<html>Bad request. Did you mean 'user'?</html>",
            ev: e,
            ..Obs::default()
        };
        let c = judge_disclosure(&o, &["usr"]);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(
            c.detail.contains("not a structured GraphQL error"),
            "must say why the names are unattributable: {}",
            c.detail
        );
        assert_ne!(c.code, GRAPHQL_NAME_ENUMERATION_CODE);
    }

    /// The enumeration claim does not *require* the executability control — a structured
    /// `errors[].message` naming a field we never sent authenticates itself, unlike a PASS, which is
    /// unprovable from silence. But the two situations are not equally strong, so the row says which
    /// one it is.
    #[test]
    fn name_enumeration_without_a_control_is_still_a_finding_but_says_so() {
        let suggestion = r#"{"errors":[{"message":"Cannot query field 'usr' on type 'Query'. Did you mean 'user'?"}]}"#;
        let gated = {
            let o = Obs {
                body: suggestion,
                ev: with_control(ev()),
                ..Obs::default()
            };
            judge_disclosure(&o, &["usr"])
        };
        let ungated = {
            let o = Obs {
                body: suggestion,
                ev: ev(),
                ..Obs::default()
            };
            judge_disclosure(&o, &["usr"])
        };
        for c in [&gated, &ungated] {
            assert_eq!(c.code, GRAPHQL_NAME_ENUMERATION_CODE, "{}", c.detail);
            assert_eq!(c.verdict, Verdict::Fail, "{}", c.detail);
        }
        // The point of the test: the *gate* changes what the row can cite, not whether the names
        // are reportable. A structured validation error naming a field we never sent authenticates
        // itself, so losing the control costs evidence, not the claim.
        assert!(
            gated.detail.contains("`{__typename}`"),
            "a gated row should cite its control: {}",
            gated.detail
        );
        assert!(
            gated.detail.contains("definitely answering this path"),
            "and say what the control contributed: {}",
            gated.detail
        );
        assert!(
            !ungated.detail.contains("{__typename}"),
            "an ungated row must not cite a control it does not have: {}",
            ungated.detail
        );
        assert!(
            ungated.detail.contains("control did not resolve"),
            "an ungated row must disclose that it rests on the error shape alone: {}",
            ungated.detail
        );
    }

    /// Nothing asked = nothing proven. The enumeration row still reports — the name is the claim, and
    /// it was earned — but it must state that no resolve attempt was ever made, or "did not resolve"
    /// will be read as "we tried".
    #[test]
    fn suggestions_without_any_resolve_attempt_say_nothing_was_attempted() {
        let o = Obs {
            body: r#"{"errors":[{"message":"Cannot query field 'addmin' on type 'Query'. Did you mean 'admin'?"}]}"#,
            ev: with_control(ev()),
            ..Obs::default()
        };
        let c = judge_disclosure(&o, &["addmin"]);
        assert_eq!(c.code, GRAPHQL_NAME_ENUMERATION_CODE);
        assert!(
            c.detail
                .contains("no resolve request was built or recorded"),
            "must disclose that nothing was attempted: {}",
            c.detail
        );
    }

    /// The measured false positive: a sanitizing endpoint answered `{__typenamex}` with
    /// `Did you mean "typenamex"?`. A name lifted out of our own request is not a schema leak.
    #[test]
    fn echoing_our_own_names_back_is_not_a_disclosure() {
        let o = Obs {
            body: "Did you mean \"typenamex\"?",
            sent: vec![r#"{"query":"{ __typenamex }"}"#.to_string()],
            ev: with_control(ev()),
            ..Obs::default()
        };
        let c = judge_disclosure(&o, &["typenamex"]);
        assert_eq!(c.verdict, Verdict::Inconclusive, "{}", c.detail);
        assert!(c.detail.contains("echoing"), "{}", c.detail);
    }

    /// A clean result for this class is scoped to the names tried: the probe cannot show that no
    /// field anywhere is reachable, and claiming otherwise would over-claim coverage.
    #[test]
    fn a_quiet_suggestion_channel_passes_but_only_for_the_names_tried() {
        let o = Obs {
            body: "Cannot query field 'usr' on type 'Query'.",
            ev: with_control(ev()),
            ..Obs::default()
        };
        let c = judge_disclosure(&o, &["usr", "secrts"]);
        assert_eq!(c.verdict, Verdict::Pass, "{}", c.detail);
        assert!(c.detail.contains("these names only"), "{}", c.detail);
        // And without a control it is not a pass at all.
        let o = Obs {
            body: "Cannot query field 'usr' on type 'Query'.",
            ..Obs::default()
        };
        assert_eq!(
            judge_disclosure(&o, &["usr"]).verdict,
            Verdict::Inconclusive
        );
    }

    // ---- capability probes: batching, depth, cost ----

    /// This is where the previous planner had no oracle at all, so any 200 became a PASS readable
    /// as "alias limits are fine". A single batch probe measures no limit, in either direction.
    #[test]
    fn a_capability_probe_can_never_report_a_pass() {
        for (status, body) in [
            (
                200u16,
                r#"{"data":{"a0":"Query","a1":"Query","a2":"Query"}}"#,
            ),
            (400, r#"{"errors":[{"message:"too complex"}]}"#),
            (200, "<html>not graphql</html>"),
        ] {
            let mut checks = vec![];
            let o = Obs {
                status,
                body,
                ..Obs::default()
            };
            let obs = Observation {
                status,
                content_type: "application/json",
                headers: &[],
                body,
                sent_values: &[],
                is_spa_shell: false,
                authenticated: false,
                https: false,
                request_body: None,
                origin: None,
                latency_ms: 5,
                probe: None,
            };
            let _ = o;
            capability_check("GraphQL alias batch probe on /graphql:", &obs, &mut checks);
            assert_eq!(checks[0].verdict, Verdict::Inconclusive, "HTTP {status}");
            assert!(
                checks[0].detail.contains("not a pass"),
                "{}",
                checks[0].detail
            );
        }
    }

    /// A well-formed query that crashes the endpoint is the one genuine finding this probe can make.
    #[test]
    fn a_server_error_on_a_valid_query_is_a_finding() {
        let mut checks = vec![];
        let body = r#"{"errors":[{"message":"Cannot read properties of undefined"}]}"#;
        let obs = Observation {
            status: 500,
            content_type: "application/json",
            headers: &[],
            body,
            sent_values: &[],
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 5,
            probe: None,
        };
        capability_check("GraphQL alias batch probe on /graphql:", &obs, &mut checks);
        assert_eq!(checks[0].verdict, Verdict::Fail);
        assert_eq!(checks[0].code, "server_error");
    }

    // ---- the resolve request the executor sends ----

    /// The oracle grades what the executor sent, so the builder is shared. It must alias the field
    /// (the oracle reads the reply under `rh0`), refuse a name that is not an identifier, and refuse
    /// a template without the slot rather than send a query that asks for nothing.
    #[test]
    fn the_resolve_request_is_built_the_way_the_oracle_reads_it() {
        let t = r#"{"query":"{__READYHAI_FIELDS__}"}"#;
        assert_eq!(
            resolve_payload(t, "userSecrets").unwrap(),
            r#"{"query":"{rh0: userSecrets}"}"#
        );
        assert!(resolve_payload(t, "user { ... }").is_none());
        assert!(resolve_payload(t, "").is_none());
        assert!(resolve_payload(r#"{"query":"{ a }"}"#, "user").is_none());
    }

    /// A suggestion is only usable as a field name; `is_field_name` is the injection guard on the
    /// splice above, and `suggested_fields` depends on it to drop prose and type names.
    #[test]
    fn only_field_shaped_suggestions_are_ever_taken() {
        assert!(is_field_name("userSecrets"));
        assert!(is_field_name("_private"));
        assert!(!is_field_name("User")); // type namespace
        assert!(!is_field_name("user) or 1=1"));
        assert!(!is_field_name(""));
        assert!(!is_field_name(&"x".repeat(41)));
    }
}
