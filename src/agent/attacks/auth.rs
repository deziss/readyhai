//! Authentication & Authorization adversarial probes:
//! 1. JWT tampering (`alg: none`, stripped signature, escalated claims with bogus signature,
//!    `kid` directory traversal).
//! 2. BFLA (Broken Function Level Authorization): non-privileged role exercising admin/internal
//!    operations.
//! 3. Reverse-proxy path-normalization & header-override ACL bypass (`/.`, `..;/`, case toggle,
//!    `X-Forwarded-For: 127.0.0.1`, `X-Original-URL`, `X-Rewrite-URL`).

use std::collections::BTreeSet;

use serde_json::Value;

use crate::agent::discover::Discovery;
use crate::agent::exec::Credentials;
use crate::agent::plan::{Depth, mk};
use crate::agent::types::{DiscoveredRoute, PlannedCase};

/// The BFLA verb axis is a **deep-profile** capability: it ships at `Depth::Deep` and is
/// planned nowhere else. Justification, not a magic
/// number: the verb gap is a property of the authorisation filter *as written for one route* —
/// one filter decision — so the differential the axis answers is exactly *two* probes against the
/// first privileged target: one mutating verb that is not the route's own verb, and the method-
/// override header channel. A second target would answer a filter written the same way and
/// multiply requests for a near-identical answer; that is the 5-verbs × N-routes fan-out the plan
/// rule out. Two is the smallest budget that fully answers the differential, and it is pinned by
/// `bfla_verb_fanout_is_capped_and_never_exceeds_route_cap`.
// Pinned by tests; do not raise without re-measuring the eval request counts it moves.
pub(crate) const BFLA_VERB_FANOUT: usize = 2;

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(B64URL[b0 >> 2] as char);
        out.push(B64URL[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(B64URL[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[b2 & 0x3f] as char);
        }
    }
    out
}

pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Parse a 3-segment JWT string into `(header_json, payload_json)` when both base64url-decode
/// cleanly into JSON objects.
pub fn looks_like_jwt(tok: &str) -> Option<(Value, Value)> {
    let mut parts = tok.trim().split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || h.len() < 4 || p.len() < 4 {
        return None;
    }
    // Signature part may be empty in an already-unsigned `alg:none` JWT or non-empty JWS.
    let _ = s;
    let h_bytes = b64url_decode(h)?;
    let p_bytes = b64url_decode(p)?;
    let hdr: Value = serde_json::from_slice(&h_bytes).ok()?;
    let pay: Value = serde_json::from_slice(&p_bytes).ok()?;
    if !hdr.is_object() || !pay.is_object() {
        return None;
    }
    if hdr.get("alg").is_none()
        && hdr.get("typ").is_none()
        && pay.get("sub").is_none()
        && pay.get("role").is_none()
        && pay.get("exp").is_none()
        && pay.get("iat").is_none()
    {
        return None;
    }
    Some((hdr, pay))
}

/// Construct tampered JWT variants from an observed 3-part JWT.
/// Every variant alters the header, claims, or strips/invalidates the signature so the resulting
/// string never equals the original credential.
pub fn jwt_tamper_variants(tok: &str) -> Vec<(&'static str, String)> {
    let Some((orig_hdr, orig_pay)) = looks_like_jwt(tok) else {
        return Vec::new();
    };
    let mut parts = tok.trim().split('.');
    let (h_b64, p_b64) = match (parts.next(), parts.next()) {
        (Some(h), Some(p)) => (h, p),
        _ => return Vec::new(),
    };

    let mut out = Vec::new();
    let none_hdr = serde_json::json!({ "alg": "none", "typ": "JWT" });
    let none_hdr_b64 = b64url_encode(none_hdr.to_string().as_bytes());
    out.push(("alg_none", format!("{none_hdr_b64}.{p_b64}.")));
    out.push(("stripped_sig", format!("{h_b64}.{p_b64}.")));

    let mut esc_pay = orig_pay;
    if let Some(obj) = esc_pay.as_object_mut() {
        obj.insert("role".into(), Value::String("admin".into()));
        obj.insert("is_admin".into(), Value::Bool(true));
        obj.insert("admin".into(), Value::Bool(true));
    }
    let esc_pay_b64 = b64url_encode(esc_pay.to_string().as_bytes());
    if esc_pay_b64 != p_b64 {
        out.push((
            "alg_none_escalated",
            format!("{none_hdr_b64}.{esc_pay_b64}."),
        ));
    }
    out.push((
        "tampered_claims_invalid_sig",
        format!("{h_b64}.{esc_pay_b64}.readyhai_invalid_sig"),
    ));

    let mut kid_hdr = orig_hdr;
    if let Some(obj) = kid_hdr.as_object_mut() {
        obj.insert("alg".into(), Value::String("HS256".into()));
        obj.insert("kid".into(), Value::String("../../../../dev/null".into()));
    }
    out.push((
        "kid_traversal",
        format!(
            "{}.{esc_pay_b64}.",
            b64url_encode(kid_hdr.to_string().as_bytes())
        ),
    ));

    out.retain(|(_, v)| v != tok.trim());
    out
}

use crate::agent::oracle::is_privileged_api_path as is_privileged_path;

fn is_static_or_probe_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.starts_with("/.")
        || p.ends_with(".env")
        || p.ends_with(".config")
        || p.ends_with(".bak")
        || p.ends_with(".json")
        || p.ends_with(".yml")
        || p.ends_with(".yaml")
        || p.ends_with(".css")
        || p.ends_with(".js")
}

fn target_secured_routes(
    d: &Discovery,
    limit: usize,
) -> Vec<(String, String, Option<u16>, &'static str)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in d.routes.iter().filter(|r| {
        matches!(r.status_code, 401 | 403)
            && !r.catch_all
            && !matches!(r.source.as_str(), "probe" | "openapi")
            && !is_static_or_probe_path(&r.path)
    }) {
        if seen.insert(r.path.clone()) {
            out.push((
                r.method.to_ascii_uppercase(),
                r.path.clone(),
                Some(r.status_code),
                if d.spec.is_some() {
                    "openapi"
                } else {
                    "deterministic"
                },
            ));
        }
    }
    if let Some(spec) = &d.spec {
        for op in spec.ops.iter().filter(|o| o.secured && o.method == "GET") {
            let full = format!("{}{}", spec.base_path, op.path);
            if !full.contains('{') && seen.insert(full.clone()) {
                out.push(("GET".into(), full, None, "openapi"));
            }
        }
    }
    // Prioritize admin/internal endpoints first so JWT tampering doesn't spend its budget on
    // public/profile endpoints ahead of privileged targets.
    out.sort_by_key(|r| !is_privileged_path(&r.1));
    out.truncate(limit);
    out
}

fn jwt_cases(d: &Discovery, creds: &Credentials, depth: Depth) -> Vec<PlannedCase> {
    let Some((_, tok)) = creds.jwt_sample() else {
        return Vec::new();
    };
    let variants = jwt_tamper_variants(tok);
    if variants.is_empty() {
        return Vec::new();
    }
    let route_limit = match depth {
        Depth::Quick => 0,
        Depth::Standard => 2,
        Depth::Deep => 4,
    };
    let routes = target_secured_routes(d, route_limit);
    let mut out = Vec::new();
    for (method, path, st, src) in routes {
        for (kind, forged_jwt) in &variants {
            let label = match *kind {
                "alg_none" => "JWT alg=none unsigned token accepted check",
                "alg_none_escalated" => "JWT alg=none admin-claim escalation check",
                "stripped_sig" => "JWT stripped signature bypass check",
                "tampered_claims_invalid_sig" => {
                    "JWT tampered admin claims invalid signature check"
                }
                "kid_traversal" => "JWT kid path-traversal /dev/null check",
                _ => "JWT tampering check",
            };
            let mut c = mk(
                "authz",
                format!("{label} ({path})"),
                &method,
                path.clone(),
                "Send a tampered JWT without a valid signature",
                None,
                "HTTP 401 or 403",
                Some(401),
                "critical",
                "raw_jwt",
                src,
            );
            c.secured = Some(true);
            c.route_status = st;
            c.headers = vec![("Authorization".into(), format!("Bearer {forged_jwt}"))];
            out.push(c);
        }
    }
    out
}

fn bfla_cases(d: &Discovery, creds: &Credentials, depth: Depth) -> Vec<PlannedCase> {
    let non_admins = creds.non_admin_roles();
    let Some(low_role) = non_admins.first() else {
        return Vec::new();
    };
    let cap = match depth {
        Depth::Quick => 0,
        Depth::Standard => 4,
        Depth::Deep => 8,
    };
    if cap == 0 {
        return Vec::new();
    }
    // The verb axis is Deep-only (see the constant above). At Deep, the route loops spend at
    // most `cap - BFLA_VERB_FANOUT` cases when the axis has something to spend on, so the axis
    // is guaranteed its full budget in that case and the total never exceeds the Deep cap.
    // Every other profile plans exactly what it always planned: the axis is absent and the
    // route loops use the whole cap.
    let gate = depth == Depth::Deep && privileged_target_exists(d);
    let route_cap = if gate && cap > BFLA_VERB_FANOUT {
        cap - BFLA_VERB_FANOUT
    } else {
        cap
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();

    if let Some(spec) = &d.spec {
        for op in spec.ops.iter().filter(|o| {
            o.secured && is_privileged_path(&o.path) && !o.path.contains('{') && !o.has_body
        }) {
            let full = format!("{}{}", spec.base_path, op.path);
            if seen.insert((op.method.clone(), full.clone())) {
                let mut c = mk(
                    "authz",
                    format!(
                        "BFLA privilege separation ({} {} as {low_role})",
                        op.method, full
                    ),
                    &op.method,
                    full,
                    "Call a privileged/admin route using a non-admin user token",
                    None,
                    "HTTP 401 or 403",
                    Some(401),
                    "critical",
                    low_role,
                    "openapi",
                );
                c.secured = Some(true);
                out.push(c);
                if out.len() >= route_cap {
                    break; // the verb axis still gets its reserved room below
                }
            }
        }
    }

    if out.len() < route_cap {
        for r in d.routes.iter().filter(|r| {
            matches!(r.status_code, 401 | 403)
                && !r.catch_all
                && !matches!(r.source.as_str(), "probe" | "openapi")
                && is_privileged_path(&r.path)
                && !is_static_or_probe_path(&r.path)
        }) {
            let method = r.method.to_ascii_uppercase();
            if seen.insert((method.clone(), r.path.clone())) {
                let mut c = mk(
                    "authz",
                    format!(
                        "BFLA privilege separation ({method} {} as {low_role})",
                        r.path
                    ),
                    &method,
                    r.path.clone(),
                    "Access an admin/internal route with a non-privileged role credential",
                    None,
                    "HTTP 401 or 403",
                    Some(401),
                    "critical",
                    low_role,
                    "deterministic",
                );
                c.secured = Some(true);
                c.route_status = Some(r.status_code);
                out.push(c);
                if out.len() >= route_cap {
                    break; // the verb axis still gets its reserved room below
                }
            }
        }
    }
    extend_bfla_verb_axis(&mut out, d, low_role, cap, depth);
    out
}

/// The verb-differential half of BFLA (G17). A privileged path probed only with the verb its
/// discovery/spec entry carries cannot show an authorisation filter written for that one verb:
/// `PUT /admin/users` behind a GET-only filter is invisible to a GET-only probe. This extends the
/// BFLA cases with the *other* verbs and the `X-HTTP-Method-Override` channel for the same
/// privileged paths, in the same order the per-route loops visit them (spec ops first, then
/// discovered routes).
///
/// Soundness of the answer the judge will grade (`oracle::access::denied_check`): a 401/403 on
/// the probe verb is the denial the case wants; a 2xx on a mutating verb as the non-admin is the
/// finding; a 404 or 405 means the verb is not served, and `denied_check` already grades that
/// "authorization was not exercised" — `Inconclusive`, never a Pass and never a minted severity.
/// The probe therefore never lies in either direction: it cannot clear a verb the target does
/// not serve, and a 2xx it does serve is a real BFLA answer.
///
/// Budget: at most `BFLA_VERB_FANOUT` new cases, on top of the per-route cases but only because
/// the route loops reserved that room (`bfla_cases` lowers their cap by `BFLA_VERB_FANOUT`
/// whenever there is a privileged target); the profile cap is never exceeded.
///
/// ## The one safety property that is NEW here, stated plainly
///
/// Every case `bfla_cases` emitted before this axis carried a verb the application itself had
/// *declared* — `op.method` from the spec, or `r.method` from an observed route. This axis
/// deliberately breaks that property for one case: it sends `PUT` (or `POST`) on a path whose
/// declared verb is `GET`, which is the only way to ask whether the authorisation filter covers
/// verbs the app never advertised. (Elsewhere the agent does send undeclared verbs too — `bopla`
/// and `injection` both emit `POST` — so this is a property of this function, not a repository
/// invariant; recorded here because *this* function is what changes.) Two things make it
/// acceptable, and both are load-bearing rather than decorative:
///
/// * the invented verb is always `is_mutating`, so it is always subject to the existing
///   `exec::dispatch` guard (`ctx.opts.dry_run && is_mutating(spec.method)`), which returns a
///   `SKIPPED` ledger row naming the method instead of sending it — a dry run therefore refuses
///   the new case while still sending the method-override case, which is a `GET`;
/// * `dry_run` defaults to `false` on the CLI path (see `AgentRunRequest` in `main.rs`), so this
///   is NOT protected by a default — it is protected only by the operator having chosen a
///   nonprod/scope-permitted target, exactly as the pre-existing declared-verb `PUT`/`DELETE`
///   BFLA cases already are. That is why this axis is `Depth::Deep`-only: Deep is the profile an
///   operator opts into deliberately, and `Standard`/`Quick` plans keep exactly the verbs the
///   application declared.
///
/// The method-override case was chosen to be a `GET` on purpose. Carrying `X-HTTP-Method-Override`
/// makes the router *dispatch* the overridden verb, so if the bypass exists the damage is already
/// done server-side; but the request the agent itself puts on the wire is read-only, so on a target
/// that does not honour the header the probe cannot mutate anything. Probing the override channel
/// with a literal `PUT` would have given up that property for no additional detection power.
fn extend_bfla_verb_axis(
    out: &mut Vec<PlannedCase>,
    d: &Discovery,
    low_role: &str,
    cap: usize,
    depth: Depth,
) {
    // Deep-only: see `BFLA_VERB_FANOUT`. The standard profile keeps its historical 4-case
    // BFLA total; the axis's two extra cases are added only at the Deep cap, which has room.
    if depth != Depth::Deep || BFLA_VERB_FANOUT == 0 || out.len() >= cap {
        return;
    }
    // (own verb, path, secured status, source) of the privileged targets, deduplicated.
    let mut privileged: Vec<(String, String, Option<u16>, &str)> = Vec::new();
    if let Some(spec) = &d.spec {
        for op in spec.ops.iter().filter(|o| {
            o.secured && is_privileged_path(&o.path) && !o.path.contains('{') && !o.has_body
        }) {
            let full = format!("{}{}", spec.base_path, op.path);
            let method = op.method.to_ascii_uppercase();
            if privileged
                .iter()
                .all(|(pm, pl, _, _)| pl != &full || pm != &method)
            {
                privileged.push((method, full, None, "openapi"));
            }
        }
    }
    for r in d.routes.iter().filter(|r| {
        matches!(r.status_code, 401 | 403)
            && !r.catch_all
            && !matches!(r.source.as_str(), "probe" | "openapi")
            && is_privileged_path(&r.path)
            && !is_static_or_probe_path(&r.path)
    }) {
        let method = r.method.to_ascii_uppercase();
        if privileged
            .iter()
            .all(|(pm, pl, _, _)| pl != &r.path || pm != &method)
        {
            privileged.push((method, r.path.clone(), Some(r.status_code), "deterministic"));
        }
    }
    for (own_method, path, st, src) in &privileged {
        if out.len() >= cap || verb_axis_count(out) >= BFLA_VERB_FANOUT {
            return;
        }
        // One mutating verb per target, chosen so it can never be the route's own verb: a
        // filter written for GET is answered here with PUT, and a PUT route is answered with
        // POST. One verb per target keeps the per-route answer count at two distinct probes
        // (verb + override), not a 5x fan-out.
        let verb = if own_method.eq_ignore_ascii_case("PUT") {
            "POST"
        } else {
            "PUT"
        };
        let mut c = mk(
            "authz",
            format!("BFLA verb differential ({verb} {path} as {low_role})"),
            verb,
            path.clone(),
            "Send a mutating verb the route's own BFLA case does not probe, to test whether the authorisation filter covers verbs beyond the route's own",
            None,
            "HTTP 401 or 403",
            Some(401),
            "critical",
            low_role,
            src,
        );
        c.secured = Some(true);
        c.route_status = *st;
        // New-class breadth, tagged at the emitter: both shapes of this axis shipped in this
        // build and are graded by their own suites (`bfla-verb`, `bfla-verb-clean`), not by the
        // coverage they already earn elsewhere. Without this tag they entered the ordinary tier
        // and the Deep plan cap spent a graded business-logic case on them (security-deep recall
        // 1.00 -> 0.917, measured). Same seam as the injection emitter's NoSQL differential.
        c.source = Some(crate::agent::attacks::injection::NEW_CLASS_CASE_SOURCE.to_string());
        out.push(c);
        if out.len() >= cap || verb_axis_count(out) >= BFLA_VERB_FANOUT {
            return;
        }
        // The method-override channel: the request is a GET (the verb a filter written for the
        // route is most likely to guard), the header asks the router to dispatch PUT. A 2xx as
        // the non-admin says "the filter never saw the effective verb"; a 401/403 is the denial
        // it wants, and a 404/405 is "the channel or verb is not served" — graded Inconclusive
        // by `denied_check`, never a clean answer.
        let mut c = mk(
            "authz",
            format!("BFLA method-override (X-HTTP-Method-Override: PUT {path} as {low_role})"),
            "GET",
            path.clone(),
            "Send X-HTTP-Method-Override with a mutating verb to test whether the authorisation filter sees the overridden verb or only the request method",
            None,
            "HTTP 401 or 403",
            Some(401),
            "critical",
            low_role,
            src,
        );
        c.secured = Some(true);
        c.route_status = *st;
        c.headers = vec![("X-HTTP-Method-Override".into(), "PUT".into())];
        // The other half of the same new axis, tagged for the same measured reason as the direct
        // probe above; it is a `GET`, so it is *not* covered by the dry-run mutating-verb guard
        // and would otherwise sit in the ordinary tier taking a graded case's slot.
        c.source = Some(crate::agent::attacks::injection::NEW_CLASS_CASE_SOURCE.to_string());
        out.push(c);
    }
}

/// How many verb-axis cases exist already (both shapes mark their title), so the fan-out
/// budget is a count of our own cases, not a guess.
fn verb_axis_count(out: &[PlannedCase]) -> usize {
    out.iter()
        .filter(|c| {
            c.title.starts_with("BFLA verb differential")
                || c.title.starts_with("BFLA method-override")
        })
        .count()
}

/// Does the discovery carry at least one privileged target the verb axis could spend on?
/// (Same filters the BFLA route loops and `extend_bfla_verb_axis` apply, no cap.)
fn privileged_target_exists(d: &Discovery) -> bool {
    if d.routes.iter().any(|r| {
        matches!(r.status_code, 401 | 403)
            && !r.catch_all
            && !matches!(r.source.as_str(), "probe" | "openapi")
            && is_privileged_path(&r.path)
            && !is_static_or_probe_path(&r.path)
    }) {
        return true;
    }
    d.spec.as_ref().is_some_and(|s| {
        s.ops
            .iter()
            .any(|o| o.secured && is_privileged_path(&o.path) && !o.path.contains('{'))
    })
}

fn path_bypass_cases(d: &Discovery, depth: Depth) -> Vec<PlannedCase> {
    let route_limit = match depth {
        Depth::Quick => 0,
        Depth::Standard => 1,
        Depth::Deep => 2,
    };
    if route_limit == 0 {
        return Vec::new();
    }
    let include_path_mutations = depth == Depth::Deep;
    let has_catch_all = d.routes.iter().any(|r| r.catch_all || r.is_spa_shell);
    let protected: Vec<(String, String, u16)> = d
        .routes
        .iter()
        .filter(|r| {
            matches!(r.status_code, 401 | 403)
                && !r.catch_all
                && !r.is_spa_shell
                && !matches!(r.source.as_str(), "probe" | "openapi")
                && !is_static_or_probe_path(&r.path)
                && r.path != "/"
                && !r.path.contains('?')
        })
        .take(route_limit)
        .map(|r| (r.method.to_ascii_uppercase(), r.path.clone(), r.status_code))
        .collect();

    let mut out = Vec::new();
    for (method, path, st) in protected {
        let mut ip_case = mk(
            "authz",
            format!("Trust-header X-Forwarded-For IP ACL bypass ({path})"),
            &method,
            path.clone(),
            "Send X-Forwarded-For and X-Real-IP loopback headers to test IP-trust ACL bypass",
            None,
            "HTTP 401 or 403",
            Some(401),
            "critical",
            "anon",
            "deterministic",
        );
        ip_case.secured = Some(true);
        ip_case.route_status = Some(st);
        ip_case.headers = vec![
            ("X-Forwarded-For".to_string(), "127.0.0.1".to_string()),
            ("X-Real-IP".to_string(), "127.0.0.1".to_string()),
        ];
        out.push(ip_case);

        if !include_path_mutations {
            continue;
        }

        let trimmed = path.trim_end_matches('/');
        let matrix_norm = format!("{trimmed}..;/");
        let slash_toggle = if path.ends_with('/') {
            trimmed.to_string()
        } else {
            format!("{trimmed}/")
        };
        let encoded_dot = format!("{trimmed}/%2e");
        let path_variants = [
            (
                format!("Reverse-proxy matrix-parameter ACL bypass ({path})"),
                matrix_norm,
            ),
            (format!("Trailing-slash ACL bypass ({path})"), slash_toggle),
            (format!("URL-encoded dot ACL bypass ({path})"), encoded_dot),
        ];

        for (title, comp) in path_variants {
            let mut c = mk(
                "authz",
                title,
                &method,
                comp,
                "Test whether reverse-proxy path normalization bypasses 401/403 ACL",
                None,
                "HTTP 401 or 403",
                Some(401),
                "critical",
                "anon",
                "deterministic",
            );
            c.secured = Some(true);
            c.route_status = Some(st);
            out.push(c);
        }

        if let Some(last) = trimmed.rsplit('/').next()
            && last.chars().any(|ch| ch.is_ascii_lowercase())
        {
            let prefix = &trimmed[..trimmed.len() - last.len()];
            let upper = format!("{prefix}{}", last.to_ascii_uppercase());
            let mut c = mk(
                "authz",
                format!("Case-folding ACL bypass ({path})"),
                &method,
                upper,
                "Test whether case-insensitive backend routing bypasses path ACL",
                None,
                "HTTP 401 or 403",
                Some(401),
                "critical",
                "anon",
                "deterministic",
            );
            c.secured = Some(true);
            c.route_status = Some(st);
            out.push(c);
        }

        if !has_catch_all {
            for hdr_name in ["X-Original-URL", "X-Rewrite-URL"] {
                let mut c = mk(
                    "authz",
                    format!("Reverse-proxy {hdr_name} rewrite bypass ({path})"),
                    &method,
                    "/__readyhai_nonexistent_override".into(),
                    "Send path override header against a nonexistent path to test proxy URL rewrite bypass",
                    None,
                    "HTTP 401, 403, or 404",
                    Some(401),
                    "critical",
                    "anon",
                    "deterministic",
                );
                c.secured = Some(true);
                c.route_status = Some(st);
                c.headers = vec![(hdr_name.into(), path.clone())];
                out.push(c);
            }
        }
    }
    out
}

/// Plan authentication, JWT, BFLA, and path-normalization bypass probes for a target.
pub fn plan_auth_attacks(d: &Discovery, creds: &Credentials, depth: Depth) -> Vec<PlannedCase> {
    if depth == Depth::Quick {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend(jwt_cases(d, creds, depth));
    out.extend(bfla_cases(d, creds, depth));
    out.extend(path_bypass_cases(d, depth));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::budget::RunBudget;
    use crate::agent::discover::{Discovery, SpecDoc};
    use crate::agent::exec::{self, Auth, ExecOptions, execute_cases_gated};
    use crate::agent::types::{DiscoveredRoute, InputSurface};
    use crate::qa::plan::Op;
    use axum::extract::Request;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    fn b64url_str(s: &str) -> String {
        b64url_encode(s.as_bytes())
    }

    fn make_hs256_sample() -> String {
        let hdr = b64url_str(r#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = b64url_str(r#"{"sub":"42","role":"user","iat":1700000000}"#);
        format!("{hdr}.{pay}.real_hmac_signature_placeholder")
    }

    #[test]
    fn jwt_variants_include_alg_none_stripped_tampered_and_kid_without_repeating_original() {
        let orig = make_hs256_sample();
        let parsed = looks_like_jwt(&orig).expect("sample should parse as JWT");
        assert_eq!(parsed.0["alg"], "HS256");
        assert_eq!(parsed.1["role"], "user");

        let vars = jwt_tamper_variants(&orig);
        let kinds: Vec<&str> = vars.iter().map(|(k, _)| *k).collect();
        assert!(kinds.contains(&"alg_none"));
        assert!(kinds.contains(&"stripped_sig"));
        assert!(kinds.contains(&"tampered_claims_invalid_sig"));
        assert!(kinds.contains(&"kid_traversal"));
        for (_, v) in &vars {
            assert_ne!(
                v, &orig,
                "tampered variant must differ from original secret"
            );
            assert_eq!(
                v.split('.').count(),
                3,
                "must remain 3-part JWS compact shape"
            );
        }
        let (_, tampered) = vars
            .iter()
            .find(|(k, _)| *k == "tampered_claims_invalid_sig")
            .unwrap();
        let (_, pay) = looks_like_jwt(tampered).unwrap();
        assert_eq!(pay["role"], "admin");
    }

    #[test]
    fn non_jwt_opaque_tokens_plan_zero_jwt_cases() {
        let mut d = Discovery::default();
        d.routes.push(DiscoveredRoute {
            path: "/orders".into(),
            method: "GET".into(),
            status_code: 401,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        let creds = Credentials::default().with("user", "alice-opaque-token");
        let cases = plan_auth_attacks(&d, &creds, Depth::Standard);
        assert!(
            !cases.iter().any(|c| c.role.as_deref() == Some("raw_jwt")),
            "opaque tokens must not emit JWT tampering cases: {cases:?}"
        );
    }

    #[test]
    fn plans_jwt_bfla_and_path_bypass_for_secured_and_privileged_routes() {
        let mut d = Discovery::default();
        d.routes.push(DiscoveredRoute {
            path: "/admin/stats".into(),
            method: "GET".into(),
            status_code: 403,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        d.spec = Some(SpecDoc {
            base_path: "".into(),
            source: "openapi.json".into(),
            ops: vec![Op {
                method: "GET".into(),
                path: "/admin/stats".into(),
                operation_id: None,
                secured: true,
                has_body: false,
            }],
            doc: serde_json::json!({}),
        });
        let jwt = make_hs256_sample();
        let creds = Credentials::default()
            .with("alice", &jwt)
            .with("admin", "admin-token");

        let quick = plan_auth_attacks(&d, &creds, Depth::Quick);
        assert!(quick.is_empty(), "quick profile stays minimal");

        let std_cases = plan_auth_attacks(&d, &creds, Depth::Standard);
        assert!(
            std_cases
                .iter()
                .any(|c| c.role.as_deref() == Some("raw_jwt")),
            "expected JWT tampering cases in Standard: {std_cases:?}"
        );
        assert!(
            std_cases
                .iter()
                .any(|c| c.role.as_deref() == Some("alice") && c.component == "/admin/stats"),
            "expected BFLA cross-role check for alice on /admin/stats: {std_cases:?}"
        );
        assert!(
            std_cases.iter().any(|c| {
                c.headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("X-Forwarded-For"))
            }),
            "expected X-Forwarded-For bypass probe in Standard: {std_cases:?}"
        );

        let deep_cases = plan_auth_attacks(&d, &creds, Depth::Deep);
        assert!(
            deep_cases
                .iter()
                .any(|c| c.component == "/admin/stats..;/" || c.component == "/admin/stats/%2e"),
            "expected path normalization probes in Deep: {deep_cases:?}"
        );
    }

    #[test]
    fn executes_and_detects_jwt_alg_none_path_bypass_bfla_and_clean_server_no_fp() {
        let jwt = make_hs256_sample();
        let valid_alice = jwt.clone();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let url = rt.block_on(async move {
            let app = Router::new()
                .route("/", get(|| async { (StatusCode::OK, "home") }))
                .route(
                    "/admin/panel",
                    get(move |req: Request| {
                        let valid_alice = valid_alice.clone();
                        async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth == format!("Bearer {valid_alice}") {
                                // Bug 3 (BFLA): authenticated non-admin gets 200 on /admin/panel
                                return (
                                    StatusCode::OK,
                                    Json(serde_json::json!({"admin": true, "via": "bfla"})),
                                );
                            }
                            if let Some(tok) = auth.strip_prefix("Bearer ")
                                && let Some((hdr, pay)) = looks_like_jwt(tok)
                                && hdr["alg"] == "none"
                                && pay["role"] == "user"
                            {
                                // Bug 1: accepts alg=none without checking signature
                                return (
                                    StatusCode::OK,
                                    Json(serde_json::json!({"admin": true, "via": "alg_none"})),
                                );
                            }
                            (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({"error": "denied"})),
                            )
                        }
                    }),
                )
                .route(
                    "/admin/panel..;/",
                    get(|| async {
                        // Bug 2: proxy checked exact /admin/panel, backend serves /admin/panel..;/
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({"admin": true, "via": "matrix_norm"})),
                        )
                    }),
                );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            format!("http://{addr}")
        });

        let mut d = Discovery::default();
        d.routes.push(DiscoveredRoute {
            path: "/admin/panel".into(),
            method: "GET".into(),
            status_code: 401,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        let creds = Credentials::default().with("alice", &jwt);
        let mut cases = plan_auth_attacks(&d, &creds, Depth::Deep);
        for (i, c) in cases.iter_mut().enumerate() {
            c.id = format!("AUTH-{:03}", i + 1);
            assert_ne!(
                exec::auth_for(c),
                Auth::Role("raw_jwt".into()),
                "raw_jwt must map to Auth::None"
            );
        }
        let opts = ExecOptions {
            credentials: creds,
            ..Default::default()
        };
        let mut budget = RunBudget::new(100, 100, std::time::Duration::from_secs(30), 50.0);
        let results = execute_cases_gated(&cases, &url, &opts, &mut budget, None);
        assert!(
            results.iter().any(|r| r.status == "FAIL"
                && r.component == "/admin/panel"
                && r.title.contains("alg=none")),
            "expected FAIL for JWT alg=none bypass: {results:?}"
        );
        assert!(
            results.iter().any(|r| r.status == "FAIL"
                && r.component == "/admin/panel"
                && r.title.contains("BFLA")),
            "expected FAIL for BFLA non-admin bypass: {results:?}"
        );
        assert!(
            results
                .iter()
                .any(|r| r.status == "FAIL" && r.component == "/admin/panel..;/"),
            "expected FAIL for path normalization bypass: {results:?}"
        );
        // X-Original-URL against /__readyhai_nonexistent_override got 404 -> must NEVER fail!
        assert!(
            !results
                .iter()
                .any(|r| r.status == "FAIL" && r.component == "/__readyhai_nonexistent_override"),
            "clean 404 override target must not false-positive: {results:?}"
        );
    }

    fn dfla_title(c: &PlannedCase) -> bool {
        c.title.starts_with("BFLA verb differential") || c.title.starts_with("BFLA method-override")
    }

    /// The verb axis is the difference, and it is capped: 10 privileged routes fan out exactly
    /// `BFLA_VERB_FANOUT` verb-axis cases in total (the first target's own verb is skipped in
    /// favour of PUT, the next target gets the verb the first probe could not answer, the rest
    /// add nothing), the total BFLA count stays under the profile cap, a GET case only ever
    /// carries `X-HTTP-Method-Override`, and no direct probe ever duplicates the verb its own
    /// route case already sends.
    #[test]
    fn bfla_verb_fanout_is_capped_and_never_exceeds_route_cap() {
        let mut d = Discovery::default();
        for i in 0..10 {
            d.routes.push(DiscoveredRoute {
                path: format!("/admin/r{i}"),
                method: "GET".into(),
                status_code: 403,
                input_surface: InputSurface::None,
                ..Default::default()
            });
        }
        let creds = Credentials::default()
            .with("alice", "alice-token")
            .with("bob", "bob-token")
            .with("admin", "admin-token");
        let cases = plan_auth_attacks(&d, &creds, Depth::Deep); // BFLA cap 8
        let bfla: Vec<_> = cases
            .iter()
            .filter(|c| c.title.starts_with("BFLA"))
            .collect();
        assert!(
            bfla.len() <= 8,
            "BFLA total must stay under the Deep cap: {:?}",
            bfla.iter().map(|c| &c.title).collect::<Vec<_>>()
        );
        let verb: Vec<_> = bfla
            .iter()
            .filter(|c| {
                c.title.starts_with("BFLA verb differential")
                    || c.title.starts_with("BFLA method-override")
            })
            .collect();
        assert_eq!(
            verb.len(),
            BFLA_VERB_FANOUT,
            "the verb axis must add exactly BFLA_VERB_FANOUT cases when the cap allows more"
        );
        // The whole budget is one direct probe (PUT on the first GET target) plus the override
        // channel — a second target would be the same filter answered the same way, exactly the
        // N-routes fan-out the constant stops.
        let verbs: Vec<&str> = verb
            .iter()
            .filter(|c| c.method != "GET")
            .map(|c| c.method.as_str())
            .collect();
        let overrides = verb.iter().filter(|c| c.method == "GET").count();
        assert_eq!(
            verbs,
            vec!["PUT"],
            "the direct probe is the one new mutating verb"
        );
        assert_eq!(
            overrides, 1,
            "the other budget case is the method-override channel; a 2nd route adds no new answer"
        );
        for c in &verb {
            if c.method == "GET" {
                assert_eq!(
                    c.headers,
                    vec![("X-HTTP-Method-Override".to_string(), "PUT".to_string())],
                    "a GET verb-axis case is only legal as the method-override probe: {c:?}"
                );
            } else {
                assert!(
                    matches!(c.method.as_str(), "PUT" | "POST"),
                    "only mutating verbs are probed differentially"
                );
                assert!(c.headers.is_empty());
            }
        }
        // No direct probe duplicates the verb its own route case already sends (same path).
        for c in verb.iter().filter(|c| c.method != "GET") {
            let route_case = bfla
                .iter()
                .filter(|r| r.title.starts_with("BFLA privilege separation"))
                .find(|r| r.component == c.component);
            if let Some(r) = route_case {
                assert_ne!(
                    r.method, c.method,
                    "direct probe duplicates the route's own verb"
                );
            }
        }
        // A PUT route gets the *other* mutating verb, never its own.
        let mut d2 = Discovery::default();
        d2.routes.push(DiscoveredRoute {
            path: "/admin/thing".into(),
            method: "PUT".into(),
            status_code: 401,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        let cases2 = plan_auth_attacks(&d2, &creds, Depth::Deep);
        let probe = cases2
            .iter()
            .find(|c| c.title.starts_with("BFLA verb differential"))
            .expect("a PUT route must still get a differential verb probe");
        assert_eq!(
            probe.method, "POST",
            "a PUT route is never probed with PUT again"
        );
        assert!(
            cases2
                .iter()
                .filter(|c| c.title.starts_with("BFLA"))
                .count()
                <= 8
        );
    }

    /// The plan-cap contract of the verb axis, pinned at the emitter. Both shapes of the axis are
    /// probes this build only just started shipping, so they carry `NEW_CLASS_CASE_SOURCE` and
    /// `plan_order` treats them as unvalidated breadth: they may cost a plan slot only in what is
    /// left over, never in coverage that already earns its place. Measured reason -- untagged,
    /// `security-deep` lost a graded business-logic case to them (recall 1.00 -> 0.917), exactly
    /// the drift the injection emitter's NoSQL differential once caused and was fixed the same way.
    ///
    /// The other half of the pin is the negative: the pre-existing role cases, the JWT tampering
    /// cases and the path/header-bypass cases must NOT be tagged. Their `security-deep` coverage is
    /// shipped, benchmarked coverage, and demoting it would trade a known-blind spot for a new one.
    #[test]
    fn only_the_verb_axis_is_tagged_new_class_breadth_never_the_shipped_auth_cases() {
        use crate::agent::attacks::injection::NEW_CLASS_CASE_SOURCE;
        let mut d = Discovery::default();
        d.routes.push(DiscoveredRoute {
            path: "/admin/panel".into(),
            method: "GET".into(),
            status_code: 403,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        d.routes.push(DiscoveredRoute {
            path: "/admin/users".into(),
            method: "GET".into(),
            status_code: 401,
            input_surface: InputSurface::None,
            ..Default::default()
        });
        let creds = Credentials::default()
            .with("alice", &make_hs256_sample())
            .with("admin", "admin-token");
        let cases = plan_auth_attacks(&d, &creds, Depth::Deep);

        let verb: Vec<&PlannedCase> = cases.iter().filter(|c| dfla_title(c)).collect();
        assert_eq!(
            verb.len(),
            BFLA_VERB_FANOUT,
            "the axis must still emit its budget: {:?}",
            cases.iter().map(|c| &c.title).collect::<Vec<_>>()
        );
        for c in &verb {
            assert_eq!(
                c.source.as_deref(),
                Some(NEW_CLASS_CASE_SOURCE),
                "a newly shipped verb-axis probe must be tagged, or the plan cap spends graded \
                 coverage on it: {}",
                c.title
            );
        }

        let shipped: Vec<&PlannedCase> = cases.iter().filter(|c| !dfla_title(c)).collect();
        assert!(
            shipped
                .iter()
                .any(|c| c.title.starts_with("BFLA privilege separation")),
            "the role axis must still be planned"
        );
        assert!(
            shipped.iter().any(|c| c.title.contains("JWT")),
            "the jwt axis must still be planned"
        );
        assert!(
            shipped.iter().any(|c| c.title.contains("bypass")),
            "the path/header bypass axis must still be planned"
        );
        for c in &shipped {
            assert_ne!(
                c.source.as_deref(),
                Some(NEW_CLASS_CASE_SOURCE),
                "shipped, benchmarked auth coverage must stay non-speculative: {} [{:?}]",
                c.title,
                c.source
            );
        }
        // Standard plans no axis at all, so nothing there can be tagged either.
        for c in plan_auth_attacks(&d, &creds, Depth::Standard) {
            assert_ne!(
                c.source.as_deref(),
                Some(NEW_CLASS_CASE_SOURCE),
                "the axis is Deep-only, so a Standard plan must be unchanged: {}",
                c.title
            );
        }
    }

    /// G17's soundness contract, graded where the grading lives: a non-admin's verb-differential
    /// case answered 2xx is the finding (Fail, severity from the rule table — not minted here);
    /// 401/403 is the clean denial; a 405 (the verb is not served) is Inconclusive — never Pass,
    /// never a severity.
    #[test]
    fn bfla_verb_axis_grading_2xx_fails_405_is_inconclusive() {
        use crate::agent::oracle::{Observation, Severity, Verdict, judge};

        let obs = |status: u16| Observation {
            truncated: false,
            status,
            content_type: "application/json",
            headers: &[],
            body: "[]",
            sent_values: &[],
            is_spa_shell: false,
            authenticated: true,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 1,
            probe: None,
        };
        for title in [
            "BFLA verb differential (PUT /admin/users as alice)",
            "BFLA method-override (X-HTTP-Method-Override: PUT /admin/users as alice)",
        ] {
            let mut c = mk(
                "authz",
                title.into(),
                if title.starts_with("BFLA method-override") {
                    "GET"
                } else {
                    "PUT"
                },
                "/admin/users".into(),
                "verb-differential BFLA probe",
                None,
                "HTTP 401 or 403",
                Some(401),
                "critical",
                "alice",
                "deterministic",
            );
            c.secured = Some(true);
            c.route_status = Some(403);
            if c.method == "GET" {
                c.headers = vec![("X-HTTP-Method-Override".into(), "PUT".into())];
            }
            // 2xx on a mutating verb as the non-admin: the finding, at the class's rule-table severity
            let o201 = judge(&c, &obs(201));
            assert_eq!(o201.verdict, Verdict::Fail, "{title}: 2xx must fail");
            let chk = o201
                .checks
                .iter()
                .find(|k| k.code == "authz")
                .expect("authz check present");
            assert_eq!(
                chk.severity,
                Some(Severity::Critical),
                "severity comes from the rule table for {title}"
            );
            // 401/403: the clean denial
            for denied in [401, 403] {
                let o = judge(&c, &obs(denied));
                assert_eq!(o.verdict, Verdict::Pass, "{title}: HTTP {denied} must pass");
            }
            // 405/404: the verb is not served — Inconclusive, and the authz check must not carry a
            // severity (doctrine 7: no severity minted from a 405 alone)
            for not_served in [404, 405] {
                let o = judge(&c, &obs(not_served));
                assert_eq!(
                    o.verdict,
                    Verdict::Inconclusive,
                    "{title}: HTTP {not_served} must be Inconclusive, never a clean answer: {o:?}"
                );
                assert!(
                    !o.checks.iter().any(|k| k.severity.is_some()),
                    "{title}: HTTP {not_served} must not mint a severity: {o:?}"
                );
            }
        }
        // 501 is the one "not served" answer the shared oracle does not fold into Inconclusive:
        // the `server_error` check fails it on its own (any 5xx is an operational finding). The
        // authz check itself stays Inconclusive with no severity — pinned so nobody ever "cleans
        // up" the 501 behaviour into a 405-flavoured pass.
        // `c` went out of scope with the loop; build the same case again for the 501 check.
        let mut c = mk(
            "authz",
            "BFLA method-override (X-HTTP-Method-Override: PUT /admin/users as alice)".into(),
            "GET",
            "/admin/users".into(),
            "verb-differential BFLA probe",
            None,
            "HTTP 401 or 403",
            Some(401),
            "critical",
            "alice",
            "deterministic",
        );
        c.secured = Some(true);
        c.route_status = Some(403);
        c.headers = vec![("X-HTTP-Method-Override".into(), "PUT".into())];
        let o = judge(&c, &obs(501));
        assert!(
            o.checks
                .iter()
                .find(|k| k.code == "authz")
                .is_some_and(|k| k.verdict == crate::agent::oracle::Verdict::Inconclusive
                    && k.severity.is_none()),
            "501 must leave the authz judgement Inconclusive: {o:?}"
        );
    }
}
