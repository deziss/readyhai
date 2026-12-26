//! CRLF / HTTP header-injection judgement.
//!
//! Separated from `probes.rs` to keep that file inside the module-size convention documented in
//! `oracle/README.md`. The reasoning lives here because it is the part that must not be shortcut:
//! a marker found in a response body means nothing, and a response that never came back means
//! nothing. Only one observation is admissible — the random marker appearing *in the raw header
//! block* of the probe response while being absent from the baseline response to the same URL with
//! everything except the control bytes removed.

use super::super::triage::severity_for;
use super::super::types::PlannedCase;
use super::expectations::{is_rejection, not_exercised};
use super::types::{Observation, OracleCheck, Technique, Verdict, chk};
use crate::llm::untrusted::redact_then_truncate;

/// `chk` with this failure class's code and an inconclusive verdict, so every "we could not
/// measure it" branch reports under the same code the coverage table owns.
fn inconclusive(detail: impl Into<String>) -> OracleCheck {
    chk("crlf_header_injection", Verdict::Inconclusive, None, detail)
}

/// Why a header-block hit is worth reporting, phrased from what was actually seen.
fn hit_detail(status: u16, marker: &str, encoding: &str, position: &str) -> String {
    format!(
        "the header block of the {} response carries the injected marker `{marker}` (position: \
         {position}, carried as {encoding}) while the header block *and* body of the baseline \
         response to the same URL without CR/LF do not: the value was emitted as a header line",
        status
    )
}

/// Whether the probe response is byte-for-byte the answer the target already gives. A target that
/// strips or rejects the control bytes before they reach the templated header produces exactly
/// this, and such a run measured nothing about how CRLF is handled.
fn indistinguishable_from_baseline(
    headers: &[(String, String)],
    body: &str,
    status: u16,
    baseline_headers: &[(String, String)],
    baseline_body: &str,
    baseline_status: u16,
) -> bool {
    status == baseline_status
        && status_matches_body(body, baseline_body)
        && flatten_headers(headers) == flatten_headers(baseline_headers)
}

/// Header pairs with volatile digits removed from the values, so a fresh `Date` or a counted
/// `Content-Length` does not look like a measured difference.
fn flatten_headers(hs: &[(String, String)]) -> Vec<(String, String)> {
    hs.iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.chars().filter(|c| !c.is_ascii_digit()).collect(),
            )
        })
        .collect()
}

/// Bodies compared with volatile digits flattened, so a response that only differs by a timestamp
/// still counts as "nothing observable happened".
fn status_matches_body(body: &str, baseline_body: &str) -> bool {
    if body == baseline_body {
        return true;
    }
    let flat = |s: &str| -> String { s.chars().filter(|c| !c.is_ascii_digit()).collect() };
    flat(body) == flat(baseline_body)
}

pub(crate) fn crlf_header_injection_check(
    case: &PlannedCase,
    o: &Observation,
    checks: &mut Vec<OracleCheck>,
) {
    let marker = match &case.probe_oracle {
        Some(crate::agent::types::ProbeOracle::CrlfHeaderInjection {
            marker,
            position,
            encoding,
        }) => (marker.clone(), position.clone(), encoding.clone()),
        _ => {
            checks.push(inconclusive(
                "CRLF oracle attached without its marker/position/encoding parameters",
            ));
            return;
        }
    };
    let (marker, position, encoding) = marker;
    let Some(ev) = o.probe else {
        checks.push(inconclusive(
            "no raw header-block evidence was collected: this row was judged without its \
             differential baseline, so neither a split nor its absence can be claimed",
        ));
        return;
    };
    if let Some(why) = &ev.crlf_transport {
        // The bytes never reached a header block. Whatever the target would have done, we do not know.
        checks.push(inconclusive(redact_then_truncate(why, 240)));
        return;
    }
    let (Some(baseline_headers), Some(baseline)) =
        (ev.crlf_baseline_headers.as_ref(), ev.baseline.as_ref())
    else {
        checks.push(inconclusive(
            "the baseline response (the identical request with CR/LF removed) was not recorded, \
             so header-block injection cannot be told apart from ordinary reflection",
        ));
        return;
    };
    if marker.is_empty() {
        checks.push(inconclusive(
            "the CRLF probe carried an empty marker, so a header-block match would not be \
             attributable to this request",
        ));
        return;
    }
    // A hit has to be the marker as a header **line**, not the marker as text inside a value. A
    // target that does not decode the value still echoes the whole probe string (`…%0d%0aX-ReadyHai-…`)
    // back inside `Location`, and counting that would report a split that never happened. Our parser
    // turns a real split into either a named line whose *name* carries the marker, or — for a line
    // with no colon — an `unnamed_line_N` whose value *begins* with it.
    let in_headers = |hs: &[(String, String)]| {
        hs.iter().any(|(k, v)| {
            k.contains(&marker)
                || (k.starts_with("unnamed_line_") && v.trim_start().starts_with(&marker))
        })
    };
    let hit = in_headers(o.headers);
    // `o.body` is included deliberately: if the target already echoes the marker into the body,
    // the marker is not private to this request and its appearance in a header is not proof of a
    // split (it can be a generic echo of the whole URL). Such a case is unmeasurable, not clean.
    let elsewhere =
        in_headers(baseline_headers) || baseline.body.contains(&marker) || o.body.contains(&marker);
    if hit && elsewhere {
        checks.push(inconclusive(format!(
            "the marker `{marker}` also appears outside the probe's header block (baseline or \
             body echo), so its header presence is not attributable to the injected CR/LF"
        )));
        return;
    }
    if hit {
        checks.push(chk(
            "crlf_header_injection",
            Verdict::Fail,
            Some(severity_for("crlf_header_injection", Technique::Injection)),
            hit_detail(o.status, &marker, &encoding, &position),
        ));
        return;
    }
    if let Some(why) = not_exercised(o.status) {
        checks.push(inconclusive(format!(
            "the target answered {} and the request was {} before the injected bytes could be \
             observed; not seeing a split here proves nothing",
            o.status, why
        )));
        return;
    }
    if is_rejection(o.status) {
        // A validation/WAF rejection is a *different* story from "accepted and did not split". The
        // bytes were refused, so this encoding at this position was never judged. Reporting Pass
        // here would convert a firewall into a security property.
        checks.push(inconclusive(format!(
            "the target rejected the request with HTTP {} before emitting a header block: a \
             rejection of `{encoding}` is not evidence that CRLF in {position} is handled safely",
            o.status
        )));
        return;
    }
    if (500..=599).contains(&o.status) {
        // `judge` still fails the row on `server_error`; the CRLF angle itself stays unproven.
        checks.push(inconclusive(
            "the target returned a server error instead of a header block to reason about",
        ));
        return;
    }
    if indistinguishable_from_baseline(
        o.headers,
        o.body,
        o.status,
        baseline_headers,
        &baseline.body,
        baseline.status,
    ) {
        checks.push(inconclusive(
            "the probe response was indistinguishable from the baseline response, so the control \
             bytes were stripped, normalised or rejected before anything observable: the target's \
             handling of CRLF was not measured",
        ));
        return;
    }
    checks.push(chk(
        "crlf_header_injection",
        Verdict::Pass,
        None,
        format!(
            "the target answered HTTP {} with a header block that differs from the baseline and \
             contains no copy of the marker `{marker}` it does not already contain",
            o.status
        ),
    ));
}
