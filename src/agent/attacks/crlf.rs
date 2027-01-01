//! CRLF / HTTP header injection / response splitting, plus the transport that can carry it.
//!
//! # Why this class needed its own sender
//!
//! The ordinary case transport builds requests with the HTTP client, and both that client and the
//! case builder refuse control characters inside a URL component (`exec::builder` rejects a
//! component that "contains whitespace or control characters"). `\r` and `\n` can therefore never
//! ride that path. A payload pack for this class was drafted once and then **deleted**, because a
//! row that cannot fire silently converts "not tested" into "tested, clean" — see
//! `attack-data/README.md`. This module is the honest replacement: a deliberately small raw
//! HTTP/1.1 client that writes the probe bytes itself, so the class has a transport that can
//! actually carry them. The pack loader stays strict and the builder's guard stays where it is;
//! neither is relaxed, because that guard protects every other probe in the product.
//!
//! # What is sent (detection only — this is not a weapon)
//!
//! Per selected parameter slot, exactly one probe replaces one value with
//! `{benign prefix}%0d%0aX-ReadyHai-{marker}%3A%201`, plus one `path` variant and, once per run on
//! a redirect-shaped parameter, a `double` variant (`%25%30%64%25%30%61`) that only fires if the
//! target URL-decodes the value twice. The candidate line's **header name** carries a random
//! per-run marker, and everything after the break is percent-encoded too, so the request line that
//! goes out contains no raw space: a strict server refuses a request line carrying one before
//! anything is parsed, which would only ever have measured the server's strictness.
//!
//! Deliberately NOT implemented, all of them escalation rather than detection: chained follow-up
//! requests, cache-poisoning payloads, body/transfer-encoding smuggling, and any repeat-volume or
//! slow-read test. Each probe is one request; no second request is ever built from injected bytes,
//! so nothing downstream can be poisoned by this code. What a finding claims is only ever "the
//! marker appeared as its own line inside this response's header block".
//!
//! # The judgement is differential, not absolute
//!
//! A baseline request to the same URL **without** the control bytes goes first
//! ([`crate::agent::oracle::crlf`]). A finding requires the marker inside the *header block* of the
//! probe response and absent from the baseline's header block; body reflection alone is never a
//! finding (an endpoint that echoes a parameter into JSON would otherwise report "injection"
//! forever), a response identical to the baseline proves nothing, and a 4xx that refuses the bytes
//! is inconclusive — the bytes were never carried, so nothing was measured.
//!
//! # Transport honesty (`SKIPPED`, never "clean")
//!
//! This dependency set has no raw TLS path (no standalone `rustls`, and the HTTP client does not
//! hand out its socket), so **`https://` cannot be carried at all**: those probes are `SKIPPED`
//! with that reason, and the run's notes say so. Same for a scope refusal, a missing scope file, a
//! DNS or connect failure, a read timeout, a reply that is not HTTP, or a reply we had to stop
//! reading. `SKIPPED` rows are outside every coverage denominator in the ledger, so an unperformed
//! measurement can never be read as a clean result.
//!
//! # Guard rails, same rules as the normal transport
//!
//! Every URL passes [`crate::scope::egress_guard`] with `intrusive = true` — the allow-list, the
//! unlisted-internal-host refusal and the production refusal — *before* a socket is opened, and
//! the URL's origin must equal the run target's origin, so a probe can never be pointed off-target.
//! Redirects are never followed: a `Location` header is only ever a byte inside the evidence file.
//! The client sends no `Authorization` and no `Cookie`: probes are anonymous, and every row says so
//! (statuses like 401/403 are answered "not exercised" by the oracle instead of "no injection").

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::agent::budget::{RunBudget, SliceLimits};
use crate::agent::discover::Discovery;
use crate::agent::oracle::{
    self, Observation, OracleCheck, OracleOutcome, ProbeEvidence, ProbeSnapshot, Verdict,
};
use crate::agent::plan::Depth;
use crate::agent::types::execution::CaseExecutionResult;
use crate::agent::types::{InputSurface, PlannedCase, ProbeOracle};
use crate::qa::api::synth;
use crate::scope::{Scope, egress_guard};

use super::injection::{ParamKind, classify_param};

/// The failure code these rows report under (owned in `exploit/coverage.rs`, severed to a real
/// severity in `triage/rules.rs`, judged in `oracle/crlf.rs`).
pub const CRLF_CODE: &str = "crlf_header_injection";

/// `PlannedCase::technique` for these rows. Unknown to the technique map the ledger uses for its
/// security pillars, so these cases land in the `other` coverage cell: the class gets its own
/// coverage record without pretending to be part of a pillar it does not measure.
const TECHNIQUE: &str = "crlf";

/// Requests per probe: the baseline (no control bytes), then the probe.
pub const REQUESTS_PER_PROBE: usize = 2;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Reading stops here, and a reply this long is not judged at all (a truncated header block cannot
/// support any claim). Guards against an unbounded read on a chatty listener.
pub const RESPONSE_CAP: usize = 64 * 1024;
/// Bodies are clipped to this size in the evidence record.
const BODY_CAP: usize = 16 * 1024;

/// Candidate header name prefix: the marker rides in the **name**, so the line needs no space.
const MARKER_PREFIX: &str = "X-ReadyHai-";
/// Prefix of every URL we put in a redirect-shaped value. Never a real host: nothing here may be
/// reachable, since a probe that redirects somewhere must not be followed.
const CANARY_PREFIX: &str = "http://readyhai.invalid/";

/// Slots per run. Cheap per slot (2 requests) but each slot is a deliberate malformation, so the
/// breadth stays modest; `Quick` sends none at all.
fn slot_cap(depth: Depth) -> usize {
    match depth {
        Depth::Quick => 0,
        Depth::Standard => 4,
        Depth::Deep => 6,
    }
}

/// Where the control bytes are placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    Query,
    Path,
}

impl Position {
    fn label(self) -> &'static str {
        match self {
            Position::Query => "query value",
            Position::Path => "path segment",
        }
    }
    fn short(self) -> &'static str {
        match self {
            Position::Query => "q",
            Position::Path => "p",
        }
    }
}

/// How the CR/LF pair reaches the wire. Chosen from the position, never at random: a second run
/// against the same target must plan the same case shapes (the agent's memory compares planned
/// shapes between runs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// `%0d%0a`: the only form that survives a URL-level guard. Can only fire where the target
    /// URL-decodes the value and then re-emits the decoded bytes into a response header.
    Pct,
    /// `%25%30%64%25%30%61`: can only fire where the target decodes the value twice.
    DoublePct,
}

impl Encoding {
    fn label(self) -> &'static str {
        match self {
            Encoding::Pct => "%0d%0a",
            Encoding::DoublePct => "%25%30%64%25%30%61 (double-encoded)",
        }
    }
    fn short(self) -> &'static str {
        match self {
            Encoding::Pct => "pct",
            Encoding::DoublePct => "dbl",
        }
    }
    fn wire(self) -> &'static str {
        match self {
            Encoding::Pct => "%0d%0a",
            Encoding::DoublePct => "%25%30%64%25%30%61",
        }
    }
    /// What must be true of the target for this encoding to be observable at all. Stated on every
    /// row: a pass here is bounded by this sentence, not by the word "secure".
    fn ceiling(self) -> &'static str {
        match self {
            Encoding::Pct => {
                "only fires where the target URL-decodes the value and re-emits it into a header"
            }
            Encoding::DoublePct => "only fires where the target decodes the value twice",
        }
    }
}

/// A planned probe: the ledger/planning case plus the exact bytes for both halves of the
/// differential. The marker lives in `case.probe_oracle` and in these URLs — nowhere that the
/// memory's planned-shape comparison looks at.
#[derive(Debug, Clone)]
pub struct CrlfProbe {
    pub case: PlannedCase,
    pub marker: String,
    pub position: Position,
    pub encoding: Encoding,
    baseline_url: String,
    probe_url: String,
}

/// Outcome of the stage, for the pipeline to splice into the report and disclose.
pub struct CrlfOutcome {
    pub results: Vec<CaseExecutionResult>,
    /// One disclosure sentence: what was compared, or exactly why nothing was.
    pub note: String,
    pub carried: usize,
    pub planned: usize,
    /// The probe cases, paired 1:1 with [`CrlfOutcome::results`] in the same order.
    ///
    /// They are returned so the pipeline can add them to the plan as well as the results. A result
    /// with no plan entry breaks three things the report promises: plan-to-result isomorphism, the
    /// case-id ordering, and the "every case the budget refused says which budget" accounting. Each
    /// case is marked as never travelling the ordinary transport, so k-replay cannot mistake it for
    /// a case whose curl can be replayed (`reproduction_curl` is empty here on purpose; the injected
    /// bytes are control characters).
    pub cases: Vec<PlannedCase>,
    /// True when the class could not run at all (https target, no scope, no budget). Then `cases`
    /// and `results` are empty: a class that never ran has no probe to report a per-probe result for,
    /// and inventing rows for it would misattribute "not evaluated" to the probe level.
    pub class_not_evaluated: bool,
}

// ------------------------------------------------------------------- planning ----

/// Random per run, never planned as data. 8 hex characters: no fixture reflects it by accident.
/// The differential (baseline vs probe) is the real proof, not the marker's entropy.
fn pick_marker() -> String {
    format!("rh{:08x}", rand::random::<u32>())
}

/// The header line the injection is trying to create.
fn marker_line(marker: &str) -> String {
    format!("{MARKER_PREFIX}{marker}: 1")
}

/// Copied from `injection.rs` (private there) rather than restructured out of it: firing malformed
/// control bytes at a login or token endpoint is noise, not coverage.
fn is_credential_flow(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "login", "logout", "signin", "signup", "register", "auth", "token", "password", "reset",
        "verify", "otp",
    ]
    .iter()
    .any(|k| p.contains(k))
}

/// Percent-encodes everything that is not unreserved or `:`/`/`. Deliberately never encodes CR/LF
/// — those bytes are only ever inserted through [`Encoding::wire`], so a value that should carry
/// them always carries exactly them. The result is safe to put in a request line as-is.
pub fn pct_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The value the injection is trying to get re-emitted.
fn injected_value(kind: ParamKind, encoding: Encoding, marker: &str) -> String {
    let prefix = if kind == ParamKind::Redirect {
        CANARY_PREFIX.to_string()
    } else {
        "readyhai".to_string()
    };
    let mut v = pct_safe(&prefix);
    v.push_str(encoding.wire());
    // The candidate line is percent-encoded like the break itself, so the whole value stays one
    // request-line-safe token with no raw space. A target that decodes once produces a real header
    // line; a target that decodes not at all echoes this text back inside a value, which the oracle
    // refuses to count as a split.
    v.push_str(&pct_safe(&marker_line(marker)));
    v
}

/// The benign value the same parameter carries in the baseline (and, for redirect-shaped ones, in
/// place of the injection on the *other* half of the comparison). URL-shaped for redirect
/// parameters so a handler reaches the code path that emits a `Location` at all.
fn benign_value(kind: ParamKind) -> String {
    if kind == ParamKind::Redirect {
        format!("{CANARY_PREFIX}ok")
    } else {
        "readyhai".to_string()
    }
}

/// One parameter position worth a probe. Public so the slot selection (which positions get probed,
/// and therefore what a "no injection found" result covers) can be inspected directly.
#[derive(Debug, Clone)]
pub struct Slot {
    pub method: String,
    /// Spec path template (`/orders/{id}`) or a crawled path with the query removed.
    pub path: String,
    pub name: String,
    pub kind: ParamKind,
    pub position: Position,
    pub secured: Option<bool>,
    /// The operation's or route's other query parameters, benign. So the baseline is a request the
    /// target answers anyway: a 400 caused by a missing required parameter proves nothing about
    /// CRLF.
    base_query: Vec<(String, String)>,
}

fn worth_probing(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH")
}

/// Benign sample for a spec parameter, shaped by its declared type so the handler accepts the
/// baseline request (a string in an integer field is a 400, which is not a measurement).
fn benign_for(schema: &Value) -> String {
    match synth::schema_type(&synth::flatten(schema)) {
        "integer" | "number" => "1".into(),
        "boolean" => "true".into(),
        _ => "readyhai".into(),
    }
}

/// Collects slots: documented spec parameters first (their baseline requests can be built
/// correctly), then crawled query strings. Deterministic order, deduped on
/// `(method, path, name)`, capped by profile — no hash-map iteration in the selection, so two runs
/// over the same discovery pick the same slots.
pub fn plan_slots(disc: &Discovery, cap: usize) -> Vec<Slot> {
    if cap == 0 {
        return Vec::new();
    }
    let mut out: Vec<Slot> = Vec::new();
    let mut seen: std::collections::BTreeSet<(String, String, String)> =
        std::collections::BTreeSet::new();

    if let Some(spec) = disc.spec.as_ref().filter(|s| !s.ops.is_empty()) {
        for api in spec
            .api_ops()
            .iter()
            .filter(|a| worth_probing(&a.method) && !is_credential_flow(&a.path))
        {
            let base_query: Vec<(String, String)> = api
                .params
                .iter()
                .filter(|p| p.loc == "query")
                .map(|p| (p.name.clone(), benign_for(&p.schema)))
                .collect();
            for p in &api.params {
                if out.len() >= cap {
                    return out;
                }
                let position = match p.loc.as_str() {
                    "query" => Position::Query,
                    "path" => Position::Path,
                    _ => continue,
                };
                // Path probes ride the method the spec documents; query probes stay read-only, so
                // a probe that gets through never mutates state.
                if position == Position::Query && !matches!(api.method.as_str(), "GET" | "HEAD") {
                    continue;
                }
                let kind = classify_param(&p.name);
                if kind == ParamKind::Generic {
                    continue;
                }
                if !seen.insert((api.method.clone(), api.path.clone(), p.name.clone())) {
                    continue;
                }
                out.push(Slot {
                    method: api.method.clone(),
                    path: api.path.clone(),
                    name: p.name.clone(),
                    kind,
                    position,
                    secured: Some(api.secured),
                    base_query: base_query.clone(),
                });
            }
        }
    }

    for r in disc.routes.iter().filter(|r| {
        r.source != "probe"
            && !r.catch_all
            && !r.is_spa_shell
            && !r.auth_wall
            && !is_credential_flow(&r.path)
            && matches!(r.input_surface, InputSurface::Query | InputSurface::Form)
    }) {
        if out.len() >= cap {
            break;
        }
        let Some((path, query)) = r.path.split_once('?') else {
            continue;
        };
        let pairs: Vec<(String, String)> = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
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
        for (k, _) in &pairs {
            if out.len() >= cap {
                break;
            }
            let kind = classify_param(k);
            if kind == ParamKind::Generic {
                continue;
            }
            if !seen.insert((r.method.clone(), path.to_string(), k.clone())) {
                continue;
            }
            out.push(Slot {
                method: r.method.clone(),
                path: path.to_string(),
                name: k.clone(),
                kind,
                position: Position::Query,
                secured: r.secured,
                base_query: pairs.clone(),
            });
        }
    }
    out
}

/// Fills every `{placeholder}` but `except` with a benign value.
fn fill_placeholders(path: &str, except: &str, value: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some((head, tail)) = rest.split_once('{') {
        out.push_str(head);
        match tail.split_once('}') {
            Some((name, after)) => {
                out.push_str(if name == except { value } else { "1" });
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

/// Rebuilds a query string with `name` replaced by `value` (appended when absent).
fn query_with(pairs: &[(String, String)], name: &str, value: &str) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(pairs.len() + 1);
    let mut replaced = false;
    for (k, v) in pairs {
        if k == name {
            parts.push(format!("{k}={value}"));
            replaced = true;
        } else {
            parts.push(format!("{k}={}", pct_safe(v)));
        }
    }
    if !replaced {
        parts.push(format!("{name}={value}"));
    }
    parts.join("&")
}

/// Assembles the URLs of one probe from a slot. Public for tests: the exact wire string is a
/// claim ("the marker really went out"), so it deserves a direct look.
pub fn probe_urls(base: &str, slot: &Slot, encoding: Encoding, marker: &str) -> (String, String) {
    let base = base.trim_end_matches('/');
    let benign = pct_safe(&benign_value(slot.kind));
    let injected = injected_value(slot.kind, encoding, marker);
    match slot.position {
        Position::Query => {
            let stem = fill_placeholders(slot.path.split('?').next().unwrap_or(&slot.path), "", "");
            (
                format!(
                    "{base}{}?{}",
                    stem,
                    query_with(&slot.base_query, &slot.name, &benign)
                ),
                format!(
                    "{base}{}?{}",
                    stem,
                    query_with(&slot.base_query, &slot.name, &injected)
                ),
            )
        }
        Position::Path => (
            format!(
                "{base}{}",
                fill_placeholders(&slot.path, &slot.name, &benign)
            ),
            format!(
                "{base}{}",
                fill_placeholders(&slot.path, &slot.name, &injected)
            ),
        ),
    }
}

/// The encodings tried on one slot: its primary, plus the double-encoded variant once per run on a
/// redirect-shaped query slot (the position where double decoding is a real pattern).
fn encodings_for(slot: &Slot, double_used: &mut bool) -> Vec<Encoding> {
    if !*double_used
        && slot.position == Position::Query
        && slot.kind == ParamKind::Redirect
        && !is_credential_flow(&slot.path)
    {
        *double_used = true;
        return vec![Encoding::Pct, Encoding::DoublePct];
    }
    vec![Encoding::Pct]
}

/// Builds the probes for one discovery snapshot. `Quick` plans none.
pub fn plan_probes(base: &str, disc: &Discovery, depth: Depth, marker: &str) -> Vec<CrlfProbe> {
    let cap = slot_cap(depth);
    let slots = plan_slots(disc, cap);
    let mut out: Vec<CrlfProbe> = Vec::new();
    let mut double_used = false;
    for slot in slots {
        for encoding in encodings_for(&slot, &mut double_used) {
            if out.len() >= cap {
                break;
            }
            let (baseline_url, probe_url) = probe_urls(base, &slot, encoding, marker);
            // Self-check that has to hold *before* anything is sent: if the marker is not in the
            // bytes we are about to write, this probe could only ever produce a false "nothing
            // found". Drop it instead of reporting a measurement that was never made.
            if !probe_url.contains(marker) || !probe_url.contains(encoding.wire()) {
                continue;
            }
            let target = slot
                .path
                .split('?')
                .next()
                .unwrap_or(&slot.path)
                .to_string();
            let ordinal = out.len() + 1;
            let case = PlannedCase {
                id: format!(
                    "CRLF-{}-{}-{}",
                    ordinal,
                    slot.position.short(),
                    encoding.short()
                ),
                title: format!(
                    "CRLF / HTTP header injection in {} `{}` ({} {} , {})",
                    slot.position.label(),
                    slot.name,
                    slot.method,
                    target,
                    encoding.label()
                ),
                component: target,
                method: slot.method.clone(),
                technique: TECHNIQUE.into(),
                input_hint: "raw HTTP/1.1 probe carrying CR/LF in one parameter".into(),
                payload: None,
                headers: Vec::new(),
                content_type: None,
                probe_oracle: Some(ProbeOracle::CrlfHeaderInjection {
                    marker: marker.into(),
                    position: slot.position.label().into(),
                    encoding: encoding.label().into(),
                }),
                expected_behavior: "the response header block identical to the same request \
                                    without the control bytes"
                    .into(),
                expected_status: None,
                risk_level: "high".into(),
                // Anonymous, always: a raw probe never carries an operator credential to a host the
                // operator did not authorise that credential for.
                role: Some("anon".into()),
                secured: slot.secured,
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
            out.push(CrlfProbe {
                case,
                marker: marker.into(),
                position: slot.position,
                encoding,
                baseline_url,
                probe_url,
            });
        }
    }
    out
}

// ---------------------------------------------------------------- the transport ----

/// One reply from the raw transport.
#[derive(Debug)]
pub enum RawReply {
    /// Status plus the header block as parsed lines (names lower-cased, values verbatim after the
    /// colon) plus the body.
    Response {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
        latency_ms: u64,
        /// The header block exactly as received, for the evidence file.
        head: String,
    },
    /// The listener answered nothing that parses as HTTP.
    NoReply,
}

/// Minimal HTTP/1.1 over a plain TCP socket: the one place these bytes become a request.
///
/// Nothing else. No redirect following, no cookie jar, no credentials, no keep-alive reuse, bounded
/// connect and read, bounded read volume.
pub struct RawClient {
    pub cap: usize,
}

impl Default for RawClient {
    fn default() -> Self {
        RawClient { cap: RESPONSE_CAP }
    }
}

impl RawClient {
    /// Sends `request` (already a complete HTTP/1.1 byte sequence, including the request target) to
    /// `url`'s host and reads until the peer closes, the timeout fires, or the cap is reached.
    pub fn exchange(&self, url: &str, request: &[u8]) -> Result<Result<RawReply, String>, String> {
        let u = reqwest::Url::parse(url).map_err(|e| format!("probe URL is unparsable: {e}"))?;
        if u.scheme() != "http" {
            // Honest ceiling, not a failure to fix quietly: there is no raw TLS path in this
            // dependency set, so these bytes cannot be carried to an https origin.
            return Err(format!(
                "the raw transport speaks plain HTTP/1.1 over TCP and has no TLS path in this \
                 dependency set, so it cannot carry a probe to a {} origin",
                u.scheme()
            ));
        }
        let host = u.host_str().ok_or("probe URL carries no host")?;
        let port = u
            .port_or_known_default()
            .ok_or("probe URL carries no port")?;
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS lookup for {host} failed: {e}"))?
            .next()
            .ok_or_else(|| format!("{host} resolved to no address"))?;

        let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
            .map_err(|e| format!("connect to {host}:{port} failed: {e}"))?;
        stream
            .set_write_timeout(Some(CONNECT_TIMEOUT))
            .map_err(|e| format!("could not set a write timeout: {e}"))?;
        stream
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|e| format!("could not set a read timeout: {e}"))?;
        stream
            .write_all(request)
            .map_err(|e| format!("could not send the probe: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("could not flush the probe: {e}"))?;

        let started_body = Instant::now();
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8 * 1024];
        loop {
            if buf.len() > self.cap {
                return Ok(Err(
                    "the reply exceeded the read cap, so its header block cannot be \
                               trusted and was not judged"
                        .into(),
                ));
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(format!("reading the reply failed: {e}")),
            }
        }
        Ok(Ok(parse_reply(
            &buf,
            started_body.elapsed().as_millis() as u64,
        )))
    }

    /// Builds the request bytes for a probe and exchanges them. `GET` only for query/path probes;
    /// the request line is written verbatim, which is the whole point of this module.
    fn fetch(&self, url: &str, method: &str) -> Result<Result<RawReply, String>, String> {
        let u = reqwest::Url::parse(url).map_err(|e| format!("probe URL is unparsable: {e}"))?;
        let host = u.host_str().unwrap_or_default();
        let port = u.port_or_known_default().unwrap_or(80);
        let target = format!(
            "{}{}",
            if u.path().is_empty() { "/" } else { u.path() },
            u.query().map(|q| format!("?{q}")).unwrap_or_default()
        );
        let authority = if matches!(port, 80 | 443) {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        // No Authorization. No Cookie. No Connection: keep-alive. Nothing that could carry an
        // operator credential to a host the operator did not authorise it for.
        let request =
            format!("{method} {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        self.exchange(url, request.as_bytes())
    }
}

/// Splits a raw reply into status, header block and body. Header names are lower-cased; values are
/// the bytes after the first colon, verbatim — trim does not touch CR/LF inside a value, but a
/// genuine split moves the injected text onto its own **line**, which is what the oracle looks for.
pub fn parse_reply(buf: &[u8], latency_ms: u64) -> RawReply {
    let Some((head_end, body_start)) = find_header_end(buf) else {
        return RawReply::NoReply;
    };
    let Some(head) = std::str::from_utf8(&buf[..head_end]).ok() else {
        return RawReply::NoReply;
    };
    let newline_split = head.contains("\r\n");
    let mut lines: Vec<&str> = if newline_split {
        head.split("\r\n").collect()
    } else {
        head.split('\n').collect()
    };
    let status_line = lines.first().copied().unwrap_or("");
    let Some(status) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse::<u16>().ok())
    else {
        return RawReply::NoReply;
    };
    lines.remove(0);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        match line.split_once(':') {
            Some((k, v)) => headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string())),
            // A colon-less line inside a header block is itself a malformed-response signature
            // (it can only arrive there through a split); keep it addressable as evidence.
            None => headers.push((format!("unnamed_line_{}", headers.len()), line.to_string())),
        }
    }
    RawReply::Response {
        status,
        headers,
        body: String::from_utf8_lossy(&buf[body_start.min(buf.len())..]).into_owned(),
        latency_ms,
        head: head.to_string(),
    }
}

/// `(end of the header block, start of the body)`, tolerant of LF-only servers.
fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            buf.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        })
}

// ------------------------------------------------------------------- judgement ----

/// The judgement path we did not take, recorded as an inconclusive check so the row can never read
/// as a clean measurement.
fn transport_outcome(reason: &str) -> OracleOutcome {
    OracleOutcome {
        verdict: Verdict::Inconclusive,
        checks: vec![OracleCheck {
            code: CRLF_CODE.into(),
            verdict: Verdict::Inconclusive,
            severity: None,
            detail: truncate(reason),
        }],
        warnings: Vec::new(),
        exploratory: false,
    }
}

fn truncate(s: &str) -> String {
    let cut = s.char_indices().nth(240).map(|(i, _)| i).unwrap_or(s.len());
    s[..cut].to_string()
}

fn clip(s: &str) -> String {
    if s.len() <= BODY_CAP {
        return s.to_string();
    }
    let mut cut = BODY_CAP;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

/// Drops the query string before a URL appears in a printed reason or evidence record: the value
/// there is the payload, and reasons get printed into reports.
fn path_only(url: &str) -> String {
    url.split_once('?')
        .map(|(p, _)| p.to_string())
        .unwrap_or_else(|| url.to_string())
}

/// `scheme://host:port` with the default port resolved. Two different origins are never the same
/// place, whatever the bytes claim.
pub fn origin_of(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    let host = u.host_str()?;
    let port = u.port_or_known_default()?;
    Some(format!("{}://{}:{}", u.scheme(), host, port))
}

fn base_row(p: &CrlfProbe) -> CaseExecutionResult {
    CaseExecutionResult {
        case_id: p.case.id.clone(),
        title: p.case.title.clone(),
        component: p.case.component.clone(),
        method: p.case.method.clone(),
        technique: TECHNIQUE.into(),
        status: String::new(),
        status_code: None,
        latency_ms: 0,
        // The curl line is the BASELINE request. The injected bytes are control characters, and
        // pasting control characters into a copy-pasteable shell one-liner would be handing a
        // command-injection hazard to whoever reads the report; the exact bytes live in the
        // evidence file instead.
        reproduction_curl: String::new(),
        request_payload: None,
        evidence: String::new(),
        content_type: None,
        is_spa_shell: false,
        failure_reason: None,
        response_status: None,
        response_body: None,
        expected_status: None,
        oracle: None,
        flaky: false,
        attempts: Vec::new(),
        evidence_file: None,
        evidence_detail: None,
        stateful_chain: None,
        concurrency_burst_results: None,
        blocked_reason: None,
        redirect_chain: Vec::new(),
    }
}

/// A probe the transport could not carry: excluded from every denominator, and saying why.
fn skipped(p: &CrlfProbe, reason: &str, latency_ms: u64) -> CaseExecutionResult {
    let mut row = base_row(p);
    row.status = "SKIPPED".into();
    row.latency_ms = latency_ms;
    row.evidence = "nothing was measured: the raw transport could not carry this probe".into();
    row.failure_reason = Some(reason.chars().take(400).collect());
    row.oracle = Some(transport_outcome(reason));
    // Paired like every other evidence row: the store only writes a capture file when BOTH
    // fields are set (store.rs), so a skipped probe without `evidence_file` carries a detail
    // nobody can ever read off disk. The reason a probe never happened is exactly the kind of
    // fact an auditor comes back for.
    row.evidence_file = Some(crate::agent::exec::evidence_rel_path(&p.case.id));
    row.evidence_detail = Some(json!({
        "case_id": p.case.id,
        "class": CRLF_CODE,
        "marker": p.marker,
        "position": p.position.label(),
        "encoding": p.encoding.label(),
        "encoding_ceiling": p.encoding.ceiling(),
        "url": path_only(&p.probe_url),
        "crlf_transport": reason,
    }));
    row
}

struct Baseline {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
    latency_ms: u64,
    head: String,
}

/// Both halves of one probe, judged. `budget` is this probe's slice; the per-host limiter it shares
/// with the run paces these requests exactly like the ordinary transport's.
fn run_probe(
    p: &CrlfProbe,
    base_origin: &str,
    scope: Option<&Scope>,
    budget: &mut RunBudget,
    client: &RawClient,
    capture: &mut Vec<String>,
) -> CaseExecutionResult {
    let started = Instant::now();
    let elapsed = |t: Instant| t.elapsed().as_millis() as u64;
    let host = reqwest::Url::parse(&p.probe_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    for _ in 0..REQUESTS_PER_PROBE {
        if budget.is_cancelled() {
            return skipped(
                p,
                "the run was cancelled before this probe was sent",
                elapsed(started),
            );
        }
        if let Err(e) = budget.take_request(&host) {
            return skipped(
                p,
                &format!("no request budget left for this probe: {e}"),
                elapsed(started),
            );
        }
    }

    // The ordinary transport's refusal, applied here before any socket is opened.
    for (label, url) in [("probe", &p.probe_url), ("baseline", &p.baseline_url)] {
        if let Err(e) = egress_guard(url, scope, true) {
            return skipped(
                p,
                &format!("scope refused the {label} URL: {e:#}"),
                elapsed(started),
            );
        }
    }
    // Belt and braces above the scope file: the raw bytes may only ever go to the origin the run is
    // pointed at. A scope file listing `evil.example` would otherwise let a crafted path move a
    // raw probe to a host the operator never aimed this run at.
    for (label, url) in [("probe", &p.probe_url), ("baseline", &p.baseline_url)] {
        if origin_of(url).as_deref() != Some(base_origin) {
            return skipped(
                p,
                &format!(
                    "the {label} URL's origin is not the run target's origin {base_origin}: \
                     refusing to send a raw probe off-target"
                ),
                elapsed(started),
            );
        }
    }

    // Baseline first: without it there is nothing to compare against and no claim may be made.
    let baseline = match client.fetch(&p.baseline_url, &p.case.method) {
        Ok(Ok(RawReply::Response {
            status,
            headers,
            body,
            latency_ms,
            head,
        })) => Baseline {
            status,
            headers,
            body: clip(&body),
            latency_ms,
            head,
        },
        Ok(Ok(RawReply::NoReply)) => {
            return skipped(
                p,
                "the target answered the baseline request with nothing parsable as HTTP",
                elapsed(started),
            );
        }
        Ok(Err(e)) | Err(e) => {
            return skipped(
                p,
                &format!("baseline request failed: {e}"),
                elapsed(started),
            );
        }
    };

    let reply = match client.fetch(&p.probe_url, &p.case.method) {
        Ok(Ok(RawReply::Response {
            status,
            headers,
            body,
            latency_ms,
            head,
        })) => (status, headers, clip(&body), latency_ms, head),
        Ok(Ok(RawReply::NoReply)) => {
            return skipped(
                p,
                "the target answered the probe with nothing parsable as HTTP: the server closed the \
                 connection instead of carrying the bytes, so no header block was ever observed",
                elapsed(started),
            );
        }
        Ok(Err(e)) => return skipped(p, &format!("probe failed: {e}"), elapsed(started)),
        Err(e) => return skipped(p, &e, elapsed(started)),
    };
    if capture.len() < 8 {
        capture.push(format!("{} {}", p.case.method, path_only(&p.probe_url)));
    }

    let (status, headers, body, latency_ms, head) = reply;
    let content_type = headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let evidence = ProbeEvidence {
        baseline: Some(ProbeSnapshot {
            status: baseline.status,
            body: baseline.body.clone(),
            latency_ms: baseline.latency_ms,
        }),
        // Our own raw parse of the baseline's header block: the diff the finding rests on.
        crlf_baseline_headers: Some(baseline.headers.clone()),
        crlf_transport: None,
        ..Default::default()
    };
    let observation = Observation {
        truncated: false,
        status,
        content_type: &content_type,
        headers: &headers,
        body: &body,
        // Not a reflection probe: the values are deliberately not offered as HTML/XSS evidence, and
        // no CORS/origin claim is made from a raw probe.
        sent_values: &[],
        is_spa_shell: false,
        authenticated: false,
        https: false,
        request_body: None,
        origin: None,
        latency_ms,
        probe: Some(&evidence),
    };
    let outcome = oracle::judge(&p.case, &observation);
    let mut row = base_row(p);
    row.status = match (outcome.verdict, outcome.warnings.is_empty()) {
        (Verdict::Fail, _) => "FAIL",
        (Verdict::Inconclusive, _) => "INCONCLUSIVE",
        (Verdict::Pass, false) => "WARN",
        (Verdict::Pass, true) => "PASS",
    }
    .to_string();
    row.status_code = Some(status);
    row.response_status = Some(status);
    row.latency_ms = latency_ms;
    row.content_type = Some(content_type);
    row.reproduction_curl = format!("curl -i {}", p.baseline_url);
    row.evidence = format!(
        "raw HTTP/1.1 probe at the {}, carried as {} ({}) ; HTTP {status} header block ({} line(s)) \
         compared against the baseline response (HTTP {}): marker {} {}",
        p.position.label(),
        p.encoding.label(),
        p.encoding.ceiling(),
        headers.len(),
        baseline.status,
        p.marker,
        if row.status == "FAIL" {
            "appears as a header line of the probe response only"
        } else {
            "does not appear as a header line of the probe response"
        },
    );
    row.failure_reason = match row.status.as_str() {
        "FAIL" | "INCONCLUSIVE" => Some(
            outcome
                .reason()
                .unwrap_or_else(|| "the probe showed no observable difference".into()),
        ),
        _ => None,
    };
    row.oracle = Some(outcome);
    row.evidence_file = Some(crate::agent::exec::evidence_rel_path(&p.case.id));
    row.evidence_detail = Some(json!({
        "case_id": p.case.id,
        "class": CRLF_CODE,
        "marker": p.marker,
        "position": p.position.label(),
        "encoding": p.encoding.label(),
        "encoding_ceiling": p.encoding.ceiling(),
        "transport": "raw HTTP/1.1 over TCP (plain HTTP, no redirect followed, no credential sent)",
        "url": path_only(&p.probe_url),
        "probe_status": status,
        "probe_header_block": head,
        "probe_headers": headers,
        "probe_body_preview": clip(&body),
        "baseline_status": baseline.status,
        "baseline_header_block": baseline.head,
        "baseline_headers": baseline.headers,
        "probe_body_has_marker": body.contains(&p.marker),
        "baseline_body_has_marker": baseline.body.contains(&p.marker),
    }));
    row
}

// ------------------------------------------------------------------ entry point ----

/// Plans and sends this run's CRLF probes. Never fails the run: everything the transport cannot
/// carry becomes a row saying so, and the note states the coverage either way.
///
/// `scope` is passed in rather than read from the environment so the caller decides explicitly
/// whether a raw sender may run at all: `None` means no usable scope file, and then nothing is sent.
pub fn run_crlf_probes(
    target: &str,
    disc: &Discovery,
    depth: Depth,
    scope: Option<&Scope>,
    budget: &mut RunBudget,
) -> CrlfOutcome {
    run_crlf_with(
        target,
        disc,
        depth,
        scope,
        budget,
        &mut RawClient::default(),
    )
}

/// The same with the transport injectable, so a test can prove that a transport which cannot reach
/// the target leaves every angle open instead of refuting it.
pub fn run_crlf_with(
    target: &str,
    disc: &Discovery,
    depth: Depth,
    scope: Option<&Scope>,
    budget: &mut RunBudget,
    client: &mut RawClient,
) -> CrlfOutcome {
    let marker = pick_marker();
    let probes = plan_probes(target, disc, depth, &marker);
    let planned = probes.len();
    if planned == 0 {
        let note = match depth {
            Depth::Quick => {
                "CRLF / HTTP header injection: not attempted at the quick profile, where the raw \
                 transport plans no probe; class not evaluated (not a clean result)."
                    .into()
            }
            _ => "CRLF / HTTP header injection: no classifiable parameter position the raw \
                     transport could carry was found in the spec or the crawled routes; class not \
                     evaluated (not a clean result)."
                .into(),
        };
        return CrlfOutcome {
            results: Vec::new(),
            cases: Vec::new(),
            class_not_evaluated: true,
            note,
            carried: 0,
            planned: 0,
        };
    }

    // A refusal that applies to the whole batch, reported once and as SKIPPED rows.
    let blocked: Option<String> = if !target.starts_with("http://") {
        Some(if target.starts_with("https://") {
            "the run target is https and this transport has no raw TLS path: CR/LF bytes cannot be \
             carried to this target at all"
                .to_string()
        } else {
            format!("the run target `{target}` is not an http origin")
        })
    } else if origin_of(target).is_none() {
        Some(format!(
            "the run target `{target}` has no parseable origin to constrain a raw probe"
        ))
    } else if scope.is_none() {
        Some(
            "no usable scope file for this run, and a raw socket is refused without it: the normal \
             transport's allow-list could not be applied"
                .to_string(),
        )
    } else {
        let reserve = (budget.max_requests() / 6).max(12);
        if budget.requests_left() < REQUESTS_PER_PROBE * planned.max(1)
            || budget.requests_left() <= reserve
        {
            Some(format!(
                "the run budget is inside the verification reserve ({} of {} requests left), so the \
                 tail of the run stays funded",
                budget.requests_left(),
                budget.max_requests()
            ))
        } else {
            None
        }
    };
    if let Some(reason) = blocked {
        // Deliberately no rows. These probes were never sent, and a row is a record about a probe;
        // a class that never started belongs in the notes, not in the per-case ledger, where it
        // would otherwise be counted as a case the budget refused for a reason naming the wrong
        // budget. Same disclosure, one level up.
        return CrlfOutcome {
            note: format!(
                "CRLF / HTTP header injection: NOT EVALUATED, 0 of {planned} probe(s) sent: {reason}. \
                 This is not a clean result and must not be read as one; the class was never \
                 exercised on this target. Rows only appear for probes that were actually sent."
            ),
            results: Vec::new(),
            cases: Vec::new(),
            class_not_evaluated: true,
            carried: 0,
            planned,
        };
    }

    let base_origin = origin_of(target).unwrap_or_default();
    let mut capture = Vec::new();
    let mut results = Vec::with_capacity(planned);
    let mut carried = 0usize;
    for p in &probes {
        // A slice per probe keeps these requests outside the tail reserve the verifier needs, while
        // `take_request` still paces them through the run's shared per-host limiter.
        let mut slice = budget.slice(
            "crlf",
            SliceLimits {
                steps: 0,
                requests: REQUESTS_PER_PROBE,
                wall: Duration::from_secs(30),
                llm_calls: 0,
            },
        );
        let row = run_probe(p, &base_origin, scope, &mut slice, client, &mut capture);
        budget.absorb(&slice.usage());
        if row.status_code.is_some() {
            carried += 1;
        }
        results.push(row);
    }

    let mut positions: Vec<&str> = probes.iter().map(|p| p.position.label()).collect();
    positions.dedup();
    let mut encodings: Vec<&str> = probes.iter().map(|p| p.encoding.label()).collect();
    encodings.sort_unstable();
    encodings.dedup();
    let mut note = format!(
        "CRLF / HTTP header injection: {carried} of {planned} probe(s) carried by the raw HTTP/1.1 \
         transport over plain TCP (positions: {}; encodings: {}; anonymous, no credential sent, no \
         redirect followed); each probe response's header block was compared against a baseline \
         request to the same URL without the control bytes.",
        positions.join(", "),
        encodings.join(" and "),
    );
    if carried < planned {
        note.push_str(&format!(
            " {} probe(s) could not be carried (plain-HTTP-only transport, scope, budget, or an \
             unusable reply) and are recorded as SKIPPED, not as clean.",
            planned - carried
        ));
    }
    if carried == 0 {
        note.push_str(" Nothing was measured: the class is NOT EVALUATED for this run.");
    }
    note.push_str(
        " Ceiling: plain HTTP only (no raw TLS path exists, so an https target is never measured); \
         %0d%0a can only fire where a target URL-decodes and re-emits the value, the double-encoded \
         variant only where it decodes twice; body/JSON and header positions are not probed (the \
         bytes a JSON encoder escapes are not the bytes the class is about); no chained request, \
         cache-poisoning or smuggling payload is ever sent (detection only). Framing is OBSERVED, \
         not probed: an ambiguous `TE`+`CL` response is advised at Low by `oracle::framing` from the \
         responses this run already holds, which names a blind spot and never a desync — the reverse \
         is also true, since a spec-compliant front end strips the conflict on the way through, so a \
         run with no framing advisory has proved nothing about this class.",
    );
    CrlfOutcome {
        results,
        cases: probes.into_iter().map(|p| p.case).collect(),
        class_not_evaluated: carried == 0,
        note,
        carried,
        planned,
    }
}

/// The plan-time disclosure sentence, for the plan's own notes. The class cannot be planned into
/// the ordinary plan — the case builder refused control characters in a URL component on purpose —
/// so the plan says where it *is* tested instead of saying nothing.
pub fn plan_note() -> String {
    "CRLF / HTTP header injection: no case of this class can ride the ordinary transport, whose \
     request builder refuses control characters inside a URL component (a guard that stays in \
     place because it protects every other probe). A separate raw HTTP/1.1 sender carries them \
     after execution and compares each probe response's header block against a baseline response to \
     the same URL. Plain HTTP only: an https target reports the class as not evaluated."
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::Severity;
    use crate::agent::budget::RunBudget;
    use crate::agent::oracle::{ProbeEvidence, ProbeSnapshot};
    use crate::agent::types::DiscoveredRoute;
    use crate::scope::{Scope, ScopeHost};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    /// A raw listener we control, so a test can state exactly what the target did with the bytes.
    /// (An axum/`reqwest` fixture cannot: that stack refuses to write control characters into a
    /// request line, which is the very reason this module exists.)
    struct Fix {
        port: u16,
        requests: Arc<Mutex<Vec<String>>>,
        #[allow(dead_code)] // the listener thread lives for as long as the fixture does
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl Fix {
        /// `handler` sees each request's bytes (lossy) and returns the exact bytes to write back.
        fn spawn(handler: impl Fn(&str) -> Vec<u8> + Send + 'static) -> Fix {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&requests);
            let join = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    use std::io::Read as _;
                    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut chunk) {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&buf).to_string();
                    // Record before answering: `fetch` returns the moment the response bytes
                    // arrive, so a push after the flush could lose the request to a deschedule
                    // between `write_all` and `push` (observed 1-in-6 full-suite runs of this
                    // session; `seen == [baseline]` with the probe already answered).
                    if let Ok(mut g) = sink.lock() {
                        g.push(text.clone());
                    }
                    let reply = handler(&text);
                    let _ = stream.write_all(&reply);
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
            });
            Fix {
                port,
                requests,
                join: Some(join),
            }
        }
        fn target(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }
        fn seen(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    /// The vulnerable fixture: it builds a header line straight out of the query value, which is
    /// what the class is about. Decoding is explicit, because a Python/axum server that decoded and
    /// re-emitted these bytes would split exactly the same way (measured in segment work, and the
    /// security-deep fixture's `/api/redirect` does it on the eval stack).
    fn splitter() -> Fix {
        Fix::spawn(|req| {
            let value = req
                .split_whitespace()
                .nth(1)
                .and_then(|t| t.split_once("next="))
                .map(|(_, v)| v.split('&').next().unwrap_or(v).to_string())
                .unwrap_or_default();
            let decoded = percent_decode(&value);
            let mut head = format!(
                "HTTP/1.1 302 Found\r\nLocation: {decoded}\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\n"
            );
            head.push_str("split!");
            head.into_bytes()
        })
    }

    /// Hand-rolled decode: the fixture must not depend on a crate whose behaviour a test is meant to
    /// be independent of.
    fn percent_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Safe target two: accepts the request and *escapes* the value into one header line. The
    /// response differs from the baseline, yet nothing split: this is the honest pass case.
    fn escaper() -> Fix {
        Fix::spawn(|req| {
            let value = req
                .split_whitespace()
                .nth(1)
                .and_then(|t| t.split_once("next="))
                .map(|(_, v)| v.split('&').next().unwrap_or(v).to_string())
                .unwrap_or_default();
            let escaped: String = value
                .chars()
                .map(|c| match c {
                    '\r' => "\\r".to_string(),
                    '\n' => "\\n".to_string(),
                    c => c.to_string(),
                })
                .collect();
            format!("HTTP/1.1 302 Found\r\nLocation: {escaped}\r\nContent-Length: 2\r\n\r\nok")
                .into_bytes()
        })
    }

    /// Confounder: echoes the marker into the *body* only. Body reflection is the classic false
    /// positive a header-injection oracle must refuse to report.
    fn body_reflector() -> Fix {
        Fix::spawn(|req| {
            let value = req
                .split_whitespace()
                .nth(1)
                .and_then(|t| t.split_once("next="))
                .map(|(_, v)| {
                    let v = v.split('&').next().unwrap_or(v);
                    percent_decode(v)
                })
                .unwrap_or_default();
            let body = format!("{{\"next\":{}}}", json!(value));
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        })
    }

    /// Scope entry for the loopback fixture. `Scope::find` matches the **bare host** (the port is
    /// not part of scope), exactly like the eval runner's generated `scope.toml`.
    fn scope_for(_port: u16, env: &str) -> Scope {
        Scope {
            hosts: vec![ScopeHost {
                host: "127.0.0.1".into(),
                env: env.into(),
                perf: None,
                resilience: None,
            }],
            git: Default::default(),
        }
    }

    fn crawl_disc(path: &str) -> Discovery {
        Discovery {
            routes: vec![DiscoveredRoute {
                path: path.into(),
                method: "GET".into(),
                source: "crawl".into(),
                input_surface: InputSurface::Query,
                status_code: 200,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn budget(requests: usize) -> RunBudget {
        RunBudget::new(40, requests, Duration::from_secs(60), 0.0)
    }

    // ------------------------------------------------------- the vulnerable target ----

    #[test]
    fn the_probe_finds_a_real_header_split_and_the_evidence_names_the_marker() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        // `next` is redirect-shaped, so the slot gets its probe plus the double-encoded variant.
        assert_eq!(out.planned, 2, "{:?}", out.note);
        assert_eq!(out.carried, 2, "both probes went out: {:?}", out.note);
        let row = &out.results[0];
        assert_eq!(row.status, "FAIL", "{:?}", row.oracle);
        let outcome = row.oracle.as_ref().unwrap();
        let fail = outcome
            .first_fail()
            .unwrap_or_else(|| panic!("{:?}", outcome.checks));
        assert_eq!(fail.code, CRLF_CODE);
        assert!(
            fail.detail.contains("rh"),
            "the marker is cited: {}",
            fail.detail
        );
        assert!(row.evidence.contains("header block"), "{}", row.evidence);
        assert!(row.evidence_file.is_some(), "evidence is stored");
        let detail = row.evidence_detail.as_ref().unwrap();
        let head = detail["probe_header_block"].as_str().unwrap();
        // The proof is in the recorded bytes: the marker sits on its own header line.
        assert!(
            head.lines()
                .any(|l| l.starts_with("X-ReadyHai-rh") && l.ends_with(": 1")),
            "recorded header block: {head}"
        );
        // The baseline header block, recorded too, does not contain it.
        let base_head = detail["baseline_header_block"].as_str().unwrap();
        assert!(!base_head.contains("X-ReadyHai-rh"), "{base_head}");
        // And the run disclosed what it did.
        assert!(out.note.contains("2 of 2 probe(s) carried"), "{}", out.note);
        assert!(out.note.contains("baseline"), "{}", out.note);
        // The framing sentence in the ceiling note is load-bearing for how a clean CRLF run reads
        // next to a Low `framing_ambiguous_message` elsewhere in the same report: without it, a
        // reader cannot tell that one class is *observed* from held responses and the other is
        // *never probed*. Pinned in the test where the ceiling string is actually built (an early
        // bail short-circuits before it), and pinned in both directions because the asymmetry is
        // the entire content of the claim.
        assert!(
            out.note.contains("Framing is OBSERVED, not probed"),
            "{}",
            out.note
        );
        assert!(
            out.note.contains("never a desync") && out.note.contains("proved nothing"),
            "the ceiling must state both directions: {note}",
            note = out.note
        );
        // The double-encoded variant must NOT claim a split against a server that decodes once.
        assert_eq!(
            out.results[1].evidence_detail.as_ref().unwrap()["encoding"]
                .as_str()
                .unwrap(),
            Encoding::DoublePct.label()
        );
        assert_ne!(out.results[1].status, "FAIL", "{:?}", out.results[1].oracle);
    }

    #[test]
    fn a_finding_reaches_the_triage_rule_and_reports_high() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        let row = &out.results[0];
        let detail = row.evidence_detail.as_ref().unwrap();
        assert_eq!(detail["class"].as_str(), Some(CRLF_CODE));
        let sev = crate::agent::triage::severity_for(
            CRLF_CODE,
            crate::agent::oracle::Technique::Injection,
        );
        assert_eq!(sev, Severity::High);
    }

    // ------------------------------------------------- the targets that are not ----

    #[test]
    fn a_server_that_escapes_the_value_is_the_honest_pass() {
        let fix = escaper();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        let row = &out.results[0];
        assert_eq!(
            row.status, "PASS",
            "escaped value, a real diff, no split: {:?}",
            row.oracle
        );
        assert_eq!(row.status_code, Some(302));
        let detail = row.evidence_detail.as_ref().unwrap();
        let head = detail["probe_header_block"].as_str().unwrap();
        // The marker IS in the response, inside the Location *value*: that is an echo, not a split.
        assert!(head.contains("%0d%0aX-ReadyHai-rh"), "echoed value: {head}");
        assert!(
            !head.lines().any(|l| l.starts_with("X-ReadyHai-rh")),
            "no header line was created: {head}"
        );
    }

    #[test]
    fn a_rejection_of_the_bytes_is_inconclusive_not_a_pass() {
        // Same probe shape, a server that answers 400: the bytes were never carried into a header.
        let fix = Fix::spawn(|req| {
            if req.contains("%0d") || req.contains("%0a") {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\n\r\nrefuse".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            }
        });
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        let row = &out.results[0];
        assert_eq!(row.status, "INCONCLUSIVE", "{:?}", row.oracle);
        let why = row.failure_reason.clone().unwrap_or_default();
        assert!(why.contains("rejected"), "{why}");
        assert!(
            !out.results.iter().any(|r| r.status == "PASS"),
            "a refusal never becomes a clean result"
        );
    }

    #[test]
    fn body_reflection_alone_is_never_reported_as_header_injection() {
        let fix = body_reflector();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        let row = &out.results[0];
        // The marker shows up in the JSON *body*, which proves the decoded bytes really were
        // carried; the header block stayed clean, so this endpoint did not emit a header line.
        assert_eq!(row.status, "PASS", "{:?}", row.oracle);
        assert_eq!(row.status_code, Some(200), "the response was observed");
        let detail = row.evidence_detail.as_ref().unwrap();
        assert_eq!(detail["probe_body_has_marker"].as_bool(), Some(true));
        assert_eq!(detail["probe_status"].as_u64(), Some(200));
        assert!(
            !detail["probe_header_block"]
                .as_str()
                .unwrap()
                .contains("X-ReadyHai-rh"),
            "no header line was created"
        );
    }

    // ------------------------------------------------------- transport honesty ----

    /// Both framings declared on one message, RFC 9112 §6.3-3. Written out **twice** rather than
    /// shared by claims (1) and (2) below, on purpose: with one constant, dropping a field fails
    /// whichever assertion is written first, so the second claim would look proved when it was
    /// never reached. Two literals mean one mutation reds exactly one claim.
    const AMBIGUOUS_RAW_HEAD: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n";
    const AMBIGUOUS_HTTP_HEAD: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n";
    const TWO_DIFFERENT_LENGTHS: &str =
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n";

    /// The measurement that decides what the framing advisory is *allowed* to claim, recorded
    /// because the obvious next rule is a trap. `Content-Length` versus the body actually received
    /// looks like the same §6.3 family as the two rules `framing.rs` does report, and it is not:
    /// reading our own client proves we cannot observe the quantity. The main transport caps the
    /// body at `BODY_CAP` with `let _ = ...` discarding the `io::Error`, so any response larger than
    /// the cap yields a *short* body, and a declared-vs-received comparison would report a permanent
    /// false positive on every large healthy response (and reqwest's own decoder would have refused
    /// a genuinely truncated one with a body-length error, so a mismatch here means *we* stopped
    /// reading, not that the server lied). The raw transport is the honest counter-example, and the
    /// asymmetry between the two is the point: it refuses to judge at all rather than judge half a
    /// message.
    ///
    /// **Installment 28 update, kept in place because the original wording ("no signal whatsoever")
    /// stopped being literally true and a stale ceiling note is worse than no note.** `Seen` now
    /// carries `truncated` (`clients.rs:24`), so the fact that *a* cut happened is knowable. This
    /// test's conclusion is unchanged, for a reason worth writing down: one bit is not the quantity.
    /// `truncated` says "this is a prefix", never "how many bytes are missing", and it fires on the
    /// boundary case of a healthy exactly-cap-sized body too, so `declared - received` would still be
    /// an invented number -- wrong on every large healthy response, and additionally wrong on healthy
    /// non-UTF-8 bodies, whose `from_utf8_lossy` length exceeds the bytes that arrived. Installment
    /// 28 closed the *over-claim of absence* (a judge may no longer read a prefix as a whole
    /// message); it could not and did not open this rule. The flag itself is pinned by
    /// [`the_read_cap_is_reported_on_the_observation_instead_of_vanishing`] below -- the two tests
    /// together are what "impossible, and honestly reported as impossible" means here.
    #[test]
    fn a_body_length_cross_check_is_impossible_on_the_main_transport_by_construction() {
        use crate::agent::exec::clients::{BODY_CAP, Clients, OutReq};
        let n = BODY_CAP * 3;
        let big = Fix::spawn(move |_| {
            let mut v = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
            v.extend(std::iter::repeat_n(b'A', n));
            v
        });
        let url = big.target();

        // The healthy, compliant response: one length, honest framing, correct to the byte.
        // And this is the *production* reader, not a hand-rolled copy of it -- the whole claim is
        // about what the executor's own read does, so the pin has to go through `Clients::send`.
        let cl = Clients::new(Duration::from_secs(5), &reqwest::Url::parse(&url).unwrap()).unwrap();
        let seen = cl
            .send(&OutReq {
                method: "GET",
                url: &url,
                body: None,
                headers: &[],
                bearer: None,
            })
            .expect("an ordinary 200 must be fetchable");
        let declared: usize = seen
            .headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.trim().parse().ok())
            .expect("the fixture declares exactly one Content-Length");
        assert_eq!(declared, n, "the server told the truth about this body");

        // What the real read then yields: bytes to the cap, the `io::Error` discarded, and the
        // short body handed to every oracle downstream. Measured, not inferred from the source.
        assert_eq!(
            seen.body.len(),
            BODY_CAP,
            "the cap must bite silently, or this whole ceiling argument is stale"
        );
        assert!(
            seen.body.len() < declared,
            "`body.len() != declared` is TRUE here on a perfectly healthy response -- which is \
             exactly why framing.rs compares header fields to each other and never a field to a \
             body: on this client a length mismatch has no meaning"
        );

        // The raw transport, same bytes: it refuses rather than half-judging. Different policy,
        // same conclusion -- nothing here may treat a received length as a measurable quantity.
        // The nested Result is the API: outer = "could not even talk to it", inner = "it answered
        // and I refuse to judge what I received". The cap lands in the inner arm.
        let raw = RawClient::default().exchange(&url, b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
        match raw {
            Ok(Err(e)) => assert!(
                e.contains("read cap"),
                "the raw path must refuse on its cap, not on something else: {e}"
            ),
            Ok(Ok(_)) => panic!(
                "a reply larger than the raw read cap must be refused outright, not half-parsed \
                 -- if this ever passes, the raw client grew a truncating mode and the ceiling \
                 argument above needs re-reading"
            ),
            Err(e) => panic!("the loopback listener is reachable; transport failure: {e}"),
        }
    }

    /// ...and the cap is now a *reported property*, which is what installment 28 bought. This test
    /// and [`a_body_length_cross_check_is_impossible_on_the_main_transport_by_construction`] above
    /// are the two halves of one claim, and each names the other deliberately: that one proves a
    /// length cross-check is impossible on this transport, this one proves the cut is nonetheless
    /// reported -- "impossible, and honestly reported as impossible". Neither fact may be quoted
    /// without the other, which is why they live adjacent to each other here rather than split toward
    /// the modules whose rules they bound. Four
    /// body sizes pin one boolean from four directions so each read-site mutant dies on its
    /// own: larger than the cap (a hard-coded `false` dies), exactly the cap (an off-by-one
    /// `>` dies, and the conservative `>=` is a decision, not an accident) and smaller than the
    /// cap (a hard-coded `true` dies, which matters because an always-truncated flag would
    /// silently dissolve every negative verdict in the product). All three go through
    /// `Clients::send`, the same reader the executor uses.
    #[test]
    fn the_read_cap_is_reported_on_the_observation_instead_of_vanishing() {
        use crate::agent::exec::clients::{BODY_CAP, Clients, OutReq};
        let cl_for = |url: &str| {
            Clients::new(Duration::from_secs(5), &reqwest::Url::parse(url).unwrap())
                .expect("a loopback client builds")
        };
        let read = |n: usize| {
            let fix = Fix::spawn(move |_| {
                let mut v = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
                v.extend(std::iter::repeat_n(b'A', n));
                v
            });
            let url = fix.target();
            let seen = cl_for(&url)
                .send(&OutReq {
                    method: "GET",
                    url: &url,
                    body: None,
                    headers: &[],
                    bearer: None,
                })
                .expect("an ordinary 200 must be fetchable");
            (seen.body.len(), seen.truncated)
        };

        // Below the cap: the whole body arrived, and the oracle may lawfully say "absent".
        let (len, truncated) = read(BODY_CAP - 1024);
        assert_eq!((len, truncated), (BODY_CAP - 1024, false));
        // Exactly the cap: indistinguishable from a cut body at this layer, so it is reported
        // as truncated. Cost of the doubt, paid in the safe direction.
        let (len, truncated) = read(BODY_CAP);
        assert_eq!(
            (len, truncated),
            (BODY_CAP, true),
            "`>=` is deliberate: reading exactly the cap cannot prove the body ended"
        );
        // Above the cap: bytes are missing and everybody downstream is told.
        let (len, truncated) = read(BODY_CAP * 2);
        assert_eq!(
            (len, truncated),
            (BODY_CAP, true),
            "the body is still the prefix we actually read, plus an honest flag"
        );
        // Fourth arm, and the one installment 18's correction demands: the flag describes the
        // *read*, never the decoded string. `clients.rs` builds the body with
        // `String::from_utf8_lossy`, which replaces every invalid byte with U+FFFD (3 bytes), so a
        // whole-and-healthy body ending in an incomplete sequence can decode to *more* bytes than
        // arrived. Deriving `truncated` from `body.len() >= BODY_CAP` would therefore call this
        // response truncated although nothing was cut -- a false positive about the ceiling, which
        // is the one thing the flag must never be. Computed from `buf` it stays false.
        // Fourth arm, and the one installment 18's correction demands: the flag describes the
        // *read*, never the decoded string. `clients.rs` builds the body with
        // `String::from_utf8_lossy`, which replaces every invalid or incomplete sequence with one
        // U+FFFD (3 bytes), so a body containing them can decode to MORE bytes than arrived. Here
        // the whole declared body arrives -- nothing was cut -- yet the decoded string is longer
        // than the cap. Deriving `truncated` from `body.len() >= BODY_CAP` would call this response
        // truncated, i.e. invent our own ceiling where there was none: the one false statement the
        // flag is allowed never to make. Computed from `buf` (bytes read), it stays false.
        let raw = BODY_CAP - 1; // total declared bytes: under the cap, deliberately
        {
            let fix = Fix::spawn(move |_| {
                let mut v =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {raw}\r\n\r\n").into_bytes();
                v.extend(std::iter::repeat_n(b'A', raw - 1));
                v.push(0xF0); // lead byte of a 4-byte sequence with no continuations
                v
            });
            let url = fix.target();
            let seen = cl_for(&url)
                .send(&OutReq {
                    method: "GET",
                    url: &url,
                    body: None,
                    headers: &[],
                    bearer: None,
                })
                .expect("an ordinary 200 must be fetchable");
            assert!(
                seen.body.len() > BODY_CAP,
                "the trap only exists if the decoded body really outgrows the cap:                  body.len()={} for raw={raw}",
                seen.body.len()
            );
            assert!(
                !seen.truncated,
                "all {raw} declared bytes arrived; reporting truncation here would be a false \
                 statement about our own read (the flag must come from bytes read, never from \
                 the lossy-decoded string)"
            );
        };
    }

    /// Which framing discrepancies a response can still be *judged* on, measured against both
    /// transports this repo speaks. This test exists because a design assumed the opposite: an
    /// advisory reading framing off "the response we already hold" was nearly written off on the
    /// belief that hyper erases `Content-Length` whenever `Transfer-Encoding` is present. It does
    /// not -- that removal (`headers.remove(header::CONTENT_LENGTH)`, hyper-1.12.0
    /// proto/h1/role.rs:286) sits in the **Server** decoder, i.e. what hyper *sends*, not the
    /// client path (`Client::decoder`, :1279-1341), which only *chooses* a decoder and leaves the
    /// header map alone. Reading the wrong function is exactly how a plausible ceiling becomes a
    /// false statement about our own code, so the claim is pinned to bytes here rather than to
    /// source-reading anywhere below this test.
    #[test]
    fn framing_advisories_are_judgable_on_both_transports_but_conflicting_lengths_are_not() {
        let ambiguous_raw =
            Fix::spawn(|_| format!("{AMBIGUOUS_RAW_HEAD}\r\n5\r\nhello\r\n0\r\n\r\n").into_bytes());
        let ambiguous_http = Fix::spawn(|_| {
            format!("{AMBIGUOUS_HTTP_HEAD}\r\n5\r\nhello\r\n0\r\n\r\n").into_bytes()
        });
        let lengths = Fix::spawn(|_| format!("{TWO_DIFFERENT_LENGTHS}\r\nhello").into_bytes());
        let bodyless =
            Fix::spawn(|_| b"HTTP/1.1 204 No Content\r\nContent-Length: 7\r\n\r\n".to_vec());
        let get = b"GET /ambiguous HTTP/1.1\r\nHost: x\r\n\r\n";
        let count = |hs: &[(String, String)], want: &str| -> Vec<String> {
            hs.iter()
                .filter(|(k, _)| k == want)
                .map(|(_, v)| v.clone())
                .collect()
        };

        // (1) Raw transport: it owns no header map, so the message arrives exactly as framed --
        // both declarations, as separate entries, plus `head` byte-for-byte for the evidence file.
        let raw = RawClient::default()
            .exchange(&ambiguous_raw.target(), get)
            .expect("loopback is reachable over plain http")
            .expect("the listener answered with a status line");
        let RawReply::Response { headers, head, .. } = &raw else {
            panic!("a status line and header block must parse as a Response");
        };
        assert_eq!(count(headers, "transfer-encoding"), ["chunked"]);
        assert_eq!(count(headers, "content-length"), ["5"]);
        assert!(
            head.contains("Transfer-Encoding: chunked\r\nContent-Length: 5"),
            "the verbatim header block is the evidence this class needs: {head:?}"
        );

        // (2) The main stack, and the load-bearing half: reqwest/hyper *also* surfaces both fields
        // on a response. So a framing advisory needs no raw transport, no second request, and no
        // extra byte -- it reads what every ordinary probe already returned. Measured, not assumed.
        let h = reqwest::blocking::Client::new();
        let resp = h
            .get(ambiguous_http.target())
            .send()
            .expect("chunked framing alone parses fine")
            .headers()
            .clone();
        let surfaced = |name: &str| -> Vec<String> {
            resp.get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap_or("<bytes>").to_owned())
                .collect()
        };
        assert_eq!(surfaced("transfer-encoding"), ["chunked"]);
        assert_eq!(
            surfaced("content-length"),
            ["5"],
            "the client decoder picked chunked and kept the field it overrode"
        );

        // (3) And the shape that genuinely is unreachable: two *different* lengths is not a
        // discrepancy an advisor can read off a response, because hyper refuses the message
        // outright (`Parse::content_length_invalid`, role.rs:303-308). This is the ceiling, and it
        // is narrower than "framing is invisible": conflicting lengths erase the whole response,
        // while TE-over-CL is resolved silently and stays visible.
        assert!(
            h.get(lengths.target()).send().is_err(),
            "conflicting lengths must fail the transport, not arrive as a header list"
        );

        // (4) §6.3-1 exemption shape: a 204 carrying `Content-Length`. hyper mandates no body for
        // 204/304/1xx (role.rs:1301) yet still surfaces the field, so any framing advisory that
        // does not exempt these would fire on every conditional GET forever. That is a false
        // positive by construction, which is why `oracle::framing` takes the status as an input.
        let r = h.get(bodyless.target()).send().expect("204 always parses");
        assert_eq!(r.status().as_u16(), 204);
        assert_eq!(
            r.headers()
                .get_all("content-length")
                .iter()
                .map(|v| v.to_str().unwrap_or("<bytes>").to_owned())
                .collect::<Vec<_>>(),
            ["7"],
            "the exempt-by-status field must still be visible, or the exemption cannot be tested"
        );
    }

    #[test]
    fn an_unreachable_listener_leaves_the_class_open_instead_of_calling_it_clean() {
        // Bind and drop: the port is closed, so nothing can be carried.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let target = format!("http://127.0.0.1:{port}");
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&target, &disc, Depth::Standard, Some(&scope), &mut b);
        assert_eq!(out.carried, 0);
        assert_eq!(out.planned, out.results.len(), "every probe gets a row");
        let row = &out.results[0];
        assert_eq!(row.status, "SKIPPED");
        assert!(
            !row.was_sent(),
            "a probe that never reached the target is not a measurement"
        );
        assert!(!row.has_stored_evidence());
        assert!(row.status_code.is_none(), "no status was ever observed");
        let why = row.failure_reason.clone().unwrap_or_default();
        assert!(why.contains("connect") || why.contains("resolved"), "{why}");
        assert!(out.note.contains("NOT EVALUATED"), "{}", out.note);
        assert!(out.note.contains("SKIPPED"), "{}", out.note);
    }

    #[test]
    fn an_https_target_is_skipped_because_this_transport_has_no_raw_tls_path() {
        let disc = crawl_disc("/go?next=%2F");
        let scope = Scope {
            hosts: vec![ScopeHost {
                host: "*.example.test".into(),
                env: "nonprod".into(),
                perf: None,
                resilience: None,
            }],
            git: Default::default(),
        };
        let mut b = budget(200);
        let out = run_crlf_probes(
            "https://app.example.test",
            &disc,
            Depth::Deep,
            Some(&scope),
            &mut b,
        );
        // `next` is redirect-shaped, so the slot is planned twice (once per encoding).
        assert_eq!(out.planned, 2);
        assert_eq!(out.carried, 0);
        // The class never started, so no probe-level rows exist: a row is a record about a probe
        // that was sent, and per-case SKIPPED rows here would be booked against the wrong budget.
        assert!(
            out.results.is_empty(),
            "a class that never ran must not emit per-probe rows: {:?}",
            out.results
        );
        assert!(out.class_not_evaluated);
        assert!(out.note.contains("NOT EVALUATED"), "{}", out.note);
        assert!(out.note.contains("no raw TLS path"), "{}", out.note);
    }

    #[test]
    fn without_a_scope_file_the_raw_socket_stays_shut() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, None, &mut b);
        assert_eq!(out.carried, 0);
        assert!(out.results.is_empty());
        assert!(out.class_not_evaluated);
        assert!(out.note.contains("NOT EVALUATED"), "{}", out.note);
        assert!(out.note.contains("scope"), "{}", out.note);
        // Nothing reached the listener: the guard runs before the socket opens.
        assert!(fix.seen().is_empty(), "{:?}", fix.seen());
    }

    #[test]
    fn a_prod_tagged_host_refuses_intrusive_raw_probes() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "prod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        assert_eq!(out.results[0].status, "SKIPPED");
        let why = out.results[0].failure_reason.clone().unwrap_or_default();
        assert!(why.contains("prod"), "{why}");
        assert!(
            fix.seen().is_empty(),
            "the refusal happened before any byte"
        );
    }

    #[test]
    fn a_probe_never_carries_a_credential_and_never_leaves_the_target_origin() {
        let fix = splitter();
        let marker = "rhdeadbeef";
        // The wire bytes themselves: no Authorization, no Cookie, marker present, no raw space in
        // the request line.
        let slot = Slot {
            method: "GET".into(),
            path: "/go".into(),
            name: "next".into(),
            kind: ParamKind::Redirect,
            position: Position::Query,
            secured: Some(false),
            base_query: vec![("next".into(), "/".into())],
        };
        let (baseline, probe) = probe_urls(&fix.target(), &slot, Encoding::Pct, marker);
        let client = RawClient::default();
        // Both premises asserted, not swallowed: if a fetch ever fails here the old `let _ =` made
        // the only symptom a confusing `seen.len() == 1`, which cannot tell "the listener lost the
        // record" from "the request was never sent".
        let b = client.fetch(&baseline, "GET");
        assert!(b.is_ok(), "baseline fetch to {baseline}: {:?}", b.err());
        let p = client.fetch(&probe, "GET");
        assert!(p.is_ok(), "probe fetch to {probe}: {:?}", p.err());
        let seen = fix.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(!seen[1].contains("Authorization"), "{}", seen[1]);
        assert!(!seen[1].contains("Cookie"), "{}", seen[1]);
        assert!(seen[1].contains(marker), "the marker went out: {}", seen[1]);
        let line = seen[1].lines().next().unwrap_or("");
        assert_eq!(line.split_whitespace().count(), 3, "request line: {line}");
        // And the double-encoded variant really carries its own encoding to the wire.
        let (_, dbl) = probe_urls(&fix.target(), &slot, Encoding::DoublePct, marker);
        assert!(dbl.contains("%25%30%64%25%30%61"), "{dbl}");
    }

    #[test]
    fn an_off_origin_probe_url_is_refused_even_when_scope_would_allow_it() {
        // Two listeners; a probe built for one but pointed at the other must not be sent.
        let fix = splitter();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other_port = other.local_addr().unwrap().port();
        let mut probe = CrlfProbe {
            case: PlannedCase {
                id: "CRLF-X".into(),
                title: "t".into(),
                component: "/go".into(),
                method: "GET".into(),
                technique: TECHNIQUE.into(),
                input_hint: String::new(),
                payload: None,
                headers: Vec::new(),
                content_type: None,
                probe_oracle: None,
                expected_behavior: String::new(),
                expected_status: None,
                risk_level: "high".into(),
                role: None,
                secured: None,
                route_status: None,
                expect_fields: Vec::new(),
                expected_content_type: None,
                source: None,
                stateful_steps: None,
                concurrency_burst: None,
                contract: None,
                changed_ops: Vec::new(),
                area: String::new(),
                regression_of: Vec::new(),
                history_priority: false,
                intel_note: String::new(),
            },
            marker: "rh00000000".into(),
            position: Position::Query,
            encoding: Encoding::Pct,
            baseline_url: format!("http://127.0.0.1:{other_port}/go?next=readyhai"),
            probe_url: format!("http://127.0.0.1:{other_port}/go?next=x%0d%0arh00000000"),
        };
        probe.case.method = "GET".into();
        // Both URLs are in scope (127.0.0.1:port listed): the origin test is what stops this one.
        let scope = scope_for(other_port, "nonprod");
        let mut b = budget(200);
        let mut capture = Vec::new();
        let row = run_probe(
            &probe,
            &format!("http://127.0.0.1:{}", fix.port),
            Some(&scope),
            &mut b,
            &RawClient::default(),
            &mut capture,
        );
        assert_eq!(row.status, "SKIPPED", "{:?}", row.oracle);
        let why = row.failure_reason.clone().unwrap_or_default();
        assert!(why.contains("off-target"), "{why}");
        // Installment 27: a skipped row records WHY nothing was measured, in detail — so it
        // must carry the file that detail gets saved as, or the explanation is uncollectable.
        assert_eq!(
            row.evidence_file.as_deref(),
            Some(crate::agent::exec::evidence_rel_path(&probe.case.id).as_str()),
            "skipped rows pair detail with a file like every executed row"
        );
    }

    #[test]
    fn an_unparsable_reply_is_skipped_and_says_the_header_block_was_never_observed() {
        let fix = Fix::spawn(|req| {
            if req.contains("rh") {
                b"not http at all, just noise".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            }
        });
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        assert_eq!(out.carried, 0);
        assert_eq!(out.results[0].status, "SKIPPED");
        let why = out.results[0].failure_reason.clone().unwrap_or_default();
        assert!(why.contains("no header block"), "{why}");
    }

    #[test]
    fn a_budget_inside_the_reserve_sends_nothing() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        // max_requests = 24 => reserve = 12; spend it, then ask for probes.
        let mut b = budget(24);
        for _ in 0..14 {
            let _ = b.take_request("127.0.0.1");
        }
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Standard, Some(&scope), &mut b);
        assert_eq!(out.carried, 0, "{}", out.note);
        assert!(out.note.contains("reserve"), "{}", out.note);
        assert!(fix.seen().is_empty(), "{:?}", fix.seen());
    }

    // ------------------------------------------------------------ planning shape ----

    #[test]
    fn quick_plans_no_probe_and_says_the_class_was_not_evaluated() {
        let fix = splitter();
        let disc = crawl_disc("/go?next=%2F");
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Quick, Some(&scope), &mut b);
        assert_eq!(out.planned, 0);
        assert!(out.results.is_empty());
        assert!(out.note.contains("quick profile"), "{}", out.note);
        assert!(fix.seen().is_empty());
    }

    #[test]
    fn a_target_with_no_probeable_parameter_reports_not_evaluated_rather_than_clean() {
        let fix = splitter();
        let disc = Discovery::default();
        let scope = scope_for(fix.port, "nonprod");
        let mut b = budget(200);
        let out = run_crlf_probes(&fix.target(), &disc, Depth::Deep, Some(&scope), &mut b);
        assert_eq!(out.planned, 0);
        assert!(out.note.contains("not evaluated"), "{}", out.note);
        assert!(!out.note.contains("no injection found"), "{}", out.note);
    }

    fn spec_disc() -> Discovery {
        let doc = json!({
            "openapi": "3.0.3",
            "paths": {
                "/api/redirect": {"get": {"parameters": [
                    {"name": "next", "in": "query", "required": true, "schema": {"type": "string"}}
                ], "responses": {"200": {"description": "ok"}}}},
                "/api/report/{report}": {"get": {"parameters": [
                    {"name": "report", "in": "path", "required": true, "schema": {"type": "string"}}
                ], "responses": {"200": {"description": "ok"}}}},
                "/login": {"post": {"parameters": [
                    {"name": "redirect", "in": "query", "schema": {"type": "string"}}
                ], "responses": {"200": {"description": "ok"}}}}
            }
        });
        Discovery {
            spec: Some(crate::agent::discover::SpecDoc {
                ops: vec![
                    crate::qa::plan::Op {
                        method: "GET".into(),
                        path: "/api/redirect".into(),
                        operation_id: None,
                        secured: false,
                        has_body: false,
                    },
                    crate::qa::plan::Op {
                        method: "GET".into(),
                        path: "/api/report/{report}".into(),
                        operation_id: None,
                        secured: true,
                        has_body: false,
                    },
                ],
                doc,
                base_path: String::new(),
                source: "test".into(),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn spec_query_and_path_positions_are_planned_and_credential_flows_are_not() {
        let disc = spec_disc();
        let slots = plan_slots(&disc, 8);
        let named: Vec<(String, String, Position)> = slots
            .iter()
            .map(|s| (s.name.clone(), s.path.clone(), s.position))
            .collect();
        assert!(
            named
                .iter()
                .any(|(n, p, pos)| n == "next" && p == "/api/redirect" && *pos == Position::Query),
            "{named:?}"
        );
        assert!(
            named.iter().any(|(n, p, pos)| n == "report"
                && p == "/api/report/{report}"
                && *pos == Position::Path),
            "{named:?}"
        );
        assert!(
            !named.iter().any(|(_, p, _)| p == "/login"),
            "a credential flow is not a CRLF target: {named:?}"
        );
    }

    #[test]
    fn probes_are_bounded_deterministic_and_a_redirect_slot_also_gets_the_double_variant() {
        let disc = spec_disc();
        let a = plan_probes("http://x", &disc, Depth::Deep, "rhabcd1234");
        let b = plan_probes("http://x", &disc, Depth::Deep, "rhabcd1234");
        let shape = |v: &Vec<CrlfProbe>| -> Vec<(String, String, String)> {
            v.iter()
                .map(|p| {
                    (
                        p.case.component.clone(),
                        p.position.label().into(),
                        p.encoding.label().into(),
                    )
                })
                .collect()
        };
        assert_eq!(shape(&a), shape(&b), "two runs plan the same shapes");
        assert!(a.len() <= slot_cap(Depth::Deep));
        let encs: Vec<Encoding> = a.iter().map(|p| p.encoding).collect();
        assert!(encs.contains(&Encoding::DoublePct), "{encs:?}");
        // Every planned probe really carries the marker and its encoding.
        for p in &a {
            assert!(p.probe_url.contains(&p.marker), "{}", p.probe_url);
            assert!(p.probe_url.contains(p.encoding.wire()), "{}", p.probe_url);
            // The differential must isolate exactly one thing: for a query slot the path is
            // identical; for a path slot only the placeholder's value differs.
            match p.position {
                Position::Query => assert_eq!(
                    path_only(&p.baseline_url),
                    path_only(&p.probe_url),
                    "{} vs {}",
                    p.baseline_url,
                    p.probe_url
                ),
                Position::Path => assert!(
                    p.probe_url.starts_with(&p.baseline_url),
                    "{} vs {}",
                    p.baseline_url,
                    p.probe_url
                ),
            }
            assert!(!p.baseline_url.contains(&p.marker));
            assert!(!p.baseline_url.contains("%0d"));
        }
    }

    #[test]
    fn crawled_slots_are_capped_and_deduped_in_a_stable_order() {
        let mut disc = Discovery::default();
        for i in 0..10 {
            disc.routes.push(DiscoveredRoute {
                path: format!("/p{i}?q=1"),
                method: "GET".into(),
                source: "crawl".into(),
                input_surface: InputSurface::Query,
                status_code: 200,
                ..Default::default()
            });
        }
        let s = plan_slots(&disc, 4);
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].path, "/p0");
        let paths: std::collections::BTreeSet<&str> = s.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(paths.len(), 4, "no duplicate slot");
    }

    // ----------------------------------------------------------- reply parsing ----

    #[test]
    fn the_parser_finds_a_split_line_and_tolerates_lf_only_replies() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: /x\r\nX-ReadyHai-rh1: 1\r\n\r\nbody";
        let reply = parse_reply(raw, 3);
        let RawReply::Response {
            status,
            headers,
            body,
            ..
        } = reply
        else {
            panic!("parsed as something else");
        };
        assert_eq!(status, 302);
        assert_eq!(body, "body");
        assert!(
            headers.iter().any(|(k, _)| k == "x-readyhai-rh1"),
            "{headers:?}"
        );

        let lf = b"HTTP/1.1 200 OK\nX-A: 1\n\nb";
        let reply = parse_reply(lf, 1);
        let RawReply::Response {
            status, headers, ..
        } = reply
        else {
            panic!("lf-only reply not parsed");
        };
        assert_eq!(status, 200);
        assert_eq!(headers[0].0, "x-a");
    }

    #[test]
    fn a_reply_that_is_not_http_is_not_a_response() {
        assert!(matches!(parse_reply(b"garbage", 1), RawReply::NoReply));
        assert!(matches!(parse_reply(b"", 1), RawReply::NoReply));
        // A colon-less line inside the block stays addressable: it is itself a finding-worthy shape.
        let reply = parse_reply(b"HTTP/1.1 200 OK\r\ninjected line\r\n\r\n", 1);
        let RawReply::Response { headers, .. } = reply else {
            panic!("not parsed");
        };
        assert_eq!(headers[0].0, "unnamed_line_0");
        assert_eq!(headers[0].1, "injected line");
    }

    // ------------------------------------------------------- the oracle directly ----

    fn crlf_case(marker: &str) -> PlannedCase {
        PlannedCase {
            id: "CRLF-T".into(),
            title: "CRLF / HTTP header injection in query value `next` (GET /go , %0d%0a)".into(),
            component: "/go".into(),
            method: "GET".into(),
            technique: TECHNIQUE.into(),
            input_hint: String::new(),
            payload: None,
            headers: Vec::new(),
            content_type: None,
            probe_oracle: Some(ProbeOracle::CrlfHeaderInjection {
                marker: marker.into(),
                position: "query value".into(),
                encoding: "%0d%0a".into(),
            }),
            expected_behavior: String::new(),
            expected_status: None,
            risk_level: "high".into(),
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

    fn judge_with(
        headers: &[(&str, &str)],
        body: &str,
        status: u16,
        baseline_headers: &[(&str, &str)],
        baseline_body: &str,
        marker: &str,
    ) -> OracleOutcome {
        let case = crlf_case(marker);
        let hs: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let bh: Vec<(String, String)> = baseline_headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let ev = ProbeEvidence {
            baseline: Some(ProbeSnapshot {
                status,
                body: baseline_body.into(),
                latency_ms: 4,
            }),
            crlf_baseline_headers: Some(bh),
            crlf_transport: None,
            ..Default::default()
        };
        let ct = "text/plain";
        let o = Observation {
            truncated: false,
            status,
            content_type: ct,
            headers: &hs,
            body,
            sent_values: &[],
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 4,
            probe: Some(&ev),
        };
        oracle::judge(&case, &o)
    }

    const MK: &str = "rh1234abcd";

    #[test]
    fn the_oracle_fails_only_on_a_header_line_the_baseline_does_not_have() {
        let hit = judge_with(
            &[
                ("location", "/x"),
                ("x-readyhai-rh1234abcd", "1"),
                ("content-length", "2"),
            ],
            "ok",
            302,
            &[("location", "/x"), ("content-length", "2")],
            "ok",
            MK,
        );
        assert_eq!(hit.verdict, Verdict::Fail, "{:?}", hit.checks);
        assert_eq!(hit.first_fail().unwrap().code, CRLF_CODE);
    }

    #[test]
    fn a_marker_echoed_inside_a_header_value_is_not_a_split() {
        // The classic false positive: the server does not decode, and reflects the probe string
        // verbatim inside `Location`. Nothing split; this must not be a finding.
        let out = judge_with(
            &[
                ("location", "/x%0d%0aX-ReadyHai-rh1234abcd: 1"),
                ("content-length", "2"),
            ],
            "ok",
            302,
            &[("location", "/xreadyhai"), ("content-length", "2")],
            "ok",
            MK,
        );
        assert_ne!(out.verdict, Verdict::Fail, "{:?}", out.checks);
        assert_eq!(out.verdict, Verdict::Pass, "{:?}", out.checks);
    }

    #[test]
    fn a_response_identical_to_the_baseline_proves_nothing() {
        let out = judge_with(
            &[("location", "/x"), ("content-length", "2")],
            "ok",
            302,
            &[("location", "/x"), ("content-length", "2")],
            "ok",
            MK,
        );
        assert_eq!(out.verdict, Verdict::Inconclusive, "{:?}", out.checks);
        assert!(out.reason().unwrap().contains("indistinguishable"));
    }

    #[test]
    fn volatile_header_digits_do_not_fake_a_difference() {
        // Only a fresh Date and a re-counted Content-Length differ: still "nothing happened".
        let out = judge_with(
            &[
                ("date", "Wed, 01 Jan 2025 10:00:09 GMT"),
                ("content-length", "2"),
            ],
            "ok",
            200,
            &[
                ("date", "Wed, 01 Jan 2025 10:00:57 GMT"),
                ("content-length", "3"),
            ],
            "ok",
            MK,
        );
        assert_eq!(out.verdict, Verdict::Inconclusive, "{:?}", out.checks);
    }

    #[test]
    fn a_missing_baseline_or_a_broken_transport_is_never_a_pass() {
        let case = crlf_case(MK);
        let hs: Vec<(String, String)> = vec![("content-length".into(), "2".into())];
        let ev_none = ProbeEvidence::default();
        let o = Observation {
            truncated: false,
            status: 200,
            content_type: "text/plain",
            headers: &hs,
            body: "ok",
            sent_values: &[],
            is_spa_shell: false,
            authenticated: false,
            https: false,
            request_body: None,
            origin: None,
            latency_ms: 1,
            probe: Some(&ev_none),
        };
        let out = oracle::judge(&case, &o);
        assert_eq!(out.verdict, Verdict::Inconclusive, "{:?}", out.checks);
        assert!(out.reason().unwrap().contains("baseline"));

        let ev_transport = ProbeEvidence {
            crlf_transport: Some("connect refused".into()),
            ..Default::default()
        };
        let o2 = Observation {
            truncated: false,
            probe: Some(&ev_transport),
            ..o
        };
        let out2 = oracle::judge(&case, &o2);
        assert_eq!(out2.verdict, Verdict::Inconclusive);
        assert!(out2.reason().unwrap().contains("connect refused"));
    }

    #[test]
    fn a_not_exercised_status_does_not_claim_the_bytes_were_judged() {
        for status in [401u16, 403, 404] {
            let out = judge_with(
                &[("content-length", "2")],
                "ok",
                status,
                &[("content-length", "2")],
                "different body here",
                MK,
            );
            assert_eq!(
                out.verdict,
                Verdict::Inconclusive,
                "{status}: {:?}",
                out.checks
            );
        }
    }
}
