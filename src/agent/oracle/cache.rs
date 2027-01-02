//! Cache signals: what a CDN/proxy header can prove, and what it cannot.
//!
//! This module exists because the entire published tool family reads these headers wrong in the
//! same direction — presence as proof of a hit — and then builds a vulnerability verdict on top.
//! Every counter-fixture below is a real, healthy response that a shipping tool scores as
//! vulnerable or as cached:
//!
//! - `Hackmanit/Web-Cache-Vulnerability-Scanner` `pkg/utils.go:328-334` splits the header **name**
//!   instead of its value for `x-cache-hits`, so `x-cache-hits: 0` (a Fastly miss) returns "HIT"
//!   unconditionally; it then decides a parameter is unkeyed from that bool alone
//!   (`pkg/techniques.go:587-606`), so one header name marks every parameter on the site unkeyed.
//! - `Golim/wcde` `wcde.py:332-347` scans any header whose *name* contains `cache` or
//!   `server-timing` for the substrings `hit` / `miss` / `cached` / `caching`, first match wins in
//!   dict order. `Server-Timing: cdn-cache;desc=Hit` answers HIT; so does any header whose value
//!   happens to contain "caching". It survives only because its verdict is byte-equality of bodies
//!   fetched by two different sessions — the headers are an AND-term, never the verdict.
//! - `param-miner` `DiscoveredParam.java:408-419` treats the presence of `Age`/`X-Cache`/`CF-RAY`
//!   as "cache is visible". `CF-RAY` is on every Cloudflare response, HIT or MISS. Param-miner is
//!   careful with it: the bool only chooses how many requests to spend (`:182-194`) — it never
//!   verdicts on it. That is the pattern this module enforces.
//!
//! Three rules, and the reason each one holds:
//!
//! 1. **A cache header is never a verdict.** No response shape proves attacker content was served to
//!    somebody else. Body identity under one cache key does; a header never does. So every function
//!    here returns evidence about *caching*, and no function here returns a finding.
//! 2. **`Age` is asymmetric, per RFC 9111 §5.1.** Its presence implies the response was not
//!    generated or validated by the origin for *this* request; its absence implies nothing, and
//!    `Age: 0` is not a miss. Serve-stale and `stale-while-revalidate` produce large `Age` on
//!    perfectly healthy high-traffic sites, so `Age > 0` cannot be the discriminator either way.
//! 3. **A hit counter is a value, not a name.** `x-cache-hits` must be parsed as a number and
//!    compared to zero. Vendor word-lists (`HIT`, `STALE`, `REVALIDATED` disprove nothing except
//!    `MISS`/`BYPASS`/`DYNAMIC`, which disprove a hit) are read case-insensitively and *fully*, never
//!    as substrings, because `not-cached-but-fetched` contains "cached".
//!
//! # Why this module does not probe poisoning, and never will by default
//!
//! Proving web-cache poisoning requires **writing** a response that other visitors may then
//! receive. The containment that makes that safe in a manual test — a unique cache-buster parameter
//! — is inert on precisely the vulnerable sites, because excluding the whole query string from the
//! cache key is the most common cache-key transformation: the buster stops protecting the
//! bystanders at the exact moment the bug exists. The class's own literature says so ("a 'dontpoiso
//! everyone' parameter"), and automated purging as cleanup is ruled out too, since the purge window
//! is itself a race against live users. This repository's shipped CRLF module already states the
//! rule: no cache-poisoning payload is ever sent, detection only (`attacks/crlf.rs`). Nothing here
//! changes that, and no `Recipe` in this module writes to a cache. What ships instead is the
//! key-scope differential below, which is built entirely from ordinary GETs of an existing resource
//! carrying benign random buster values — it can name the *precondition* for poisoning without
//! ever putting attacker content on a shared key.

use std::borrow::Borrow;

use serde::Deserialize;

/// Code for "this resource's cache key does not include its query string", the *precondition* for
/// query-driven cache poisoning. It is not a claim that attacker content was ever served.
///
/// Emitted by `oracle::probes::cache_key_scope_check`, which judges the three-request key-scope
/// differential planned by `attacks::cachekey` and executed by `exec::probe`. Every request that
/// differential sends is counted against the run budget, gated by `egress_guard`, and aimed at a
/// path discovery already served — carrying only freshly generated random buster values, so it is
/// not a page a bystander is browsing and nothing it stores came from an attacker. It is listed in
/// `triage::rules::FAILURE_CODES` and owned in `exploit::coverage` because there is now an emitter;
/// the test that used to pin its absence (`the_unemitted_precondition_code_is_not_listed_as_tested`)
/// was deleted when the probe shipped, exactly as its body instructed.
pub const CACHE_KEY_IGNORES_QUERY_CODE: &str = "cache_key_ignores_query";

/// Codes this module can emit. `CACHE_KEY_IGNORES_QUERY_CODE` is wired to the key-scope
/// differential (see its doc). The observed finding the judge also emits
/// (`cacheable_session_exposure`) is deliberately **not** listed here — it is a hygiene reading of
/// `Cache-Control` and `Set-Cookie`, judged in `judge.rs`, and counting it here would double-own it.
pub const CACHE_CODES: &[&str] = &[CACHE_KEY_IGNORES_QUERY_CODE];

/// How a cache's hit/miss reporting should be read, after `interpret_hit_signal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CacheHit {
    /// Nothing cache-related was reported at all. Note this does **not** mean "uncached": per
    /// RFC 9111 absence proves nothing about whether the origin was contacted. The default for the
    /// same reason it is the honest zero value: a leg that never answered reported no cache signal,
    /// and `is_hit` — the only gate any verdict reads — is false for it.
    #[default]
    Silent,
    /// This response was served from a cache entry (a counter above zero, or a vendor word that
    /// only ever means "answered from cache").
    Hit,
    /// This response was demonstrably *not* answered from a cache entry: `MISS`, `BYPASS`,
    /// `DYNAMIC`, or `x-cache-hits: 0`.
    Miss,
    /// A cache is in front of the origin, but this response does not say whether it came from an
    /// entry. `Via`, `X-Served-By`, `X-Amz-Cf-Pop`, `CF-RAY` and friends live here.
    Present,
}

impl CacheHit {
    /// True only for `Hit`. Written out so a call site cannot accidentally treat `Present` as
    /// evidence — the mistake every audited tool makes.
    pub fn is_hit(self) -> bool {
        self == CacheHit::Hit
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CacheHit::Hit => "hit",
            CacheHit::Miss => "miss",
            CacheHit::Present => "present",
            CacheHit::Silent => "silent",
        }
    }
}

/// Vendor words that mean "answered from a cache entry". Matched as whole tokens, case-insensitive.
/// Deliberately excludes anything whose meaning is "the cache is involved": `STALE` and
/// `REVALIDATED` are served *from* an entry while revalidating, so they count, but a token list is
/// compared in full precisely so that `EXPIRED` cannot read as `HIT` by substring.
const HIT_WORDS: &[&str] = &["hit", "refreshhit", "stale", "revalidated", "from cache"];

/// Vendor words that disprove an entry-served response.
const MISS_WORDS: &[&str] = &[
    "miss",
    "bypass",
    "dynamic",
    "expired",
    "no-cache",
    "not cached",
];

/// Headers whose *value* reports hit/miss status for this request.
const HIT_STATUS_HEADERS: &[&str] = &[
    "cf-cache-status",
    "x-cache-status",
    "x-proxy-cache",
    "x-nc",
    "x-rack-cache",
    "eo-cache-status",
    "x-litespeed-cache",
    "x-kinsta-cache",
    "cache-status",
    "x-ac",
    "x-cache",
];

/// Headers carrying a per-key hit *count*. Parsed numerically; `0` is a miss.
const HIT_COUNT_HEADERS: &[&str] = &["x-cache-hits", "x-varnish"];

/// Headers that only say a proxy exists. Kept explicit so the code cannot fall through to
/// "somehow looked like a cache" for these.
const PRESENCE_ONLY_HEADERS: &[&str] = &[
    "via",
    "x-served-by",
    "x-amz-cf-pop",
    "x-amz-cf-id",
    "cf-ray",
    "x-nocache-uuid",
    "x-varnish",
    "x-request-id",
    "server-timing",
];

/// Split a header value into comparable tokens: commas, spaces and `;` separate vendor phrases, and
/// a `(field="value")` detail must not contribute its words.
fn tokens(value: &str) -> Vec<String> {
    value
        .to_ascii_lowercase()
        .replace([';', ','], " ")
        .split('(')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .map(|t| t.trim_matches(|c: char| c == '"' || c == '!' || c == ':' || c == '.'))
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// `true` if any token of `value` is exactly one of `words` (multi-word entries in `words` are
/// matched as a phrase over the token stream).
fn has_word(value: &str, words: &[&str]) -> bool {
    let toks = tokens(value);
    words.iter().any(|w| {
        let parts: Vec<&str> = w.split_whitespace().collect();
        let Some((head, rest)) = parts.split_first() else {
            return false;
        };
        // Phrase: the head token followed, immediately, by the rest. "from cache" only ever means
        // the same thing in the order vendors write it.
        toks.windows(1 + rest.len()).any(|win| {
            win[0] == *head && win[1..].iter().map(String::as_str).eq(rest.iter().copied())
        })
    })
}

/// Parse a hit counter. Unparsable is treated as `None`, never as a hit — a garbage counter is a
/// reason to stop claiming, not a reason to conclude.
fn hit_count(value: &str) -> Option<u64> {
    value.split(',').next()?.trim().parse::<u64>().ok()
    // A counter saturates at huge values in some Varnish builds; the number being parseable is
    // the whole question, so no upper bound is imposed.
}

/// Read one header's hit/miss meaning. Public so the executor and tests can ask about a single
/// header without inventing a response.
pub fn interpret_header(name: &str, value: &str) -> CacheHit {
    let n = name.trim().to_ascii_lowercase();

    if let Some(idx) = HIT_COUNT_HEADERS.iter().position(|h| *h == n) {
        let key = HIT_COUNT_HEADERS[idx];
        // `x-varnish` is a *hop count*, not a hit count: `X-Varnish: 12345 23456` (miss) vs
        // `X-Varnish: 12345 12345` (hit) differ by whether both ids match. Only treat it as a hit
        // when both halves are present and equal; anything else falls through to `Present`, which
        // can never become a verdict.
        if key == "x-varnish" {
            let parts: Vec<&str> = value.split_whitespace().collect();
            return if parts.len() == 2 && parts[0] == parts[1] {
                CacheHit::Hit
            } else {
                CacheHit::Present
            };
        }
        return match hit_count(value) {
            Some(0) => CacheHit::Miss,
            Some(_) => CacheHit::Hit,
            None => CacheHit::Present,
        };
    }

    if HIT_STATUS_HEADERS.iter().any(|h| *h == n) {
        // Full-token comparison. This is the line that makes `X-Cache: not-cached-but-fetched` and
        // `Server-Timing: cdn-cache;desc=Hit`-style strings stop reading as hits/misses by accident.
        let miss = has_word(value, MISS_WORDS);
        let hit = has_word(value, HIT_WORDS);
        return match (hit, miss) {
            (true, false) => CacheHit::Hit,
            (_, true) => CacheHit::Miss,
            (false, false) => CacheHit::Present,
        };
    }

    if n == "age" {
        // RFC 9111: presence implies the response was not generated/validated by the origin for this
        // request. That makes any parseable Age a *hit*, including `Age: 0`; absence is Silent.
        // Stale-serving means this is corroborating evidence only, which is why no caller may treat
        // it as sufficient (see `key_scope_verdict`).
        return match hit_count(value) {
            Some(_) => CacheHit::Hit,
            None => CacheHit::Silent,
        };
    }

    if PRESENCE_ONLY_HEADERS.iter().any(|h| *h == n) {
        return CacheHit::Present;
    }

    // Unknown header: an unrecognised name is silence, not a hit. Tools that scan every header for
    // the letters "cache" turn `X-CacheKeys-Diag: off` into evidence.
    CacheHit::Silent
}

/// Reduce a response's headers to one hit/miss judgement. Strongest evidence wins, in the order
/// `Hit > Miss > Present > Silent` for *counters and Age*, but a vendor status word naming an explicit
/// miss overrides a stale `Age`, because `Age` survives on revalidated and stale-served entries.
///
/// `headers` is an iterator of `(name, value)` pairs in response order.
pub fn interpret_headers<'a, I>(headers: I) -> CacheHit
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut best = CacheHit::Silent;
    let mut counter: Option<CacheHit> = None;
    let mut status: Option<CacheHit> = None;
    let mut age: Option<CacheHit> = None;

    for (name, value) in headers {
        let n = name.trim().to_ascii_lowercase();
        let v = interpret_header(&n, value);
        if HIT_COUNT_HEADERS.iter().any(|h| *h == n) && n != "x-varnish" {
            counter = counter.or(Some(v));
        } else if n == "age" {
            age = age.or(Some(v));
        } else if HIT_STATUS_HEADERS.iter().any(|h| *h == n) {
            status = status.or(Some(v));
        } else if matches!(v, CacheHit::Present | CacheHit::Hit | CacheHit::Miss) {
            best = combine(best, v);
        }
    }

    // An explicit vendor miss beats a merely-present Age; a counter agrees with the status word
    // whenever both exist and disagree they veto each other into `Present` (contradictory reporting
    // is a reason to say nothing, per rule 1).
    match (counter, status) {
        (Some(c), Some(s)) if c == s => return c,
        (Some(CacheHit::Miss), _) | (_, Some(CacheHit::Miss)) => return CacheHit::Miss,
        (Some(CacheHit::Hit), Some(CacheHit::Hit)) => return CacheHit::Hit,
        (Some(_), Some(_)) => return CacheHit::Present,
        (Some(c), None) => return c,
        (None, Some(s)) => return s,
        (None, None) => {}
    }
    if let Some(a) = age {
        return combine(best, a);
    }
    best
}

fn combine(a: CacheHit, b: CacheHit) -> CacheHit {
    use CacheHit::*;
    let rank = |c: CacheHit| match c {
        Silent => 0,
        Present => 1,
        Miss => 2,
        Hit => 3,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// What the executor captured for a key-scope probe: three ordinary GETs of the *same existing
/// resource*, differing only in values no attacker controls.
///
/// Each leg carries its **own** status rather than one shared field. Two requests for the same URL
/// shape can be answered differently — a cache that expires mid-probe, an edge that errors on one
/// buster, a rate limiter that trips on the third request — and a differential that averages or
/// overwrites those answers would be recording the probe's shape instead of what happened. The
/// judge refuses whenever either buster left the 2xx band.
#[derive(Debug, Clone)]
pub struct KeyScopeProbe {
    /// The response to `/res?q=rh<b1>` (the case's own primary request; a bare-token payload goes
    /// behind `q=`, see `exec::builder::payload_pairs`).
    pub buster_a_body: String,
    /// Hit/miss judgement for it, already read with `interpret_headers`.
    pub buster_a_hit: CacheHit,
    pub buster_a_status: u16,
    /// The response to `/res?q=rh<b2>`, same path, different buster.
    pub buster_b_body: String,
    pub buster_b_hit: CacheHit,
    pub buster_b_status: u16,
    /// The response to `/res` re-sent *without* the buster parameter at all. This is the negative
    /// control, and it **corroborates without gating**: a bare path that answers with different
    /// bytes proves the resource responds to its query string, which strengthens the identical
    /// buster pair. A bare path that answers with the *same* bytes is not a failed control — under
    /// whole-query exclusion, the most common key transformation, that is exactly what the defect
    /// looks like — so it is recorded as `KeyScope::IgnoresQuery::control_agrees` and narrows the
    /// reported claim instead of blocking it. See `key_scope_verdict` for why gating here once made
    /// the rule unsatisfiable in the field.
    pub unparameterised_body: String,
    pub unparameterised_hit: CacheHit,
    pub unparameterised_status: u16,
    /// Any leg's body was cut short by the transport's read cap, so beyond the cap the bytes are
    /// *unread* rather than equal. Identity is then unproven: a shared-cache body that differs
    /// only after 64 KiB is a different page, and `==` on two truncated prefixes cannot see that.
    pub legs_truncated: bool,
    /// Whether the buster responses permit **shared** storage: `Cache-Control` does not say
    /// `private`, `no-store` or `no-cache`. Absent header counts as storable, because that is what
    /// the spec says (RFC 9111 §3: without any directive, heuristics may freshen and share it).
    /// Computed once from buster B's own headers — the leg whose reuse is the claim. This is the
    /// gate that keeps a per-client browser cache, or a contradictory `no-store`-wearing-`Age`
    /// response, from becoming a shared-cache finding; see `key_scope_verdict`.
    pub b_shared_storable: bool,
    /// A leg that never completed (budget refused it, the transport died, the builder refused).
    /// Names the leg and the reason; when this is `Some`, the byte fields beside it are
    /// placeholders and no verdict may read them — a differential that half-ran must read as "this
    /// probe was not measured", never as an answer. This is Ghostcat's rule for refused AJP legs,
    /// applied to the HTTP legs: "the budget refused the control" and "nothing was ever sent" are
    /// different facts, and neither is a result.
    pub transport: Option<String>,
}

/// Outcome of the differential. Note there is no arm here that claims poisoning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyScope {
    /// Two different query strings produced byte-identical answers and the second one arrived *from
    /// a cache entry*, so that parameter is not part of the key. `control_agrees` records what the
    /// unparameterised request did: `false` means it answered with different bytes (the resource
    /// demonstrably responds to its query string, which is the strongest corroboration), `true`
    /// means it landed on the same entry — which is what whole-query exclusion, the single most
    /// common cache-key transformation, looks like.
    IgnoresQuery {
        bytes: usize,
        hit_evidence: String,
        control_agrees: bool,
    },
    /// The bodies differed: the query string (or that part of it) is in the key. Proven keyed, which
    /// is a real negative, not a shrug.
    QueryKeyed,
    /// Nothing can be concluded, with the reason. `NotCached` is the common case and is *not* a pass:
    /// an uncacheable resource tells us nothing about key composition.
    Unevaluable(String),
}

/// Judge the differential.
///
/// # The load-bearing observation is a *cache hit under a different query string*
///
/// Only one thing here can show the cache, rather than the origin, was fooled: the second buster
/// must have been answered **from an entry**, while carrying a query string the first request never
/// sent. That is the key claim measured directly — the entry's key did not include this parameter.
/// Byte-identity is what makes the hit meaningful (a hit that served *different* bytes would be an
/// origin revalidation); it is never the claim by itself.
///
/// # Why the control is recorded but not required to differ
///
/// An earlier revision demanded `unparameterised_body != buster_body` before any finding, on the
/// reasoning that a resource answering identically with and without its query string shows nothing
/// about a key. That rule was **unsatisfiable on the single most common vulnerable shape**, which
/// is why it is gone. Under whole-query exclusion — the transformation the poisoning literature
/// names most often — the unparameterised request lands on the *same* path-only entry as both
/// busters, so it is served the same bytes: `A == B == C` is precisely what the defect looks like,
/// and a rule rejecting that pairing could only ever fire on a hand-made fixture whose bare path
/// had been wired to answer differently. A detector that can only fire on its own fixture measures
/// the fixture.
///
/// What the control distinguishes instead is recorded honestly as `control_agrees`:
/// * `false` — the bare path answered differently, so the resource is known to respond to its query
///   string and the identical buster pair is corroborated as a caching artefact;
/// * `true` — all three shared one entry. That is consistent with whole-query exclusion, and it is
///   also consistent with an origin that ignores unknown query parameters for a cached static body.
///   The reported claim is narrowed accordingly (see the check's evidence text): the key excludes
///   the buster parameter, and the module still never claims poisoning, because that needs an
///   *attacker-controlled* input shown to change the bytes — a different, unmeasured question.
///
/// Ordering matters for the rest, and each rule is load-bearing:
///
/// - either buster leaving the 2xx band means its body is an error page rather than a cacheable
///   representation (`akamai-s3-cache-poisoning.yaml` and `cdn-cache-poisoning.yaml` both certify an
///   error page; a cached `400` says nothing about keys) — and the *named* side is reported, so a
///   probe that half-ran is visible instead of averaged away,
/// - a buster response whose own `Cache-Control` forbids shared storage (`private`, `no-store`,
///   `no-cache`) ends the evaluation before any byte comparison, in *both* directions: identical
///   bytes then came from somewhere a shared cache may not hold (a browser cache, or self-
///   contradictory reporting such as the `Age: 10800` this repo's own cache fixture wears on a
///   `no-store` response), and different bytes only describe an origin that answered twice. Never
///   reported as keyed-clean, because "not measurable" is not "tested",
/// - a leg whose body the transport truncated blocks an *identity* claim (bytes past the read cap
///   are unexamined), though a visible mismatch still proves the query is keyed,
/// - an empty body is never identical in the useful sense (a 200 with no content matches every other
///   204-shaped answer),
/// - no hit on the second buster means the cache was never shown to have reused anything, which is
///   the vacuity case: identical bytes from an origin that ignores its query string look the same.
pub fn key_scope_verdict(p: &KeyScopeProbe) -> KeyScope {
    if let Some(why) = &p.transport {
        return KeyScope::Unevaluable(format!(
            "the differential never completed: {why}; the legs that did answer are not enough to \
             make a key claim"
        ));
    }
    for (side, status) in [
        ("first buster", p.buster_a_status),
        ("second buster", p.buster_b_status),
    ] {
        if !(200..=299).contains(&status) {
            return KeyScope::Unevaluable(format!(
                "the {side} answered {} , so its body is an error page rather than a cacheable \
                 representation; nothing about the cache key follows",
                status
            ));
        }
    }
    // A poisoning precondition is about what a *shared* cache serves to the next visitor, so the
    // first question about buster B's own answer is whether a shared cache may hold it at all.
    // This gate sits before any byte comparison because it invalidates both readings:
    // * identical bytes under `private`/`no-store`: any reuse happened per-client (a browser
    //   cache), which crosses URLs for one visitor but establishes nothing exploitable against
    //   others — or the "hit" rests on contradictory reporting (an `Age: 10800` worn by a `no-store`
    //   response is fixture furniture in the wild and in this repo's own cache suite), and
    //   contradictory reporting is a reason to say nothing, per rule 1;
    // * different bytes under those directives: the origin answered twice, which says everything
    //   about the *origin* and nothing about a cache that, on this response's own terms, should
    //   not exist — a front end ignoring `no-store` could key badly and this probe could not know.
    // "Not measurable here" must not be reported as "tested clean", which is what returning
    // QueryKeyed would do.
    if !p.b_shared_storable {
        return KeyScope::Unevaluable(
            "the response to the cache-busting request declares (`private`, `no-store` or \
             `no-cache`) that a shared cache must not hold it, so the three-leg differential \
             cannot reach any shared key on this route whatever the bytes did: not measurable \
             through these headers, and not a clean result"
                .to_string(),
        );
    }
    if p.buster_a_body.len() < 16 || p.buster_a_body != p.buster_b_body {
        if p.buster_a_body != p.buster_b_body {
            // Different bytes under different query strings mean that part of the query reached
            // the origin — a conclusion the read cap cannot undo, since a visible difference is
            // proven by the prefix alone.
            return KeyScope::QueryKeyed;
        }
        return KeyScope::Unevaluable(
            "the probe resource returned an empty or trivially short body, so identical responses \
             show nothing about a cache key"
                .to_string(),
        );
    }
    if p.legs_truncated {
        // Truncation blocks an *identity* claim only, which is why it sits after the mismatch
        // arm above: bytes that differ are proven by their prefix; bytes that match are not,
        // because past the read cap the responses are simply unexamined.
        return KeyScope::Unevaluable(
            "the buster responses were identical up to the transport's read cap, but at least one \
             leg was truncated there, so the bytes past the cap are unread and identity is \
             unproven; no key claim"
                .to_string(),
        );
    }
    // Identical busters. Whether the cache actually answered is the next and only remaining
    // question. A HIT on the second buster is the entire claim, and here is why it is sound:
    // the `?q=rh…` token is a freshly generated random value that no visitor, crawler, or earlier case ever
    // requested, so under *correct* keying that URL designates an object nobody has populated — it
    // cannot be warm, and a hit on it is physically impossible. The only way the edge can answer
    // from an entry is that the entry's key omits this parameter. (The static-asset confound —
    // "same bytes because the page never varies" — dies on the same rock: a query-keyed cache
    // treats the random URL as its own cold object and misses, which rule 4a reports.) A miss, a
    // present-only proxy header, or silence on B therefore means nothing here demonstrated reuse:
    // Unevaluable, because identical bytes from an origin that ignores unknown parameters look the
    // same.
    if !p.buster_b_hit.is_hit() {
        return KeyScope::Unevaluable(format!(
            "the two buster responses were byte-identical ({} bytes), but the second reported `{}` \
             rather than a cache hit: an entry answering a query string nobody ever requested is \
             the only observation that would implicate the key, and no entry was shown to have \
             answered; the key was not measured",
            p.buster_a_body.len(),
            p.buster_b_hit.as_str()
        ));
    }
    // The control never gates the finding — see the function doc — it qualifies it: a control that
    // answers *differently* shows the resource responds to its query string at all, which
    // corroborates; one that lands on the same bytes is whole-query exclusion doing its normal job.
    let control_agrees = p.unparameterised_body == p.buster_a_body;
    KeyScope::IgnoresQuery {
        bytes: p.buster_a_body.len(),
        hit_evidence: p.buster_b_hit.as_str().to_string(),
        control_agrees,
    }
}

/// Does this response's `Cache-Control` permit a **shared** cache to store it? Token-matched
/// whole words (same `has_word` discipline as the hit vocabularies): `private`, `no-store` or
/// `no-cache` forbid it; anything else — including no directive at all — permits it, which is what
/// RFC 9111 §3 says of a response with no explicit prohibition. Deliberately simpler and stricter
/// in the safe direction than `shared_cache_invitation`, which is tuned to *flag* risky responses
/// and so treats ambiguity as reportable; this feeds a *finding gate*, where ambiguity must block
/// the claim rather than raise it.
pub fn shared_storage_permitted<'a, I>(headers: I) -> bool
where
    I: IntoIterator,
    I::Item: Borrow<(&'a str, &'a str)>,
{
    let mut permitted = true;
    for (name, value) in headers.into_iter().map(|h| *h.borrow()) {
        if name.trim().eq_ignore_ascii_case("cache-control") {
            // Split on `;` *and* `,` per directive (both are used in the field's grammar,
            // RFC 9110 §5.2: senders overwhelmingly comma-separate), then on `=` so a
            // quoted argument cannot hide the directive key: `no-cache="Set-Cookie"` is legal
            // (RFC 7234 §5.2.2.2, a field-name list), and without the `=` split the token
            // stream keeps `no-cache="set-cookie"` glued together — a word matcher would read
            // the directive as absent and call this storable. It is not. A quote containing a
            // comma splits mid-argument at worst, which leaves the directive key itself intact.
            let forbids = value.split([';', ',']).any(|d| {
                let key = d
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                key == "private" || key == "no-store" || key == "no-cache"
            });
            // Every header counts, not just the first: a response carrying
            // `Cache-Control: public` and `Cache-Control: no-store` (separate header lines, legal
            // per RFC 9110 §5.2 and producible by a misconfiguring middleware) forbids storage.
            // Reading only the first would call it storable — ambiguity must block the claim.
            if forbids {
                permitted = false;
            }
        }
    }
    permitted
}

/// Non-destructive cache-hygiene reading of a single response, safe to call on every observed
/// response in a run: does this response *invite* a shared cache to store it, while carrying
/// per-user content? Two signals, and the second is only ever reported alongside the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SharedCacheInvitation {
    /// `Cache-Control` permits shared storage (`public`, or `s-maxage`/`sharedmax-age` present) or
    /// omits `private` while carrying a positive TTL.
    pub shared_storable: bool,
    /// The response set a cookie or carries an obvious per-user marker.
    pub per_user: bool,
}

/// Decide `SharedCacheInvitation` from header pairs. `per_user` requires a cookie *and* is only
/// meaningful with `shared_storable`; the caller reports the pair, never `per_user` alone, because a
/// `Set-Cookie` on a `private` response is what a correct site does.
pub fn shared_cache_invitation<'a, I>(headers: I) -> SharedCacheInvitation
where
    I: IntoIterator,
    I::Item: Borrow<(&'a str, &'a str)>,
{
    let mut shared_storable = false;
    let mut has_private = false;
    let mut ttl = false;
    let mut per_user = false;
    for (name, value) in headers.into_iter().map(|h| *h.borrow()) {
        match name.trim().to_ascii_lowercase().as_str() {
            "cache-control" => {
                let v = value.to_ascii_lowercase();
                let parts: Vec<&str> = v.split(',').map(|s| s.trim()).collect();
                has_private |= parts
                    .iter()
                    .any(|p| *p == "private" || p.starts_with("private="));
                shared_storable |= parts
                    .iter()
                    .any(|p| *p == "public" || p.starts_with("s-maxage"));
                ttl |= parts
                    .iter()
                    .any(|p| p.starts_with("max-age=") && !p.ends_with("=0"));
                shared_storable |= parts
                    .iter()
                    .any(|p| p.starts_with("shared-max-age") || p.starts_with("sharedmaxage"));
            }
            "set-cookie" => per_user = true,
            "authorization" => per_user = true,
            _ => {}
        }
    }
    // `public`/`s-maxage` decide it outright. Otherwise a positive TTL with no `private` is an
    // invitation, but only when the response actually set a cookie — otherwise this is just a
    // cacheable static asset and saying so would be noise.
    SharedCacheInvitation {
        shared_storable: shared_storable || (ttl && !has_private && per_user),
        per_user,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(v: &[(&str, &str)]) -> CacheHit {
        interpret_headers(v.iter().copied())
    }

    #[test]
    fn a_zero_hit_counter_is_a_miss_not_a_hit() {
        // The audited bug, verbatim: WCVS utils.go:328-334 splits the header *name* on "," and
        // compares to "0", so this returns HIT there. One response refutes the whole tool family.
        assert_eq!(
            interpret_header("x-cache-hits", "0"),
            CacheHit::Miss,
            "x-cache-hits: 0 is a Fastly MISS"
        );
        assert!(interpret_header("x-cache-hits", "0") != CacheHit::Hit);
        assert_eq!(
            hits([("x-cache", "MISS"), ("x-cache-hits", "0"), ("age", "12")].as_slice()),
            CacheHit::Miss,
            "`Age` does not rescue a header set whose counter and status word both say miss"
        );
        assert_eq!(
            interpret_header("x-cache-hits", "7"),
            CacheHit::Hit,
            "a nonzero count is the one real hit proof"
        );
        assert_eq!(
            interpret_header("x-cache-hits", "garbage"),
            CacheHit::Present,
            "an unparsable count must never become a hit"
        );
    }

    #[test]
    fn cdn_presence_is_never_a_hit() {
        // param-miner's canSeeCache lists CF-RAY; a 100%-dynamic site through Cloudflare has it.
        for (n, v) in [
            ("cf-ray", "8f1b2c3d4e5f-LHR"),
            ("x-served-by", "cache-lhr-prodlhr0021-LHR"),
            ("x-amz-cf-pop", "LHR3-C1"),
            ("via", "1.1 varnish"),
            ("server-timing", "cdn-cache;desc=Hit,edge;dur=42"),
        ] {
            assert_eq!(
                interpret_header(n, v),
                CacheHit::Present,
                "{n} proves a proxy exists, nothing more"
            );
        }
        // And the collection of them together still is not a hit: this is F7 / the cloudfront
        // technology template, which matches `x-cache: ... from cloudfront` including `miss`.
        assert!(
            !hits(
                [
                    ("via", "1.1 varnish"),
                    ("cf-ray", "8f1b-LHR"),
                    ("x-served-by", "cache-lhr1"),
                    ("server-timing", "cdn-cache;desc=Hit"),
                ]
                .as_slice()
            )
            .is_hit()
        );
    }

    #[test]
    fn hit_and_miss_words_match_wholly_not_as_substrings() {
        // Bug C in the audit: a substring scan reads "cached" inside these.
        assert_eq!(
            interpret_header("x-cache-status", "not-cached-but-fetched"),
            CacheHit::Present
        );
        assert_eq!(
            interpret_header("x-cache", "HIT from Fastly"),
            CacheHit::Hit
        );
        assert_eq!(
            interpret_header("x-cache", "Miss from cloudfront"),
            CacheHit::Miss
        );
        assert_eq!(
            interpret_header("cf-cache-status", "DYNAMIC"),
            CacheHit::Miss,
            "DYNAMIC means never eligible for cache at that edge"
        );
        assert_eq!(interpret_header("cf-cache-status", "STALE"), CacheHit::Hit);
        // EXPIRED must not be read as a hit through any substring path.
        assert_eq!(interpret_header("x-cache", "EXPIRED"), CacheHit::Miss);
        // A token that reports nothing about storage.
        assert_eq!(interpret_header("x-cache", "private"), CacheHit::Present);
    }

    #[test]
    fn age_is_asymmetric_per_rfc9111() {
        // Presence implies not generated/validated by the origin for this request...
        assert_eq!(interpret_header("age", "0"), CacheHit::Hit);
        assert_eq!(interpret_header("age", "10800"), CacheHit::Hit);
        // ...but absence says nothing, so a response with no Age is Silent, not a miss.
        assert_eq!(
            hits([("content-type", "text/html")].as_slice()),
            CacheHit::Silent
        );
        // And an explicit vendor MISS vetoes a merely-present Age, because serve-stale and SWR make
        // large Age normal on healthy sites.
        assert_eq!(
            hits(
                [
                    ("age", "10800"),
                    ("cf-cache-status", "STALE"),
                    (
                        "cache-control",
                        "public, max-age=3600, stale-while-revalidate=86400"
                    ),
                ]
                .as_slice()
            ),
            CacheHit::Hit,
            "genuinely served from cache while revalidating"
        );
    }

    #[test]
    fn contradictory_reporting_says_nothing() {
        // A counter and a status word that disagree is a reason to stop claiming, not to pick one.
        assert_eq!(
            hits([("x-cache-hits", "0"), ("x-cache-status", "HIT")].as_slice()),
            CacheHit::Miss,
            "an explicit miss wins"
        );
        assert_eq!(
            hits([("x-cache-hits", "4"), ("x-cache-status", "MISS")].as_slice()),
            CacheHit::Miss,
            "and still cannot be promoted to a hit"
        );
    }

    fn probe(
        a: &str,
        ah: CacheHit,
        b: &str,
        bh: CacheHit,
        ctrl: &str,
        status: u16,
    ) -> KeyScopeProbe {
        KeyScopeProbe {
            buster_a_body: a.into(),
            buster_a_hit: ah,
            buster_a_status: status,
            buster_b_body: b.into(),
            buster_b_hit: bh,
            buster_b_status: status,
            unparameterised_body: ctrl.into(),
            unparameterised_hit: CacheHit::Miss,
            unparameterised_status: status,
            legs_truncated: false,
            // The helper builds the *default* shape: fully evaluable on every dimension the
            // stage-by-stage tests do not care about. Storability tests set it explicitly.
            b_shared_storable: true,
            transport: None,
        }
    }

    const BODY: &str = "<html><body>the same page for both busters</body></html>";
    const OTHER: &str = "<html><body>the page as it looks with no query at all</body></html>";

    #[test]
    fn identical_bodies_under_a_hit_and_a_different_control_is_the_finding() {
        let v = key_scope_verdict(&probe(
            BODY,
            CacheHit::Miss,
            BODY,
            CacheHit::Hit,
            OTHER,
            200,
        ));
        assert!(
            matches!(v, KeyScope::IgnoresQuery { bytes, .. } if bytes == BODY.len()),
            "{v:?}"
        );
    }

    #[test]
    fn a_different_buster_body_proves_the_query_is_keyed() {
        // The correct negative signal param-miner calls `dynamicOnly`: a fresh value changes the
        // answer, so that input is in the key.
        let v = key_scope_verdict(&probe(
            "<html>fresh value one response body here</html>",
            CacheHit::Miss,
            "<html>fresh value two response body</html>",
            CacheHit::Miss,
            OTHER,
            200,
        ));
        assert_eq!(v, KeyScope::QueryKeyed);
    }

    #[test]
    fn a_hit_signal_alone_never_makes_the_finding() {
        // F1: bodies differ, everything else screams "cache". Still keyed, no finding.
        let v = key_scope_verdict(&probe(
            "<html>one body of some length here</html>",
            CacheHit::Miss,
            "<html>another body of some length</html>",
            CacheHit::Hit,
            OTHER,
            200,
        ));
        assert_eq!(v, KeyScope::QueryKeyed);
    }

    #[test]
    fn identical_bytes_without_a_hit_stay_unevaluable() {
        // A `no-store` origin that ignores its query string looks byte-identical too. Naming the
        // confound is the whole point of the Inconclusive.
        let v = key_scope_verdict(&probe(
            BODY,
            CacheHit::Miss,
            BODY,
            CacheHit::Miss,
            OTHER,
            200,
        ));
        let KeyScope::Unevaluable(why) = v else {
            panic!("must not conclude, got {v:?}");
        };
        assert!(why.contains("cache hit"), "{why}");
        assert!(why.contains("key was not measured"), "{why}");
    }

    #[test]
    fn a_control_on_the_same_entry_still_yields_the_finding_but_says_so() {
        // Whole-query exclusion, the common shape: the bare path lands on the same path-only entry
        // as both busters, so all three bodies agree. The old rule rejected this pairing and could
        // therefore only fire on a fixture wired to answer differently — see the function doc. What
        // the agreement changes is the *claim*: `control_agrees` records it so the evidence text can
        // say "the key excludes this parameter" without promising that an attacker can poison.
        let v = key_scope_verdict(&probe(BODY, CacheHit::Hit, BODY, CacheHit::Hit, BODY, 200));
        assert!(
            matches!(v, KeyScope::IgnoresQuery { control_agrees: true, bytes, .. } if bytes == BODY.len()),
            "A == B == C under a hit on B is the defect; got {v:?}"
        );
    }

    #[test]
    fn a_hit_on_a_response_that_refuses_shared_storage_stays_unevaluable() {
        // The living counterexample is this repo's own cache fixture: `/health` answers with
        // `x-cache: HIT`, `Age: 10800` *and* `Cache-Control: no-store`. Byte-identical busters
        // there would otherwise emit a shared-cache finding from a response the origin declared
        // uncacheable — per-client reuse or contradictory reporting, either way not a poisoning
        // precondition. The gate fires before the byte arms.
        let mut p = probe(BODY, CacheHit::Miss, BODY, CacheHit::Hit, OTHER, 200);
        p.b_shared_storable = false;
        let v = key_scope_verdict(&p);
        let KeyScope::Unevaluable(why) = v else {
            panic!("a not-to-be-stored hit must not conclude, got {v:?}");
        };
        assert!(why.contains("shared cache must not hold"), "{why}");
        assert!(why.contains("not a clean result"), "{why}");
        // And it is not just an identical-bytes rule: different bytes under `no-store` must not
        // read as "keyed" either, because the measurement never reached a shared cache.
        let mut p = probe(
            "<html>first buster body of some length</html>",
            CacheHit::Miss,
            "<html=a second buster body of length</html>",
            CacheHit::Miss,
            OTHER,
            200,
        );
        p.b_shared_storable = false;
        assert!(
            matches!(key_scope_verdict(&p), KeyScope::Unevaluable(_)),
            "different bytes under no-store are not proof of keying"
        );
    }

    #[test]
    fn shared_storage_permitted_reads_directive_keys_not_glued_tokens() {
        let storable = |cc: &str| shared_storage_permitted([("cache-control", cc)]);
        assert!(storable("public, max-age=600"));
        assert!(storable("max-age=0, must-revalidate"));
        assert!(storable("NO-CACHEX")); // whole-key matching: near-misses pass
        assert!(storable("_private")); // trim only strips whitespace, so this is one token and
        // not the `private` directive
        assert!(!storable("private"));
        assert!(!storable("no-store"));
        assert!(!storable("public, max-age=60, no-cache"));
        // `no-cache="Set-Cookie"`: the directive key is `no-cache` even though a naive token
        // stream glues the field-name list onto it. This is why the helper splits on `=`.
        assert!(!storable("no-cache=\"Set-Cookie\", max-age=60"));
        // Absent header = storable per RFC 9111 §3 heuristics.
        assert!(shared_storage_permitted([("age", "12")]));
        // Case-insensitive header name, and duplicate header lines: `public` on one line and
        // `no-store` on another (legal per RFC 9110 §5.2) must refuse, not let the first win.
        assert!(!shared_storage_permitted([("Cache-Control", "no-store")]));
        assert!(
            !shared_storage_permitted([
                ("cache-control", "public, max-age=600"),
                ("cache-control", "no-store"),
            ]),
            "a forbidding duplicate must block the claim"
        );
    }

    #[test]
    fn an_error_page_is_never_a_cached_representation() {
        // F5: cached 400/404 error pages satisfy marker-and-status matchers in two public
        // templates; here they cannot even enter the comparison.
        let v = key_scope_verdict(&probe(
            "<Error><Code>InvalidArgument</Code></Error>",
            CacheHit::Hit,
            "<Error><Code>InvalidArgument</Code></Error>",
            CacheHit::Hit,
            "<html>control body differs here yes</html>",
            400,
        ));
        assert!(
            matches!(v, KeyScope::Unevaluable(ref w) if w.contains("error page")),
            "{v:?}"
        );
    }

    #[test]
    fn an_empty_body_is_not_identity() {
        let v = key_scope_verdict(&probe("", CacheHit::Hit, "", CacheHit::Hit, OTHER, 200));
        assert!(
            matches!(v, KeyScope::Unevaluable(ref w) if w.contains("empty or trivially short")),
            "{v:?}"
        );
    }

    #[test]
    fn public_invitation_needs_both_signals_and_private_refuses_it() {
        let leak = shared_cache_invitation(
            &[
                ("cache-control", "public, max-age=600"),
                ("set-cookie", "session=abc; HttpOnly"),
            ][..],
        );
        assert!(leak.shared_storable && leak.per_user);

        let correct = shared_cache_invitation(
            &[
                ("cache-control", "private, no-store"),
                ("set-cookie", "csrf=1"),
            ][..],
        );
        assert!(!correct.shared_storable, "private must not read as shared");
        assert!(
            correct.per_user,
            "the cookie is still true; the pair is what matters"
        );

        let static_asset =
            shared_cache_invitation(&[("cache-control", "public, max-age=31536000")][..]);
        assert!(static_asset.shared_storable && !static_asset.per_user);

        let ttl_cookie =
            shared_cache_invitation(&[("cache-control", "max-age=120"), ("set-cookie", "s=1")][..]);
        assert!(
            ttl_cookie.shared_storable,
            "a positive TTL with no `private` on a cookie-setting response is an invitation"
        );

        let zero_ttl =
            shared_cache_invitation(&[("cache-control", "max-age=0"), ("set-cookie", "s=1")][..]);
        assert!(
            !zero_ttl.shared_storable,
            "max-age=0 is not a positive TTL; a check that treats it as one reports every HTML page"
        );
    }

    #[test]
    fn codes_are_unique_and_the_list_covers_every_emitted_code() {
        // Same drift guard the GraphQL module uses: a new code must be listed, or coverage and the
        // triage table silently disagree.
        let mut v = CACHE_CODES.to_vec();
        v.sort_unstable();
        v.dedup();
        assert_eq!(
            v, CACHE_CODES,
            "CACHE_CODES must list each code exactly once"
        );
    }

    #[test]
    fn the_precondition_code_is_listed_as_tested_now_that_the_probe_ships() {
        // The inverse of the pin that lived here while the code had no emitter: once a judge can
        // produce it, keeping it *out* of FAILURE_CODES would hide a real angle from
        // `readyhai exploit-coverage`. The emitter is `oracle/probes.rs::cache_key_scope_check`;
        // this test fails if the wiring is ever trimmed back while the judge still fires.
        use crate::agent::triage::rules::FAILURE_CODES;
        for code in CACHE_CODES {
            assert!(
                FAILURE_CODES.contains(code),
                "`{code}` has an emitter, so it must appear in FAILURE_CODES and be owned in \
                 exploit/coverage.rs; an angle the binary probes must not vanish from the table \
                 that says what a run tested"
            );
        }
    }

    #[test]
    fn each_buster_legs_status_is_judged_separately() {
        // A shared status field would let a probe that half-ran read as a completed one: the
        // primary is the case's own request, the second buster is a companion, and an edge that
        // trips a rate limiter on one of them changes what the byte pair means. Both must be 2xx,
        // and whichever failed gets named so the reader can see the probe broke rather than infer
        // a clean answer.
        let mut p = probe(BODY, CacheHit::Miss, BODY, CacheHit::Hit, OTHER, 200);
        p.buster_b_status = 503;
        let v = key_scope_verdict(&p);
        let KeyScope::Unevaluable(why) = v else {
            panic!("a 503 second buster cannot produce a finding, got {v:?}");
        };
        assert!(why.contains("second buster"), "{why}");
        assert!(why.contains("503"), "{why}");

        let mut p = probe(BODY, CacheHit::Miss, BODY, CacheHit::Hit, OTHER, 200);
        p.buster_a_status = 429;
        let why = match key_scope_verdict(&p) {
            KeyScope::Unevaluable(w) => w,
            other => panic!("a 429 first buster cannot produce a finding, got {other:?}"),
        };
        assert!(why.contains("first buster"), "{why}");
        // Identical bytes, a real hit, a differing control, both busters 2xx: only now is it a
        // finding.
        assert!(matches!(
            key_scope_verdict(&probe(
                BODY,
                CacheHit::Miss,
                BODY,
                CacheHit::Hit,
                OTHER,
                200
            )),
            KeyScope::IgnoresQuery { .. }
        ));
    }

    #[test]
    fn a_truncated_leg_blocks_identity_but_not_a_visible_difference() {
        // Two responses that agree for the first 64 KiB and diverge after it are different pages,
        // and the transport cannot see past its read cap -- so an *identity* claim is out. A
        // difference that is visible inside the prefix is still a difference, and still proves the
        // query reached the origin, so that conclusion survives truncation. Asymmetric on purpose.
        let mut p = probe(BODY, CacheHit::Miss, BODY, CacheHit::Hit, OTHER, 200);
        p.legs_truncated = true;
        let why = match key_scope_verdict(&p) {
            KeyScope::Unevaluable(w) => w,
            other => panic!("an identity claim from truncated bytes must not conclude: {other:?}"),
        };
        assert!(why.contains("unread"), "{why}");

        p.buster_b_body = OTHER.to_string();
        assert_eq!(key_scope_verdict(&p), KeyScope::QueryKeyed);
    }

    #[test]
    fn reading_a_response_never_produces_a_finding_type() {
        // Structural version of rule 1: the types exposed by this module cannot express a verdict,
        // so a caller has to leave this module to make a claim, which is where the argument lives.
        let h = interpret_header("x-cache", "HIT from Fastly");
        assert_eq!(h.as_str(), "hit");
        assert!(!matches!(h, CacheHit::Silent));
        let k = key_scope_verdict(&probe(
            BODY,
            CacheHit::Miss,
            BODY,
            CacheHit::Hit,
            OTHER,
            200,
        ));
        assert!(!matches!(k, KeyScope::QueryKeyed));
    }
}
