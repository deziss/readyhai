//! Message-framing signals: what a response's own framing headers can prove, and what they cannot.
//!
//! This module exists because request smuggling is the one HTTP class this repository can *read*
//! about everywhere and *prove* almost nowhere (see `attacks/crlf.rs`, whose shipped ceiling says no
//! smuggling payload is ever sent, detection only). The published tools split into two camps and
//! both over-claim in opposite directions:
//!
//! - Detectors that **send** smuggling payloads (CL.TE / TE.CL smugglers and their flush-request
//!   variants). To confirm, they rely on either a hang or a flush whose answer arrives only when
//!   *somebody else's* next request completes the leftover bytes. The class's own literature says
//!   this interferes with other clients, and this repository's no-write / SKIPPED-not-clean doctrine
//!   refuses it outright. Measured on a 40-line two-hop chain in this session: the "innocent"
//!   request on a shared connection received the *tester's* marker response. That is harm, on
//!   loopback, from the probe shape these tools treat as routine.
//! - Detectors that infer disagreement from **timing or body length** alone. Measurement killed
//!   that too here: on one chain, an ambiguous write and two ordinary pipelined requests produced
//!   a byte-identically-shaped unsolicited second response. A "we got a second response back"
//!   signal therefore fires on healthy front ends with a buffering policy, and manufactures Critical
//!   findings out of normal behaviour.
//!
//! What is left standing is only the reading of bytes we already legitimately hold. RFC 9112 §6.3
//! says that a message carrying *both* framings is an error condition worth naming, independent of
//! whether any attacker is present:
//!
//! > If a message is received with both a Transfer-Encoding and a Content-Length header field, the
//! > Transfer-Encoding overrides the Content-Length. Such a message might indicate an attempt to
//! > perform request smuggling (Section 11.2) or response splitting (Section 11.1) and ought to be
//! > handled as an error. (RFC 9112 §6.3, item 3)
//!
//! and §6.2 forbids the co-existence outright, on the sending side, independently of what any
//! reader would choose:
//!
//! > A sender MUST NOT send a Content-Length header field in any message that contains a
//! > Transfer-Encoding header field. (RFC 9112 §6.2)
//!
//! §6.1 alone is *not* enough to call a non-`chunked` final coding a defect, and this is where a
//! first cut went too far. §6.1 offers an alternative:
//!
//! > If any transfer coding other than chunked is applied to a **response's** content, the sender
//! > MUST either apply chunked as the final transfer coding **or terminate the message by closing
//! > the connection**. (RFC 9112 §6.1, emphasis added)
//!
//! So a `gzip`-framed response that says `Connection: close` is doing exactly what the second
//! option permits, and reporting it would be reporting a healthy server. Rule 2 therefore requires
//! that the close was *not* declared, which is observable: measured in this session against a
//! loopback fixture, both transports surface `connection: close` (reqwest and `RawClient` alike),
//! and reqwest hands back the close-delimited body intact.
//!
//! Hence the two rules implemented here: (a) both framings declared on one message, and (b) a
//! `Transfer-Encoding` whose **final** coding is not `chunked` — which under §6.3 item 4 leaves a
//! conformant reader to determine the body length "by reading the connection until it is closed by
//! the server", i.e. exactly the framing a hop with a different parser may not choose.
//!
//! # What this module refuses to say
//!
//! 1. **It never claims a desync.** Ambiguous framing is a *precondition* — the blind spot, not the
//!    hole. Whether any two hops on the real path parse that message differently needs a second
//!    parser to disagree on a live wire, and no function here observes that. The advisory wording
//!    and the `triage` class title carry the same restriction.
//! 2. **Silence is not coverage.** A spec-compliant front end removes `Content-Length` when it
//!    forwards a `Transfer-Encoding`, so targets that *are* vulnerable behind a compliant edge look
//!    normal here. The census entry for this class (see `exploit/coverage.rs`) states that ceiling;
//!    a run with no advisory must never be summarized as "smuggling tested clean".
//! 3. **Messages defined to end at the empty line are exempt.** §6.3 item 1: a response to **HEAD**
//!    and any **1xx/204/304** "is always terminated by the first empty line after the header
//!    fields, **regardless of the header fields present in the message**, and thus cannot contain a
//!    message body or trailer section." For those messages the advisory's whole claim — two hops
//!    disagreeing about where this message ends — is false by definition, so it must not be made.
//!    Each half has its own reason, and they are *not* the same reason:
//!
//!    - **HEAD, 304**: §6.1 *permits* `Transfer-Encoding` here ("Transfer-Encoding MAY be sent in a
//!      response to a HEAD request or in a 304 (Not Modified) response to a GET request ... to
//!      indicate that the origin server would have applied a transfer coding"), and servers put a
//!      `Content-Length` on 304s routinely. Firing here is the class's canonical false positive: it
//!      would advise on every conditional GET a healthy site ever served.
//!    - **1xx, 204**: §6.1 goes further — "A server MUST NOT send a Transfer-Encoding header field
//!      in any response with a status code of 1xx (Informational) or 204 (No Content)". So a `TE`
//!      there is itself a spec violation, but **not the violation this code reports**: an illegal
//!      header on a message that contains no bytes makes nobody disagree about a message boundary.
//!      Stating the framing defect there would be a wrong claim about a real oddity, so the
//!      honest answer is silence here and, if anyone ever wants it, a separate code
//!      (`framing_illegal_for_status`) with its own sentence — deliberately not implemented, since
//!      nothing observes it yet and an unemitted code is a gap we can name rather than a claim.
//!
//!    Exemption is therefore keyed on (status, request method), and both are required inputs. It is
//!    not theoretical padding: hyper mandates a zero-length body for 204/304/1xx and **still
//!    surfaces both fields**, measured in `attacks/crlf.rs` test
//!    `framing_advisories_are_judgable_on_both_transports_but_conflicting_lengths_are_not` — so with
//!    no exemption arm the advisory fires on real traffic, and the mutant that deletes this arm goes
//!    red.
//! 4. **An advisory is graded Low and is never a Pass.** It would fire on every response of a run if
//!    it fired at all, so emitting a passing check when silent would bury the checks that carry real
//!    evidence (the same reason `judge.rs` rule 4b emits no Pass).
//! 5. **No rule in this file may compare a `Content-Length` to the body actually received**, even
//!    though that looks like the same §6.3 family from the outside. Our own transport cannot observe
//!    the quantity: `exec/clients.rs` caps every response body at `BODY_CAP` (64 KiB) with
//!    `let _ = resp.take(BODY_CAP).read_to_end(..)`, which discards the `io::Error` along with the
//!    bytes. So a legitimate response larger than the cap arrives as a *short* body — the mismatch is
//!    ours, not the server's, and it would fire on every large healthy response on the internet.
//!    Installment 28 added `Seen::truncated` / `Observation::truncated`, which made the *fact* of a
//!    cut observable to the judge; it did **not** make this rule possible, and the distinction is
//!    the point. The flag is one bit, computed on bytes read, so it says "a prefix" and never "by
//!    how much": declared-minus-received is still pure invention, now with a way to double-count
//!    (a body decoded via `from_utf8_lossy` is not even byte-comparable to what arrived). A
//!    cross-check would remain wrong on every healthy large response and additionally wrong on
//!    healthy non-UTF-8 bodies, whose decoded length exceeds bytes read. Measured, not inferred from
//!    that source line, and pinned by
//!    `attacks/crlf.rs::a_body_length_cross_check_is_impossible_on_the_main_transport_by_construction`
//!    (which calls the *production* reader, and whose two mutants — lifting the client's cap, and
//!    letting the raw client half-parse past its own cap — both go red), plus
//!    `the_read_cap_is_reported_on_the_observation_instead_of_vanishing` for the flag itself. Note
//!    what the two transports do differently, because it is the reason the rule is impossible rather
//!    than merely risky: the raw transport refuses to judge an oversized reply, while the main one
//!    judges a truncated body — since installment 28, a truncated body it *says* is truncated, which
//!    closes the over-claim but not the missing measurement. Every framing rule here therefore
//!    compares **header fields to each other**, which are
//!    complete regardless of the body cap.

use std::borrow::Borrow;

/// Failure code for "this response is ambiguously framed". Owned by the exploitation census
/// (`exploit/coverage.rs`) and graded in `triage/rules.rs`; `judge.rs` is the only emitter.
pub const FRAMING_CODE: &str = "framing_ambiguous_message";

/// Which framing rule a response violates. Two shapes under one code, because both mean "hops may
/// disagree about where this message ends" and neither proves more than that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FramingDefect {
    /// §6.3 item 3: `Transfer-Encoding` present with a recognised final coding *and* a
    /// `Content-Length`. Both say where the body ends and they do not have to agree.
    BothFramings {
        /// `Transfer-Encoding` value(s) as received, in wire order.
        te: String,
        /// `Content-Length` value as received (last occurrence, which is what a lenient reader uses).
        cl: String,
    },
    /// §6.3 item 4 with §6.1's alternative already excluded: `Transfer-Encoding` present, its final
    /// coding is not `chunked`, **and** no `Connection: close` declaring the fallback §6.1 allows.
    /// Length is then determined by "reading the connection until it is closed by the server" while
    /// the message says nothing about closing — a body with no declared end.
    NonChunkedFinalCoding { te: String },
}

impl FramingDefect {
    /// The advisory sentence. Kept in one place so the emitter, the tests and the docs quote the
    /// same restriction: precondition observed, no desync attempted, no desync claimed.
    pub fn detail(&self) -> String {
        match self {
            FramingDefect::BothFramings { te, cl } => format!(
                "this response declares both framings at once (`Transfer-Encoding: {te}` and \
                 `Content-Length: {cl}`), which RFC 9112 §6.3 says ought to be handled as an error \
                 and is the shape that lets two hops on the path disagree about where the message \
                 ends; the ambiguity is the observation — no desync was attempted and none is \
                 claimed, and a spec-compliant intermediary in front of this target would have \
                 removed the conflict, so this check's silence anywhere else proves nothing"
            ),
            FramingDefect::NonChunkedFinalCoding { te } => format!(
                "this response applies `Transfer-Encoding: {te}` without ending on `chunked` and \
                 without declaring the connection close that RFC 9112 §6.1 offers as the \
                 alternative, so §6.3 item 4 leaves its length defined only by an eventual close — \
                 an interoperability defect in how this message ends, which a second parser may \
                 resolve differently; this is an observation about framing, not a proven MUST \
                 violation beyond §6.2's, and no desync was attempted or is claimed"
            ),
        }
    }
}

/// Side signals read in the same pass, kept in one struct so that adding a fourth header (or a
/// 2xx-to-CONNECT arm keyed on the method) does not turn the loop into six loose booleans.
#[derive(Default)]
struct Extras {
    /// `Connection` names `close` somewhere: the response took §6.1's alternative to chunk-framing,
    /// so its body is legally terminated by the socket closing.
    close_declared: bool,
}

/// Pure reading of one response's framing headers. Zero cost, zero requests: the caller already
/// holds these headers.
///
/// Every input is required and none may be guessed. `method` carries the HEAD half of rule 3 (a
/// `200` to HEAD is bodyless and no status says so); the `Connection` header carries rule 2's legal
/// alternative (a non-`chunked` response that announces its close is spec-compliant). All of it
/// comes free with a response the run already holds — no extra request, no extra socket fact.
pub fn framing_defect<'a, I>(status: u16, method: &str, headers: I) -> Option<FramingDefect>
where
    I: IntoIterator,
    I::Item: Borrow<(&'a str, &'a str)>,
{
    // Exemption, §6.3 item 1: these messages are terminated by the first empty line *regardless of
    // their header fields*, so no framing in them can put two hops out of agreement about a body.
    // See rule 3 for why HEAD is keyed on the method and why 1xx/204 are silent rather than advised.
    // The crlf.rs test named in rule 3 proves the fields stay *visible* on a 204, i.e. this branch
    // is what stops a real false positive, not a dead return.
    if (100..=199).contains(&status) || status == 204 || status == 304 {
        return None;
    }
    if method.trim().eq_ignore_ascii_case("HEAD") {
        return None;
    }
    // CONNECT, §6.3 item 2: a 2xx answer "implies that the connection will become a tunnel
    // immediately after the empty line that concludes the header fields. A client MUST ignore any
    // Content-Length or Transfer-Encoding header fields received in such a message." The spec tells
    // us to discard the very fields this check reads, so an advisory built from them is a claim the
    // recipient is required not to make — and §6.1 separately forbids sending TE in such a response
    // at all, which is the other kind of sentence (an illegal header, not a boundary two hops can
    // disagree on) this code declines to report. Nothing in this repo sends CONNECT today, so this
    // arm is here to be right the day something does, not to describe current traffic.
    if method.trim().eq_ignore_ascii_case("CONNECT") && (200..=299).contains(&status) {
        return None;
    }

    // Field names are case-insensitive, and so are transfer-coding names (§7: "All transfer-coding
    // names are case-insensitive"). Whitespace is trimmed because OWS around field values is
    // ordinary. Duplicates are *collected*, not overwritten: a message may legally split a list
    // across two same-named fields (§5.2), and a check that remembers only the last one reads
    // "chunked" (clean) for `Transfer-Encoding: chunked` + `Transfer-Encoding: gzip`, which is
    // precisely the non-chunked-final shape.
    let mut te: Vec<String> = vec![];
    let mut cl: Option<String> = None;
    let mut extras = Extras::default();
    for row in headers {
        let (name, value) = *row.borrow();
        match name.trim().to_ascii_lowercase().as_str() {
            "transfer-encoding" => te.push(value.trim().to_owned()),
            "content-length" => cl = Some(value.trim().to_owned()),
            // List-valued, so every field is consulted and any element may say `close`.
            "connection" => {
                extras.close_declared |= value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("close"));
            }
            _ => {}
        }
    }
    if te.is_empty() {
        return None;
    }

    // Flatten the list(s) into codings in wire order and take the *last*: §6.3 item 4 makes that one
    // decisive. Empty items (`chunked,,gzip`) are dropped; a header naming no coding at all is not a
    // defect we can rule on.
    let codings: Vec<String> = te
        .iter()
        .flat_map(|v| v.split(','))
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let te_joined = te.join(", ");

    match codings.last().map(String::as_str) {
        // Final coding is chunked: the body is self-delimiting, so the only remaining disagreement
        // risk is a Content-Length a different hop may honour instead. §6.2 forbids sending the two
        // in one message at all.
        Some("chunked") => cl.map(|cl| FramingDefect::BothFramings { te: te_joined, cl }),
        // Not chunked, and no close declared, so nothing says where this ends. §6.3 item 4: read
        // until someone closes. That is the finding.
        Some(_) if !extras.close_declared => {
            Some(FramingDefect::NonChunkedFinalCoding { te: te_joined })
        }
        // Not chunked but the close IS declared: legal close-delimited framing under §6.1's second
        // option, and reporting it would be reporting a healthy server. Silence, here and only here,
        // is the correct answer.
        Some(_) => None,
        // `Transfer-Encoding:` naming no coding. Stay silent: with no coding named there is no
        // framing rule we can say was selected, and an advisory must not rest on our own guess.
        // (Genuinely unparsable framing never reaches here — hyper rejects the message outright,
        // measured in the crlf.rs test — so this arm is only about *legal* but contentless values.)
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defect(rows: &[(&str, &str)]) -> Option<FramingDefect> {
        framing_defect(200, "GET", rows)
    }

    #[test]
    fn both_framings_on_one_response_is_reported_whichever_order_they_arrive_in() {
        let both = defect(&[("transfer-encoding", "chunked"), ("content-length", "5")]);
        assert!(matches!(both, Some(FramingDefect::BothFramings { .. })));
        assert_eq!(
            defect(&[("content-length", "5"), ("transfer-encoding", "chunked")]),
            both,
            "framing is a property of the message, not of header order"
        );
        let d = both.unwrap().detail();
        for phrase in [
            "ought to be handled as an error",
            "no desync was attempted and none is claimed",
            "proves nothing",
        ] {
            assert!(
                d.contains(phrase),
                "the advisory must restrict itself; missing {phrase:?}: {d}"
            );
        }
    }

    #[test]
    fn one_framing_alone_is_silent() {
        // The corpus's ordinary responses. If either of these advices, every graded suite lights up
        // on a healthy server and the class is worthless.
        assert_eq!(defect(&[("transfer-encoding", "chunked")]), None);
        assert_eq!(defect(&[("content-length", "5")]), None);
        assert_eq!(defect(&[("content-type", "text/html")]), None);
    }

    #[test]
    fn a_non_chunked_final_coding_is_reported_even_without_a_length() {
        // §6.3 item 4: not self-delimiting. The *last* coding wins, so `gzip` after `chunked` is
        // the defect while `gzip` before `chunked` is not.
        assert!(matches!(
            defect(&[("transfer-encoding", "chunked, gzip")]),
            Some(FramingDefect::NonChunkedFinalCoding { .. })
        ));
        assert_eq!(defect(&[("transfer-encoding", "gzip, chunked")]), None);
        // The advisory text must own its own qualifier: it may only claim the *conjunction*
        // (no chunked, no declared close) that §6.1 leaves no legal reading for. A detail string
        // that drops it is a claim about a single header, which is a claim §6.1 does not support.
        let detail = defect(&[("transfer-encoding", "identity")])
            .unwrap()
            .detail();
        for phrase in [
            "without declaring the connection close",
            "no desync was attempted or is claimed",
        ] {
            assert!(
                detail.contains(phrase),
                "detail missing {phrase:?}: {detail}"
            );
        }
    }

    #[test]
    fn case_and_whitespace_never_change_the_verdict() {
        let want = defect(&[("transfer-encoding", "chunked"), ("content-length", "5")]);
        let odd = defect(&[
            ("TRANSFER-ENCODING", "  Chunked  "),
            ("Content-Length", " 5 "),
        ]);
        // Same *verdict*, because field names and coding names are case-insensitive and OWS around
        // a value is ordinary. Deliberately NOT `assert_eq!(want, odd)`: the evidence keeps the
        // bytes as received (`Chunked`, not our lower-cased guess), which is what makes the advisory
        // quotable against a capture. So compare the kind and the trimmed payloads, not the enum.
        match (&want, &odd) {
            (
                Some(FramingDefect::BothFramings { te, cl }),
                Some(FramingDefect::BothFramings { te: te2, cl: cl2 }),
            ) => {
                assert_eq!(te.to_ascii_lowercase(), te2.trim().to_ascii_lowercase());
                assert_eq!(cl.as_str(), cl2.trim());
                assert_eq!(
                    te2, "Chunked",
                    "the advisory quotes the wire value verbatim, not a normalised echo"
                );
            }
            other => panic!("both must be the same advisory kind: {other:?}"),
        }
        assert_eq!(
            defect(&[("transfer-encoding", "CHUNKED")]),
            None,
            "an upper-case chunked must not be read as an unknown coding -> false advisory"
        );
    }

    #[test]
    fn a_list_split_across_two_fields_is_still_one_list() {
        // RFC 9112 §5.2 allows this shape, so remembering only the last field would report
        // "chunked" (clean) for a message whose final coding is actually gzip.
        assert!(matches!(
            defect(&[
                ("transfer-encoding", "chunked"),
                ("transfer-encoding", "gzip")
            ]),
            Some(FramingDefect::NonChunkedFinalCoding { .. })
        ));
        // ...and the reverse stays in the length-conflict family: chunked last, split or not.
        assert!(matches!(
            defect(&[
                ("transfer-encoding", "gzip"),
                ("transfer-encoding", "chunked"),
                ("content-length", "9")
            ]),
            Some(FramingDefect::BothFramings { .. })
        ));
    }

    #[test]
    fn status_codes_without_a_body_are_exempt_even_when_both_framings_are_present() {
        // §6.3 item 1: always terminated by the first empty line. §6.1 explicitly permits TE on a
        // 304. Firing here is the class's canonical false positive, and crlf.rs proves the fields
        // are visible on a 204 — so this arm is load-bearing, not decoration.
        let rows = [("transfer-encoding", "chunked"), ("content-length", "17")];
        let headers = rows.as_slice();
        for status in [100u16, 101, 199, 204, 304] {
            assert_eq!(
                framing_defect(status, "GET", headers),
                None,
                "HTTP {status} has no body for a framing to contradict"
            );
        }
        // and the exemption stops exactly where the spec's list stops: 200/206/404/500 carry
        // bodies, so a framing that contradicts one is a real observation.
        assert!(framing_defect(200, "GET", headers).is_some());
        assert!(framing_defect(206, "GET", headers).is_some());
        assert!(framing_defect(404, "GET", headers).is_some());
        assert!(framing_defect(500, "GET", headers).is_some());
        // 205 is deliberately NOT exempt, which is a place where this check and one other
        // implementation of the same parser part ways: smugglex (`http.rs:699`) folds 101/204/205/
        // 304 together when deciding whether to wait for a body at all. For an *advisory* the list
        // is RFC 9112 §6.3 item 1's, which names only 1xx/204/304 — and 205 needs different
        // treatment than those, because [HTTP] §15.3.6 says "a server MUST NOT generate content in a
        // 205 response" while §6.3 still applies framing rules to it. So a length on a 205
        // contradicts a body that is forbidden to exist, which is exactly a framing claim; skipping
        // it would hide a real defect. (101 is exempt here because it is 1xx; smugglex lists it
        // separately only because its concern is socket waiting, not wording.)
        assert!(framing_defect(205, "GET", headers).is_some());
    }

    #[test]
    fn a_repeated_content_length_reads_as_the_lenient_one() {
        // Two identical lengths is what a compliant hop forwards; two *different* ones never get
        // here at all, because the transport refuses the message outright (measured in
        // attacks/crlf.rs). So the shape this function actually sees duplicates in is `5` and `5`,
        // and the value it quotes must be the *last* one -- what a lenient reader that overwrites on
        // each occurrence ends up honouring. Pinning "last" also stops the two sides of a
        // disagreement being quoted as if they were one.
        let d = defect(&[
            ("transfer-encoding", "chunked"),
            ("content-length", "5"),
            ("content-length", "6"),
        ]);
        match d {
            Some(FramingDefect::BothFramings { cl, .. }) => {
                assert_eq!(cl, "6", "the last declared length is the lenient reading");
            }
            other => panic!("two lengths with chunked is still the length conflict: {other:?}"),
        }
        // One length alone is quoted unchanged, so the duplicate arm is not just echoing a default.
        match defect(&[("transfer-encoding", "chunked"), ("content-length", "5")]) {
            Some(FramingDefect::BothFramings { cl, .. }) => assert_eq!(cl, "5"),
            other => panic!("expected the length conflict: {other:?}"),
        }
    }

    #[test]
    fn a_head_response_is_exempt_because_the_method_not_the_status_makes_it_bodyless() {
        // §6.3 item 1 names "any response to a HEAD request" alongside 1xx/204/304, and a HEAD
        // answer usually carries `Content-Length` with status 200 -- so this exemption cannot be
        // derived from the status. Every one of these rows would advise on ordinary traffic.
        let rows = [("transfer-encoding", "chunked"), ("content-length", "17")];
        for status in [200u16, 204, 206, 301, 404] {
            assert_eq!(
                framing_defect(status, "HEAD", rows.as_slice()),
                None,
                "a HEAD response ends at the empty line whatever its status"
            );
        }
        // Method matching is case-insensitive and whitespace-tolerant like a field name.
        assert_eq!(framing_defect(200, " head ", rows.as_slice()), None);
        // and a GET with the same headers is *not* exempt -- otherwise the arm above is just `None`
        // for everything and the class tests nothing.
        assert!(framing_defect(200, "GET", rows.as_slice()).is_some());
        assert!(framing_defect(200, "POST", rows.as_slice()).is_some());
    }

    #[test]
    fn a_successful_connect_response_reports_nothing_because_spec_tells_us_to_ignore_the_fields() {
        // §6.3 item 2 makes a client *discard* CL and TE on a 2xx-to-CONNECT, so any advisory read
        // off them is a claim the spec forbids. 4xx/5xx CONNECT answers are not tunnels and stay
        // eligible, so this cannot be a method-shaped blanket exemption.
        let rows = [("transfer-encoding", "chunked"), ("content-length", "40")];
        for status in [200u16, 201, 299] {
            assert_eq!(
                framing_defect(status, "CONNECT", rows.as_slice()),
                None,
                "HTTP {status} to CONNECT is a tunnel; §6.3 item 2 says ignore both fields"
            );
        }
        for status in [400u16, 407, 500] {
            assert!(
                framing_defect(status, "CONNECT", rows.as_slice()).is_some(),
                "HTTP {status} to CONNECT never became a tunnel, so the framing is still a claim"
            );
        }
    }

    #[test]
    fn a_non_chunked_response_that_declares_its_close_is_legal_and_silent() {
        // §6.1: "the sender MUST **either** apply chunked as the final transfer coding **or**
        // terminate the message by closing the connection." A response taking the second option is
        // compliant, so this arm is what keeps rule 2 from reporting healthy servers. Its inputs are
        // real: measured against a loopback fixture, reqwest and this repo's raw transport both
        // surface `connection: close`, so judge sees the qualifier it needs.
        for close in ["close", "Close", " keep-alive , close ", "CLOSE"] {
            assert_eq!(
                defect(&[("transfer-encoding", "gzip"), ("connection", close),]),
                None,
                "`Connection: {close}` declares the close §6.1 allows as an alternative to chunking"
            );
        }
        // and the pair that makes it a defect again: same coding, no close anywhere.
        assert!(matches!(
            defect(&[("transfer-encoding", "gzip"), ("connection", "keep-alive"),]),
            Some(FramingDefect::NonChunkedFinalCoding { .. })
        ));
        // Tokens, not substrings, for the same reason `unchunked` is not `chunked`: §9.6 makes
        // `Connection` a comma list of *option tokens* and tells a recipient to ignore the ones it
        // does not implement. `proxy-close` is an unrecognised extension option, not a declaration,
        // and letting it silence rule 2 would let any header whose value happens to contain the word
        // "close" hide a body with no end. Substring matching points the wrong way here: it errs
        // toward silence, which is the direction that loses a real finding.
        for not_close in ["proxy-close", "closed", "do-not-close", "close2"] {
            assert!(
                matches!(
                    defect(&[("transfer-encoding", "gzip"), ("connection", not_close),]),
                    Some(FramingDefect::NonChunkedFinalCoding { .. })
                ),
                "`Connection: {not_close}` is an extension option, not the `close` token"
            );
        }
        // The rule 1 half is NOT weakened by the close: `Connection: close` does not make TE+CL
        // legal -- §6.2 still forbids them in one message -- so it must not silence that arm.
        assert!(matches!(
            defect(&[
                ("transfer-encoding", "chunked"),
                ("content-length", "5"),
                ("connection", "close"),
            ]),
            Some(FramingDefect::BothFramings { .. })
        ));
    }

    #[test]
    fn a_coding_that_merely_contains_the_word_chunked_is_not_chunked() {
        // The substring trap: an independent implementation of this same parser (smugglex
        // `detect_framing`, src/http.rs "requires chunked transfer coding token") calls out
        // `Transfer-Encoding: unchunked` as unsafe if framing is decided by substring matching, and
        // treats it as read-to-close. We agree by construction -- codings are compared as whole
        // tokens -- and the trap has to stay pinned, because substring matching here advises
        // "clean" on a message no conformant reader can delimit.
        assert!(matches!(
            defect(&[("transfer-encoding", "unchunked")]),
            Some(FramingDefect::NonChunkedFinalCoding { .. })
        ));
        assert!(matches!(
            defect(&[("transfer-encoding", "chunked-ish, xchunked")]),
            Some(FramingDefect::NonChunkedFinalCoding { .. })
        ));
        // ...while the real token is still recognised in the same file's terms.
        assert_eq!(defect(&[("transfer-encoding", "chunked")]), None);
    }

    #[test]
    fn a_header_naming_no_coding_is_left_alone() {
        // No coding named => no framing rule selected => no claim available. Silence here is the
        // honest answer, not a missed detection.
        assert_eq!(defect(&[("transfer-encoding", "")]), None);
        assert_eq!(defect(&[("transfer-encoding", ", ,")]), None);
        assert_eq!(
            defect(&[("transfer-encoding", " , "), ("content-length", "3")]),
            None,
            "we do not invent a framing the target did not declare"
        );
    }
}
