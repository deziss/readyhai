//! Soft-404 calibration: how does the target answer a path that cannot exist?
//!
//! Many SPAs and "friendly" servers answer 200 (the app shell, a custom not-found page, the login
//! page) for any path. Such a response says nothing about whether a route exists, so discovery
//! asks for three random paths first, fingerprints the answers (status, length, hash of the
//! normalised visible text) and flags every later response that matches as a catch-all.
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

use super::{Fetched, fetch};
use crate::agent::budget::RunBudget;
use crate::agent::types::Soft404Fingerprint;

/// Calibration (and sensitive-file probe) bodies are read up to this size. It predates
/// [`FINGERPRINT_WINDOW`]; what the window now requires of it is only that it be at least
/// `CRAWL_BODY_CAP`, so that these bodies always carry the whole fingerprint prefix.
pub(super) const CALIBRATION_BODY_CAP: usize = 1024 * 1024;

/// The prefix of a body a fingerprint may look at, and the length a fingerprint may report.
///
/// Soft-404 matching compares a fingerprint taken here (calibration and sensitive-file probes fetch
/// at [`CALIBRATION_BODY_CAP`] = 1 MiB) against one taken by the crawler, whose route bodies were
/// read at `crawler::CRAWL_BODY_CAP` = 256 KiB. Installment 16's rule again — a quantity measured
/// under one read bound may only be compared under the same bound — applied inside `fingerprint`
/// instead of by making every fetcher agree, because the 256 KiB crawl cap is a deliberate crawl
/// cost, not an accident to undo. The window is the *smaller* cap, minus slack.
///
/// The slack keeps the window edge clear of the truncation artifact at the end of the crawler's
/// read. A byte-capped read put through `from_utf8_lossy` can replace an incomplete trailing
/// character with a 3-byte U+FFFD, making the string up to 2 bytes *longer* than the cap (a split
/// 2-byte character) and never shorter than it; the replacement therefore sits somewhere in the
/// last ~5 bytes. Cut below that region and both sides walk back to a character boundary in the
/// *same* original bytes, so they land on the same index and hash the same text; cut inside it and
/// one side sees a replacement the other cannot, the two hashes differ, and a single template
/// hashes as two pages (the `>=` lesson from installment 18, in a new place). An exhaustive check
/// over 2-, 3- and 4-byte characters at the cut says any slack of 1 byte or more works; 8 is the
/// margin, and it is well below the smallest real template difference `len_close` would treat as
/// the same page.
///
/// Without the window at all, one blanket page longer than 256 KiB hashes differently on the two
/// sides (the crawler's view is missing what the crawler could not see), `matches` answers false,
/// and the catch-all is recorded as a live route: a discovery false positive paid for with real
/// exploitation attempts. Pinned by
/// `one_template_is_still_one_fingerprint_when_the_two_sides_read_different_amounts`.
pub(super) const FINGERPRINT_WINDOW: usize = super::crawler::CRAWL_BODY_CAP - 8;

// What the window demands of the fetch caps, checked by the compiler rather than by a test: the
// calibration side must always have read *past* the window (a calibration body cut shorter than
// the window would make one side hash bytes the other never saw), and the window must be a sane
// cut. A const assertion fails the build, which is strictly earlier and louder than any test.
const _: () = assert!(CALIBRATION_BODY_CAP >= super::crawler::CRAWL_BODY_CAP);
const _: () = assert!(FINGERPRINT_WINDOW > 0 && FINGERPRINT_WINDOW < CALIBRATION_BODY_CAP);

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

/// The text a visitor would read: scripts, styles, comments and tags removed, whitespace collapsed,
/// the requested path, numbers and long hex tokens (ids, hashes, nonces, timestamps) dropped, so
/// two answers of the same template compare equal whatever the request or the clock was.
pub fn normalise_text(body: &str, path: &str) -> String {
    static SCRIPT: OnceLock<Regex> = OnceLock::new();
    static STYLE: OnceLock<Regex> = OnceLock::new();
    static OPEN_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static COMMENT: OnceLock<Regex> = OnceLock::new();
    static TAG: OnceLock<Regex> = OnceLock::new();
    static HEX: OnceLock<Regex> = OnceLock::new();
    static DIGITS: OnceLock<Regex> = OnceLock::new();
    let mut s = re(&SCRIPT, r"(?is)<script\b[^>]*>.*?</script\s*>")
        .replace_all(body, " ")
        .into_owned();
    s = re(&STYLE, r"(?is)<style\b[^>]*>.*?</style\s*>")
        .replace_all(&s, " ")
        .into_owned();
    // a script cut off by the body cap would otherwise leak its source into the text
    s = re(&OPEN_SCRIPT, r"(?is)<(?:script|style)\b.*$")
        .replace_all(&s, " ")
        .into_owned();
    s = re(&COMMENT, r"(?s)<!--.*?-->")
        .replace_all(&s, " ")
        .into_owned();
    s = re(&TAG, r"<[^>]*>").replace_all(&s, " ").into_owned();
    let p = path.split(['?', '#']).next().unwrap_or("");
    if p.len() > 1 {
        s = s.replace(p, " ");
        if let Some(last) = p.rsplit('/').find(|x| x.len() > 2) {
            s = s.replace(last, " ");
        }
    }
    s = re(&HEX, r"\b[0-9a-fA-F]{8,}\b")
        .replace_all(&s, " ")
        .into_owned();
    s = re(&DIGITS, r"[0-9]+").replace_all(&s, " ").into_owned();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Fingerprint of one answer: `status` is the status the server answered with (the first hop of
/// a redirect). The text and length are those of the final body **up to
/// [`FINGERPRINT_WINDOW`]**: for an answer longer than the window, `text_hash` covers only the
/// window and `len` reports the window, not the document. Both sides of every comparison are taken
/// the same way, which is what makes them comparable (`two_pages_that_agree_through_the_window_and_
/// differ_past_it_are_indistinguishable_by_design` states the limit this buys and pays).
pub fn fingerprint(status: u16, body: &str, path: &str) -> Option<Soft404Fingerprint> {
    // Only the shared window can be compared across two views of one document (see
    // `FINGERPRINT_WINDOW`). Clipped by character, never `&body[..n]` — a byte slice at the window
    // edge inside a multibyte character is exactly the panic installment 18 closed in
    // `oracle/probes.rs`, and this one would run on every crawled page.
    let mut cut = body.len().min(FINGERPRINT_WINDOW);
    while cut > 0 && !body.is_char_boundary(cut) {
        cut -= 1;
    }
    let text = normalise_text(&body[..cut], path);
    // `None`, not a hash, when the window holds nothing a visitor could read. The window is what
    // both sides of a comparison can see, so it is also what `matches` must lean on entirely:
    // above the window `len_close` cannot discriminate (both sides report the same clipped length)
    // and `text_hash` is all that is left. `normalise_text` deletes scripts, styles, comments and
    // tags -- and everything from an unclosed `<script` to the end of the body, which is what a
    // byte-capped read of a real SPA bundle looks like. So a large answer whose visible text
    // begins past the window normalises to the empty string, sha256 of the empty string is one
    // fixed value (measured: `e3b0c442`), and every such answer on the internet shares one
    // `text_hash`. Hashing it anyway would therefore declare a generic shell bundle and a real
    // checkout page to be the same page, and the direction of that error is the unforgivable one:
    // a route marked catch-all is dropped from the crawl, from planning and from every attack that
    // filters on it, silently, forever. An answer we cannot see the face of is recorded as
    // unknown -- the same refusal `consensus` already makes when the samples disagree.
    if text.is_empty() {
        return None;
    }
    let digest = Sha256::digest(text.as_bytes());
    Some(Soft404Fingerprint {
        status,
        len: cut,
        text_hash: hex::encode(&digest[..8]),
    })
}

/// Two lengths are the same page when they differ by at most 5% (or a few bytes, for tiny bodies).
fn len_close(a: usize, b: usize) -> bool {
    let (lo, hi) = (a.min(b), a.max(b));
    let diff = hi - lo;
    diff <= 8 || diff * 20 <= hi
}

/// Does `other` look like the calibrated not-found answer?
pub fn matches(cal: &Soft404Fingerprint, other: &Soft404Fingerprint) -> bool {
    cal.status == other.status && cal.text_hash == other.text_hash && len_close(cal.len, other.len)
}

/// The fingerprint a fetched answer for `path` has.
pub(super) fn of_fetched(f: &Fetched, path: &str) -> Option<Soft404Fingerprint> {
    fingerprint(f.status, &f.body, path)
}

/// Pick the fingerprint at least two of the samples agree on (None: they all differ, so the
/// target's not-found answer is not stable enough to compare against).
pub fn consensus(samples: &[Soft404Fingerprint]) -> Option<Soft404Fingerprint> {
    samples
        .iter()
        .find(|a| samples.iter().filter(|b| matches(a, b)).count() >= 2)
        .cloned()
}

fn random_hex(bytes: usize) -> String {
    (0..bytes)
        .map(|_| format!("{:02x}", rand::random::<u8>()))
        .collect()
}

/// Three random paths that cannot exist: a root-level one, a second one, and a nested one (some
/// routers treat the nested case differently). Prefixed so a human reading logs knows why.
pub fn random_paths() -> [String; 3] {
    [
        format!("/rh{}", random_hex(8)),
        format!("/rh{}", random_hex(8)),
        format!("/rh{}/rh{}", random_hex(6), random_hex(6)),
    ]
}

/// Ask the target for three random paths. Returns the fingerprint of its not-found answer (None
/// when it could not be established -- including when the answers carry no visible text inside
/// [`FINGERPRINT_WINDOW`], which says nothing about how the target treats a missing path) and the
/// notes to report.
pub(super) fn calibrate(
    cl: &reqwest::blocking::Client,
    base: &str,
    host: &str,
    budget: &mut RunBudget,
) -> (Option<Soft404Fingerprint>, Vec<String>) {
    let mut samples = vec![];
    let mut notes = vec![];
    for path in random_paths() {
        match fetch(
            cl,
            &format!("{base}{path}"),
            host,
            budget,
            CALIBRATION_BODY_CAP,
        ) {
            Ok(f) => match of_fetched(&f, &path) {
                Some(fp) => samples.push(fp),
                // an answer with nothing readable inside the fingerprint window: no sample, and a
                // note, because "calibration skipped" would otherwise look like a dead target
                None => notes.push(format!(
                    "soft-404: {path} answered with no visible text inside the fingerprint window \
                     (beyond {} bytes); it cannot be compared against anything",
                    FINGERPRINT_WINDOW
                )),
            },
            Err(_) => {
                if budget.stopped().is_some() {
                    break;
                }
            }
        }
    }
    if samples.len() < 2 {
        notes.push(
            "soft-404 calibration skipped: the target did not answer the random paths".into(),
        );
        return (None, notes);
    }
    match consensus(&samples) {
        Some(fp) => {
            let note = if matches!(fp.status, 404 | 410) {
                format!(
                    "soft-404 calibration: unknown paths answer HTTP {} (no catch-all)",
                    fp.status
                )
            } else {
                format!(
                    "soft-404 calibration: unknown paths answer HTTP {} with one fixed page (catch-all); \
                     responses identical to it are not counted as routes",
                    fp.status
                )
            };
            notes.push(note);
            (Some(fp), notes)
        }
        None => {
            notes.push(
                "soft-404 calibration: the answers to random paths differ from each other, so catch-all detection is off"
                    .into(),
            );
            (None, notes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fingerprint of a body that carries visible text (every fixture here does, except the one
    /// test that pins the refusal). A `None` from this helper is a loud failure, not a silent one.
    fn visible(status: u16, body: &str, path: &str) -> Soft404Fingerprint {
        fingerprint(status, body, path)
            .expect("fixture: the window must hold visible text, else there is nothing to compare")
    }

    const SHELL: &str = r#"<!DOCTYPE html><html><head><title>App</title>
        <script nonce="a1b2c3d4e5f60718">window.__BOOT={"t":1730000000}</script><style>body{margin:0}</style></head>
        <body><!-- build 4412 --><div id="root">Loading&hellip;</div><script src="/static/app.3f9a1c7e5d2b.js"></script></body></html>"#;

    #[test]
    fn normalise_keeps_only_what_a_visitor_reads() {
        assert_eq!(normalise_text(SHELL, "/zzz"), "App Loading&hellip;");
        // numbers, long hex tokens and the requested path do not count
        let page = "<p>Page /rh0123456789abcdef not found (error 404) at 2026-11-06 12:30:55, ref deadbeefcafe1234</p>";
        assert_eq!(
            normalise_text(page, "/rh0123456789abcdef"),
            "Page not found (error ) at - - : : , ref"
        );
        // a script cut off by the body cap does not leak into the text
        assert_eq!(
            normalise_text("<p>hi</p><script>var secret = 1;", "/"),
            "hi"
        );
    }

    #[test]
    fn the_same_template_matches_whatever_the_request_or_the_clock() {
        let a = visible(200, SHELL, "/rhaaaaaaaaaaaaaaaa");
        let b = visible(
            200,
            &SHELL
                .replace("1730000000", "1730009999")
                .replace("4412", "4413"),
            "/rhbbbbbbbbbbbbbbbb/rhcccccccccccc",
        );
        assert!(matches(&a, &b), "{a:?} vs {b:?}");
        // a different status is a different answer
        assert!(!matches(&a, &visible(404, SHELL, "/x")));
        // different visible text is a different page, even at the same length
        let other = SHELL.replace("Loading", "Welcome");
        assert!(!matches(&a, &visible(200, &other, "/x")));
        // the length tolerance is 5%: a page 2% longer matches, one 20% longer does not
        let long = |pad: usize| format!("{SHELL}{}", " ".repeat(pad));
        let base = visible(200, &long(0), "/x");
        assert!(matches(&base, &visible(200, &long(SHELL.len() / 50), "/x")));
        assert!(!matches(&base, &visible(200, &long(SHELL.len() / 5), "/x")));
    }

    #[test]
    fn one_template_is_still_one_fingerprint_when_the_two_sides_read_different_amounts() {
        // The live pairing this pins: calibration (and sensitive-file probes) fetch at
        // `CALIBRATION_BODY_CAP` = 1 MiB, while crawl-sourced routes arrive cut at
        // `CRAWL_BODY_CAP` = 256 KiB. Fingerprinting whatever bytes happen to be in hand made the
        // *same* blanket page hash differently once it passed the crawl cap, so `matches` returned
        // false and a soft-404 was recorded as a live route -- a discovery false positive, paid for
        // with real exploitation attempts. Both sides must be viewed through one window.
        use super::super::crawler::CRAWL_BODY_CAP;
        // Visible text continues well past the crawl cap, so the two views of this one template
        // really do differ in content, not merely in length.
        let page = format!(
            "<html><body>{}</body></html>",
            "<p>generic not found page lorem→ipsum dolor café</p>".repeat(12_000)
        );
        // The crawler's view is exactly what production produces: raw bytes to the cap, then
        // `from_utf8_lossy` (`surface::fetch` = `.take(cap).read_to_end(&mut buf)` + lossy). The
        // multibyte fixture content makes that tail a replacement char, like installment 18.
        let crawl_side_body =
            String::from_utf8_lossy(&page.as_bytes()[..CRAWL_BODY_CAP]).into_owned();
        let cut = crawl_side_body.as_str();
        assert!(
            cut.len() >= CRAWL_BODY_CAP,
            "fixture: the lossy tail must sit at/above the cap like installment 18, got {}",
            cut.len()
        );
        assert!(page.len() > CRAWL_BODY_CAP * 2, "fixture: {}", page.len());
        // The tail the crawler cannot see carries visible text, so pre-windowing the two sides
        // normalised to different strings and hashed apart. Check the *inputs*, not the
        // fingerprints, or this assertion would (correctly) flip once the window lands.
        assert_ne!(
            page.len(),
            cut.len(),
            "fixture: the two views must genuinely have read different amounts"
        );
        // Same path would not help either -- the two views are asked as different paths, which is
        // the normal case (the calibration path is invented, the matched path is a real one).
        let cal = visible(200, &page, "/rh12345678");
        let crawl_side = visible(200, cut, "/some/real/path");
        assert!(
            matches(&cal, &crawl_side),
            "one template read two ways stopped being one template (cal len {}, crawl len {})",
            cal.len,
            crawl_side.len
        );
    }

    #[test]
    fn the_fingerprint_window_never_cuts_a_multibyte_character() {
        // The installment-18 panic class, constructed rather than stumbled on: the byte at the
        // window edge is *inside* a four-byte emoji, so `&body[..W]` -- the natural way to write a
        // size window -- is `string slice` on a non-boundary and panics. That would run on every
        // crawled page above 256 KiB carrying any emoji or non-ASCII text, and a panic in discovery
        // takes the whole run, not one verdict. Determinism matters: padding is placed so the
        // straddle is exact rather than whatever the fixture's spacing happens to produce.
        let pad = FINGERPRINT_WINDOW - 3;
        // 'x', not 'a': a run of hex digits would be stripped as one long id token by
        // normalise_text, leaving the window with no visible text (which is now a refusal, and
        // would make this test fail for the wrong reason).
        let page: String = format!(
            "{}🎉{}",
            "x".repeat(pad),
            "<p>still the same generic page</p>".repeat(500)
        );
        assert!(page.is_char_boundary(pad + 4), "emoji end");
        assert!(
            !page.is_char_boundary(FINGERPRINT_WINDOW),
            "fixture: byte {} must sit inside the emoji, else this test pins nothing",
            FINGERPRINT_WINDOW
        );
        // Both sides of the real pairing: a calibration-sized read of the whole answer, and the
        // crawler's capped read. Neither may panic, and the two must still be one template.
        let whole = visible(200, &page, "/rh12345678");
        let crawl_view =
            String::from_utf8_lossy(&page.as_bytes()[..super::super::crawler::CRAWL_BODY_CAP])
                .into_owned();
        let crawled = visible(200, &crawl_view, "/a/real/path");
        assert!(
            matches(&whole, &crawled),
            "a multibyte character at the window edge split one template in two"
        );
        // And the clipped prefix is genuinely shorter than the body: the guard did not silently
        // become a no-op by clipping at the whole length.
        assert!(whole.len < page.len(), "{} vs {}", whole.len, page.len());
    }

    #[test]
    fn a_window_carrying_no_visible_text_is_not_evidence_of_anything() {
        // What the window costs, and the price of not paying it twice: once text is compared only
        // through the window, `len_close` stops discriminating (two pages above the window both
        // report `FINGERPRINT_WINDOW`), so the whole match rests on `text_hash`. `normalise_text`
        // deletes scripts, styles, comments and tags -- and everything from an *unclosed* `<script`
        // to the end of the body -- so a large document whose visitor-visible text starts past the
        // window normalises to the empty string, and sha256 of the empty string is one value
        // (measured: `e3b0c442`). Every such document then shares one `text_hash`, `matches` is
        // true for any pair of them, and a REAL page is discarded as a catch-all: a discovery false
        // negative, which -- unlike the false positive the window fixes -- drops attack surface
        // silently. Two documents of different sizes and completely different payloads:
        let big = |n: usize, payload: &str| {
            format!("<!DOCTYPE html><script>{}</script>", payload.repeat(n))
        };
        let not_found = big(8_000, "console.log('generic shell bundle');");
        let real_app = big(
            60_000,
            "function rentCalculator(a,b){return a*b+Math.random()}",
        );
        assert!(
            real_app.len() > not_found.len() * 5,
            "fixture: the two documents must be wildly different sizes, {} vs {}",
            real_app.len(),
            not_found.len()
        );
        // And their windows must genuinely carry no visible text -- otherwise this pins nothing.
        let win = |s: &str| {
            let mut cut = s.len().min(FINGERPRINT_WINDOW);
            while cut > 0 && !s.is_char_boundary(cut) {
                cut -= 1;
            }
            normalise_text(&s[..cut], "/x")
        };
        assert!(win(&not_found).is_empty(), "fixture: shell window");
        assert!(win(&real_app).is_empty(), "fixture: app window");
        // The claim under test: no visible text in the window is no evidence, so neither side can
        // be fingerprinted as anything -- not as a catch-all, and not as calibration either.
        let a = fingerprint(200, &not_found, "/rh12345678");
        let b = fingerprint(200, &real_app, "/some/real/checkout");
        assert!(
            a.is_none() && b.is_none(),
            "a window with no visible text produced a fingerprint (a={a:?} b={b:?}): every such \
             document answers the same hash, so it declared these two -- a generic shell and a real \
             checkout page -- to be one and the same page"
        );
    }

    #[test]
    fn calibration_needs_two_samples_that_agree() {
        let fp = |status: u16, text: &str| visible(status, text, "/x");
        let (a, b, c) = (
            fp(200, "<p>one</p>"),
            fp(200, "<p>one</p>"),
            fp(200, "<p>two</p>"),
        );
        assert_eq!(
            consensus(&[a.clone(), c.clone(), b.clone()]),
            Some(a.clone())
        );
        assert_eq!(consensus(&[a.clone(), c.clone()]), None);
        assert_eq!(consensus(&[]), None);
        assert_eq!(consensus(&[a.clone(), a.clone()]), Some(a));
    }

    #[test]
    fn two_pages_that_agree_through_the_window_and_differ_past_it_are_indistinguishable_by_design()
    {
        // The price of the window, pinned so it is a known limit and not a rumour. Two pages built
        // from the same long visible text are the same page as far as the fingerprint can tell, even
        // though the second one carries an entire document past the window that the first one does
        // not. `len` cannot rescue the comparison -- both report the window -- and hashing the whole
        // body would put the two sides back under different read bounds, which is the defect the
        // window exists to close. Someone who wants these two pages told apart must first make both
        // fetchers read the same amount (see `FINGERPRINT_WINDOW`); until then, this is the trade.
        let shared = "<p>invoice summary line</p>".repeat(12_000);
        assert!(
            shared.len() > FINGERPRINT_WINDOW + 4096,
            "fixture: {}",
            shared.len()
        );
        let a = format!("{shared}</html>");
        let b = format!(
            "{shared}<h1>Secret contract terms</h1><p>{}</p></html>",
            "z".repeat(64)
        );
        let (fa, fb) = (visible(200, &a, "/x"), visible(200, &b, "/x"));
        assert_eq!(fa, fb);
        assert!(matches(&fa, &fb));
    }

    #[test]
    fn the_random_paths_are_random_and_cannot_be_routes() {
        let (a, b) = (random_paths(), random_paths());
        assert_ne!(a, b);
        assert!(a.iter().all(|p| p.starts_with("/rh") && p.len() > 10));
        assert!(a[2].matches('/').count() == 2, "one nested path: {a:?}");
    }
}
