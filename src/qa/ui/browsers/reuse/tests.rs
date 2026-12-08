//! Unit tests for CDP detection: parsing, precedence and the safety limits. Pure — no network, no
//! browser, no filesystem.

use super::*;
use crate::qa::ui::browsers::reuse::looks_like_default_profile;
use crate::qa::ui::browsers::reuse::{CdpEndpoint, Reuse};

fn version_doc(browser: &str) -> String {
    format!(
        r#"{{"Browser":"{browser}","Protocol-Version":"1.3","webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/abc"}}"#
    )
}

fn endpoint(url: &str, detected: bool) -> CdpEndpoint {
    CdpEndpoint {
        url: url.into(),
        browser: Some("Chrome".into()),
        version: Some("141.0.0.0".into()),
        detected,
        default_profile: false,
    }
}

#[test]
fn browser_self_description_is_named_not_guessed() {
    assert_eq!(
        parse_browser_field("Chrome/141.0.0.0"),
        (Some("Chrome".into()), Some("141.0.0.0".into()))
    );
    assert_eq!(
        parse_browser_field("Edg/141.0.3537.85"),
        (Some("Edge".into()), Some("141.0.3537.85".into()))
    );
    assert_eq!(
        parse_browser_field("Chromium/120.0.6099.109"),
        (Some("Chromium".into()), Some("120.0.6099.109".into()))
    );
    assert_eq!(
        parse_browser_field("HeadlessChrome/120.0.0.0"),
        (Some("Headless Chrome".into()), Some("120.0.0.0".into()))
    );
    // An unfamiliar build reports the name it claimed, never a guessed "Chrome".
    assert_eq!(
        parse_browser_field("FooBrowser/9.9"),
        (Some("FooBrowser".into()), Some("9.9".into()))
    );
    assert_eq!(parse_browser_field(""), (None, None));
    assert_eq!(parse_browser_field("Chrome"), (None, None));
    assert_eq!(parse_browser_field("Chrome/"), (None, None));
    assert_eq!(parse_browser_field("/141.0.0.0"), (None, None));
}

#[test]
fn a_port_only_counts_as_a_browser_when_it_returns_a_version_document() {
    let ep = parse_json_version(&version_doc("Chrome/141.0.0.0")).unwrap();
    assert_eq!(ep.browser.as_deref(), Some("Chrome"));
    assert_eq!(ep.version.as_deref(), Some("141.0.0.0"));
    assert!(ep.detected);
    assert!(!ep.default_profile);
    assert!(ep.url.is_empty(), "the probe fills the url in");
    // Not CDP: an HTML page, an unrelated JSON blob, a missing or blank socket url.
    assert_eq!(parse_json_version("<html>hi</html>"), None);
    assert_eq!(parse_json_version(""), None);
    assert_eq!(parse_json_version("{}"), None);
    assert_eq!(parse_json_version(r#"{"Browser":"Chrome/1"}"#), None);
    assert_eq!(parse_json_version(r#"{"webSocketDebuggerUrl":""}"#), None);
    // Valid document, unnamed product: still an endpoint, and this parse leaves the browser unknown.
    let anon = parse_json_version(r#"{"webSocketDebuggerUrl":"ws://x/y"}"#).unwrap();
    assert_eq!(anon.browser, None);
    assert_eq!(anon.label(), "a Chromium-based browser");
}

#[test]
fn devtools_active_port_contents_parse_or_are_ignored() {
    let ep = parse_devtools_active_port("9222\n/devtools/browser/6f1d-abc\n", false).unwrap();
    assert_eq!(ep.url, "http://localhost:9222");
    assert!(ep.detected);
    assert!(!ep.default_profile);
    assert!(ep.browser.is_none(), "the file never names the browser");
    // Stale or malformed files must never become attach attempts.
    assert_eq!(parse_devtools_active_port("", false), None);
    assert_eq!(parse_devtools_active_port("   \n  ", false), None);
    assert_eq!(
        parse_devtools_active_port("notaport\n/devtools/browser/x", false),
        None
    );
    // Out of the debug range, including the ports that must never be probed over plain HTTP.
    assert_eq!(
        parse_devtools_active_port("80\n/devtools/browser/x", false),
        None
    );
    assert_eq!(
        parse_devtools_active_port("443\n/devtools/browser/x", false),
        None
    );
    assert_eq!(parse_devtools_active_port("70000\n/x", false), None);
    assert_eq!(
        parse_devtools_active_port("1\n/devtools/browser/x", false),
        None
    );
    // A target path that is not a browser endpoint is refused.
    assert_eq!(
        parse_devtools_active_port("9222\n/devtools/page/X", false),
        None
    );
    // A port with no second line still resolves: the runner asks the port for the path.
    assert_eq!(
        parse_devtools_active_port("9223", true).map(|e| (e.url, e.default_profile)),
        Some(("http://localhost:9223".into(), true))
    );
}

#[test]
fn explicit_wins_and_without_the_opt_in_nothing_is_reused() {
    let probe = |_: u16| Some(version_doc("Chrome/141.0.0.0"));
    let dirs = [PathBuf::from("/nope")];
    let none_seen: Vec<PathBuf> = Vec::new();
    // Explicit beats a discovered endpoint and is not marked as detected.
    let e = detect_with(
        Some("http://localhost:9333"),
        true,
        &dirs,
        DEFAULT_CDP_PORTS.as_ref(),
        |_| None,
        probe,
    )
    .unwrap();
    assert_eq!(e.url, "http://localhost:9333");
    assert!(!e.detected, "an explicit endpoint was not detected");
    assert_eq!(
        e.label(),
        "a Chromium-based browser",
        "the brand is not guessed"
    );
    // An endpoint exists but nobody asked for it: nothing is reused, and no port is probed.
    let asked = std::cell::RefCell::new(Vec::new());
    let counting = |p: u16| {
        asked.borrow_mut().push(p);
        Some(version_doc("Chrome/141.0.0.0"))
    };
    assert_eq!(
        detect_with(
            None,
            false,
            &dirs,
            DEFAULT_CDP_PORTS.as_ref(),
            |_| None,
            counting
        ),
        None
    );
    assert!(
        asked.borrow().is_empty(),
        "disabled means no probing at all"
    );
    assert_eq!(
        detect_with(None, false, &none_seen, &[], |_| None, probe),
        None,
        "an opt-in-off run never reuses"
    );
    // Opted in and nothing answered -> None, which detect() reports as RequestedNotFound.
    assert_eq!(
        detect_with(None, true, &none_seen, &[], |_| None, |_| None),
        None
    );
    // Opted in and something answered -> the endpoint, marked as detected. A bare port probe
    // cannot tell which profile that browser is using, so it must not claim the default one.
    let found = detect_with(None, true, &dirs, &[9222], |_| None, probe).unwrap();
    assert!(found.detected);
    assert!(!found.default_profile);
}

#[test]
fn only_the_values_the_operator_means_turn_reuse_on() {
    assert!(enabled(Some("1")));
    assert!(enabled(Some(" TRUE ")));
    assert!(enabled(Some("yes")));
    assert!(enabled(Some("on")));
    assert!(!enabled(Some("0")));
    assert!(!enabled(Some("")));
    assert!(!enabled(Some("no")));
    assert!(!enabled(None));
}

#[test]
fn detection_prefers_the_profile_file_then_the_conventional_ports() {
    let dedicated = [PathBuf::from("/home/u/qa-profile")];
    // Nothing on disk, a browser on 9222.
    let ep = detect_with(
        None,
        true,
        &dedicated,
        DEFAULT_CDP_PORTS.as_ref(),
        |_| None,
        |p| (p == 9222).then(|| version_doc("Edg/141.0.0.0")),
    )
    .unwrap();
    assert_eq!(ep.url, "http://localhost:9222");
    assert_eq!(ep.browser.as_deref(), Some("Edge"));
    assert!(!ep.default_profile);

    // A live DevToolsActivePort file wins over the port probe, and a stock directory is flagged.
    let daily = [PathBuf::from("/home/u/.config/google-chrome")];
    let ep = detect_with(
        None,
        true,
        &daily,
        DEFAULT_CDP_PORTS.as_ref(),
        |_| Some("9222\n/devtools/browser/xyz\n".into()),
        |p| (p == 9222).then(|| version_doc("Chrome/141.0.0.0")),
    )
    .unwrap();
    assert!(ep.default_profile, "{ep:?}");
    assert_eq!(ep.browser.as_deref(), Some("Chrome"));

    // A Windows-style stock path is recognised too; a QA-owned directory is not.
    assert!(looks_like_default_profile(&PathBuf::from(
        r"C:\Users\u\AppData\Local\Google\Chrome\User Data"
    )));
    assert!(!looks_like_default_profile(&PathBuf::from(
        r"C:\readyhai\cdp-profile"
    )));

    // A stale (unparseable) file is skipped, and no answer anywhere means no endpoint.
    assert_eq!(
        detect_with(
            None,
            true,
            &dedicated,
            &[9222],
            |_| Some("99999 stale\n".into()),
            |_| None
        ),
        None
    );
    // A file whose port never answers is still an endpoint: Playwright asks it for the path.
    let ep = detect_with(
        None,
        true,
        &dedicated,
        &[],
        |_| Some("9222\n/devtools/browser/xyz\n".into()),
        |_| None,
    )
    .unwrap();
    assert_eq!(ep.url, "http://localhost:9222");
    assert_eq!(ep.browser, None, "unknown, and disclosed as unknown");
}

#[test]
fn detection_is_inert_without_the_opt_in_or_with_an_explicit_url() {
    let dirs = [PathBuf::from("/home/u/.config/google-chrome")];
    let looked = std::cell::Cell::new(false);
    let peek = |_| {
        looked.set(true);
        Some("9222\n/devtools/browser/xyz\n".into())
    };
    let off = detect_with(None, false, &dirs, DEFAULT_CDP_PORTS.as_ref(), peek, |_| {
        None
    });
    assert_eq!(off, None);
    assert!(!looked.get(), "nothing is read without the opt-in");

    // An explicit URL wins before anything is looked at, even with the opt-in off.
    let e = detect_with(
        Some("http://localhost:9222"),
        false,
        &dirs,
        DEFAULT_CDP_PORTS.as_ref(),
        peek,
        |_| None,
    )
    .unwrap();
    assert!(!e.detected);
    assert!(!looked.get());
    // A refused scheme is not an endpoint, and detection is not consulted for it either: the runner
    // is never handed a URL whose scheme it cannot validate.
    assert_eq!(
        detect_with(
            Some("file:///etc/passwd"),
            false,
            &dirs,
            DEFAULT_CDP_PORTS.as_ref(),
            |_| None,
            |_| None
        ),
        None
    );
}

#[test]
fn a_probe_only_ever_addresses_localhost_debug_ports() {
    let asked = std::cell::RefCell::new(Vec::<u16>::new());
    let ep = probe_ports(&scan_ports(&[5000]), |p| {
        asked.borrow_mut().push(p);
        None
    });
    assert_eq!(ep, None);
    assert_eq!(*asked.borrow(), vec![9222, 9223, 9229, 9333, 5000]);
    // The first valid answer wins, and a non-CDP answer is passed over rather than trusted.
    let ep = probe_ports(&[9222, 9223], |p| match p {
        9222 => Some("<html>not a browser</html>".into()),
        9223 => Some(version_doc("Brave/1.2.3")),
        _ => None,
    })
    .unwrap();
    assert_eq!(ep.url, "http://localhost:9223");
    assert_eq!(ep.browser.as_deref(), Some("Brave"));
    // A document with no Browser field is Chromium, which is all the port can prove.
    let ep = probe_ports(&[9222], |_| {
        Some(r#"{"webSocketDebuggerUrl":"ws://x/y"}"#.to_string())
    })
    .unwrap();
    assert_eq!(ep.browser.as_deref(), Some("Chromium"));
}

#[test]
fn the_port_list_keeps_the_conventional_set_and_drops_junk() {
    assert_eq!(
        DEFAULT_CDP_PORTS[0], 9222,
        "the documented port is probed first"
    );
    assert_eq!(
        scan_ports(&[40000, 9333, 25, 443]),
        vec![9222, 9223, 9229, 9333]
    );
    assert_eq!(parse_ports_input(" 9333, 40000 nope 25 "), vec![9333]);
    assert_eq!(parse_ports_input(" 80, 40000 nope 25 "), Vec::<u16>::new());
    assert_eq!(
        scan_ports(&parse_ports_input("9333 5000")),
        vec![9222, 9223, 9229, 9333, 5000]
    );
    // A typo can never widen the scan onto a service port.
    assert!(!valid_debug_port(80));
    assert!(!valid_debug_port(443));
    assert!(!valid_debug_port(8080));
    assert!(valid_debug_port(9222));
}

#[test]
fn a_refused_endpoint_is_admitted_rather_than_silently_dropped() {
    let ep = || Some(endpoint("http://localhost:9222", true));
    // Asked for by URL and it answered.
    assert!(matches!(outcome(true, false, ep()), Reuse::Attached(_)));
    // Asked for (READYHAI_CDP_URL held a non-http scheme, so cdp_url refused it) and nothing
    // attached: that is "requested, did not happen", not a normal run.
    assert!(matches!(
        outcome(true, false, None),
        Reuse::RequestedNotFound
    ));
    assert!(matches!(
        outcome(true, true, None),
        Reuse::RequestedNotFound
    ));
    // Opt-in only, nothing answered.
    assert!(matches!(
        outcome(false, true, None),
        Reuse::RequestedNotFound
    ));
    // Nobody asked for anything.
    assert!(matches!(outcome(false, false, None), Reuse::Off));
}

#[test]
fn reuse_reports_whether_anything_was_attached() {
    // "Did not try" and "tried, nothing answered" both expose no endpoint: neither may be read as
    // an attached run, so the variant is what carries that, not the absence of a URL.
    assert!(!matches!(Reuse::Off, Reuse::Attached(_)));
    assert!(!matches!(Reuse::RequestedNotFound, Reuse::Attached(_)));
    assert_eq!(Reuse::Off.endpoint(), None);
    assert_eq!(Reuse::RequestedNotFound.endpoint(), None);
    let r = Reuse::Attached(endpoint("http://localhost:9222", true));
    assert!(matches!(r, Reuse::Attached(_)));
    assert_eq!(
        r.endpoint().map(|e| e.url.as_str()),
        Some("http://localhost:9222")
    );
}

#[test]
fn http_probes_refuse_anything_that_is_not_a_debug_port() {
    // Nothing leaves the process for these: the port is refused before a socket is opened.
    assert_eq!(http_json_version(80), None);
    assert_eq!(http_json_version(443), None);
    assert_eq!(http_json_version(8080), None);
    assert_eq!(http_json_version(1), None);
    // A valid port with nothing listening answers None instead of panicking.
    assert_eq!(http_json_version(9998), None);
}
