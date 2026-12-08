//! Engine-matrix, endpoint-validation and disclosure tests for the browser module.

use super::reuse::{CdpEndpoint, Reuse};
use super::*;

#[test]
fn fast_profiles_stay_chromium_only_and_deep_asks_for_all_three() {
    assert_eq!(selection(None, Profile::Quick).engines, ["chromium"]);
    assert_eq!(selection(None, Profile::Standard).engines, ["chromium"]);
    assert_eq!(
        selection(None, Profile::Deep).engines,
        ["chromium", "firefox", "webkit"]
    );
}

#[test]
fn the_env_var_overrides_the_profile_and_reports_unknown_names() {
    let s = selection(Some("Chromium, webkit ; safari"), Profile::Quick);
    assert_eq!(s.engines, ["chromium", "webkit"]);
    assert_eq!(s.rejected, ["safari"]);
    assert_eq!(
        selection(Some("chromium"), Profile::Deep).engines,
        ["chromium"]
    );
    // Nothing but unknown names still has to leave one engine running ...
    let s = selection(Some("safari, ie"), Profile::Deep);
    assert_eq!(s.engines, ["chromium"]);
    // ... and the operator is still told both names were refused, or a run that tested one
    // Chromium reads as if the matrix they asked for had run.
    assert_eq!(s.rejected, ["safari", "ie"]);
    assert!(
        note(&s, &Reuse::Off, false).contains("cannot be driven"),
        "{s:?}"
    );
}

#[test]
fn only_an_http_cdp_endpoint_is_accepted() {
    assert_eq!(cdp_url(None), None);
    assert_eq!(cdp_url(Some("  ")), None);
    assert_eq!(
        cdp_url(Some("http://localhost:9222/")),
        Some("http://localhost:9222".into())
    );
    // Not a debug endpoint: refusing beats pointing the runner at an arbitrary URL.
    assert_eq!(cdp_url(Some("file:///etc/passwd")), None);
    assert_eq!(cdp_url(Some("ws://localhost:9222")), None);
    assert_eq!(cdp_url(Some("http://")), None);
}

#[test]
fn a_host_cdp_endpoint_is_rewritten_for_the_container() {
    assert_eq!(
        cdp_url_for_container("http://localhost:9222", true),
        "http://host.docker.internal:9222"
    );
    assert_eq!(
        cdp_url_for_container("http://127.0.0.1:9222", true),
        "http://host.docker.internal:9222"
    );
    // A remote browser needs no rewrite, and neither does a non-local target run.
    assert_eq!(
        cdp_url_for_container("http://10.0.0.5:9222", true),
        "http://10.0.0.5:9222"
    );
    assert_eq!(
        cdp_url_for_container("http://localhost:9222", false),
        "http://localhost:9222"
    );
}

#[test]
fn the_note_admits_what_never_ran_and_where_chromium_came_from() {
    let n = note(
        &selection(Some("chromium, safari"), Profile::Quick),
        &Reuse::Off,
        false,
    );
    assert!(n.contains("UI browsers tested: chromium."), "{n}");
    assert!(n.contains("`safari` cannot be driven"), "{n}");
    assert!(!n.contains("CDP"), "{n}");

    let attached = CdpEndpoint {
        url: "http://localhost:9222".into(),
        browser: Some("Chrome".into()),
        version: Some("141.0.0.0".into()),
        detected: true,
        default_profile: false,
    };
    let c = note(
        &selection(None, Profile::Quick),
        &Reuse::Attached(attached),
        true,
    );
    assert!(c.contains("your own browser** (Chrome 141.0.0.0)"), "{c}");
    assert!(c.contains("over CDP at http://localhost:9222"), "{c}");
    assert!(
        c.contains("not comparable with the Lighthouse lab audit"),
        "{c}"
    );
    assert!(c.contains("warm-cache, un-throttled"), "{c}");
    assert!(c.contains("no CDP endpoint to attach to"), "{c}");
    assert!(c.contains("discovered automatically"), "{c}");

    // An endpoint the operator pinned is never reported as a discovery, and an unnamed browser is
    // disclosed as unnamed rather than guessed.
    let pinned = CdpEndpoint::explicit("http://localhost:9222");
    let p = note(
        &selection(None, Profile::Quick),
        &Reuse::Attached(pinned),
        true,
    );
    assert!(p.contains("a Chromium-based browser"), "{p}");
    assert!(!p.contains("discovered automatically"), "{p}");
}

#[test]
fn a_default_profile_is_flagged_and_a_missing_endpoint_admitted() {
    let daily = CdpEndpoint {
        url: "http://localhost:9222".into(),
        browser: Some("Edge".into()),
        version: None,
        detected: true,
        default_profile: true,
    };
    let c = note(
        &selection(None, Profile::Quick),
        &Reuse::Attached(daily),
        true,
    );
    assert!(c.contains("(Edge)"), "{c}");
    assert!(c.contains("*default* browser profile"), "{c}");
    assert!(c.contains("logged-in session"), "{c}");
    assert!(!c.contains("141"), "{c}");

    let miss = note(
        &selection(None, Profile::Quick),
        &Reuse::RequestedNotFound,
        false,
    );
    assert!(miss.contains("no DevTools endpoint answered"), "{miss}");
    assert!(miss.contains("--remote-debugging-port=9222"), "{miss}");
    assert!(miss.contains("runner image"), "{miss}");
}

#[test]
fn an_endpoint_that_answered_the_probe_but_never_attached_is_admitted() {
    // The Linux-Docker shape: Chrome answers a probe on the host, the container's attach is
    // refused, and the run happens in the runner's browser (or nowhere). A report claiming the
    // operator's browser ran would describe a browser that never touched the target.
    let ep = CdpEndpoint::explicit("http://host.docker.internal:9222");
    let n = note(
        &selection(None, Profile::Quick),
        &Reuse::Attached(ep),
        false,
    );
    assert!(
        n.contains("could not \nattach") || n.contains("could not attach"),
        "{n}"
    );
    assert!(!n.contains("your own browser**"), "{n}");
    assert!(!n.contains("warm-cache"), "{n}");
    assert!(n.contains("host.docker.internal:9222"), "{n}");
}
