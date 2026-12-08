use crate::model::Profile;

/// Engines ReadyHai can drive headlessly in the Playwright runner image.
const ALLOWED: [&str; 3] = ["chromium", "firefox", "webkit"];

/// Which browser engines a UI pass will drive, plus what was dropped from the request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Selection {
    pub engines: Vec<String>,
    /// Names the operator asked for that are not drivable engines (typos) — always disclosed.
    pub rejected: Vec<String>,
}

/// Engines for the UI pass. `READYHAI_UI_BROWSERS` wins (comma/space/semicolon separated);
/// otherwise the deep profile asks for the full matrix and every other profile stays
/// Chromium-only, because three engines triple the crawl and the crawl hits a real backend.
pub fn selection(env: Option<&str>, profile: Profile) -> Selection {
    let explicit = env.is_some();
    let default = || Selection {
        engines: vec!["chromium".into()],
        rejected: vec![],
    };
    if !explicit && profile != Profile::Deep {
        return default();
    }
    let raw = env.unwrap_or("chromium,firefox,webkit");
    let mut sel = Selection::default();
    for e in raw
        .split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    {
        if ALLOWED.contains(&e.as_str()) {
            if !sel.engines.contains(&e) {
                sel.engines.push(e);
            }
        } else {
            sel.rejected.push(e);
        }
    }
    if sel.engines.is_empty() {
        // A list of nothing but typos still has to leave one engine running, or the
        // report comes back empty and looks like "no UI found".
        return default();
    }
    sel
}

/// Host-and-port of a CDP endpoint to attach to instead of launching Chromium, from
/// `READYHAI_CDP_URL` (e.g. `http://localhost:9222`, the URL a browser started with
/// `--remote-debugging-port=9222` serves). `None` means launch Chromium in the container.
///
/// A non-http(s) value is refused rather than passed to the runner: the attach URL is also
/// where the runner could be pointed at an arbitrary host.
pub fn cdp_url(env: Option<&str>) -> Option<String> {
    let raw = env?.trim().trim_end_matches('/');
    if raw.is_empty() {
        return None;
    }
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))?;
    (!rest.is_empty()).then(|| raw.to_string())
}

/// Rewrites a localhost CDP URL for use from inside the container. The user starts the browser
/// on the host, so `localhost` inside the runner must become the host gateway.
pub fn cdp_url_for_container(url: &str, host_gateway: bool) -> String {
    if !host_gateway {
        return url.to_string();
    }
    url.replace("://localhost", "://host.docker.internal")
        .replace("://127.0.0.1", "://host.docker.internal")
}

/// Honest disclosure of the engine matrix: what ran, what was refused, and — when attached —
/// that Chromium was the user's own browser rather than a containerised one.
pub fn note(sel: &Selection, attached: bool) -> String {
    let mut s = format!("UI browsers tested: {}.", sel.engines.join(", "));
    if !sel.rejected.is_empty() {
        s.push_str(&format!(
            " `{}` cannot be driven as a browser engine and was not tested.",
            sel.rejected.join(", ")
        ));
    }
    if attached {
        s.push_str(
            " Chromium attached to a browser on this machine over CDP, so console output, page \
             errors and timings came from a real user browser and the target saw one browser \
             instead of three headless ones. Firefox and WebKit still ran from the runner image: \
             a user-installed Firefox or Safari exposes no CDP endpoint to attach to.",
        );
    }
    s
}

#[cfg(test)]
mod tests {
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
        // Nothing but unknown names still has to leave one engine running.
        assert_eq!(
            selection(Some("safari, ie"), Profile::Deep).engines,
            ["chromium"]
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
        let n = note(&selection(Some("chromium, safari"), Profile::Quick), false);
        assert!(n.contains("UI browsers tested: chromium."), "{n}");
        assert!(n.contains("`safari` cannot be driven"), "{n}");
        let c = note(&selection(None, Profile::Quick), true);
        assert!(c.contains("over CDP"), "{c}");
        assert!(c.contains("no CDP endpoint to attach to"), "{c}");
    }
}
