//! Finding a Chromium-family browser the operator already started, so the UI pass can drive it
//! instead of launching a throwaway one.
//!
//! A DevTools endpoint is a **full-control** handle on a real browser, so detection is deliberately
//! narrow and deliberately honest:
//! * only `localhost` is ever contacted, and only on the ports below or the ones the operator named
//!   in `READYHAI_CDP_PORTS`; nothing here reaches a remote host — a remote endpoint still has to be
//!   typed out in full in `READYHAI_CDP_URL`, which is an explicit operator choice;
//! * a probe is one `GET /json/version` with no cookie, header or credential, answered in 300 ms,
//!   and its body must actually be a CDP version document before the port counts as a browser;
//! * on disk only the one-line `DevToolsActivePort` file is read. The profile database, cookies and
//!   history are never opened, and no auth material is ever sent to the port;
//! * `READYHAI_USE_USER_BROWSER` must be switched on: a scan of a third-party target never silently
//!   runs inside somebody's logged-in profile.
//!
//! Everything is a pure function over injected inputs (`impl Fn`) so the unit tests need neither the
//! network nor a browser.

use std::path::PathBuf;

mod live;
pub use live::looks_like_default_profile;
use live::{http_json_version, read_devtools_file, user_data_dirs};

/// `READYHAI_USE_USER_BROWSER`: reuse a browser the operator started instead of launching one.
pub const ENV_USE_USER_BROWSER: &str = "READYHAI_USE_USER_BROWSER";
/// Extra localhost debug ports to probe, on top of [`DEFAULT_CDP_PORTS`].
pub const ENV_CDP_PORTS: &str = "READYHAI_CDP_PORTS";
/// Extra user-data directories to look for a `DevToolsActivePort` file in.
pub const ENV_CDP_USER_DIRS: &str = "READYHAI_CDP_USER_DIRS";

/// Conventional Chromium debug ports, `--remote-debugging-port=9222` (the one this project
/// documents) first. Only these plus `READYHAI_CDP_PORTS` are ever probed, always on localhost.
pub const DEFAULT_CDP_PORTS: [u16; 4] = [9222, 9223, 9229, 9333];

/// One browser's DevTools endpoint plus who answered. `browser`/`version` stay `None` when the
/// answer did not say: an unknown browser is disclosed as unknown, never guessed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpEndpoint {
    pub url: String,
    pub browser: Option<String>,
    pub version: Option<String>,
    /// True when the endpoint was discovered rather than named by the operator.
    pub detected: bool,
    /// True when it came from a `DevToolsActivePort` file in a *stock* profile directory, i.e. the
    /// operator's daily browser was started with debugging on instead of a dedicated test profile.
    pub default_profile: bool,
}

impl CdpEndpoint {
    /// An endpoint the operator named explicitly: nothing about it was detected.
    pub fn explicit(url: &str) -> Self {
        Self {
            url: url.to_string(),
            browser: None,
            version: None,
            detected: false,
            default_profile: false,
        }
    }

    /// How the browser described itself, e.g. `Chrome 141.0.0.0`, `Edge 141.0.3537.85`.
    pub fn label(&self) -> String {
        match (&self.browser, &self.version) {
            (Some(b), Some(v)) => format!("{b} {v}"),
            (Some(b), None) => b.clone(),
            _ => "a Chromium-based browser".into(),
        }
    }
}

/// Whether the operator asked for their own browser to be reused. Off unless switched on: running a
/// QA pass inside a logged-in profile must never be a side effect of pointing ReadyHai at a URL.
pub fn enabled(env: Option<&str>) -> bool {
    matches!(
        env.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1") | Some("true") | Some("yes") | Some("on")
    )
}

/// The outcome of the reuse decision, which is what the report has to state honestly.
#[derive(Debug, Default)]
pub enum Reuse {
    /// Not requested: the runner launches its own throwaway browsers.
    #[default]
    Off,
    /// Requested, but nothing answered. The run is *not* an attached run and must not read like one.
    RequestedNotFound,
    /// Attached to this endpoint.
    Attached(CdpEndpoint),
}

impl Reuse {
    /// The attached endpoint, or `None` for both "did not try" and "tried, nothing answered",
    /// which is why callers must disclose the variant itself and not infer it from this.
    pub fn endpoint(&self) -> Option<&CdpEndpoint> {
        match self {
            Reuse::Attached(ep) => Some(ep),
            _ => None,
        }
    }
}

/// Extra ports to probe. The conventional set is always kept, so a typo in
/// `READYHAI_CDP_PORTS` cannot silently switch detection off.
pub fn scan_ports(extra: &[u16]) -> Vec<u16> {
    let mut ports: Vec<u16> = DEFAULT_CDP_PORTS.to_vec();
    for p in extra {
        if valid_debug_port(*p) && !ports.contains(p) {
            ports.push(*p);
        }
    }
    ports
}

/// Ports read out of a `READYHAI_CDP_PORTS` value. Out-of-range numbers are dropped here, so a typo
/// never becomes a connection attempt against a real service port.
pub fn parse_ports_input(raw: &str) -> Vec<u16> {
    raw.split([',', ' ', ';'])
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|p| valid_debug_port(*p))
        .collect()
}

/// A debug port is plain HTTP on an unregistered port, and never a well-known service port: nothing
/// in this feature may talk to an ordinary server as if it were a browser.
pub(super) fn valid_debug_port(p: u16) -> bool {
    (1024..30000).contains(&p) && !matches!(p, 8080 | 8443)
}

/// Turns `DevToolsActivePort` contents (line 1 = port, line 2 = websocket path) into an endpoint.
/// Malformed, empty or out-of-range contents give `None`: a stale file left behind by a browser that
/// has since exited must not become an attach attempt.
pub fn parse_devtools_active_port(contents: &str, default_profile: bool) -> Option<CdpEndpoint> {
    let mut lines = contents.lines().map(str::trim);
    let port: u16 = lines.next()?.parse().ok()?;
    let path = lines.next().unwrap_or("");
    if !valid_debug_port(port) {
        return None;
    }
    // A file that names a *page* target instead of the browser target is not an attachable
    // endpoint. An absent second line is accepted: the runner asks the port for the socket path.
    if !path.is_empty() && !path.starts_with("/devtools/browser/") {
        return None;
    }
    Some(CdpEndpoint {
        url: format!("http://localhost:{port}"),
        browser: None,
        version: None,
        detected: true,
        default_profile,
    })
}

/// `name/version` from `/json/version`'s `Browser` field (`Chrome/141.0.0.0`, `Edg/141.0.3537.85`,
/// `HeadlessChrome/120.0.0.0`). An unfamiliar name keeps the spelling it claimed — the report quotes
/// the browser rather than inventing a brand.
pub fn parse_browser_field(raw: &str) -> (Option<String>, Option<String>) {
    let Some((agent, version)) = raw.trim().split_once('/') else {
        return (None, None);
    };
    let (agent, version) = (agent.trim(), version.trim());
    if agent.is_empty() || version.is_empty() {
        return (None, None);
    }
    let name = match agent.to_ascii_lowercase().as_str() {
        "chrome" => "Chrome",
        "headlesschrome" => "Headless Chrome",
        "chromium" => "Chromium",
        "edg" => "Edge",
        "edgwa" => "Edge WebView2",
        "brave" => "Brave",
        "vivaldi" => "Vivaldi",
        "opera" => "Opera",
        _ => agent,
    };
    (Some(name.to_string()), Some(version.to_string()))
}

/// Parses a `/json/version` body. Anything that is not a CDP version document (no
/// `webSocketDebuggerUrl`, wrong shape, invalid JSON) is refused, so an unrelated HTTP server
/// listening on a probed port is never reported as somebody's browser.
pub fn parse_json_version(body: &str) -> Option<CdpEndpoint> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if v.get("webSocketDebuggerUrl")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .is_empty()
    {
        return None;
    }
    let raw = v.get("Browser").and_then(|x| x.as_str()).unwrap_or("");
    let (browser, version) = parse_browser_field(raw);
    Some(CdpEndpoint {
        url: String::new(),
        browser,
        version,
        detected: true,
        default_profile: false,
    })
}

/// Probes ports through an injectable `fetch` (tests never touch the network) and keeps the first
/// answer that really is a CDP version document. `fetch` is only ever called with a localhost port.
pub fn probe_ports<F: Fn(u16) -> Option<String>>(ports: &[u16], fetch: F) -> Option<CdpEndpoint> {
    for p in ports {
        // A port that refuses the connection or answers with something that is not a CDP version
        // document is skipped, not treated as "no browser anywhere": the next port may answer.
        let Some(body) = fetch(*p) else { continue };
        if let Some(mut ep) = parse_json_version(&body) {
            // A valid CDP document that did not name its product still came from a Chromium build.
            ep.browser = ep.browser.or_else(|| Some("Chromium".into()));
            ep.url = format!("http://localhost:{p}");
            return Some(ep);
        }
    }
    None
}

/// Discovers the endpoint to attach to. Explicit (`READYHAI_CDP_URL`, already validated by
/// `super::cdp_url`) always wins, and with the opt-in off nothing is looked at at all.
///
/// Detection order, first answer wins: the `DevToolsActivePort` file of each candidate user-data
/// directory, then the conventional debug ports. Both routes come in as closures so no test needs
/// a filesystem or a browser.
pub fn detect_with<R, F>(
    explicit: Option<&str>,
    is_enabled: bool,
    user_data_dirs: &[PathBuf],
    ports: &[u16],
    read_devtools_file: R,
    fetch: F,
) -> Option<CdpEndpoint>
where
    R: Fn(PathBuf) -> Option<String>,
    F: Fn(u16) -> Option<String> + Copy,
{
    if let Some(u) = super::cdp_url(explicit) {
        return Some(CdpEndpoint::explicit(&u));
    }
    if !is_enabled {
        return None;
    }
    for dir in user_data_dirs {
        let default_profile = looks_like_default_profile(dir);
        let contents = read_devtools_file(dir.join("DevToolsActivePort"));
        if let Some(mut ep) = contents
            .as_deref()
            .and_then(|c| parse_devtools_active_port(c, default_profile))
        {
            // The file gives the port and websocket path but never the product, so ask the port.
            if let Some(port) = port_of(&ep)
                && let Some(who) = fetch(port).as_deref().and_then(parse_json_version)
            {
                ep.browser = who.browser;
                ep.version = who.version;
            }
            return Some(ep);
        }
    }
    probe_ports(ports, fetch)
}

fn port_of(ep: &CdpEndpoint) -> Option<u16> {
    ep.url.rsplit(':').next().and_then(|s| s.parse().ok())
}

/// The whole reuse decision: env in, endpoint-or-none out, with the reason preserved for the note.
/// A usable `READYHAI_CDP_URL` is honored with or without the opt-in; without it, detection runs
/// only when the operator opted in, and an opt-in that found nothing is reported as such rather
/// than quietly reported as an attached (or a normal) run.
pub fn detect(explicit_url: Option<String>) -> Reuse {
    detect_with_opt(explicit_url, false)
}

/// Same as [`detect`], optionally forcing host-browser detection when selected explicitly by the UI.
pub fn detect_with_opt(explicit_url: Option<String>, force_enable: bool) -> Reuse {
    let asked = explicit_url.as_deref().unwrap_or("").trim() != "";
    let explicit = super::cdp_url(explicit_url.as_deref());
    let env = std::env::var(ENV_USE_USER_BROWSER).ok();
    let on = force_enable || enabled(env.as_deref());
    let extra = parse_ports_input(&std::env::var(ENV_CDP_PORTS).unwrap_or_default());
    let found = detect_with(
        explicit.as_deref(),
        on,
        &user_data_dirs(),
        &scan_ports(&extra),
        read_devtools_file,
        http_json_version,
    );
    outcome(asked, on, found)
}

/// Was it attached, or was reuse never tried, or did it fail? A refused `READYHAI_CDP_URL` (a
/// non-http scheme) counts as *asked for*: silently falling back to the runner's own browser would
/// read like an ordinary run, and an operator who set the variable deserves to be told it did not
/// take effect.
pub fn outcome(asked: bool, is_enabled: bool, found: Option<CdpEndpoint>) -> Reuse {
    match (asked, is_enabled, found) {
        (_, _, Some(ep)) => Reuse::Attached(ep),
        (true, _, None) | (_, true, None) => Reuse::RequestedNotFound,
        _ => Reuse::Off,
    }
}

#[cfg(test)]
mod tests;
