//! Which browsers the UI pass drives, and whether one of them is the operator's own.
//!
//! Two separate questions, deliberately kept apart: the *engine matrix* ([`selection`]) and *where
//! Chromium comes from* — the runner image, or a browser the operator already started and left
//! listening on a DevTools endpoint ([`reuse`]). Reusing that browser is what cuts the load on the
//! target (one warm browser instead of three throwaway headless ones), and it is the only way a run
//! sees the console, exceptions and timings of a real browsing session.

pub mod reuse;

use crate::model::Profile;

pub use reuse::Reuse;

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
        // report comes back empty and looks like "no UI found". The refusal is kept though:
        // silently testing Chromium after being asked for `firefoxx, edge` would read as if the
        // requested matrix had run.
        return Selection {
            engines: vec!["chromium".into()],
            rejected: sel.rejected,
        };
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
/// **which of the operator's own browsers** answered, so a lab number taken in a warm real browser
/// is never read as a clean containerised (or Lighthouse-throttled) measurement.
/// `runner_attached` is the runner's own report that it drove a page in that browser. An endpoint
/// can answer ReadyHai's probe on the host and still refuse the container's attach (the usual shape
/// on Linux Docker, where Chrome serves `127.0.0.1` only), and a run that never touched the
/// browser must not claim it did.
pub fn note(sel: &Selection, reuse: &Reuse, runner_attached: bool) -> String {
    let mut s = format!("UI browsers tested: {}.", sel.engines.join(", "));
    if !sel.rejected.is_empty() {
        s.push_str(&format!(
            " `{}` cannot be driven as a browser engine and was not tested.",
            sel.rejected.join(", ")
        ));
    }
    match reuse {
        Reuse::Off => s,
        Reuse::RequestedNotFound => {
            s.push_str(
                " Reusing an existing browser was requested (`READYHAI_CDP_URL` / \
                 `READYHAI_USE_USER_BROWSER`) but no DevTools endpoint answered, so Chromium ran \
                 from the runner image instead. Start one with `--remote-debugging-port=9222 \
                 --user-data-dir=<a dedicated profile>`, or unset those variables.",
            );
            s
        }
        // The probe answered here but the runner never got a browser: say which of the two happened
        // instead of describing an attach that did not take place.
        Reuse::Attached(ep) if !runner_attached => {
            s.push_str(&format!(
                " An endpoint at {} answered the probe from this machine, but the runner could not \
                 attach to it, so **nothing in this run was measured in your browser**. The UI \
                 notes say why the engine did not start; on Linux the container reaches the host by \
                 name and Chrome's DevTools endpoint only serves 127.0.0.1, so forward the port on \
                 the docker bridge IP (docs/qa.md).",
                ep.url
            ));
            s
        }
        Reuse::Attached(ep) => {
            s.push_str(&format!(
                " Chromium was **your own browser** ({}) attached over CDP at {}, not a \
                 containerised one: console output, page errors, blocked requests and the \
                 web-vitals numbers came from it, so they are warm-cache, un-throttled timings \
                 taken with whatever extensions that profile has installed — they are not \
                 comparable with the Lighthouse lab audit, which runs in a Chrome of its own under \
                 CPU throttling. The target saw one browser instead of three headless ones, and \
                 the browser was left open with its tabs as they were.",
                ep.label(),
                ep.url
            ));
            if ep.default_profile {
                s.push_str(
                    " That endpoint came from a *default* browser profile, so this pass may have \
                     run inside your logged-in session; prefer a dedicated profile started with \
                     `--user-data-dir`.",
                );
            }
            if ep.detected {
                s.push_str(
                    " The endpoint was discovered automatically; unset \
                     READYHAI_USE_USER_BROWSER to keep runs on the runner's own browsers.",
                );
            }
            s.push_str(
                " Firefox and WebKit still ran from the runner image: a user-installed Firefox or \
                 Safari exposes no CDP endpoint to attach to.",
            );
            s
        }
    }
}

#[cfg(test)]
mod tests;
