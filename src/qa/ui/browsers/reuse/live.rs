//! The side of detection that touches the machine: profile directories and localhost probes.
//!
//! Split from the parent module because these are the only impure parts — everything above it
//! parses and decides on injected values. Both routes stay inside the safety rules stated in the
//! module docs of `super`: localhost only, one bare `GET /json/version`, one small file per profile,
//! nothing that could read a cookie or hand a credential to a browser-control port.

use std::path::{Path, PathBuf};

use super::{ENV_CDP_USER_DIRS, parse_json_version, valid_debug_port};

/// How long one probe may take: a closed port must answer "no" in well under a second, because
/// detection runs on the scan thread of every enabled UI pass.
pub const PROBE_TIMEOUT_MS: u64 = 300;

/// Stock Chromium-family profile directories, matched case-insensitively with either separator. A
/// `DevToolsActivePort` file in one of these means the operator turned debugging on in the browser
/// they browse the web with, which the report flags instead of treating as a test profile.
pub fn looks_like_default_profile(dir: &Path) -> bool {
    let p = dir
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    [
        "/google-chrome",
        "/chromium",
        "/brave-software/brave-browser",
        "/google/chrome",
        "/microsoft edge",
        "/microsoft-edge",
        "/vivaldi",
        // Windows stock layouts end in `...\User Data`, so match the product above it.
        "/google/chrome/user data",
        "/chromium/user data",
        "/microsoft/edge/user data",
        "/brave/software/brave-browser/user data",
        "/vivaldi/user data",
    ]
    .iter()
    .any(|tail| p.ends_with(tail))
}

/// Candidate user-data directories: `READYHAI_CDP_USER_DIRS` first, then the stock locations for
/// this OS. Only each directory's `DevToolsActivePort` file is ever read from them.
pub(super) fn user_data_dirs() -> Vec<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = env_list(ENV_CDP_USER_DIRS);
    #[cfg(target_os = "macos")]
    let stock = {
        let sup = format!("{home}/Library/Application Support");
        vec![
            format!("{sup}/Google/Chrome"),
            format!("{sup}/Chromium"),
            format!("{sup}/BraveSoftware/Brave-Browser"),
            format!("{sup}/Microsoft Edge"),
        ]
    };
    #[cfg(target_os = "windows")]
    let stock: Vec<String> = [
        "Google\\Chrome\\User Data",
        "Chromium\\User Data",
        "Microsoft\\Edge\\User Data",
    ]
    .iter()
    .filter_map(|tail| {
        std::env::var("LOCALAPPDATA")
            .ok()
            .map(|v| format!("{v}\\{tail}"))
    })
    .collect();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let stock = {
        let config = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{home}/.config"));
        vec![
            format!("{config}/google-chrome"),
            format!("{config}/chromium"),
            format!("{config}/BraveSoftware/Brave-Browser"),
            format!("{config}/microsoft-edge"),
            format!("{config}/vivaldi"),
        ]
    };
    for s in stock {
        let p = PathBuf::from(s);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

/// Colon/semicolon-separated path list from the environment.
pub(super) fn env_list(name: &str) -> Vec<PathBuf> {
    std::env::var(name)
        .unwrap_or_default()
        .split([':', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

pub(super) fn read_devtools_file(path: PathBuf) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// `GET http://127.0.0.1:<port>/json/version`, answered within [`PROBE_TIMEOUT_MS`]. The request
/// carries nothing: no cookie, no header, no credential — a DevTools port grants full control of a
/// real browser and is treated as the sensitive endpoint it is.
pub(super) fn http_json_version(port: u16) -> Option<String> {
    if !valid_debug_port(port) {
        return None;
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_millis(PROBE_TIMEOUT_MS))
        .build()
        .ok()?;
    let resp = client
        .get(format!("http://127.0.0.1:{port}/json/version"))
        .send()
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().ok()?;
    // Only a CDP version document counts, so an unrelated service on the port stays invisible.
    parse_json_version(&body)?;
    Some(body)
}
