//! Scan configuration options and version constants.

use std::path::PathBuf;
use std::time::Instant;

use crate::model::{Os, Profile};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ScanOpts {
    pub target: String,
    #[serde(default)]
    pub profile: Option<Profile>,
    #[serde(default)]
    pub openapi: Option<String>,
    #[serde(skip)]
    pub policy: Option<PathBuf>,
    #[serde(skip)]
    pub scope: Option<PathBuf>,
    #[serde(skip)]
    pub config: Option<PathBuf>,
    #[serde(skip)]
    pub baseline: Option<PathBuf>,
    #[serde(default)]
    pub no_tools: bool,
    #[serde(default)]
    pub os: Option<Os>,
    #[serde(skip)]
    pub key: Option<PathBuf>,
    #[serde(default)]
    pub device: Option<String>,
    /// `readyhai qa`: also snapshot this repo alongside a web target (composite run).
    #[serde(skip)]
    pub repo: Option<PathBuf>,
    #[serde(skip)]
    pub roles: Option<PathBuf>,
    #[serde(skip)]
    pub journeys: Option<PathBuf>,
    /// Run senior-QA checks.
    #[serde(default)]
    pub qa: bool,
    /// `qa --browsers`: engine names for the UI pass. Empty = `READYHAI_UI_BROWSERS` / profile.
    /// Serde-visible (not `skip`): `serve` round-trips `opts.json` when it requeues a run.
    #[serde(default)]
    pub browsers: Vec<String>,
    /// `qa --lighthouse`: `Some(true)` asks for the lab audit. `None` leaves the decision to
    /// `READYHAI_LIGHTHOUSE` and the profile.
    #[serde(default)]
    pub lighthouse: Option<bool>,
    /// `qa --vl-ui`: rate the captured screenshots with the configured VL endpoint (advisory).
    #[serde(default)]
    pub vl_ui: bool,
    #[serde(default)]
    pub interact: Option<bool>,
    #[serde(default)]
    pub llm_browser: Option<bool>,
    #[serde(default)]
    pub browser_mode: Option<String>,
    #[serde(skip)]
    pub plugins: Option<PathBuf>,
    /// Operator settings file (tool/plugin toggles). `--settings`; else READYHAI_SETTINGS.
    #[serde(skip)]
    pub settings: Option<PathBuf>,
    /// Server mode: repo paths must sit under allowed roots; web targets need scope.
    #[serde(skip)]
    pub server: bool,
    #[serde(skip)]
    pub allowed_roots: Vec<PathBuf>,
    /// Wall-clock deadline for the whole run (server worker). Checks that would start after it
    /// are skipped, running tools are capped to it, and the run then fails instead of producing
    /// a verdict from partial results.
    #[serde(skip)]
    pub deadline: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::ScanOpts;

    /// `serve` writes `opts.json` when a run is queued and re-reads it after a restart to requeue
    /// it, so the UI knobs must survive that round trip. The other QA fields are `serde(skip)`;
    /// these three must not be, or a requeued run silently loses `--browsers`/`--lighthouse`/`--vl-ui`.
    #[test]
    fn the_ui_knobs_survive_the_opts_json_round_trip() {
        let opts = ScanOpts {
            target: "https://app.test".into(),
            qa: true,
            browsers: vec!["chromium".into(), "firefox".into()],
            lighthouse: Some(false),
            vl_ui: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&opts).unwrap();
        let back: ScanOpts = serde_json::from_str(&json).unwrap();
        assert_eq!(back.browsers, opts.browsers);
        assert_eq!(
            back.lighthouse,
            Some(false),
            "an explicit off must stay off"
        );
        assert!(back.vl_ui);
        // An opts.json written before these flags existed still reads back at the defaults.
        let old: ScanOpts = serde_json::from_str(r#"{"target":"https://x"}"#).unwrap();
        assert!(old.browsers.is_empty() && old.lighthouse.is_none() && !old.vl_ui);
    }
}
