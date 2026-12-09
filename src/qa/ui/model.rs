use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InteractionsSummaryWire {
    pub clicks_tested: Option<usize>,
    pub clicks_failed: Option<usize>,
    pub scroll_checks: Option<usize>,
    pub overflow_detected: Option<serde_json::Value>,
    pub key_steps: Option<usize>,
    pub focus_traps: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserAgentSummaryWire {
    pub model: Option<String>,
    pub engine_mode: Option<String>,
    pub steps_executed: Option<usize>,
    pub summary: Option<String>,
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiReport {
    #[serde(default)]
    pub pages: Vec<UiPage>,
    #[serde(default)]
    pub forms: Vec<UiForm>,
    #[serde(default)]
    pub journeys: Vec<UiJourney>,
    #[serde(default)]
    pub state_graph: Option<UiStateGraph>,
    #[serde(default)]
    pub notes: Vec<String>,
    /// The runner's own word on whether Chromium really was the operator's browser attached over
    /// CDP. Rust cannot know: a probe can answer on the host and the container's attach still fail,
    /// and then nothing ran in that browser. Older reports omit it and read as "not attached".
    #[serde(default)]
    pub attached: bool,
    /// Advisory VL vision-model UI/UX rating; `None` when no VL endpoint was configured.
    #[serde(default)]
    pub vl_rating: Option<UiUxRatingReport>,
    #[serde(default)]
    pub interactions_summary: Option<InteractionsSummaryWire>,
    #[serde(default)]
    pub browser_agent: Option<BrowserAgentSummaryWire>,
}

/// Combined UI/UX score from the VL rater. Advisory: model text never changes a verdict.
/// Uncaptured scores stay `None` — a missing number is never reported as a 0.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct UiUxRatingReport {
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub ui_score: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub ux_score: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub overall_score: Option<u8>,
    pub grade: String,
    pub dimensions: Option<UiUxDimensions>,
    pub summary: String,
    pub findings: Vec<VlUiFinding>,
    /// `model @ viewport` for each rated shot; empty for a single-page rating.
    pub sources: Vec<String>,
}

/// The seven rater dimensions, keys of `crate::agent::prompts::ui_ux::UI_UX_DIMENSIONS`.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct UiUxDimensions {
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub visual_hierarchy: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub layout_and_spacing: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub typography_and_readability: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub color_and_contrast: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub responsiveness_and_cross_browser: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub accessibility_and_clarity: Option<u8>,
    #[serde(deserialize_with = "crate::qa::ui::vl_score::de_clamped_score")]
    pub navigation_and_flow: Option<u8>,
}

/// One observation from the VL rater — untrusted prose, never a verdict on its own.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct VlUiFinding {
    pub severity: String,
    pub category: String,
    pub title: String,
    pub observation: String,
    pub recommendation: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiStateGraph {
    #[serde(default)]
    pub states: Vec<UiStateNode>,
    #[serde(default)]
    pub transitions: Vec<UiStateTransition>,
    #[serde(default)]
    pub dead_ends: Vec<String>,
}

#[allow(dead_code)] // carried in the model; not rendered yet
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiStateNode {
    pub id: String,
    pub route: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub dom_fingerprint: String,
    #[serde(default)]
    pub interactive_elements: usize,
    #[serde(default)]
    pub dead_end: bool,
}

#[allow(dead_code)] // carried in the model; not rendered yet
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiStateTransition {
    pub from: String,
    pub to: String,
    pub action: String,
    pub target: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiPage {
    pub url: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub viewports: BTreeMap<String, UiViewport>,
    #[serde(default)]
    pub axe: Option<Vec<UiAxe>>,
    #[serde(default)]
    pub vitals: Option<UiVitals>,
    #[serde(default)]
    pub shots: Vec<UiShot>,
    /// HTTP status of the navigation (0 = no response). None when the runner did not report it.
    #[serde(default)]
    pub status: Option<u16>,
    /// Per-engine result keyed by browser name (`chromium`, `firefox`, `webkit`). Empty on
    /// Chromium-only runs, which keeps older reports and fixtures byte-compatible.
    #[serde(default)]
    pub browser_results: BTreeMap<String, BrowserPageResult>,
    /// Console/exception messages with the source position the browser gave (Chromium's DevTools
    /// session; see `cdp_watch`).
    /// `None` means the browser did not offer that detail — not that the page logged nothing.
    #[serde(default)]
    pub console_positions: Option<Vec<UiConsolePosition>>,
    /// Responses the browser itself refused (CSP, extension, request interception).
    #[serde(default)]
    pub blocked: Option<Vec<UiBlockedResponse>>,
    /// Request-level failures reported by the network stack, which have no HTTP status to log.
    #[serde(default)]
    pub request_failures: Option<Vec<UiRequestFailure>>,
    /// True when the runner had a DevTools session watching this page (attached over CDP, or any
    /// Chromium pass that collects vitals). Distinguishes "watched and clean" from "never watched".
    #[serde(default)]
    pub cdp_watch: Option<bool>,
}

/// A console error plus where the browser said it came from. `at` is absent when the browser did
/// not say, and is never guessed.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiConsolePosition {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub at: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

/// A request the browser blocked before it reached the target.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiBlockedResponse {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub reason: String,
}

/// A request that failed at the network layer (`net::ERR_…`), so it never produced a response.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiRequestFailure {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub r#type: Option<String>,
}

/// What one browser engine saw on one page. `error` is set instead of measurements when the
/// engine could not run the page at all, so an untested engine is never mistaken for a pass.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct BrowserPageResult {
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub overflow: bool,
    #[serde(default)]
    pub small_targets: u32,
    #[serde(default)]
    pub console_errors: u32,
    #[serde(default)]
    pub page_errors: u32,
    #[serde(default)]
    pub shot: Option<String>,
    /// Fraction of pixels differing from the Chromium screenshot at the same viewport (0..1).
    #[serde(default)]
    pub diff_ratio_vs_chromium: Option<f64>,
    #[serde(default)]
    pub diff_file: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// First few console/page error messages, so a High "engine-only errors" defect states
    /// what actually broke instead of only counting.
    #[serde(default)]
    pub samples: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiViewport {
    #[serde(default)]
    pub overflow: bool,
    #[serde(default)]
    pub scroll_width: u32,
    #[serde(default)]
    pub inner_width: u32,
    #[serde(default)]
    pub clipped: Vec<serde_json::Value>,
    #[serde(default)]
    pub small_targets: u32,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiAxe {
    pub id: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub help: String,
    #[serde(default)]
    pub nodes: u32,
    #[serde(default)]
    pub target: String,
}

/// What the browser measured on one page. `lcp_ms`/`cls` keep their historic non-optional shape
/// because the existing report branches on `lcp_ms <= 0.0` for "not measurable". Everything added
/// for the DevTools harvest is `Option`: an absent number is rendered "not measured", never 0, and
/// a browser that cannot produce a metric must not look like it produced a fast one. `builder::devtools`
/// renders each addition only when the browser actually reported it.
#[derive(Debug, Default, Deserialize)]
pub struct UiVitals {
    #[serde(default)]
    pub lcp_ms: f64,
    #[serde(default)]
    pub cls: f64,
    /// First contentful paint (paint timing entry).
    #[serde(default)]
    pub fcp_ms: Option<f64>,
    /// Total blocking time: longtask time beyond the 50 ms each task costs nobody.
    #[serde(default)]
    pub tbt_ms: Option<f64>,
    #[serde(default)]
    pub dom_content_loaded_ms: Option<f64>,
    #[serde(default)]
    pub load_ms: Option<f64>,
    /// `performance.memory` — Chromium only, so usually absent in Firefox/WebKit.
    #[serde(default)]
    pub js_heap_used_bytes: Option<u64>,
    #[serde(default)]
    pub js_heap_total_bytes: Option<u64>,
    /// Slowest resources this page loaded (duration, transfer size). Empty when the runner reported
    /// none, which is also the case for a page whose resource timing buffer was already full.
    #[serde(default)]
    pub slow_resources: Vec<UiSlowResource>,
}

/// One resource the browser said it spent time on, longest first.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiSlowResource {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub duration_ms: Option<f64>,
    /// 0 legitimately means "served from cache", so it is only ever read next to `duration_ms`.
    #[serde(default)]
    pub transfer_bytes: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiShot {
    pub viewport: u32,
    pub file: String,
    #[serde(default)]
    pub diff_ratio: Option<f64>,
    #[serde(default)]
    pub diff_file: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiForm {
    pub page: String,
    pub form: String,
    pub field: String,
    pub value_kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub client_blocked: bool,
    #[serde(default)]
    pub server_status: Option<u16>,
    #[serde(default)]
    pub error_shown: bool,
    #[serde(default)]
    pub gap: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct UiJourney {
    pub name: String,
    pub role: String,
    pub status: String,
    #[serde(default)]
    pub failed_step: Option<usize>,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub trace: Option<String>,
    #[serde(default)]
    pub screenshot: Option<String>,
    #[serde(default)]
    pub healed_locators: Vec<UiHealedLocator>,
}

#[allow(dead_code)] // carried in the model; not rendered yet
#[derive(Debug, Default, Deserialize, Clone)]
pub struct UiHealedLocator {
    #[serde(default)]
    pub original: String,
    #[serde(default)]
    pub healed_by: String,
    #[serde(default)]
    pub healed_selector: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct LighthouseAudit {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub display_value: String,
    /// Categories this audit feeds, so each defect lists only its own failures.
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct LighthouseMetrics {
    #[serde(default)]
    pub fcp_ms: f64,
    #[serde(default)]
    pub lcp_ms: f64,
    #[serde(default)]
    pub tbt_ms: f64,
    #[serde(default)]
    pub cls: f64,
    #[serde(default)]
    pub speed_index_ms: f64,
}

/// One page's audit. `error` is set when Lighthouse could not audit the page at all.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct LighthousePageReport {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub final_url: String,
    /// Route path, used as the coverage row and the defect location.
    #[serde(default)]
    pub path: String,
    /// Category id -> score, normalised to 0.0..1.0. A missing key means "not measured".
    #[serde(default)]
    pub categories: BTreeMap<String, f64>,
    /// `None` when the metric audits did not run (an accessibility-only audit), which is not the
    /// same measurement as 0 ms — a plain `f64` field would silently claim a perfect LCP.
    #[serde(default)]
    pub metrics: Option<LighthouseMetrics>,
    /// Audits below the runner's reporting bar, worst first.
    #[serde(default)]
    pub audits: Vec<LighthouseAudit>,
    /// HTML report path, relative to the run's ui artifacts.
    #[serde(default)]
    pub report: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct LighthouseReport {
    #[serde(default)]
    pub lh_version: String,
    /// `mobile` (throttled, the default) or `desktop`.
    #[serde(default)]
    pub form_factor: String,
    #[serde(default)]
    pub pages: Vec<LighthousePageReport>,
    #[serde(default)]
    pub notes: Vec<String>,
}
