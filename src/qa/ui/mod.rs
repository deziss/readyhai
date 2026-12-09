//! UI exploratory QA: runs runners/playwright/qa.mjs in the Playwright runner image and
//! turns /out/qa-ui.json into test cases, results, defects and coverage.

pub mod baseline;
pub mod browser_agent;
pub mod browsers;
pub mod builder;
pub mod exec;
pub mod image;
mod lh_run;
pub mod lighthouse;
pub mod model;
pub mod vl_defects;
pub mod vl_eval;
pub mod vl_score;
pub mod vl_shots;
pub mod wire;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_devtools;
#[cfg(test)]
mod tests_lighthouse;
#[cfg(test)]
mod tests_vl;
#[cfg(test)]
mod tests_wire;

#[allow(unused_imports)]
pub use baseline::{accept_visual_baseline, accept_visual_baseline_in, visual_baseline_dir};
#[allow(unused_imports)]
pub use browser_agent::{
    BrowserEngineMode, ReasoningBrowserReport, ReasoningBrowserRequest, run_reasoning_browser_agent,
};
#[allow(unused_imports)]
pub use browsers::{Selection, cdp_url, cdp_url_for_container, note as browser_note, selection};
#[allow(unused_imports)]
pub use builder::{Built, build};
#[allow(unused_imports)]
pub use exec::{SecretsGuard, checks, load_journeys, run};
#[allow(unused_imports)]
pub use image::{HINT, container_base, playwright_image};
#[allow(unused_imports)]
pub use lighthouse::Thresholds;
#[allow(unused_imports)]
pub use model::*;
#[allow(unused_imports)]
pub use vl_defects::defects_from_vl_rating;
#[allow(unused_imports)]
pub use vl_eval::{
    RULE_VL_UX_FRICTION, RULE_VL_VISUAL_DEFECT, VL_PROVENANCE, VL_SKIP_NOTE, VlShotMeta,
    evaluate_screenshot_with_client, rate_shots_with_client, rate_ui_ux_dir, rating_from_json,
    source_label, vl_available, vl_client_config,
};
#[allow(unused_imports)]
pub use vl_score::{clamp_score, de_clamped_score, grade_for};
#[allow(unused_imports)]
pub use vl_shots::{MAX_VL_SHOTS, Shot, select_shots};
#[allow(unused_imports)]
pub use wire::{
    CrossBrowserEngineWire, CrossBrowserWire, LighthousePageWire, LighthouseWire,
    cross_browser_wire, engine_list, lh_choice, lh_skip_note, lighthouse_wire,
};
