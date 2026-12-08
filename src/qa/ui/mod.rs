//! UI exploratory QA: runs runners/playwright/qa.mjs in the Playwright runner image and
//! turns /out/qa-ui.json into test cases, results, defects and coverage.

pub mod baseline;
pub mod browsers;
pub mod builder;
pub mod exec;
pub mod image;
mod lh_run;
pub mod lighthouse;
pub mod model;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_lighthouse;

#[allow(unused_imports)]
pub use baseline::{accept_visual_baseline, accept_visual_baseline_in, visual_baseline_dir};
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
