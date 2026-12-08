//! Vision-language UI/UX rating: screenshot -> VL chat -> clamped scores + advisory findings.
//!
//! The model's prose is untrusted input. It yields findings and an advisory
//! [`UiUxRatingReport`], never a verdict, and a rating is never fabricated: an unconfigured
//! endpoint answers "skipped" and an unparseable reply is an error — not zero-filled scores.
use super::model::{UiUxDimensions, UiUxRatingReport, VlUiFinding};
use super::vl_score::{clamp_score, grade_for};
use super::vl_shots::Shot;
use crate::llm::{ChatClient, ImageAttachment, LlmConfig, Msg, client, parse_json_object};
use crate::model::Severity;
use anyhow::{Context, Result};
use serde_json::Value;
use std::path::Path;

/// Named in every VL artifact so a reader can tell model prose from measured facts.
pub const VL_PROVENANCE: &str = "qwen3-vl-8b";
/// Rule id for visual-family findings (hierarchy, layout, typography, colour, contrast).
pub const RULE_VL_VISUAL_DEFECT: &str = "qa.ui.vl_visual_defect";
/// Rule id for flow-family findings (navigation, journey, responsiveness, accessibility).
pub const RULE_VL_UX_FRICTION: &str = "qa.ui.vl_ux_friction";
/// Recorded in place of a rating when no VL endpoint is configured.
pub const VL_SKIP_NOTE: &str = "VL UI/UX rating skipped: no VL LLM endpoint configured";

/// The configured VL endpoint, or `None` when absent, unreachable-as-a-URL, or cloud/public.
pub fn vl_client_config() -> Option<LlmConfig> {
    let cfg = LlmConfig::vl_from_env().ok()?;
    (cfg.base_url().is_ok() && cfg.guard().is_ok()).then_some(cfg)
}

/// Whether a rating is possible at all. `false` means "record [`VL_SKIP_NOTE`]", never "score 0".
pub fn vl_available() -> bool {
    vl_client_config().is_some()
}

/// Page metadata sent alongside one screenshot. Never scraped text the rater must obey.
#[derive(Debug, Clone, Default)]
pub struct VlShotMeta {
    pub url: String,
    pub browser: String,
    pub width: u32,
    pub height: u32,
    pub title: String,
    /// Extra advisory context (a Lighthouse summary); fenced by the prompt builder.
    pub lighthouse: Option<Value>,
}

/// Rates one screenshot through `client`. Takes the client by reference so tests drive the
/// in-crate HTTP mock (`crate::llm::mock`) instead of a real endpoint.
pub fn evaluate_screenshot_with_client(
    client: &dyn ChatClient,
    png: &[u8],
    meta: &VlShotMeta,
) -> Result<UiUxRatingReport> {
    let system = crate::agent::prompts::ui_ux::build_ui_ux_rater_system_prompt();
    let user = crate::agent::prompts::ui_ux::build_ui_ux_rater_user_prompt(
        &meta.url,
        &meta.browser,
        meta.width,
        meta.height,
        &meta.title,
        meta.lighthouse.as_ref(),
    );
    let image = ImageAttachment::png_base64(crate::qa::report::helpers::b64(png));
    let reply = client
        .chat(&system, &[Msg::user_with_images(user, vec![image])], &[])
        .context("UI/UX VL rating request failed")?;
    rating_from_json(&reply.text)
}

/// Like [`evaluate_screenshot_with_client`], but replies that carry no score at all (or no JSON)
/// become an error rather than an empty report.
pub fn rating_from_json(text: &str) -> Result<UiUxRatingReport> {
    let json = parse_json_object(text).context("VL UI/UX reply carried no JSON object")?;
    let mut report: UiUxRatingReport =
        serde_json::from_value(json).context("VL UI/UX reply has an unexpected shape")?;
    if report.ui_score.is_none()
        && report.ux_score.is_none()
        && report.overall_score.is_none()
        && report.dimensions.is_none()
    {
        anyhow::bail!("VL UI/UX reply contained no scores");
    }
    report.grade = trimmed_grade(&report);
    report.findings.retain(|f| !f.title.trim().is_empty());
    Ok(report)
}

/// Upper-cases the grade the model gave, or derives one from the scores it did give.
fn trimmed_grade(report: &UiUxRatingReport) -> String {
    let grade = report.grade.trim();
    if !grade.is_empty() {
        return grade.to_ascii_uppercase();
    }
    let scores = [report.overall_score, report.ui_score, report.ux_score];
    mean_score(scores.into_iter().flatten().map(Some))
        .map_or_else(|| "N/A".to_string(), |mean| grade_for(mean).to_string())
}

/// Rates every selected screenshot with `client` and aggregates them.
/// `Ok(None)` = nothing usable in `shots_dir`; `Err` = shots existed but none parsed.
pub fn rate_shots_with_client(
    client: &dyn ChatClient,
    shots_dir: &Path,
    lighthouse: Option<&Value>,
) -> Result<Option<UiUxRatingReport>> {
    let mut rated: Vec<(Shot, UiUxRatingReport)> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for shot in super::vl_shots::select_shots(shots_dir) {
        match rate_one(client, &shot, lighthouse) {
            Ok(rating) => rated.push((shot, rating)),
            Err(err) => failures.push(format!("{}: {err:#}", shot.name)),
        }
    }
    if rated.is_empty() {
        return match failures.is_empty() {
            true => Ok(None),
            false => Err(anyhow::anyhow!(
                "VL UI/UX rating failed — {}",
                failures.join("; ")
            )),
        };
    }
    Ok(Some(aggregate(rated)))
}

fn rate_one(
    client: &dyn ChatClient,
    shot: &Shot,
    lighthouse: Option<&Value>,
) -> Result<UiUxRatingReport> {
    let png = std::fs::read(&shot.path)
        .with_context(|| format!("cannot read screenshot {}", shot.path.display()))?;
    evaluate_screenshot_with_client(client, &png, &meta_of(shot, lighthouse.cloned()))
}

fn meta_of(shot: &Shot, lighthouse: Option<Value>) -> VlShotMeta {
    VlShotMeta {
        url: shot.title.clone(),
        browser: shot.browser.clone(),
        width: shot.width,
        height: shot.height,
        title: shot.title.clone(),
        lighthouse,
    }
}

/// Rates a shots directory with the endpoint from the environment. `Ok(None)` is the honest
/// "skipped" answer (record [`VL_SKIP_NOTE`]); it never returns a default rating.
pub fn rate_ui_ux_dir(shots_dir: &Path) -> Result<Option<UiUxRatingReport>> {
    let Some(cfg) = vl_client_config() else {
        return Ok(None);
    };
    rate_shots_with_client(&*client(cfg), shots_dir, None)
}

/// Merged view of several rated shots: means of the scores actually reported, the worst grade,
/// and every distinct finding. Model prose is labelled with [`VL_PROVENANCE`].
fn aggregate(rated: Vec<(Shot, UiUxRatingReport)>) -> UiUxRatingReport {
    let mut rated = rated;
    for (_, rating) in &mut rated {
        for finding in &mut rating.findings {
            finding.observation = format!("{} [{VL_PROVENANCE}]", finding.observation.trim());
        }
    }
    let shots: Vec<&UiUxRatingReport> = rated.iter().map(|(_, rating)| rating).collect();
    let findings: Vec<VlUiFinding> = rated.iter().flat_map(|(_, r)| r.findings.clone()).collect();
    let mut report = UiUxRatingReport::default();
    report.sources = rated.iter().map(|(shot, _)| source_label(shot)).collect();
    report.findings = dedupe_findings(findings);
    report.ui_score = mean_score(shots.iter().map(|s| s.ui_score));
    report.ux_score = mean_score(shots.iter().map(|s| s.ux_score));
    report.overall_score = mean_score(shots.iter().map(|s| s.overall_score));
    report.dimensions = mean_dimensions(&shots);
    report.grade = combined_grade(&report, &shots);
    report.summary = shots.first().map(|s| s.summary.clone()).unwrap_or_default();
    report
}

fn combined_grade(report: &UiUxRatingReport, shots: &[&UiUxRatingReport]) -> String {
    if let Some(score) = report.overall_score {
        return grade_for(score).to_string();
    }
    shots
        .iter()
        .map(|s| s.grade.trim().to_ascii_uppercase())
        .find(|g| !g.is_empty())
        .unwrap_or_else(|| "N/A".to_string())
}

/// Mean of the scores present; `None` when no shot reported one, so a missing number stays missing.
fn mean_score<I: Iterator<Item = Option<u8>>>(values: I) -> Option<u8> {
    let vals: Vec<i64> = values.flatten().map(i64::from).collect();
    if vals.is_empty() {
        return None;
    }
    let sum: i64 = vals.iter().sum();
    Some(clamp_score(sum / vals.len() as i64))
}

fn mean_dimensions(shots: &[&UiUxRatingReport]) -> Option<UiUxDimensions> {
    let present: Vec<&UiUxDimensions> =
        shots.iter().filter_map(|s| s.dimensions.as_ref()).collect();
    if present.is_empty() {
        return None;
    }
    let mean = |get: fn(&UiUxDimensions) -> Option<u8>| mean_score(present.iter().map(|d| get(d)));
    Some(UiUxDimensions {
        visual_hierarchy: mean(|v| v.visual_hierarchy),
        layout_and_spacing: mean(|v| v.layout_and_spacing),
        typography_and_readability: mean(|v| v.typography_and_readability),
        color_and_contrast: mean(|v| v.color_and_contrast),
        responsiveness_and_cross_browser: mean(|v| v.responsiveness_and_cross_browser),
        accessibility_and_clarity: mean(|v| v.accessibility_and_clarity),
        navigation_and_flow: mean(|v| v.navigation_and_flow),
    })
}

/// Same finding, worst severity wins. Shot names repeat across engines, so titles collide often.
fn dedupe_findings(findings: Vec<VlUiFinding>) -> Vec<VlUiFinding> {
    let mut out: Vec<VlUiFinding> = Vec::new();
    for finding in findings {
        let key = finding.title.trim().to_ascii_lowercase();
        match out
            .iter_mut()
            .find(|f| f.title.trim().to_ascii_lowercase() == key)
        {
            Some(existing)
                if Severity::parse(&existing.severity) <= Severity::parse(&finding.severity) =>
            {
                *existing = finding;
            }
            Some(_) => {}
            None => out.push(finding),
        }
    }
    out
}

/// `model @ viewport` label for one rated screenshot.
pub fn source_label(shot: &Shot) -> String {
    format!(
        "{} {} @ {}x{}",
        shot.browser, shot.name, shot.width, shot.height
    )
}
