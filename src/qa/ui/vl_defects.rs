//! Maps VL findings onto [`Defect`]s. Kept apart from the rater itself because model prose
//! needs a deliberate translation layer before it can sit next to measured defects.
use super::model::{UiUxRatingReport, VlUiFinding};
use super::vl_eval::{RULE_VL_UX_FRICTION, RULE_VL_VISUAL_DEFECT, VL_PROVENANCE};
use crate::model::{Category, Severity};
use crate::qa::model::{Area, Defect, Priority};
use crate::report::cards::text::clip;

/// Advisory defects from findings graded Low or worse. `path` is the page the report describes.
/// These are findings about pixels; they are ranked P3/P4 on purpose so they cannot decide a
/// verdict on their own (the gating flag lives in Task 6).
pub fn defects_from_vl_rating(rating: &UiUxRatingReport, path: &str) -> Vec<Defect> {
    rating
        .findings
        .iter()
        .map(|f| (Severity::parse(&f.severity), f))
        .filter(|(sev, _)| *sev >= Severity::Low)
        .enumerate()
        .map(|(i, (sev, f))| vl_defect(f, path, i, sev))
        .collect()
}

fn vl_defect(finding: &VlUiFinding, path: &str, index: usize, severity: Severity) -> Defect {
    let (rule, kind) = finding.family();
    let title = clip(finding.title.trim(), 120);
    Defect {
        id: format!("UI-VL-{index:03}"),
        rule: rule.to_string(),
        component: clip(finding.category.trim(), 60),
        actual: format!(
            "{} [{VL_PROVENANCE}]",
            clip(finding.observation.trim(), 400)
        ),
        remediation: clip(finding.recommendation.trim(), 400),
        fp_key: format!("vl:{rule}:{path}:{}", title.to_ascii_lowercase()),
        ai_note: Some(advisory_note(kind)),
        title: title.clone(),
        severity,
        priority: vl_priority(severity),
        steps_to_reproduce: vec![format!(
            "Open {path} and inspect the {kind} layer of the rendered page."
        )],
        environment: VL_PROVENANCE.to_string(),
        ..base_defect()
    }
}

/// Advisory ranking: even a Medium VL observation stays P3 — model prose alone must outrank
/// nothing that a measured check did not also flag.
fn vl_priority(severity: Severity) -> Priority {
    if severity >= Severity::Medium {
        Priority::P3
    } else {
        Priority::P4
    }
}

/// Fields every VL defect shares: a UI-area quality finding, new (so the gate still sees it),
/// reproduced once and never a regression. Anything verdict-bearing is passed in explicitly.
fn base_defect() -> Defect {
    Defect {
        id: String::new(),
        rule: String::new(),
        category: Category::Quality,
        severity: Severity::Info,
        priority: Priority::P4,
        area: Area::Ui,
        component: String::new(),
        title: String::new(),
        environment: String::new(),
        steps_to_reproduce: vec![],
        expected: "The rendered page shows no such problem.".to_string(),
        actual: String::new(),
        evidence: vec![],
        reproduced: (1, 1),
        cases: vec![],
        remediation: String::new(),
        fp_key: String::new(),
        fingerprint: String::new(),
        status: Default::default(),
        regression: false,
        ai_note: None,
    }
}

fn advisory_note(kind: &str) -> String {
    format!(
        "Advisory {kind} observation from the VL rater ({VL_PROVENANCE} \u{2014} model output, not a measured fact)."
    )
}

/// Which rule a finding maps to, decided on the model's own category and title text.
trait VlFamily {
    fn family(&self) -> (&'static str, &'static str);
}

impl VlFamily for VlUiFinding {
    fn family(&self) -> (&'static str, &'static str) {
        let hay = format!("{} {}", self.category, self.title).to_ascii_lowercase();
        const FLOW: [&str; 7] = [
            "nav",
            "flow",
            "journey",
            "ux",
            "responsive",
            "accessib",
            "mobile",
        ];
        if FLOW.iter().any(|k| hay.contains(k)) {
            (RULE_VL_UX_FRICTION, "ux flow")
        } else {
            (RULE_VL_VISUAL_DEFECT, "visual")
        }
    }
}
