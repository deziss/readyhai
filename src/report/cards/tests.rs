use super::*;
use crate::model::*;

fn mk(rule: &str, sev: Severity, loc: &str) -> Finding {
    let mut f = Finding::new(
        "tool.grype",
        rule,
        Category::SupplyChain,
        sev,
        format!("{rule} needs a fix"),
        loc,
    );
    f.remediation = "Upgrade to a patched release, rebuild and redeploy the image.".into();
    f.finalize();
    f
}

fn run_with(findings: Vec<Finding>) -> Run {
    Run {
        id: "r1".into(),
        version: "0.1.0".into(),
        target: Target {
            kind: TargetKind::Repo,
            raw: "./repo".into(),
            path: None,
            image: None,
            url: None,
            openapi: None,
            host: None,
            apk: None,
            device: None,
        },
        profile: Profile::Quick,
        started: "s".into(),
        finished: "f".into(),
        verdict: Verdict::Fail,
        reasons: vec![],
        categories: vec![],
        checks: vec![],
        findings,
        fixed: 2,
        notes: vec![],
        errors: vec![],
        qa: None,
    }
}

#[test]
fn one_card_per_rule_counted_with_locations() {
    let locs = ["a.rs:1", "b.rs:2", "c.rs:3", "d.rs:4", "e.rs:5"];
    let fs: Vec<Finding> = locs
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let mut f = mk(
                "CVE-1",
                if i == 4 {
                    Severity::Medium
                } else {
                    Severity::High
                },
                l,
            );
            f.epss = Some(0.05 * i as f64);
            f
        })
        .collect();
    let md = cards(&run_with(fs));
    assert_eq!(md.matches("\n### ").count(), 1, "{md}");
    assert!(
        md.contains("### [HIGH] CVE-1 needs a fix \u{00d7}5"),
        "instance count and worst severity: {md}"
    );
    assert!(
        md.contains("`a.rs:1` \u{b7} `b.rs:2` \u{b7} `c.rs:3` \u{b7} +2 more"),
        "{md}"
    );
    assert!(md.contains("EPSS 0.20"), "highest epss shown: {md}");
    assert!(md.contains("across **1** rule"), "{md}");
    // exactly 4 body lines per card
    let card = md.split("\n### ").nth(1).unwrap();
    assert_eq!(card.trim().lines().count(), 4, "{card}");
}

#[test]
fn p0_band_picks_kev_hot_epss_and_new_critical() {
    let mut kev = mk("CVE-kev", Severity::Medium, "img:1");
    kev.kev = true;
    let mut hot = mk("CVE-hot", Severity::Low, "img:2");
    hot.epss = Some(0.62);
    let cold = mk("CVE-cold", Severity::High, "img:3");
    let mut crit_existing = mk("CVE-old", Severity::Critical, "img:4");
    crit_existing.status = FindingStatus::Existing;
    let mut crit_new = mk("CVE-new", Severity::Critical, "img:5");
    crit_new.status = FindingStatus::New;
    let md = cards(&run_with(vec![kev, hot, cold, crit_existing, crit_new]));
    let band = md.split("## Cards").next().unwrap();
    assert!(band.contains("## P0 \u{2014} act now"), "{band}");
    assert!(
        band.contains("`CVE-kev`") && band.contains("`CVE-hot`"),
        "{band}"
    );
    assert!(band.contains("`CVE-new`"), "new critical: {band}");
    assert!(!band.contains("CVE-cold"), "{band}");
    assert!(
        !band.contains("CVE-old"),
        "existing critical is not P0: {band}"
    );
    assert!(md.contains("KEV \u{2014} exploited in the wild"), "{md}");
    assert!(md.contains("EPSS 0.62 (likely)"), "{md}");
}

#[test]
fn board_is_capped_and_the_rest_counted() {
    let many: Vec<Finding> = (0..CARDS_MAX + 7)
        .map(|i| mk(&format!("R{i:03}"), Severity::Low, "x"))
        .collect();
    let md = cards(&run_with(many));
    assert_eq!(md.matches("\n### ").count(), CARDS_MAX);
    assert!(md.contains("across **57** rule"), "{md}");
    assert!(
        md.contains("_+7 more rules in the JSON/SARIF report_"),
        "{md}"
    );
    assert!(md.contains("`R000`") && !md.contains("`R050`"), "{md}");
}

#[test]
fn suppressed_section_groups_by_rule_with_reason() {
    let mut s1 = mk("r.sup", Severity::High, "src/a.rs:1");
    s1.status = FindingStatus::Suppressed;
    s1.suppressed_reason = Some("accepted: not reachable".into());
    let mut s2 = mk("r.sup", Severity::High, "src/b.rs:2");
    s2.status = FindingStatus::Suppressed;
    let open = mk("r.open", Severity::High, "src/c.rs:3");
    let md = cards(&run_with(vec![s1, s2, open]));
    let (before, sec) = md.split_once("## Suppressed").expect("section");
    assert!(sec.contains("(2 finding(s))"), "{sec}");
    assert_eq!(sec.matches("\n- ").count(), 1, "{sec}");
    assert!(
        sec.contains("- `r.sup` \u{00d7}2 \u{2014} accepted: not reachable"),
        "{sec}"
    );
    assert!(!before.contains("r.sup"), "not carded: {before}");
    assert!(
        before.contains("**1** open finding(s)") && before.contains("2 suppressed"),
        "{before}"
    );
}

#[test]
fn empty_board_has_no_sections() {
    let md = cards(&run_with(vec![]));
    assert!(md.contains("No open findings."), "{md}");
    assert!(!md.contains("## P0"), "{md}");
    assert!(!md.contains("## Suppressed"), "{md}");
    assert!(
        md.contains("./repo") && md.contains("readyhai `0.1.0`"),
        "{md}"
    );
}

#[test]
fn risky_text_stays_on_one_line_and_falls_back_per_category() {
    let mut f = Finding::new(
        "web.smoke",
        "web.xss",
        Category::Security,
        Severity::High,
        "reflected `tick`\nbreak",
        "http://a/x?<[b]>",
    );
    f.detail = "Reflected input renders in the page. Untrusted markup stays verbatim here and \
             this sentence is long enough to need truncation at the risk-line budget limit."
        .into();
    f.finalize();
    let md = cards(&run_with(vec![f]));
    let card = md.split("\n### ").nth(1).unwrap();
    assert_eq!(card.trim().lines().count(), 4, "one line each: {card}");
    assert!(card.starts_with("[HIGH] reflected tick break"), "{card}");
    assert!(
        card.contains("Risk: Reflected input renders in the page."),
        "{card}"
    );
    assert!(
        !card.contains("Untrusted markup"),
        "detail truncated: {card}"
    );
    assert!(
        card.contains("Do: Fix in code"),
        "category fallback: {card}"
    );
    // markdown is not escaped (same convention as pr.rs): the raw target markup survives
    assert!(card.contains("`http://a/x?<[b]>`"), "{card}");
}

#[test]
fn attack_techniques_package_and_fix_version_render() {
    let mut f = mk("CVE-2", Severity::High, "pom.xml");
    f.attack = vec!["T1190".into(), "T1078".into()];
    f.package = Some("left-pad".into());
    f.version = Some("1.0.0".into());
    f.fix_version = Some("1.0.3".into());
    let mut g = mk("CVE-3", Severity::High, "pom.xml");
    g.remediation = "x".repeat(400);
    let md = cards(&run_with(vec![f, g]));
    assert!(
        md.contains("`CVE-2` @ `left-pad` `1.0.0` \u{2192} `1.0.3` \u{b7} `tool.grype`"),
        "{md}"
    );
    assert!(md.contains("ATT&CK T1190+T1078"), "{md}");
    // remediation is clipped to the Do: budget
    assert!(
        md.lines()
            .any(|l| l.starts_with("Do: ") && l.chars().count() - 4 == 120),
        "{md}"
    );
}

#[test]
fn mapped_rule_families_render_attack_ids_without_field_data() {
    // Native readyhai rules carry no explicit `attack` data; the conservative
    // mapping table must still surface techniques on the card (Risk line).
    let mut f = Finding::new(
        "readiness.repo",
        "readiness.repo.tracked_secret_file",
        Category::Security,
        Severity::High,
        "Secret-bearing file tracked in git",
        "creds.txt",
    );
    f.finalize();
    let md = cards(&run_with(vec![f]));
    assert!(md.contains("ATT&CK T1552.001"), "{md}");
}

#[test]
fn order_is_severity_then_rule_with_hot_cards_flagged_not_reordered() {
    let mut hot_low = mk("b-hot", Severity::Low, "x");
    hot_low.epss = Some(0.9);
    let mut cold_high = mk("a-cold", Severity::Critical, "x");
    cold_high.status = FindingStatus::Existing;
    let tie1 = mk("z-rule", Severity::Low, "x");
    let tie2 = mk("a-rule", Severity::Low, "x");
    let md = cards(&run_with(vec![tie1, tie2, cold_high, hot_low]));
    let rules: Vec<&str> = md
        .split("\n### ")
        .skip(1)
        .filter_map(|c| c.lines().nth(1))
        .map(|l| l.split('`').nth(1).unwrap())
        .collect();
    assert_eq!(
        rules,
        vec!["a-cold", "a-rule", "b-hot", "z-rule"],
        "{rules:?}"
    );
}
