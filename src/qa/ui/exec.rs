use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use super::baseline::{copy_dir_pngs, visual_baseline_dir};
use super::builder::build;
use super::image::{HINT, container_base, is_missing_image, origin, playwright_image, set_mode};
use super::lh_run::{LhOpts, lh_disclosure, lh_enabled, lighthouse_run, merge_lighthouse};
use super::lighthouse::Thresholds;
use super::model::{UiReport, UiUxRatingReport};
use super::vl_defects::defects_from_vl_rating;
use super::vl_eval::{VL_SKIP_NOTE, rate_ui_ux_dir, vl_available};
use super::wire;
use crate::checks::Check;
use crate::ctx::Ctx;
use crate::model::{CheckOutput, CheckStatus, Finding, Profile, TargetKind};
use crate::qa::model::Defect;
use crate::tools::ToolSpec;

/// Removes out/secrets on drop, so role cookies never outlive the run (even on error).
pub struct SecretsGuard(pub PathBuf);
impl Drop for SecretsGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn load_journeys(path: &Path) -> Result<Vec<serde_json::Value>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("journeys file {}", path.display()))?;
    let v: serde_json::Value =
        serde_norway::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    Ok(match v {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Object(mut o) => match o.remove("journeys") {
            Some(serde_json::Value::Array(a)) => a,
            _ => vec![serde_json::Value::Object(o)],
        },
        _ => vec![],
    })
}

pub fn run(ctx: &Ctx) -> Result<CheckOutput> {
    let qa = ctx.qa.as_ref().context("not a QA run")?;
    let url = ctx.target.url.clone().context("no target url")?;
    if !ctx.docker.available {
        return Ok(CheckOutput::status(CheckStatus::Skipped(
            "docker not available".into(),
        )));
    }
    let (cbase, gw) = container_base(&url);
    let out = ctx.out_dir();
    std::fs::create_dir_all(&out)?;

    let standard = ctx.profile >= Profile::Standard;
    // Engine matrix, and where Chromium comes from: either the runner image, or — when the operator
    // opted in — a browser they already started, found through its DevTools endpoint. A reused
    // browser gives real console/devtools/performance signal and the target sees one browser
    // instead of three headless ones, which is the whole point of the attach.
    // `--browsers` first, READYHAI_UI_BROWSERS second: an explicit flag on the command line wins,
    // and the variable is what decides when the flag was absent.
    let sel = super::browsers::selection(
        wire::engine_list(&qa.browsers)
            .as_deref()
            .or(std::env::var("READYHAI_UI_BROWSERS").ok().as_deref()),
        ctx.profile,
    );
    // `READYHAI_CDP_URL` wins outright; otherwise detection runs when READYHAI_USE_USER_BROWSER is
    // set OR browser_mode=="host_cdp" was chosen for this run.
    let force_cdp = qa.browser_mode.as_deref() == Some("host_cdp");
    let reuse =
        super::browsers::reuse::detect_with_opt(std::env::var("READYHAI_CDP_URL").ok(), force_cdp);
    // A localhost CDP endpoint is the host's browser, so the container needs the host gateway.
    let endpoint = reuse.endpoint();
    let attach_local = endpoint.is_some_and(|e| super::image::is_local(&e.url));
    let mut modes = vec!["crawl", "responsive", "a11y", "vitals"];
    if sel.engines.len() > 1 {
        modes.push("cross_browser");
    }
    let journeys = match (&qa.journeys, standard) {
        (Some(p), true) => load_journeys(p)?,
        _ => vec![],
    };
    if standard {
        if qa.nonprod {
            modes.push("forms");
        }
        if !journeys.is_empty() {
            modes.push("journeys");
        }
        modes.push("visual");
    }
    if qa.interact.unwrap_or(standard) {
        modes.push("interact");
    }
    let mut llm_json: Option<serde_json::Value> = None;
    let mut llm_api_key: Option<String> = None;
    let mut llm_local = false;
    if qa.llm_browser.unwrap_or(false) {
        modes.push("llm_browser");
        if let Ok(cfg) = crate::llm::LlmConfig::from_env() {
            if let Ok(raw_url) = cfg.base_url() {
                llm_local = super::image::is_local(&raw_url);
                let c_url = crate::llm::container_loopback_to_host(&raw_url);
                let model = if cfg.model.trim().is_empty() {
                    super::browser_agent::DEFAULT_REASONING_MODEL.to_string()
                } else {
                    cfg.model.clone()
                };
                llm_json = Some(serde_json::json!({
                    "url": c_url,
                    "model": model,
                    "models": cfg.model_chain(),
                    "thinking": cfg.thinking,
                }));
            }
            llm_api_key = cfg
                .api_key
                .as_ref()
                .map(|k| k.expose().to_string())
                .or_else(|| {
                    cfg.provider
                        .api_key_env
                        .and_then(|e| std::env::var(e).ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
        }
    }
    let gw = gw || attach_local || llm_local;
    let attach_cdp = endpoint.map(|e| super::browsers::cdp_url_for_container(&e.url, attach_local));

    // Role storageState → out/secrets (deleted by the guard).
    let secrets = out.join("secrets");
    let _guard = SecretsGuard(secrets.clone());
    let mut roles = vec![];
    let mut notes = vec![];
    if !journeys.is_empty() {
        std::fs::create_dir_all(&secrets)?;
        set_mode(&secrets, 0o700);
        for r in &qa.roles.roles {
            let Some(ss) = &r.storage_state else { continue };
            let src = qa.roles.dir.join(ss);
            let dst = secrets.join(format!("{}.json", r.name));
            if std::fs::copy(&src, &dst).is_ok() {
                // Owner-only; the runner is started as the owner's uid (ts.user below).
                set_mode(&dst, 0o600);
                roles.push(serde_json::json!({"name": r.name, "storage_state_path": format!("/out/secrets/{}.json", r.name)}));
            } else {
                notes.push(format!(
                    "role {}: storageState not readable, UI journeys skipped for this role",
                    r.name
                ));
            }
        }
    }

    // Visual baselines.
    let bdir = visual_baseline_dir(
        &crate::engine::data_dir(),
        &crate::engine::target_key(&ctx.target),
    );
    let have_baseline = copy_dir_pngs(&bdir, &out.join("visual-baseline"), false) > 0;
    let _ = std::fs::remove_dir_all(out.join("shots"));

    let input = serde_json::json!({
        "base_url": cbase, "max_pages": 20, "modes": modes,
        "viewports": [[375, 812], [768, 1024], [1366, 768]],
        "nonprod": qa.nonprod, "roles": roles, "journeys": journeys,
        "visual_baseline_dir": "/out/visual-baseline", "axe": true,
        "browsers": sel.engines,
        // The operator's browser listens on the host, so a localhost endpoint has to be rewritten
        // or the runner inside the container can never reach it. `cdp_browser` carries who answered
        // so the runner's own note names it instead of guessing from the version string.
        "cdp_url": attach_cdp.as_deref(),
        "cdp_browser": endpoint.map(|e| e.label()),
        "cdp_default_profile": endpoint.is_some_and(|e| e.default_profile),
        // The target's real address, which the runner needs only when Chromium is *attached*: an
        // attached browser runs next to the operator, where `host.docker.internal` does not
        // resolve, so it navigates here instead while the report keeps the address above.
        "attach_base_url": url,
        "llm": llm_json,
    });
    let _ = std::fs::remove_file(out.join("qa-ui.json"));
    std::fs::write(
        out.join("qa-ui-input.json"),
        serde_json::to_vec_pretty(&input)?,
    )?;

    let mut ts = ToolSpec::new(
        "playwright",
        &["node", "/runner/qa.mjs", "/out/qa-ui-input.json"],
    );
    #[cfg(unix)]
    if !roles.is_empty() {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(&secrets) {
            ts.user = Some(format!("{}:{}", m.uid(), m.gid()));
        }
    }
    ts.image = Some(playwright_image());
    ts.network = true;
    ts.host_gateway = gw;
    ts.memory = "2g".into();
    // Each extra engine re-crawls the same pages, so the budget scales with the matrix.
    ts.timeout_secs = 660 + 240 * (sel.engines.len().saturating_sub(1)) as u64;
    ts.tmpfs = vec!["/home/pwuser:rw,size=256m,mode=1777".into()];
    ts.env = vec![("PLAYWRIGHT_BROWSERS_PATH".into(), "/ms-playwright".into())];
    if let Some(key) = llm_api_key {
        ts.env.push(("READYHAI_LLM_API_KEY".into(), key));
    }
    let run = match ctx.docker.run(ctx, &ts) {
        Ok(r) => r,
        Err(e) if is_missing_image(&e.to_string()) => {
            return Ok(CheckOutput::status(CheckStatus::Skipped(HINT.into())));
        }
        Err(e) => return Err(e),
    };
    let Ok(text) = std::fs::read_to_string(out.join("qa-ui.json")) else {
        if is_missing_image(&run.stderr_tail) {
            return Ok(CheckOutput::status(CheckStatus::Skipped(HINT.into())));
        }
        return Ok(CheckOutput::status(CheckStatus::Errored(format!(
            "qa.mjs produced no report (exit {}): {}",
            run.exit_code,
            run.stderr_tail.chars().take(300).collect::<String>()
        ))));
    };
    let rep: UiReport = serde_json::from_str(&text).context("parse qa-ui.json")?;

    let (corigin, oorigin) = (origin(&cbase), origin(&url));
    let unmap = move |s: &str| s.replace(&corigin, &oorigin);
    let env = if qa.nonprod {
        "nonprod"
    } else {
        "unclassified (writes disabled)"
    };
    let env_label = format!("{env}: {url}");
    let mut built = build(&rep, &env_label, &unmap);
    built.notes.push(super::browsers::note(
        &sel,
        &reuse,
        // The runner says whether it really drove a page in that browser; the probe alone does not
        // prove the attach happened.
        rep.attached,
    ));
    built.notes.extend(notes);

    // Lighthouse runs in its own container with a Chrome it launched itself: it needs to control
    // the process for CPU throttling, and the operator's READYHAI_CDP_URL browser would measure
    // that profile's extensions and cache instead of the product.
    let th = Thresholds::from_env();
    let lh_env = std::env::var("READYHAI_LIGHTHOUSE").ok();
    // lh_run's gate answers for READYHAI_LIGHTHOUSE and the profile; the flag only decides on top
    // of it, and never against a value the operator pinned in the environment.
    let gate = lh_enabled(lh_env.as_deref(), standard);
    let lh_on = wire::lh_choice(qa.lighthouse, lh_env.as_deref(), gate);
    if !lh_on {
        built.notes.push(wire::lh_skip_note(
            qa.lighthouse,
            lh_env.as_deref(),
            standard,
        ));
    }
    let mut lh_wire = None;
    if lh_on {
        let opts = LhOpts::new(&cbase, &rep);
        let mut lh_notes_out = vec![];
        if let Some(lh) = lighthouse_run(ctx, &out, gw, &opts, &mut lh_notes_out) {
            built.notes.extend(lh_disclosure(&lh, &th, opts.throttled));
            merge_lighthouse(&mut built, &lh, &env_label, &unmap, &th);
            lh_wire = Some(wire::lighthouse_wire(&lh));
        } else {
            built.notes.extend(lh_notes_out);
        }
    }

    // Vision-model UI/UX rating (advisory), then the structured rollups the report and the API
    // both read. Built here, in Rust, once: no renderer redoes this arithmetic.
    let (vl_rating, vl_defects) = vl_rating(
        qa.vl_ui,
        &out.join("shots"),
        rep.vl_rating.clone(),
        &mut built.notes,
    );
    let cross_browser = wire::cross_browser_wire(&rep, &sel);
    built.defects.extend(vl_defects);

    // Evidence → run_dir/artifacts/ui/, and first-run baseline.
    let art = ctx.run_dir.join("artifacts").join("ui");
    for sub in ["shots", "traces", "browsers", "lh"] {
        if let Ok(rd) = std::fs::read_dir(out.join(sub)) {
            let _ = std::fs::create_dir_all(art.join(sub));
            for e in rd.flatten() {
                let _ = std::fs::copy(e.path(), art.join(sub).join(e.file_name()));
            }
        }
    }
    if !have_baseline && rep.pages.iter().any(|p| !p.shots.is_empty()) {
        let n = copy_dir_pngs(&out.join("shots"), &bdir, true);
        if n > 0 {
            built.notes.push(format!("UI visual: no baseline existed, stored {n} screenshot(s) as the baseline ({}). Next run compares against them; promote a later run with `readyhai baseline accept <run>`.", bdir.display()));
        }
    }
    if !modes.contains(&"forms") {
        built.notes.push(if standard && !qa.nonprod {
            "UI forms not tested: target not tagged nonprod".into()
        } else {
            "UI forms/journeys/visual run only in the standard profile".to_string()
        });
    }

    let findings: Vec<Finding> = built
        .defects
        .iter()
        .map(|d| d.to_finding("qa.ui"))
        .collect();
    qa.with(|c| {
        c.cases.extend(built.cases);
        c.results.extend(built.results);
        c.defects.extend(built.defects);
        for (r, col, cell) in built
            .coverage
            .cells
            .iter()
            .map(|(r, c, x)| (&built.coverage.rows[*r], &built.coverage.columns[*c], *x))
        {
            c.coverage.set(r, col, cell);
        }
        c.notes.extend(built.notes);
        c.ui_ux_rating = vl_rating;
        c.lighthouse = lh_wire;
        c.cross_browser = cross_browser;
        c.interactions_summary = rep.interactions_summary;
        c.browser_agent = rep.browser_agent;
    });
    Ok(CheckOutput::findings(findings))
}

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "qa.ui",
            "UI exploratory QA: responsive, a11y, forms, journeys, visual, vitals (Playwright)",
            &[TargetKind::Web],
            Profile::Quick,
            run,
        )
        .qa()
        .tool("playwright"),
    ]
}

/// Labels a rating as model prose so no renderer can present it as a measurement.
fn carry(r: &UiUxRatingReport, notes: &mut Vec<String>) -> (Option<UiUxRatingReport>, Vec<Defect>) {
    notes.push(format!(
        "UI/UX rating came from the vision model ({}): advisory only.",
        crate::qa::ui::vl_eval::VL_PROVENANCE
    ));
    (Some(r.clone()), vec![])
}

/// Optional vision-model rating of this run's screenshots.
///
/// Advisory by contract: the rating and the defects derived from it are model prose, so they carry
/// [`VL_PROVENANCE`] and can never flip a verdict. A run with no VL endpoint records the skip
/// instead of inventing a score, and a rating that failed to parse is reported as a failure —
/// never as a UI that scored 0.
fn vl_rating(
    enabled: bool,
    shots_dir: &Path,
    engine: Option<UiUxRatingReport>,
    notes: &mut Vec<String>,
) -> (Option<UiUxRatingReport>, Vec<Defect>) {
    // A rating the UI engine itself produced is measured output and is carried either way.
    let from_engine = engine.map(|r| carry(&r, notes));
    if !enabled {
        return from_engine.unwrap_or((None, vec![]));
    }
    if !vl_available() {
        notes.push(VL_SKIP_NOTE.into());
        return from_engine.unwrap_or((None, vec![]));
    }
    match rate_ui_ux_dir(shots_dir) {
        Ok(Some(rating)) => {
            // Findings are filed against the first rated shot; the rating lists every source.
            let page = rating
                .sources
                .first()
                .cloned()
                .unwrap_or_else(|| "rated screenshots".into());
            let defects = defects_from_vl_rating(&rating, &page);
            notes.push(format!(
                "UI/UX rating came from the vision model ({}): advisory only, it adds advice and \
                 cannot change the verdict.",
                crate::qa::ui::vl_eval::VL_PROVENANCE
            ));
            (Some(rating), defects)
        }
        Ok(None) => {
            if let Some(x) = from_engine {
                return x;
            }
            notes.push(
                "VL UI/UX rating skipped: no screenshot in this run was usable (the UI produced \
                 none, or every capture was too large to read). No score exists."
                    .into(),
            );
            (None, vec![])
        }
        Err(e) => {
            notes.push(format!("VL UI/UX rating failed: {e:#}"));
            if let Some(x) = from_engine {
                return x;
            }
            (None, vec![])
        }
    }
}
