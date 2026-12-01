use super::docker::{exec_with, rewrite_scrubbed};
use super::pinning::{
    digest_drift, pick_lock_text, plugin_pull_plan, pull_plugin_refs, ref_with_digest,
    resolve_entry,
};
use super::plugins::exit_incompleteness;
use super::types::LockFile;
use super::*;
use crate::ctx::Ctx;
use crate::model::{
    Category, CheckResult, CheckStatus, Finding, Profile, Severity, TargetKind, Verdict,
};
use anyhow::anyhow;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- run_capped

#[test]
fn run_capped_kills_on_timeout() {
    let t0 = Instant::now();
    let o = run_capped(
        Command::new("sh").args(["-c", "sleep 30"]),
        Duration::from_millis(300),
        1024,
        None,
    )
    .unwrap();
    assert!(o.timed_out && !o.success() && o.status.is_none());
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
}

#[test]
fn run_capped_bounds_output_and_keeps_the_tail() {
    // ~2 MiB of output with cap 1 KiB: head capped, tail retained, child not blocked
    let o = run_capped(
        Command::new("sh").args(["-c", "yes abcdefgh | head -c 2000000; echo END-MARKER"]),
        Duration::from_secs(20),
        1024,
        None,
    )
    .unwrap();
    assert!(o.success() && o.truncated);
    assert_eq!(o.stdout.len(), 1024);
    assert!(String::from_utf8_lossy(&o.stdout_tail).contains("END-MARKER"));
}

#[test]
fn run_capped_stdin_is_null_and_stdout_is_captured() {
    // `cat` would hang on an inherited terminal/pipe; with null stdin it returns at once
    let o = run_capped(&mut Command::new("cat"), Duration::from_secs(5), 1024, None).unwrap();
    assert!(o.success() && o.stdout.is_empty());
    let o = run_capped(
        &mut Command::new("cat"),
        Duration::from_secs(5),
        1024,
        Some(b"piped in"),
    )
    .unwrap();
    assert_eq!(o.stdout_lossy(), "piped in");
    let o = run_capped(
        Command::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]),
        Duration::from_secs(5),
        1024,
        None,
    )
    .unwrap();
    assert_eq!(
        (
            o.stdout_lossy().trim(),
            o.stderr_lossy().trim(),
            o.status.and_then(|s| s.code())
        ),
        ("out", "err", Some(3))
    );
    assert!(
        run_capped(
            &mut Command::new("/nonexistent/binary"),
            Duration::from_secs(1),
            10,
            None
        )
        .is_err()
    );
}

#[test]
fn run_capped_does_not_wait_for_a_grandchild_holding_the_pipe() {
    // the shell exits at once but leaves `sleep` holding stdout open
    let t0 = Instant::now();
    let o = run_capped(
        Command::new("sh").args(["-c", "sleep 20 & echo started"]),
        Duration::from_secs(10),
        1024,
        None,
    )
    .unwrap();
    assert!(o.success());
    assert!(t0.elapsed() < Duration::from_secs(6), "{:?}", t0.elapsed());
}

const SECRET: &str = "FAKE-SECRET-VALUE-9f8e7d6c";
const GITLEAKS: &str = include_str!("../../tests/fixtures/tool-outputs/gitleaks.json");
const GRYPE: &str = include_str!("../../tests/fixtures/tool-outputs/grype.json");
const SEMGREP: &str = include_str!("../../tests/fixtures/tool-outputs/semgrep.json");
const HADOLINT: &str = include_str!("../../tests/fixtures/tool-outputs/hadolint.json");
const CHECKOV: &str = include_str!("../../tests/fixtures/tool-outputs/checkov.json");
const DOCKLE: &str = include_str!("../../tests/fixtures/tool-outputs/dockle.json");
const JUNIT: &str = include_str!("../../tests/fixtures/tool-outputs/junit.xml");
const SARIF: &str = include_str!("../../tests/fixtures/tool-outputs/sarif.json");
const SARIF_INCOMPLETE: &str =
    include_str!("../../tests/fixtures/tool-outputs/sarif-incomplete.json");
const SARIF_NOTIFICATION: &str =
    include_str!("../../tests/fixtures/tool-outputs/sarif-notification.json");

fn dump(f: &[Finding]) -> String {
    serde_json::to_string(f).unwrap()
}
fn fin(mut v: Vec<Finding>) -> Vec<Finding> {
    v.iter_mut().for_each(|f| f.finalize());
    v
}

#[test]
fn policy_rejects_bad_args() {
    let v =
        |a: &[&str]| validate_create_policy(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(v(&["--privileged"]).is_err());
    assert!(v(&["--network", "host"]).is_err());
    assert!(v(&["--network=host"]).is_err());
    assert!(v(&["-v", "/var/run/docker.sock:/var/run/docker.sock"]).is_err());
    assert!(v(&["-v", "/etc:/etc:ro"]).is_err());
    assert!(v(&["--mount", "type=bind,src=/,dst=/host"]).is_err());
    assert!(
        v(&[
            "-v",
            "/a/b:/src:ro",
            "--network",
            "none",
            "--cap-drop",
            "ALL"
        ])
        .is_ok()
    );
}

#[test]
fn lock_loads_and_pins() {
    let (img, pinned) = image_for("grype");
    // tools.lock.toml pins grype by digest
    assert!(img.starts_with("anchore/grype@sha256:"), "{img}");
    assert!(pinned);
    assert_eq!(
        ref_with_digest("a/b:1.0", "sha256:abc"),
        ("a/b@sha256:abc".to_string(), true)
    );
    assert_eq!(
        ref_with_digest("localhost:5000/b:1.0", "sha256:abc").0,
        "localhost:5000/b@sha256:abc"
    );
}

#[test]
fn gitleaks_golden() {
    let f = fin(parse_gitleaks(GITLEAKS).unwrap());
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].rule, "secrets.aws-access-token");
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(f[0].location, "config/settings.py:12");
    assert!(!dump(&f).contains(SECRET));
    let scrubbed = scrub_gitleaks(GITLEAKS).unwrap();
    assert!(!scrubbed.contains(SECRET));
}

#[test]
fn grype_golden_and_fp_stability() {
    let f = fin(parse_grype(GRYPE).unwrap());
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].rule, "GHSA-xxxx-yyyy-zzzz");
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(f[0].fix_version.as_deref(), Some("2.31.0"));
    assert_eq!(f[0].epss, Some(0.0123));
    assert_eq!(f[0].category, Category::SupplyChain);
    assert!(f[0].ids.contains(&"CVE-2024-35195".to_string()));
    assert_eq!(f[0].location, "requirements.txt");
    assert!(f[1].kev);
    assert_eq!(f[1].category, Category::Security);
    assert_eq!(f[1].severity, Severity::Critical);
    let g = fin(parse_grype(&GRYPE.replace("2.25.0", "2.26.0")).unwrap());
    assert_eq!(f[0].fingerprint, g[0].fingerprint);
    assert_ne!(f[0].version, g[0].version);
}

#[test]
fn semgrep_golden() {
    let f = fin(parse_semgrep(SEMGREP).unwrap());
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(f[1].severity, Severity::Medium);
    assert_eq!(f[0].location, "app/db.py:42");
    assert!(!dump(&f).contains(SECRET));
    assert!(!scrub_semgrep(SEMGREP).unwrap().contains(SECRET));
    // line-number shift keeps the fingerprint
    let g = fin(parse_semgrep(&SEMGREP.replace("\"line\":42", "\"line\":50")).unwrap());
    assert_eq!(f[0].fingerprint, g[0].fingerprint);
}

#[test]
fn opengrep_golden_and_taint_trace() {
    let (img, pinned) = image_for("opengrep");
    assert!(img.starts_with("wollomatic/opengrep@sha256:"), "{img}");
    assert!(pinned);
    assert!(checks().iter().any(|c| c.id == "tool.opengrep"));

    let j = format!(
        r#"{{"results":[{{"check_id":"cache.opengrep.python.sqli.tainted-sql","path":"/src/app/routes.py","start":{{"line":27}},"extra":{{"severity":"ERROR","message":"SQL query constructed from user input","lines":"cur.execute(q) # {SECRET}","dataflow_trace":{{"taint_source":["CliLoc",[{{"path":"/src/app/routes.py","start":{{"line":12}}}},"request.args.get"]],"intermediate_vars":[{{"location":{{"path":"/src/app/routes.py","start":{{"line":19}}}},"content":"q"}}],"taint_sink":["CliLoc",[{{"path":"/src/app/routes.py","start":{{"line":27}}}},"cur.execute(q)"]]}}}}}}]}}"#
    );
    let f = fin(parse_opengrep(&j).unwrap());
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].check, "tool.opengrep");
    assert_eq!(f[0].rule, "python.sqli.tainted-sql");
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(f[0].location, "app/routes.py:27");
    assert!(
        f[0].detail.contains("12") && f[0].detail.contains("27"),
        "{}",
        f[0].detail
    );
    assert!(!dump(&f).contains(SECRET));
    let scrubbed = scrub_semgrep(&j).unwrap();
    assert!(!scrubbed.contains(SECRET));
}

#[test]
fn hadolint_golden() {
    let f = parse_hadolint(HADOLINT).unwrap();
    assert_eq!(f.len(), 3);
    assert_eq!(f[0].location, "Dockerfile:1");
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(f[1].category, Category::Security);
    assert_eq!(f[2].severity, Severity::High);
    assert_eq!(f[2].location, "sub/Dockerfile:3");
}

#[test]
fn checkov_golden() {
    let f = parse_checkov(CHECKOV).unwrap();
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].rule, "CKV_K8S_23");
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(f[0].location, "deploy/app.yaml:1");
    assert_eq!(f[1].severity, Severity::High);
    assert!(!dump(&f).contains(SECRET));
    assert!(!scrub_checkov(CHECKOV).unwrap().contains(SECRET));
    // list form
    let l = format!("[{CHECKOV}]");
    assert_eq!(parse_checkov(&l).unwrap().len(), 2);
}

#[test]
fn dockle_golden() {
    let f = parse_dockle(DOCKLE, "app:1").unwrap();
    assert_eq!(f.len(), 3);
    assert_eq!(f[0].severity, Severity::Medium);
    assert_eq!(f[1].severity, Severity::High);
    assert_eq!(f[2].severity, Severity::Low);
    assert_eq!(f[0].location, "app:1");
}

#[test]
fn image_inspect_rules() {
    let j = r#"[{"Size":2000000000,"Config":{"User":"","Healthcheck":null}}]"#;
    let f = parse_image_inspect(j, "myapp:latest").unwrap();
    let rules: Vec<&str> = f.iter().map(|x| x.rule.as_str()).collect();
    for r in [
        "image.root_user",
        "image.no_healthcheck",
        "image.large",
        "image.latest_tag",
    ] {
        assert!(rules.contains(&r), "{r}");
    }
    let ok = r#"[{"Size":10,"Config":{"User":"1000","Healthcheck":{"Test":["CMD","true"]}}}]"#;
    assert!(parse_image_inspect(ok, "myapp:1.2").unwrap().is_empty());
}

#[test]
fn junit_golden() {
    let c = parse_junit(JUNIT);
    assert_eq!(c.len(), 4);
    assert!(c[1].failed);
    assert_eq!(c[1].message, "assert 1 < 0 && \"x\"");
    assert_eq!(c[1].suite, "tests.test_a");
    assert!(c[2].errored && !c[2].failed);
    assert!(c[3].skipped);
    let o = junit_output(JUNIT, 1);
    assert_eq!(o.findings.len(), 1);
    assert_eq!(o.findings[0].rule, "tests.failed");
    assert_eq!(o.findings[0].location, "tests.test_a::test_bad");
    let errs = r#"<testsuite><testcase classname="a" name="b"><error message="x"/></testcase></testsuite>"#;
    assert!(matches!(
        junit_output(errs, 1).status,
        Some(CheckStatus::Errored(_))
    ));
}

#[test]
fn sarif_golden() {
    let f = parse_sarif_report(SARIF, "plugin.x").unwrap().0;
    assert_eq!(f.len(), 2);
    assert_eq!(f[0].rule, "XR001");
    assert_eq!(f[0].severity, Severity::High);
    assert_eq!(f[0].location, "a/b.py:5");
    assert_eq!(f[1].severity, Severity::Low);
}

/// A tool that reports a broken run must never look like a clean scan: an empty `results`
/// with `executionSuccessful: false` yields an incompleteness note, not silence.
#[test]
fn sarif_incomplete_run_is_never_clean() {
    let (f, notes) = parse_sarif_report(SARIF_INCOMPLETE, "plugin.x").unwrap();
    assert!(f.is_empty());
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("executionSuccessful=false"), "{notes:?}");
    assert!(notes[0].contains("permission denied"), "{notes:?}");
    // Partial status is what keeps the gate from passing on unknown coverage.
    let out = partial(notes, f);
    let status = out.status.expect("partial status");
    assert!(matches!(status, CheckStatus::Partial(_)));
    let check = CheckResult {
        id: "plugin.x".into(),
        title: String::new(),
        tool: Some("x".into()),
        status,
        findings: 0,
        duration_ms: 0,
    };
    let pol = crate::policy::Policy::load(None).unwrap();
    let (v, reasons) = crate::policy::verdict(&pol, &[], std::slice::from_ref(&check));
    assert_ne!(v, Verdict::Pass, "{reasons:?}");
}

/// A note-level notification is normal chatter; an error/exception one is not.
#[test]
fn sarif_error_notification_is_incomplete_but_note_is_not() {
    let (_, notes) = parse_sarif_report(SARIF_NOTIFICATION, "plugin.x").unwrap();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("error notification"), "{notes:?}");
    assert!(notes[0].contains("rule R7 crashed"), "{notes:?}");
    let (_, clean) = parse_sarif_report(SARIF, "plugin.x").unwrap();
    assert!(clean.is_empty(), "honest SARIF must stay clean: {clean:?}");
}

/// `attack.tNNNN` tags in `rules[].properties.tags` (Trivy/Checkov/CodeQL
/// convention) become validated technique ids on the matching findings. Tags we
/// cannot validate, findings whose rule has no tags and malformed tags are all
/// ignored rather than passed through.
#[test]
fn sarif_attack_tags_are_harvested_per_rule() {
    let doc = r#"{
      "version": "2.1.0",
      "runs": [{
        "tool": {"driver": {"name": "third-party", "rules": [
          {"id": "AVD-GO-0001", "properties": {"tags": ["attack.t1552.001", "attack.T1190", "mcp-mitigations", "attack.t99", "attack.not-a-tag", "attack.t1552.001"]}},
          {"id": "AVD-GO-0002", "properties": {"tags": ["high", "attack.t"]}}
        ]}},
        "results": [
          {"ruleId": "AVD-GO-0001", "level": "error", "message": {"text": "hardcoded secret"}},
          {"ruleId": "AVD-GO-0002", "level": "warning", "message": {"text": "weak crypto"}},
          {"ruleId": "AVD-UNKNOWN", "level": "note", "message": {"text": "no rule entry"}}
        ]
      }]
    }"#;
    let (f, notes) = parse_sarif_report(doc, "plugin.x").unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(f.len(), 3);
    assert_eq!(
        f[0].attack,
        vec!["T1552.001".to_string(), "T1190".to_string()]
    );
    assert!(
        f[1].attack.is_empty(),
        "malformed tags must be dropped: {:?}",
        f[1].attack
    );
    assert!(f[2].attack.is_empty(), "untagged rule must stay unmapped");
}

/// Every exit code decides it; only the exempt `lines` format stays silent on a non-zero exit.
#[test]
fn nonzero_exit_with_parseable_output_is_partial() {
    assert!(exit_incompleteness("sarif", 0, "").is_none());
    assert!(exit_incompleteness("lines", 1, "boom").is_none());
    let n = exit_incompleteness("sarif", 3, "line1\nline2").unwrap();
    assert!(n.contains("exited 3") && n.contains("line1"), "{n}");
}

#[test]
fn plugin_loading() {
    let dir = std::env::temp_dir().join(format!("readyhai-plug-{:08x}", rand::random::<u32>()));
    let p = dir.join("demo");
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(
        p.join("plugin.toml"),
        r#"
id = "demo"
title = "Demo plugin"
kinds = ["repo", "image"]
profile = "quick"
image = "example/demo@sha256:0000"
args = ["--src", "{src}", "--out", "{out}/demo.sarif"]
network = false
output = "/out/demo.sarif"
format = "sarif"
"#,
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("bad")).unwrap();
    std::fs::write(dir.join("bad").join("plugin.toml"), "not toml [").unwrap();
    let c = plugin_checks(&dir);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].id, "plugin.demo");
    assert_eq!(c[0].kinds, vec![TargetKind::Repo, TargetKind::Image]);
    assert_eq!(c[0].min_profile, Profile::Quick);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plugin_new_fields_parse_and_validate() {
    let dir = std::env::temp_dir().join(format!("readyhai-plug2-{:08x}", rand::random::<u32>()));
    let mk = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("plugin.toml"), body).unwrap();
    };
    mk(
        "ok",
        r#"
id = "ok"
kinds = ["web"]
image = "x/y@sha256:0000"
stdout = true
env = ["MY_TOKEN"]
cache_rw = true
host_gateway = true
user = "1000:1000"
intrusive = true
format = "readyhai-json"
"#,
    );
    mk(
        "baduser",
        r#"
id = "baduser"
kinds = ["web"]
image = "x/y"
output = "/out/x.sarif"
user = "root"
format = "sarif"
"#,
    );
    mk(
        "badenv",
        r#"
id = "badenv"
kinds = ["web"]
image = "x/y"
output = "/out/x.sarif"
env = ["OK_1", "not an ident!"]
format = "sarif"
"#,
    );
    mk(
        "noout",
        r#"
id = "noout"
kinds = ["web"]
image = "x/y"
format = "sarif"
"#,
    );
    let c = plugin_checks(&dir);
    assert_eq!(
        c.len(),
        1,
        "only the valid plugin loads: {:?}",
        c.iter().map(|x| &x.id).collect::<Vec<_>>()
    );
    assert_eq!(c[0].id, "plugin.ok");
    assert!(c[0].intrusive);
    assert_eq!(c[0].kinds, vec![TargetKind::Web]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A plugin dir with one loaded, one parse-broken, and one rule-violating pack.
/// `loaddemo` loads (no `[plugin]` output but stdout=true), `broken` fails to parse,
/// `noout` is a valid file format plugin with no output path.
fn plug_diag_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rh-{tag}-{:08x}", rand::random::<u32>()));
    let mk = |name: &str, body: &str| {
        let p = dir.join(name);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("plugin.toml"), body).unwrap();
    };
    mk(
        "loaddemo",
        r#"
id = "loaddemo"
kinds = ["repo"]
image = "demo/x@sha256:aaaa"
stdout = true
format = "json"
"#,
    );
    mk("broken", "this is = not valid toml [");
    mk(
        "noout",
        r#"
id = "noout"
kinds = ["repo"]
image = "demo/y"
format = "sarif"
"#,
    );
    dir
}

#[test]
fn plugin_diags_report_load_and_skip_reasons() {
    let dir = plug_diag_dir("diag");
    // A directory without a readable plugin.toml is not a candidate at all.
    std::fs::create_dir_all(dir.join("notapack")).unwrap();
    let d = plugin_diags(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    let loaded: Vec<&str> = d
        .iter()
        .filter(|x| matches!(x.status, PluginLoad::Loaded))
        .map(|x| x.id.as_str())
        .collect();
    let skipped: Vec<&str> = d
        .iter()
        .filter(|x| matches!(x.status, PluginLoad::Skipped))
        .map(|x| x.id.as_str())
        .collect();
    let order: Vec<&str> = d.iter().map(|x| x.id.as_str()).collect();
    assert_eq!(
        order,
        ["broken", "loaddemo", "noout"],
        "sorted by dir, one record per candidate pack"
    );
    assert_eq!(loaded, ["loaddemo"]);
    assert_eq!(skipped, ["broken", "noout"]);
    let broken = d.iter().find(|x| x.id == "broken").unwrap();
    let br = broken.reason.as_deref();
    assert!(br.is_some_and(|r| r.contains("parse")), "{br:?}");
    assert!(
        broken.image.is_empty(),
        "a plugin that won't parse has no image"
    );
    let loaded = d.iter().find(|x| x.id == "loaddemo").unwrap();
    assert!(loaded.reason.is_none(), "loaded plugins carry no reason");
    assert_eq!(loaded.image, "demo/x@sha256:aaaa");
    let noout = d.iter().find(|x| x.id == "noout").unwrap();
    let nr = noout.reason.as_deref();
    assert!(nr.is_some_and(|r| r.contains("no output path")), "{nr:?}");
}

#[test]
fn plugin_image_refs_only_lists_loaded() {
    let dir = plug_diag_dir("refs");
    let refs = plugin_image_refs(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        refs,
        vec![("loaddemo".to_string(), "demo/x@sha256:aaaa".to_string())]
    );
}

#[test]
fn plugin_pull_plan_dedups_across_plugins_and_lock() {
    let lock: LockFile =
        toml::from_str("[tools.grype]\nimage=\"ghcr.io/anchore/grype:v1\"\ndigest=\"sha256:g\"\n")
            .unwrap();
    let refs = vec![
        ("a".to_string(), "reg/x:1".to_string()),
        ("b".to_string(), "reg/x:1".to_string()), // dup across plugins
        ("c".to_string(), "ghcr.io/anchore/grype:v1".to_string()), // already in lock
        ("d".to_string(), String::new()),         // no image
        ("e".to_string(), "reg/y:2".to_string()),
    ];
    let plan = plugin_pull_plan(&lock, &refs);
    assert_eq!(
        plan,
        vec![
            ("a".to_string(), "reg/x:1".to_string()),
            ("e".to_string(), "reg/y:2".to_string())
        ]
    );
}

#[test]
fn digest_drift_only_when_both_pinned_and_differ() {
    // matching digests -> no warning
    assert!(
        digest_drift("r@sha256:aaa", "r@sha256:aaa").is_none(),
        "match is clean"
    );
    // differing digests -> warning naming both refs
    let w = digest_drift("r@sha256:aaa", "r@sha256:bbb").unwrap();
    assert!(
        w.contains("r@sha256:aaa") && w.contains("r@sha256:bbb"),
        "{w}"
    );
    // the plugin didn't pin a digest -> nothing to compare
    assert!(digest_drift("r:latest", "r@sha256:bbb").is_none());
    // image has no RepoDigests (locally built) -> nothing to compare
    assert!(digest_drift("r@sha256:aaa", "sha256:local").is_none());
}

#[test]
fn pull_plugin_refs_warns_and_continues_offline() {
    // No docker: the pull closure reports failure. Non-strict must not bail.
    let plan = [("x".to_string(), "reg/x:1".to_string())];
    let warns = std::cell::RefCell::new(Vec::new());
    let push = |w: String| warns.borrow_mut().push(w);
    let r = pull_plugin_refs(&plan, false, &|_| Ok(false), &|_| None, &push);
    assert!(r.is_ok(), "a failed pull without --lock is only a warning");
    let warns = warns.into_inner();
    let found = warns
        .iter()
        .any(|w| w.contains("x") && w.contains("could not be pulled"));
    assert!(found, "{warns:?}");

    // A pull that cannot even start (docker missing) is also a non-fatal warning.
    let warns2 = std::cell::RefCell::new(Vec::new());
    let push2 = |w: String| warns2.borrow_mut().push(w);
    let r2 = pull_plugin_refs(
        &plan,
        false,
        &|_| Err(anyhow!("docker: executable not found")),
        &|_| None,
        &push2,
    );
    assert!(r2.is_ok(), "docker missing must not fail the plugin pull");
    let warns2 = warns2.into_inner();
    let found2 = warns2.iter().any(|w| w.contains("executable not found"));
    assert!(found2, "{warns2:?}");

    // strict (--lock) turns a failed pull into an error.
    assert!(
        pull_plugin_refs(&plan, true, &|_| Ok(false), &|_| None, &|_| ())
            .unwrap_err()
            .to_string()
            .contains("docker pull"),
        "with --lock a failed plugin pull is fatal"
    );
}

#[test]
fn pull_plugin_refs_flags_digest_drift() {
    // Pinned plugin, digest present but different -> one drift warning.
    let plan = [("p".to_string(), "r@sha256:aaa".to_string())];
    let warns = std::cell::RefCell::new(Vec::new());
    let push = |w: String| warns.borrow_mut().push(w);
    pull_plugin_refs(
        &plan,
        false,
        &|_| Ok(true),
        &|_| Some("r@sha256:bbb".to_string()),
        &push,
    )
    .unwrap();
    let warns = warns.into_inner();
    assert_eq!(warns.len(), 1, "{warns:?}");
    assert!(warns[0].contains("drift"), "{warns:?}");

    // No RepoDigests back -> locally-built warning, no drift.
    let warns2 = std::cell::RefCell::new(Vec::new());
    let push2 = |w: String| warns2.borrow_mut().push(w);
    pull_plugin_refs(&plan, false, &|_| Ok(true), &|_| None, &push2).unwrap();
    let warns2 = warns2.into_inner();
    let found = warns2.iter().any(|w| w.contains("no registry digest"));
    assert!(found, "{warns2:?}");
}

#[test]
fn official_supply_chain_packs_load() {
    // The grype + osv-scanner packs in the repo must parse and validate against the
    // real schema (their flags were smoke-run in containers, see the packs' comments).
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins/official");
    let all = plugin_checks(&root);
    let ids: Vec<&str> = all.iter().map(|c| c.id.as_str()).collect();
    for want in ["plugin.grype", "plugin.osv-scanner"] {
        assert!(
            ids.contains(&want),
            "{want} missing from official packs: {ids:?}"
        );
    }
    let g = all.iter().find(|c| c.id == "plugin.grype").unwrap();
    assert_eq!(g.kinds, vec![TargetKind::Image]);
    assert_eq!(g.min_profile, Profile::Standard);
    let o = all.iter().find(|c| c.id == "plugin.osv-scanner").unwrap();
    assert_eq!(o.kinds, vec![TargetKind::Repo]);
    assert_eq!(o.min_profile, Profile::Standard);
    // Digest pins must stay exact (never drifted to a mutable tag).
    let gtoml = std::fs::read_to_string(root.join("grype/plugin.toml")).unwrap();
    let otoml = std::fs::read_to_string(root.join("osv-scanner/plugin.toml")).unwrap();
    assert_eq!(
        toml::from_str::<toml::Value>(&gtoml).unwrap()["image"]
            .as_str()
            .unwrap(),
        "anchore/grype:v0.121.3@sha256:13113eeceab017260370cf540e1d25442c59665fd07d1b09b66d63bb0c282887"
    );
    assert_eq!(
        toml::from_str::<toml::Value>(&otoml).unwrap()["image"]
            .as_str()
            .unwrap(),
        "ghcr.io/google/osv-scanner:v2.7.0@sha256:4f3b7e2c64b9d38a5febc5a7e4a3dfef1d1362f726dea7a2ef4762b46469fcd0"
    );
}

#[test]
fn lock_precedence_env_data_embedded() {
    let d = std::env::temp_dir().join(format!("rh-lockprec-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&d).unwrap();
    // embedded
    assert!(pick_lock_text(None, &d).contains("anchore/grype"));
    // data dir lock beats embedded
    std::fs::write(
        d.join("tools.lock.toml"),
        "[tools.grype]\nimage=\"data/grype:1\"\n",
    )
    .unwrap();
    assert!(pick_lock_text(None, &d).contains("data/grype:1"));
    // env beats data dir
    let e = d.join("env.toml");
    std::fs::write(&e, "[tools.grype]\nimage=\"env/grype:1\"\n").unwrap();
    assert!(pick_lock_text(e.to_str(), &d).contains("env/grype:1"));
    // unreadable env falls through
    assert!(pick_lock_text(Some("/nonexistent/x"), &d).contains("data/grype:1"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn image_resolves_by_id_when_present() {
    let e = LockEntry {
        image: "anchore/grype:latest".into(),
        digest: "sha256:aaa".into(),
        version: "x".into(),
        id: Some("sha256:bbb".into()),
    };
    let (r, pinned, by_id) = resolve_entry(&e, &|r| r == "sha256:bbb");
    assert_eq!((r.as_str(), pinned, by_id), ("sha256:bbb", true, true));
    // id not loaded -> falls back to digest ref
    let (r, pinned, by_id) = resolve_entry(&e, &|_| false);
    assert_eq!(
        (r.as_str(), pinned, by_id),
        ("anchore/grype@sha256:aaa", true, false)
    );
    // no id -> tag, unpinned
    let e2 = LockEntry {
        image: "a/b:1".into(),
        ..Default::default()
    };
    assert_eq!(
        resolve_entry(&e2, &|_| true),
        ("a/b:1".to_string(), false, false)
    );
}

#[test]
fn offline_refuses_pull_and_update() {
    let _g = crate::bundle::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe { std::env::set_var("READYHAI_OFFLINE", "1") };
    let e1 = tools_pull(None, None).unwrap_err().to_string();
    let d = Docker {
        available: false,
        mode: MountMode::Bind,
        cache_dir: std::env::temp_dir().join("rh-off-cache"),
    };
    let e2 = tools_update(&d).unwrap_err().to_string();
    unsafe { std::env::remove_var("READYHAI_OFFLINE") };
    assert!(e1.contains("bundle import"), "{e1}");
    assert!(e2.contains("bundle import"), "{e2}");
}

#[test]
fn db_age_from_metadata() {
    let d = std::env::temp_dir().join(format!("rh-dbage-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(d.join("grype/6")).unwrap();
    assert_eq!(db_age_days(&d), None);
    std::fs::write(d.join("grype/6/vulnerability.db"), "x").unwrap();
    assert_eq!(db_age_days(&d), Some(0));
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- bounded reads

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("readyhai-tools-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn out_ctx(tag: &str) -> Ctx {
    let d = scratch(tag);
    std::fs::create_dir_all(d.join("out")).unwrap();
    Ctx {
        run_id: "t".into(),
        target: crate::model::Target {
            kind: TargetKind::Repo,
            raw: "/t".into(),
            path: None,
            image: None,
            url: None,
            openapi: None,
            host: None,
            apk: None,
            device: None,
        },
        profile: Profile::Quick,
        run_dir: d,
        snapshot: None,
        facts: Default::default(),
        docker: Docker {
            available: false,
            mode: MountMode::Bind,
            cache_dir: PathBuf::new(),
        },
        cfg: Default::default(),
        error_lines: Default::default(),
        nonprod: false,
        qa: None,
    }
}

#[test]
fn read_text_capped_checks_the_size_first() {
    let d = scratch("cap");
    let f = d.join("big.json");
    std::fs::write(&f, "x".repeat(100)).unwrap();
    assert_eq!(read_text_capped(&f, 100).unwrap().len(), 100);
    let e = read_text_capped(&f, 99).unwrap_err();
    assert!(is_oversize(&e), "{e:#}");
    assert!(e.to_string().contains("exceeds"), "{e:#}");
    // a missing file is an ordinary error, not an oversize
    let e = read_text_capped(&d.join("nope.json"), 100).unwrap_err();
    assert!(!is_oversize(&e));
    // out_err keeps an oversize error and replaces everything else
    let kept = out_err(read_text_capped(&f, 10).unwrap_err(), || anyhow!("other"));
    assert!(is_oversize(&kept));
    let other = out_err(e, || anyhow!("other"));
    assert_eq!(other.to_string(), "other");
    #[cfg(unix)]
    {
        // a symlink planted in a tool's output dir is not followed
        let l = d.join("link.json");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        let e = read_text_capped(&l, 1000).unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e:#}");
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn oversized_output_is_removed_not_left_unscrubbed_and_reads_as_partial() {
    let ctx = out_ctx("scrub");
    let p = ctx.out_dir().join("gitleaks.json");
    // normal file: scrubbed in place
    std::fs::write(&p, r#"[{"Secret":"hunter2","RuleID":"x"}]"#).unwrap();
    rewrite_scrubbed(&ctx, "gitleaks.json", scrub_gitleaks);
    let t = std::fs::read_to_string(&p).unwrap();
    assert!(!t.contains("hunter2") && t.contains("RuleID"), "{t}");
    // read_out over the cap: an oversize error, which the engine reports as Partial
    let big = std::fs::File::create(&p).unwrap();
    big.set_len(MAX_OUT_BYTES + 1).unwrap(); // sparse: no real disk or memory use
    drop(big);
    let e = read_out(&ctx, "gitleaks.json").unwrap_err();
    assert!(is_oversize(&e), "{e:#}");
    assert!(matches!(
        crate::engine::error_status(&e),
        CheckStatus::Partial(r) if r.contains("exceeds")
    ));
    // ...and the unscrubbable file is deleted rather than kept with secrets in it
    rewrite_scrubbed(&ctx, "gitleaks.json", scrub_gitleaks);
    assert!(!p.exists());
    // a missing output is untouched by the scrubber
    rewrite_scrubbed(&ctx, "gitleaks.json", scrub_gitleaks);
    let _ = std::fs::remove_dir_all(&ctx.run_dir);
}

#[cfg(unix)]
#[test]
fn exec_caps_a_tools_stdout() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("fakedocker");
    // a stand-in `docker` that writes 200 000 bytes then a marker line
    let bin = d.join("docker");
    std::fs::write(
        &bin,
        "#!/bin/sh\nhead -c 200000 /dev/zero | tr '\\0' x\necho END\n",
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let docker = Docker {
        available: true,
        mode: MountMode::Bind,
        cache_dir: d.clone(),
    };
    let mut spec = ToolSpec::new("fake", &[]);
    spec.image = Some("example/fake:1".into());
    spec.timeout_secs = 30;
    let bin_s = bin.to_str().unwrap();
    // Another test thread forking while the script was open for writing can make the first exec
    // fail with "Text file busy"; that is a property of the test setup, so retry it.
    let run = |cap: usize| {
        for _ in 0..20 {
            match exec_with(bin_s, cap, &docker, "run-x", &[], &spec) {
                Err(e) if format!("{e:#}").contains("Text file busy") => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                r => return r.unwrap(),
            }
        }
        panic!("script stayed busy");
    };
    let r = run(1024);
    assert!(r.stdout_truncated);
    assert_eq!(r.stdout.len(), 1024, "head only, bounded by the cap");
    assert_eq!(r.exit_code, 0);
    // under the cap nothing is lost and nothing is flagged
    let r = run(1 << 20);
    assert!(!r.stdout_truncated);
    assert_eq!(r.stdout.len(), 200_004);
    assert!(r.stdout.ends_with("END\n"));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn official_recon_chain_plugins_load() {
    // The Saturday recon chain (dnsx, tlsx, naabu, gau) must load from the
    // shipped packs. Assertions are narrow (ids only) so unrelated official
    // packs coming and going can't break this test.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins/official");
    let ids: Vec<String> = plugin_checks(&dir).into_iter().map(|c| c.id).collect();
    for i in ["plugin.dnsx", "plugin.tlsx", "plugin.naabu", "plugin.gau"] {
        assert!(ids.iter().any(|x| x == i), "{i} missing from {ids:?}");
    }
}

#[test]
fn official_scanner_packs_load() {
    // Trivy trio + Snyk + SonarQube + CrowdSec + GVM packs must parse and validate.
    // Their flags/config shapes were live-verified in containers (see pack comments);
    // this test locks id, lane and the exact digest pins against drift.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins/official");
    let all = plugin_checks(&dir);
    let ids: Vec<&str> = all.iter().map(|c| c.id.as_str()).collect();
    for i in [
        "plugin.trivy",
        "plugin.trivy-config",
        "plugin.trivy-secrets",
        "plugin.snyk",
        "plugin.sonarqube",
        "plugin.crowdsec",
        "plugin.gvm",
    ] {
        assert!(ids.contains(&i), "{i} missing from official packs: {ids:?}");
    }
    // Lanes: trivy scans images, trivy-config/-secrets and snyk and sonarqube
    // scan repos, crowdsec/gvm inventory an operator endpoint (web kind).
    let kinds_of = |id: &str| all.iter().find(|c| c.id == id).unwrap().kinds.clone();
    assert_eq!(kinds_of("plugin.trivy"), vec![TargetKind::Image]);
    assert_eq!(kinds_of("plugin.trivy-config"), vec![TargetKind::Repo]);
    assert_eq!(kinds_of("plugin.trivy-secrets"), vec![TargetKind::Repo]);
    assert_eq!(kinds_of("plugin.snyk"), vec![TargetKind::Repo]);
    assert_eq!(kinds_of("plugin.sonarqube"), vec![TargetKind::Repo]);
    assert_eq!(kinds_of("plugin.crowdsec"), vec![TargetKind::Web]);
    assert_eq!(kinds_of("plugin.gvm"), vec![TargetKind::Web]);
    // Digest pins must stay exact (mutable tags defeat the supply-chain posture).
    for (pack, want) in [
        (
            "trivy",
            "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
        ),
        (
            "trivy-config",
            "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
        ),
        (
            "trivy-secrets",
            "aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb",
        ),
        (
            "snyk",
            "snyk/snyk:alpine@sha256:3d212a8048571ef3be1a222e87b46f22a29eef28b60e5d90011d9e1ae8e737ce",
        ),
    ] {
        let raw = std::fs::read_to_string(dir.join(pack).join("plugin.toml")).unwrap();
        let got = toml::from_str::<toml::Value>(&raw).unwrap()["image"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(got, want, "{pack} digest drifted");
    }
}

#[test]
fn builtin_checks_registered() {
    let ids: Vec<String> = checks().into_iter().map(|c| c.id).collect();
    for i in [
        "tool.gitleaks",
        "tool.sbom_cve",
        "tool.semgrep",
        "tool.hadolint",
        "tool.checkov",
        "tool.dockle",
        "image.inspect",
        "tests.own",
    ] {
        assert!(ids.iter().any(|x| x == i), "{i}");
    }
}

// ------------------------------------------------- scanner-native output parsers

#[test]
fn parse_nmap_reports_open_ports_only_on_up_hosts() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
<start>1700000000</start>
<host><status state="up" reason="arp-response" ttl="64"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostname name="web01.internal" type="PTR"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
<service name="ssh" product="OpenSSH" version="8.9" extrainfo="protocol 2.0"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" tunnel="ssl"/></port>
<port protocol="tcp" portid="3306"><state state="closed" reason="reset"/>
<service name="mysql"/></port>
</ports>
<times srtt="123"/></host>
<host><status state="down" reason="arp-response"/>
<address addr="10.0.0.9" addrtype="ipv4"/>
<hostport>34567</hostport></host>
<runstats><finished time="1700000060"/></runstats>
</nmaprun>"#;
    let fs = super::plugins::parse_nmap("plugin.nmap", xml);
    assert_eq!(
        fs.len(),
        2,
        "ssh+https open, mysql closed, down host ignored: {fs:?}"
    );
    assert_eq!(fs[0].rule, "nmap-open-port");
    assert!(fs[0].title.contains("ssh") && fs[0].title.contains("web01.internal"));
    assert!(fs[0].detail.contains("OpenSSH"));
    // 22 is not on the risky list, but even so ssh here is only low; 443 is low too.
    assert_eq!(fs[0].severity, Severity::Low);
    assert_eq!(fs[1].severity, Severity::Low);
    assert!(
        fs.iter().all(|f| f.severity != Severity::High),
        "nmap never reports high"
    );
}

#[test]
fn parse_nmap_escalates_risky_ports() {
    let xml = r#"<nmaprun><host><status state="up"/>
<address addr="192.168.1.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
<port protocol="tcp" portid="8080"><state state="open"/><service name="http-proxy"/></port>
</ports></host></nmaprun>"#;
    let fs = super::plugins::parse_nmap("plugin.nmap", xml);
    assert_eq!(fs.len(), 2);
    assert_eq!(fs[0].severity, Severity::Medium, "SMB 445 is a risky port");
    assert_eq!(fs[1].severity, Severity::Low, "8080 is ordinary surface");
    assert_eq!(fs[0].location, "192.168.1.10:445");
}

#[test]
fn parse_nikto_flags_known_items_medium() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<nikto>
<item id="000000001">
<description><![CDATA[/admin/ [200] Admin login page found]]></description>
<uri>/admin/</uri>
</item>
<item id="000000002">
<description>OSVDB-100851: /wp-admin/admin-ajax.php: WordPress Plugin TimThumb 1.34 - 'src' Script Bypass / Cross-Site Scripting</description>
<uri>/wp-admin/admin-ajax.php?src=1</uri>
<osvdb>100851</osvdb>
</item>
<item id="000000003">
<description>Server tokens changed from previous request: 'x-powered-by: PHP/5.6'</description>
</item>
<statistics id="000000100">
<item count="1189" time="1188.34"/>
</statistics>
</nikto>"#;
    let fs = super::plugins::parse_nikto("plugin.nikto", xml);
    // The statistics block holds id-less `<item count=..>` entries; they carry no
    // `<description>` and are skipped, so only the 3 real server items remain.
    assert_eq!(fs.len(), 3, "described items only: {fs:?}");
    assert!(fs.iter().all(|f| !f.title.contains("items passed")));
    let osvdb = fs
        .iter()
        .find(|f| f.location.contains("admin-ajax"))
        .unwrap();
    assert_eq!(osvdb.severity, Severity::Medium);
    assert_eq!(osvdb.rule, "nikto-item");
    assert!(osvdb.title.contains("TimThumb"));
    assert!(osvdb.ids.iter().any(|i| i == "OSVDB-100851"));
    let plain = fs.iter().find(|f| f.location == "/admin/").unwrap();
    assert_eq!(plain.severity, Severity::Low);
}

#[test]
fn parse_testssl_maps_severity_and_skips_ok_info() {
    let text = r#"[
{"section":"Testing --supported/ciphers","id":100,"severity":"INFO","finding":"Supported 275 ciphers"},
{"section":"Testing with loglevel LOW","id":52,"severity":"OK","finding":"Server does not support any export grade ciphers"},
{"section":"Testing HTTP header response","id":0,"severity":"INFO","finding":"HTTP status code 200"},
{"section":"Service Detection","id":55,"severity":"LOW","finding":"Testing on ports HTTP/8080: Server in use by: nginx"},
{"section":"Testing cipher ordering","id":9, "severity": "MEDIUM", "finding": "server preferred order suspicious"},
{"section":"Testing for vulnerable cipher suites","id":20001,"severity":"CRITICAL","finding":"Cipher suite with known weakness: DES-CBC3-SHA"},
{"section":"Testing on ports","id":52,"severity":"LOW","finding":""},
{"section":"Testing SWEET32","id":9003,"severity":"HIGH","finding":"TLS_RSA_WITH_3DES_EDE_CBC3_SHA tested (positive): accepted"}
]"#;
    let fs = super::plugins::parse_testssl("plugin.testssl", text).unwrap();
    assert_eq!(
        fs.len(),
        4,
        "OK/INFO skipped, empty port probe skipped: {fs:?}"
    );
    assert!(fs.iter().all(|f| f.rule.starts_with("testssl.")));
    let f = fs.iter().find(|f| f.rule == "testssl.20001").unwrap();
    assert_eq!(f.severity, Severity::High, "CRITICAL caps at high");
    assert!(f.title.contains("known weakness"));
    let m = fs.iter().find(|f| f.rule == "testssl.9").unwrap();
    assert_eq!(m.severity, Severity::Medium);
    let l = fs.iter().find(|f| f.rule == "testssl.55").unwrap();
    assert_eq!(l.severity, Severity::Low);
    assert_eq!(
        fs.iter()
            .find(|f| f.rule == "testssl.9003")
            .unwrap()
            .severity,
        Severity::High
    );
}

#[test]
fn parse_testssl_tolerates_concatenated_objects_and_fails_on_garbage() {
    let text = "Testing * OK, got connection\n\n{\"section\":\"X\",\"id\":7,\"severity\":\"HIGH\",\"finding\":\"breach viable, see example\"}\n";
    let fs = super::plugins::parse_testssl("plugin.testssl", text).unwrap();
    assert_eq!(fs.len(), 1);
    assert!(fs[0].title.contains("breach viable"));
    assert!(super::plugins::parse_testssl("plugin.testssl", "no json at all").is_err());
}

#[test]
fn parse_sqlmap_reports_only_injectable_entries() {
    let text = r#"{"http://target.tld/vuln.php?id=1": {
  "type": "BOOLEAN-BASED BLIND",
  "title": "Parameter 'id': Boolean-based blind",
  "message": "Parameter 'id' is vulnerable. Do you want to keep testing the others (if any) [y/N]",
  "value": "id=1 AND 2632=2632"
},
"http://target.tld/safe.php?x=1": {
  "type": null,
  "message": "Parameter 'x' does not seem to be injectable here"
}}"#;
    let fs = super::plugins::parse_sqlmap("plugin.sqlmap", text).unwrap();
    assert_eq!(
        fs.len(),
        1,
        "only the vulnerable parameter is reported: {fs:?}"
    );
    let f = &fs[0];
    assert_eq!(f.rule, "sqlmap-injection");
    assert_eq!(f.severity, Severity::High);
    assert!(f.title.contains("SQL injection"), "{}", f.title);
    assert!(
        f.title.contains("id"),
        "parameter named in title: {}",
        f.title
    );
    assert!(f.location.contains("target.tld"));
}

#[test]
fn parse_sqlmap_messages_shape_reports_technique() {
    let text = r#"{"url": "http://shop.local/search?q=a", "messages": [
      {"type": "information", "message": "GET parameter 'q' is vulnerable. 'Error-based' injectable"},
      {"type": "information", "message": "heuristic (basic) test shows that the reflective GET parameter 'q' might not be injectable"}
    ], "values": [{"parameter": "q", "type": "Error-based", "payload": "q=a'"}]}"#;
    let fs = super::plugins::parse_sqlmap("plugin.sqlmap", text).unwrap();
    assert_eq!(fs.len(), 1, "grouped per (url, param): {fs:?}");
    assert_eq!(fs[0].severity, Severity::High);
    assert!(fs[0].title.contains("q"), "{}", fs[0].title);
    assert!(fs[0].title.contains("Error-based"), "{}", fs[0].title);
    assert!(super::plugins::parse_sqlmap("plugin.sqlmap", "not json").is_err());
}

#[test]
fn parse_portline_dedupes_and_ignores_noise() {
    let text = r#" rustscan v0.5.2
⚒ Starting scans
12:30:15 [INFO] opening sockets
127.0.0.1:8080 Open
0.0.0.0:22 Open
127.0.0.1:8080 Open
10.0.0.4:53 ,
garbage line with no pair
Open (TCP) 10.0.0.4:443 Open
"#;
    let fs = super::plugins::parse_portline("plugin.rustscan", text);
    assert_eq!(
        fs.len(),
        4,
        "deduped (ip,port), timestamp `12:30` ignored: {fs:?}"
    );
    assert!(fs.iter().all(|f| f.rule == "rustscan-open-port"));
    assert!(fs.iter().all(|f| f.severity == Severity::Low));
    assert_eq!(
        fs.iter()
            .filter(|f| f.title.contains("127.0.0.1:8080"))
            .count(),
        1,
        "once"
    );
    assert!(
        fs.iter().any(|f| f.title.contains("10.0.0.4:53")),
        "trailing comma trimmed"
    );
    assert!(fs.iter().any(|f| f.title.contains("10.0.0.4:443")));
    assert!(fs.iter().any(|f| f.title.contains("0.0.0.0:22")));
}

#[test]
fn portline_empty_with_zero_exit_stays_a_note_not_zero_findings_error() {
    // exercise the same rule the runner applies: empty txt + exit 0 + stdout = clean
    let note = exit_incompleteness("portline", 0, "");
    assert!(note.is_none());
    let note = exit_incompleteness("portline", 2, "bind failed");
    assert!(note.unwrap().contains("exited 2"));
    assert!(
        exit_incompleteness("lines", 3, "").is_none(),
        "lines stays exempt"
    );
    assert!(
        exit_incompleteness("sarif", 3, "").is_some(),
        "other formats still warn"
    );
}

// ---------- ensure_packs: on-the-go plugin provisioning ----------

/// Mini pack fixture: `stdout = true` + `format` keep it past reject_reason.
fn setup_pack(
    dir: &std::path::Path,
    id: &str,
    image: &str,
    kinds: &str,
    profile: &str,
    cache_rw: bool,
) {
    let p = dir.join(id);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(
        p.join("plugin.toml"),
        format!(
            "id = \"{id}\"\nkinds = [{kinds}]\nprofile = \"{profile}\"\nimage = \"{image}\"\nstdout = true\nformat = \"json\"\ncache_rw = {cache_rw}\n"
        ),
    )
    .unwrap();
}

/// Captured with a real (spawned) exit status: tests never need a docker daemon.
fn cap_ok() -> Captured {
    Captured {
        status: Command::new("true").status().ok(),
        stdout: vec![],
        stdout_tail: vec![],
        stderr: vec![],
        truncated: false,
        timed_out: false,
    }
}
fn cap_fail(stderr: &str) -> Captured {
    Captured {
        status: Command::new("false").status().ok(),
        stdout: vec![],
        stdout_tail: vec![],
        stderr: stderr.as_bytes().to_vec(),
        truncated: false,
        timed_out: false,
    }
}

fn setup_settings(tag: &str, body: &str) -> PathBuf {
    let f = scratch(tag).join("settings.toml");
    std::fs::write(&f, body).unwrap();
    f
}

#[test]
fn ensure_packs_pulls_only_selectable_unpulled_packs() {
    let dir = scratch("setup-sel");
    setup_pack(&dir, "a", "demo/a@sha256:aaa", "\"repo\"", "quick", false);
    setup_pack(&dir, "b", "demo/b@sha256:bbb", "\"repo\"", "quick", false);
    setup_pack(&dir, "c", "demo/c@sha256:ccc", "\"web\"", "quick", false);
    let st = crate::settings::Settings::load(Some(&setup_settings(
        "setup-sel-st",
        "[[toggle]]\nid = \"plugin.b\"\nenabled = \"off\"\n",
    )))
    .unwrap();
    let pulled = std::cell::RefCell::new(vec![]);
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        false,
        &|r| {
            pulled.borrow_mut().push(r.to_string());
            Ok(cap_ok())
        },
        &|_| false, // nothing present locally
        &|| Ok(false),
    );
    assert_eq!(
        pulled.borrow().as_slice(),
        ["demo/a@sha256:aaa"],
        "b silenced, c wrong kind"
    );
    assert_eq!(notes, ["setup: pulled a image (first-run provisioning)"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_packs_missing_dir_is_quiet() {
    let dir = scratch("setup-missing").join("nope");
    let st = crate::settings::Settings::load(None).unwrap();
    let called = std::cell::Cell::new(false);
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        false,
        &|_| {
            called.set(true);
            Ok(cap_ok())
        },
        &|_| false,
        &|| Ok(false),
    );
    assert!(
        notes.is_empty() && !called.get(),
        "no packs, no pulls, no notes"
    );
}

#[test]
fn ensure_packs_seeds_cache_dir_only_when_new_and_dedups_images() {
    let dir = scratch("setup-cache");
    setup_pack(&dir, "g", "demo/g@sha256:ggg", "\"repo\"", "quick", true);
    setup_pack(&dir, "h", "demo/g@sha256:ggg", "\"repo\"", "quick", true);
    let st = crate::settings::Settings::load(None).unwrap();
    let seeds = std::cell::Cell::new(0);
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        false,
        &|_| Ok(cap_ok()),
        &|_| false,
        &|| {
            seeds.set(seeds.get() + 1);
            Ok(true)
        },
    );
    assert_eq!(
        notes,
        [
            "setup: pulled g image (first-run provisioning)",
            "setup: created cache dir for g"
        ],
        "same image once, cache seeded once and noted only when new"
    );
    assert_eq!(seeds.get(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_packs_offline_short_circuits() {
    let dir = scratch("setup-off");
    setup_pack(&dir, "a", "demo/a@sha256:aaa", "\"repo\"", "quick", true);
    let st = crate::settings::Settings::load(None).unwrap();
    let called = std::cell::Cell::new(false);
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        true, // offline
        &|_| {
            called.set(true);
            Ok(cap_ok())
        },
        &|_| false,
        &|| Ok(false),
    );
    assert!(
        notes.is_empty() && !called.get(),
        "offline never pulls or seeds"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_packs_reports_pull_failure_and_unpinned_ref() {
    let dir = scratch("setup-fail");
    setup_pack(&dir, "f", "demo/f@sha256:fff", "\"repo\"", "quick", false);
    setup_pack(&dir, "u", "demo/u:latest", "\"repo\"", "quick", false);
    let st = crate::settings::Settings::load(None).unwrap();
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        false,
        &|r| {
            if r.starts_with("demo/f") {
                Ok(cap_fail(
                    "Error response from daemon: toomanyrequests: rate limit",
                ))
            } else {
                Ok(cap_ok())
            }
        },
        &|_| false,
        &|| Ok(false),
    );
    assert_eq!(notes.len(), 3, "{notes:?}");
    assert!(
        notes[0].starts_with("setup: pull failed for f (Error response from daemon")
            && notes[0].ends_with("); scan will attempt it on demand"),
        "{:?}",
        notes[0]
    );
    assert_eq!(
        notes[1],
        "setup: u image is unpinned; provision it with a digest-pinned ref"
    );
    assert_eq!(
        notes[2], "setup: pulled u image (first-run provisioning)",
        "unpinned still pulls"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ensure_packs_present_images_skipped_and_profile_gate_holds() {
    let dir = scratch("setup-present");
    setup_pack(&dir, "p", "demo/p@sha256:ppp", "\"repo\"", "deep", false);
    let st = crate::settings::Settings::load(None).unwrap();
    static PULLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    fn recorder(_r: &str) -> std::io::Result<Captured> {
        PULLED.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(cap_ok())
    }
    // standard profile < pack's deep profile: not selectable, nothing pulled.
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Standard,
        false,
        &recorder,
        &|_| false,
        &|| Ok(false),
    );
    assert!(
        notes.is_empty() && !PULLED.load(std::sync::atomic::Ordering::SeqCst),
        "deep pack not selected under standard"
    );
    // present image: selected but already local -> no pull, no notes.
    let notes = ensure_packs(
        &dir,
        &st,
        TargetKind::Repo,
        false,
        Profile::Deep,
        false,
        &recorder,
        &|_| true,
        &|| Ok(false),
    );
    assert!(
        notes.is_empty() && !PULLED.load(std::sync::atomic::Ordering::SeqCst),
        "present image is never re-pulled"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
