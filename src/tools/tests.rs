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
        ..Default::default()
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

// ========================================================== readiness probes (B1)
//
// Fixtures are fake tools written into a temp dir and reached through `ProbeEnv::path_dirs`
// with `process_path = false`, so a probe resolves ONLY against that dir: no test can see
// another's binaries and no answer depends on what is installed on the machine. Nothing here
// touches the network; the docker-mediated cases run a recorded stub, not the daemon.

/// A `ProbeEnv` that reads nothing from the process (empty lock, no packs, no `PATH`).
fn iso_env(dir: &std::path::Path) -> ProbeEnv {
    ProbeEnv {
        path_dirs: vec![dir.to_path_buf()],
        lock_text: Some(String::new()),
        plugin_packs: Vec::new(),
        process_path: false,
        extra_specs: Vec::new(),
        timeout: Duration::from_millis(2000),
        ttl: Duration::from_secs(60),
        now: Instant::now,
    }
}

/// Write an `#!/bin/sh` fixture and make it executable.
#[cfg(unix)]
fn fake_tool(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// Env with `name --version` registered as a probe so it resolves through `path_dirs`.
fn iso_env_with(dir: &std::path::Path, names: &[&str]) -> ProbeEnv {
    let mut env = iso_env(dir);
    env.extra_specs = names
        .iter()
        .map(|n| {
            (
                n.to_string(),
                ProbeSpec::Exec {
                    argv: vec![n.to_string(), "--version".into()],
                    prefix: String::new(),
                },
            )
        })
        .collect();
    env
}

fn exec_spec(name: &str) -> ProbeSpec {
    ProbeSpec::Exec {
        argv: vec![name.into(), "--version".into()],
        prefix: String::new(),
    }
}

/// Unique tool name: the probe memo is process-wide, so tests must not share keys.
fn uniq_tool(tag: &str) -> String {
    format!("rh_{tag}_{:x}", rand::random::<u32>())
}

/// An `ExitStatus` cannot be constructed; borrow one from a process that already ran.
fn exit_status(ok: bool) -> std::process::ExitStatus {
    Command::new("sh")
        .args(["-c", if ok { "exit 0" } else { "exit 1" }])
        .status()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn fake_tool_that_prints_a_version_is_ready() {
    let dir = scratch("ready-ok");
    let name = uniq_tool("readyok");
    fake_tool(&dir, &name, "echo 'faketool 1.2.3 (build abcd)'");
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::Ready);
    assert!(st.executable && st.found);
    assert_eq!(st.version.as_deref(), Some("1.2.3"));
    // The claim names the command, the time it took and the version it reported — and no more.
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains(&format!("ran `{name} --version` in ")), "{r}");
    assert!(
        r.contains("ms: it executed and reported version 1.2.3"),
        "{r}"
    );
    assert!(st.elapsed_ms.is_some());
    // Nothing in this layer may upgrade "reported a version" into "works".
    for banned in ["works", "verified", "functional"] {
        assert!(!r.contains(banned), "{r} claims {banned}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn version_printed_only_on_stderr_is_ready() {
    // nuclei is the live case: `nuclei -version` exits 0 and prints
    // `[INF] Nuclei Engine Version: vX.Y.Z` on stderr, stdout stays empty. A binary that
    // reports its version on either stream works, so this must be Ready, not "unparsable".
    let dir = scratch("ready-stderr");
    let name = uniq_tool("errver");
    fake_tool(
        &dir,
        &name,
        "echo '[INF] Faketool Engine Version: v9.8.7' >&2",
    );
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::Ready);
    assert_eq!(st.version.as_deref(), Some("9.8.7"));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn fake_tool_exiting_nonzero_is_spawned_but_unparsable() {
    let dir = scratch("ready-exit3");
    let name = uniq_tool("exit3");
    fake_tool(&dir, &name, "echo 'boom' >&2; exit 3");
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::SpawnedButUnparsable);
    assert!(!st.executable && st.found, "it ran, so it was found");
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains("exited 3"), "{r}");
    assert!(r.contains("boom"), "the reason quotes stderr: {r}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn unparseable_version_output_is_spawned_but_unparsable() {
    let dir = scratch("ready-junk");
    let name = uniq_tool("junk");
    // exit 0, but the banner carries no version: a word and a hash are not one.
    fake_tool(&dir, &name, "echo 'faketool dev deadbeef'");
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::SpawnedButUnparsable);
    assert!(st.version.is_none());
    assert!(
        st.probe_reason
            .as_deref()
            .is_some_and(|r| r.contains("no version to parse")),
        "{:?}",
        st.probe_reason
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_sleeping_tool_is_unparsable_with_a_timeout_reason() {
    let dir = scratch("ready-sleep");
    let name = uniq_tool("sleep");
    fake_tool(&dir, &name, "sleep 30");
    let mut env = iso_env_with(&dir, &[&name]);
    env.timeout = Duration::from_millis(300);
    let t0 = Instant::now();
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::SpawnedButUnparsable);
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains("timed out after 300ms"), "{r}");
    assert!(r.contains("without reporting a version"), "{r}");
    // the cap is honoured, not rediscovered by waiting for the sleep
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_missing_tool_is_missing_and_says_nothing_was_executed() {
    let dir = scratch("ready-missing");
    let name = uniq_tool("absent");
    let env = iso_env(&dir);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::Missing);
    assert!(!st.executable && !st.found, "nothing was found to run");
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains("was never executed"), "{r}");
    assert!(r.contains("nothing is proven"), "{r}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_tool_with_no_exec_bit_is_found_but_cannot_spawn() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("ready-000");
    let name = uniq_tool("noperm");
    let p = fake_tool(&dir, &name, "echo v1.2.3");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    let uid = libc_geteuid();
    if uid == 0 {
        // root ignores the mode bits: this state is unobservable here, so skip rather than
        // report a classification the environment never produced.
        let _ = std::fs::remove_dir_all(dir);
        return;
    }
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    assert_eq!(st.readiness, Readiness::FoundButCannotSpawn);
    assert!(
        st.found,
        "the file exists; refusing to run it is not the same as missing it"
    );
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains("could not be started"), "{r}");
    assert!(r.contains(&name), "the reason names the file it found: {r}");
    assert_eq!(
        st.probe_command.as_deref(),
        Some(&*format!("{name} --version"))
    );
    let _ = std::fs::remove_dir_all(dir);
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

fn libc_geteuid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(unix)]
#[test]
fn a_binary_the_kernel_cannot_execute_is_found_but_cannot_spawn() {
    // Real `execve` of garbage bytes with the exec bit set: ENOEXEC on Linux.
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("ready-enoexec");
    let name = uniq_tool("garbage");
    let p = dir.join(&name);
    std::fs::write(&p, b"\x7fELF not actually an ELF file at all \x00\x01\x02").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    if st.readiness == Readiness::Ready {
        // Some platforms fall back to running unknown bytes as a script: the outcome is
        // indistinguishable, so accept it instead of failing on platform behaviour.
        let _ = std::fs::remove_dir_all(dir);
        return;
    }
    assert_eq!(st.readiness, Readiness::FoundButCannotSpawn);
    assert!(st.found);
    assert!(
        st.probe_reason
            .as_deref()
            .is_some_and(|r| r.contains("could not be started")),
        "{:?}",
        st.probe_reason
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
const ETXTBSY: i32 = 26; // "Text file busy": exec refused while a writer holds the file

#[cfg(unix)]
#[test]
fn a_tool_busy_on_another_writer_is_never_reported_as_started() {
    // Real `execve`: a script this process still holds open for writing cannot be executed,
    // so the kernel refuses it with ETXTBSY. Nothing was started, and reporting that a
    // version query "was started and failed" would be a statement about a process that
    // never existed.
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("ready-etxtbsy");
    let name = uniq_tool("busy");
    let p = dir.join(&name);
    std::fs::write(&p, "#!/bin/sh\necho v1.2.3\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The writer stays open for the whole probe: this is the persistent shape, which the
    // retry cannot rescue and must therefore report honestly instead of retrying forever.
    let writer = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    drop(writer);
    assert_eq!(
        st.readiness,
        Readiness::FoundButCannotSpawn,
        "the kernel refused to run it; it was never started"
    );
    assert!(
        st.found,
        "the file is there; being busy is not being missing"
    );
    let r = st.probe_reason.clone().unwrap();
    assert!(r.contains("could not be started"), "{r}");
    assert!(
        !r.contains("was started and failed"),
        "the reason must not claim a process that never ran: {r}"
    );
    assert!(r.contains("busy"), "the reason must name the refusal: {r}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_tool_that_is_busy_once_is_probed_again_rather_than_given_up_on() {
    // The transient shape, which is what the intermittently-red probe hit: one refusal
    // because a writer still held the file, cleared microseconds later. A single attempt
    // reports the tool unusable; a second attempt finds it ready.
    let dir = scratch("ready-etxtbsy2");
    let name = uniq_tool("busy2");
    fake_tool(&dir, &name, "echo faketool 9.9.9");
    let env = iso_env_with(&dir, &[&name]);
    let mut calls = 0usize;
    let st = readiness::probe_spec_with(&name, &exec_spec(&name), &env, &mut |_, _, _| {
        calls += 1;
        if calls == 1 {
            return Err(std::io::Error::from_raw_os_error(ETXTBSY));
        }
        Ok(Captured {
            status: Some(exit_status(true)),
            stdout: b"faketool 9.9.9\n".to_vec(),
            stdout_tail: b"faketool 9.9.9\n".to_vec(),
            stderr: Vec::new(),
            truncated: false,
            timed_out: false,
        })
    });
    assert_eq!(calls, 2, "one refusal must be retried, not reported");
    assert_eq!(st.readiness, Readiness::Ready, "{:?}", st.probe_reason);
    assert_eq!(st.version.as_deref(), Some("9.9.9"));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_tool_busy_forever_is_retried_a_bounded_number_of_times_then_reported() {
    // The other half of the bargain: the retry is bounded, so a genuinely wedged file costs
    // one probe window and is then reported, rather than keeping the probe spinning.
    let dir = scratch("ready-etxtbsy4");
    let name = uniq_tool("busy4");
    fake_tool(&dir, &name, "echo faketool 9.9.9");
    let env = iso_env_with(&dir, &[&name]);
    let mut calls = 0usize;
    let t0 = Instant::now();
    let st = readiness::probe_spec_with(&name, &exec_spec(&name), &env, &mut |_, _, _| {
        calls += 1;
        Err(std::io::Error::from_raw_os_error(ETXTBSY))
    });
    let elapsed = t0.elapsed();
    // Asserted against literals, not against the retry constant, so this test can actually
    // fail: an unbounded loop trips the ceiling, and no waiting at all trips the floor.
    assert!(calls > 1, "a busy file must be attempted more than once");
    assert!(
        calls <= 20,
        "the retry must be bounded, saw {calls} attempts"
    );
    assert!(
        elapsed >= Duration::from_millis(50),
        "the retries must space themselves out, not spin: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "a wedged file must cost one short window, not a long stall: {elapsed:?}"
    );
    assert_eq!(
        st.readiness,
        Readiness::FoundButCannotSpawn,
        "after the window the refusal is reported, not retried forever"
    );
    assert!(
        st.probe_reason
            .as_deref()
            .is_some_and(|r| r.contains("could not be started") && r.contains("busy")),
        "{:?}",
        st.probe_reason
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn a_tool_refused_for_another_reason_is_not_retried() {
    // Only "busy" is transient. A refusal that will not lift (no exec bit, a bad format)
    // must be reported after one attempt: retrying it would just stall every probe.
    let dir = scratch("ready-etxtbsy3");
    let name = uniq_tool("refused");
    fake_tool(&dir, &name, "echo faketool 9.9.9");
    let env = iso_env_with(&dir, &[&name]);
    let mut calls = 0usize;
    let st = readiness::probe_spec_with(&name, &exec_spec(&name), &env, &mut |_, _, _| {
        calls += 1;
        Err(std::io::Error::from_raw_os_error(13)) // EACCES
    });
    assert_eq!(
        calls, 1,
        "EACCES will not lift; do not spend the retry window on it"
    );
    assert_eq!(st.readiness, Readiness::FoundButCannotSpawn);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn version_parsing_is_strict_and_prefix_checked() {
    let p = readiness::parse_version;
    assert_eq!(p("grype v0.121.3\n", "grype").as_deref(), Some("0.121.3"));
    assert_eq!(
        p("curl 8.5.0 (x86_64-pc) libcurl/8.5.0", "curl").as_deref(),
        Some("8.5.0")
    );
    assert_eq!(p("Go version: go1.22.1\n", "").as_deref(), Some("1.22.1"));
    assert_eq!(p("v1.2\n", "").as_deref(), Some("1.2"));
    assert_eq!(
        p("Nmap version 7.94 ( https://nmap.org )", "nmap").as_deref(),
        Some("7.94")
    );
    assert_eq!(
        p("{{.Server.Version}}\n27.1.1\n", "").as_deref(),
        Some("27.1.1")
    );
    // A single number, a hash, an empty banner and a dangling dot are not versions.
    assert_eq!(p("deadbeef", ""), None);
    assert_eq!(p("version 3", ""), None);
    assert_eq!(p("", ""), None);
    assert_eq!(p("1.2.3.", ""), None);
    assert_eq!(p("..", ""), None);
    // A banner without the expected tool word is not this tool.
    assert_eq!(p("other 1.2.3", "curl"), None);
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|x| x.to_string()).collect()
}

#[test]
fn registry_holds_host_tools_locked_tools_and_plugin_packs() {
    let reg = readiness::probe_registry(&s(&["grype", "hadolint", "unknownlock"]), &s(&["mycap"]));
    let names: Vec<&str> = reg.iter().map(|(n, _)| n.as_str()).collect();
    for want in [
        "docker", "git", "curl", "openssl", "adb", "grype", "hadolint", "mycap",
    ] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    // A locked tool with no curated version command is absent: none is invented for it.
    assert!(!names.contains(&"unknownlock"), "{names:?}");
    // `sh` is a host binary (is_host_tool says so) but is NOT probed: POSIX sh has no version
    // flag, so the only honest reading of any `sh --version` probe would be "nothing proven".
    assert!(!names.contains(&"sh"), "{names:?}");
    assert!(readiness::is_host_tool("sh"));
    let pack = reg.iter().find(|(n, _)| n == "mycap").unwrap();
    assert_eq!(
        pack.1,
        ProbeSpec::PresenceOnly {
            what: "plugin pack mycap".into()
        }
    );
    assert!(reg.iter().find(|(n, _)| n == "git").unwrap().1.is_host());
    assert!(!reg.iter().find(|(n, _)| n == "grype").unwrap().1.is_host());
    assert!(!reg.iter().find(|(n, _)| n == "mycap").unwrap().1.is_host());
}

#[test]
fn probe_flags_never_update_or_download_anything() {
    // The non-negotiable: a presence probe must never install, update or fetch. Checked over
    // every command the registry can build, and over the raw docker argv.
    let reg = readiness::probe_registry(
        &s(&[
            "grype",
            "syft",
            "gitleaks",
            "semgrep",
            "hadolint",
            "checkov",
            "dockle",
            "trivy",
            "osv-scanner",
            "nuclei",
        ]),
        &s(&["pack-a"]),
    );
    assert_eq!(reg.len(), 16, "5 host + 10 locked + 1 pack: {reg:?}");
    for (name, spec) in &reg {
        let cmd = spec.command();
        // What the TOOL itself is asked to do. A version query must not carry an update flag:
        // nuclei's `-ut`/ffuf's `-X` class of "and also refresh yourself" options is exactly
        // what would turn a presence probe into a download.
        let own = match spec {
            ProbeSpec::Exec { argv, .. } => argv[1..].join(" "),
            ProbeSpec::Image {
                entrypoint, args, ..
            } => format!(
                "{} {}",
                entrypoint.clone().unwrap_or_default(),
                args.join(" ")
            ),
            ProbeSpec::PresenceOnly { .. } => String::new(),
        };
        for banned in [
            "-update",
            "-ut",
            "-U",
            "--update",
            "--auto-update",
            "update",
            "install",
            "upgrade",
            "get",
            "apt",
            "apk",
            "brew",
            "pip",
            "wget",
            "curl ",
            "fetch",
        ] {
            assert!(
                !own.contains(banned),
                "{name}: tool args `{own}` contain {banned:?}"
            );
        }
        // The wrapper may only mention fetching in the negative: `--pull never` is the
        // guarantee, so `pull` is allowed exactly that many times and nowhere else.
        let pull_tokens = cmd
            .split_whitespace()
            .filter(|t| t.contains("pull"))
            .count();
        let pull_guards = cmd.matches("--pull never").count();
        assert_eq!(
            pull_tokens, pull_guards,
            "{name}: `{cmd}` mentions fetching in some form other than `--pull never`"
        );
        for banned in ["update", "install", "upgrade", "apt", "apk", "brew"] {
            assert!(!cmd.contains(banned), "{name}: `{cmd}` contains {banned:?}");
        }
        if let ProbeSpec::Image { .. } = spec {
            assert!(cmd.contains("--pull never"), "{name}: `{cmd}` could pull");
            assert!(
                cmd.contains("--network none"),
                "{name}: `{cmd}` could reach the network"
            );
        }
    }
    let argv = readiness::docker_run_argv(
        "anchore/grype:v1@sha256:aa",
        Some("grype"),
        &s(&["--version"]),
    );
    let joined = argv.join(" ");
    assert!(
        joined.contains("--pull never") && joined.contains("--network none"),
        "{joined}"
    );
    assert!(
        !joined.contains("update") && !joined.contains("install"),
        "{joined}"
    );
    assert!(
        argv.windows(2).any(|w| w == ["--entrypoint", "grype"]),
        "the checks.rs entrypoint override is passed through: {argv:?}"
    );
}

#[test]
fn an_unlisted_tool_is_missing_with_an_explanatory_reason() {
    let env = ProbeEnv::isolated();
    let st = readiness::probe_tool("nothing_named_this", &env);
    assert_eq!(st.readiness, Readiness::Missing);
    assert!(!st.executable && !st.found);
    let r = st.probe_reason.unwrap();
    assert!(r.contains("nothing to run"), "{r}");
    assert_eq!(st.tool, "nothing_named_this");
}

#[test]
fn an_image_tool_without_a_lock_entry_is_missing_not_guessed() {
    let env = ProbeEnv::isolated(); // empty lock
    let st = readiness::probe_tool("grype", &env);
    assert_eq!(st.readiness, Readiness::Missing);
    assert!(st.probe_reason.unwrap().contains("tools.lock.toml"));
    // And the Image probe itself, registered directly, refuses to invent a reference.
    let orphan = readiness::probe_spec(
        "orphan",
        &ProbeSpec::Image {
            tool: "notinlock".into(),
            entrypoint: None,
            args: vec!["--version".into()],
            prefix: String::new(),
        },
        &env,
    );
    assert_eq!(orphan.readiness, Readiness::Missing);
    assert!(
        orphan
            .probe_reason
            .as_deref()
            .is_some_and(|r| r.contains("no image reference to run it from")),
        "{:?}",
        orphan.probe_reason
    );
}

#[test]
fn an_image_probe_with_no_docker_names_the_reference_it_could_not_run() {
    let dir = scratch("ready-img-nodocker");
    let mut env = iso_env(&dir); // no docker in this dir, and no PATH fallback
    env.lock_text =
        Some("[tools.grype]\nimage=\"anchore/grype:v0.121.3\"\ndigest=\"sha256:aa\"\n".into());
    let st = readiness::probe_tool("grype", &env);
    assert_eq!(st.readiness, Readiness::Missing);
    assert_eq!(
        st.probe_command.as_deref().unwrap(),
        "docker run --rm --pull never --network none --memory 512m --pids-limit 128 --log-driver none -e HOME=/tmp --user 65534:65534 anchore/grype@sha256:aa --version"
    );
    // A lock row is a declaration, not a binary: with no `docker` to ask, nothing was
    // located that could be executed, so `found` stays false. Doctor's own `present=` row
    // is where the image question is answered.
    assert!(!st.found, "{:?}", st.probe_reason);
    let r = st.probe_reason.unwrap();
    assert!(r.contains("was never executed"), "{r}");
    assert!(
        r.contains("anchore/grype@sha256:aa"),
        "the reason names the ref: {r}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn an_image_probe_on_a_dead_daemon_is_missing_not_unparsable() {
    // A recorded stub, never the daemon. Its answer says the daemon is unreachable, so the
    // tool never started; claiming SpawnedButUnparsable would credit a run that did not happen.
    let dir = scratch("ready-img-dead");
    fake_tool(
        &dir,
        "docker",
        "echo 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?' >&2; exit 1",
    );
    let mut env = iso_env(&dir);
    env.lock_text = Some("[tools.grype]\nimage=\"anchore/grype:v0.121.3\"\n".into());
    let st = readiness::probe_tool("grype", &env);
    assert_eq!(st.readiness, Readiness::Missing);
    let r = st.probe_reason.unwrap();
    assert!(r.contains("did not run the tool"), "{r}");
    assert!(r.contains("daemon is not reachable"), "{r}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn an_image_probe_with_a_local_image_and_stub_daemon_is_ready() {
    let dir = scratch("ready-img-ok");
    // Acts like `docker image inspect` (image present) then `docker run … --version`.
    fake_tool(
        &dir,
        "docker",
        "case \"$1\" in\n  image) echo 'sha256:1111';;\n  run) echo 'grype 0.121.3';;\n  *) exit 0;;\nesac",
    );
    let mut env = iso_env(&dir);
    env.lock_text =
        Some("[tools.grype]\nimage=\"anchore/grype:v0.121.3\"\ndigest=\"sha256:aa\"\n".into());
    let st = readiness::probe_tool("grype", &env);
    assert_eq!(st.readiness, Readiness::Ready, "{:?}", st.probe_reason);
    assert_eq!(st.version.as_deref(), Some("0.121.3"));
    let cmd = st.probe_command.clone().unwrap();
    assert!(
        cmd.contains("--pull never") && cmd.ends_with("anchore/grype@sha256:aa --version"),
        "{cmd}"
    );
    assert!(
        st.probe_reason.unwrap().starts_with("ran `docker run"),
        "the reason quotes the command that ran"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn an_image_probe_with_an_unbootable_image_is_not_ready() {
    // The stub has no `run` branch, so its container exits 7: honest SpawnedButUnparsable,
    // which is the state a pulled-but-broken image (missing shared library) really lands in.
    let dir = scratch("ready-img-bad");
    fake_tool(
        &dir,
        "docker",
        "case \"$1\" in\n  image) echo 'sha256:1111';;\n  run) echo 'error while loading shared libraries: libssl.so.3' >&2; exit 7;;\n  *) exit 0;;\nesac",
    );
    let mut env = iso_env(&dir);
    env.lock_text = Some("[tools.grype]\nimage=\"a/grype:v1\"\n".into());
    let st = readiness::probe_tool("grype", &env);
    assert_eq!(st.readiness, Readiness::SpawnedButUnparsable);
    assert!(st.probe_reason.unwrap().contains("exited 7"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_known_pack_is_never_reported_as_executable() {
    // The old bug class, locked down: something was found, so the bool said yes. A pack is
    // found and must still report not-executable, because nothing ran.
    let mut env = ProbeEnv::isolated();
    env.plugin_packs = vec!["mycap".into()];
    let st = readiness::probe_tool("mycap", &env);
    assert_eq!(st.readiness, Readiness::Missing);
    assert!(!st.executable, "presence is not executability");
    assert!(st.found, "the pack was found");
    assert_eq!(
        st.probe_command.as_deref(),
        Some("nothing (presence only, never executed)")
    );
    assert!(st.version.is_none() && st.elapsed_ms.is_none());
    assert!(!st.host, "a pack is not a host binary");
}

#[cfg(unix)]
#[test]
fn status_json_is_additive_and_round_trips() {
    let dir = scratch("ready-json");
    let name = uniq_tool("json");
    fake_tool(&dir, &name, "echo v1.2.3");
    let env = iso_env_with(&dir, &[&name]);
    let st = readiness::probe_spec(&name, &exec_spec(&name), &env);
    let v = serde_json::to_value(&st).unwrap();
    assert_eq!(v["readiness"], "ready");
    assert_eq!(v["executable"], true);
    assert_eq!(v["found"], true);
    assert_eq!(v["version"], "1.2.3");
    let back: ToolStatus = serde_json::from_value(v).unwrap();
    assert_eq!(back, st);
    // Nothing-ran statuses omit version/elapsed entirely: no null where a value was expected.
    let missing = readiness::probe_spec(&name, &exec_spec("nonesuch_xyz"), &env);
    let mv = serde_json::to_value(&missing).unwrap();
    assert!(
        mv.get("version").is_none() && mv.get("elapsed_ms").is_none(),
        "{mv}"
    );
    assert_eq!(mv["readiness"], "missing");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn status_json_shapes_the_surface_payload() {
    let env = ProbeEnv::isolated();
    let payload = readiness::status_json(&readiness::probe_all_in(&env));
    let tools = payload["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    assert_eq!(payload["count"], tools.len());
    assert_eq!(payload["ready"], 0, "nothing can run in an isolated env");
    for t in tools {
        assert!(
            t.get("readiness").is_some() && t.get("executable").is_some(),
            "{t}"
        );
    }
}

// ------------------------------------------------------------------ memo and TTL

#[cfg(unix)]
#[test]
fn the_lazy_path_probes_once_per_ttl_and_a_direct_probe_bypasses_it() {
    let dir = scratch("ready-memo");
    let name = uniq_tool("memo");
    // The fixture counts its own executions, so "how often did we run it" is observed from
    // outside rather than assumed.
    let marker = dir.join("count");
    fake_tool(
        &dir,
        &name,
        &format!(
            "n=$(cat {f} 2>/dev/null || echo 0); echo $((n+1)) > {f}; echo v9.9.9",
            f = marker.display()
        ),
    );
    let env = iso_env_with(&dir, &[&name]);
    let count = || {
        std::fs::read_to_string(&marker)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    // The memo is process-wide, so serialise with the suite's env lock while reading it.
    let _g = crate::bundle::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    readiness::invalidate(&name);

    let first = readiness::tool_status(&name, &env);
    assert_eq!(
        first.readiness,
        Readiness::Ready,
        "{:?}",
        first.probe_reason
    );
    assert_eq!(count(), "1");
    for _ in 0..5 {
        assert!(
            readiness::tool_status(&name, &env).executable,
            "inside the TTL"
        );
    }
    assert_eq!(count(), "1", "a cache hit must not spawn the tool again");

    // Past the TTL the next call re-probes.
    let mut stale = iso_env_with(&dir, &[&name]);
    stale.ttl = Duration::from_millis(0);
    assert!(readiness::tool_status(&name, &stale).executable);
    assert_eq!(count(), "2", "a stale entry is re-probed, not trusted");

    // A direct probe and `refresh_all`/`probe_all_in` ignore the memo entirely.
    let all = readiness::probe_all_in(&env);
    assert!(
        all.iter().any(|s| s.tool == name && s.executable),
        "{name} not probed by probe_all_in"
    );
    assert_eq!(count(), "3", "a direct probe bypasses the memo");

    readiness::remember(
        &[readiness::probe_tool(&name, &env)],
        &iso_env_with(&dir, &[&name]),
    );
    assert_eq!(
        count(),
        "4",
        "remember() stores, it does not suppress a probe"
    );
    assert!(readiness::cached_tool_status(&name).is_some());
    readiness::invalidate(&name);
    assert!(
        readiness::cached_tool_status(&name).is_none(),
        "invalidate forgets, so the next call re-proves"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn refresh_all_warns_only_about_pack_tools_that_cannot_run() {
    let _g = crate::bundle::ENV_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = scratch("ready-warn");
    let pack = uniq_tool("pack_only");
    let host_ok = uniq_tool("host_ok");
    let host_bad = uniq_tool("host_bad");
    fake_tool(&dir, &host_ok, "echo v1.0.0");
    let mut env = iso_env_with(&dir, &[&host_ok, &host_bad]);
    env.plugin_packs = vec![pack.clone()];
    let statuses = readiness::refresh_all(&env);
    let warns: Vec<String> = pin_warnings()
        .into_iter()
        .filter(|w| w.contains(&pack) || w.contains(&host_ok) || w.contains(&host_bad))
        .collect();
    assert_eq!(warns.len(), 1, "only the pack may warn: {warns:?}");
    assert!(warns[0].contains("is missing"), "{}", warns[0]);
    assert!(
        warns[0].contains("readyhai doctor"),
        "and it says where to look: {}",
        warns[0]
    );
    // Host binaries are doctor's business: a host tool that cannot run must not surface as a
    // tool-pack warning, and one that ran must not either.
    assert!(
        statuses
            .iter()
            .any(|s| s.tool == host_ok && s.executable && s.host),
        "the fixture is labelled a host tool"
    );
    assert!(
        statuses
            .iter()
            .any(|s| s.tool == host_bad && !s.executable && s.host),
        "the missing host tool is reported, just not warned about"
    );
    assert!(statuses.iter().any(|s| s.tool == pack && !s.executable));
    // Every tool was answered with its own name and a self-consistent bool.
    let mut names: Vec<&str> = statuses.iter().map(|s| s.tool.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "registry order");
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), statuses.len(), "one status per tool");
    for st in &statuses {
        assert_eq!(st.readiness.executable(), st.executable, "{}", st.tool);
        assert_eq!(st.executable, st.readiness == Readiness::Ready);
    }
    readiness::invalidate_all();
    let _ = std::fs::remove_dir_all(dir);
}

// ------------------------------------------------------------------ wiring surfaces

#[test]
fn lock_annotation_leaves_unprobed_rows_alone() {
    // Pure: no subprocess. A row the probe answered carries the proof; one it did not keeps
    // None/None, which serialises as "not measured" rather than a false `false`.
    let dir = scratch("ready-annotate");
    let env = iso_env_with(&dir, &["grype"]);
    let captured_ok = Captured {
        status: Some(exit_status(true)),
        stdout: b"grype 0.1.2".to_vec(),
        stdout_tail: Vec::new(),
        stderr: Vec::new(),
        truncated: false,
        timed_out: false,
    };
    let captured_bad = Captured {
        status: Some(exit_status(false)),
        stdout: Vec::new(),
        stdout_tail: Vec::new(),
        stderr: b"a library went missing".to_vec(),
        truncated: false,
        timed_out: false,
    };
    let spec = exec_spec("grype");
    let mk = |c: &Captured, tool: &str| {
        let mut st = readiness::classify(
            &spec,
            &spec.command(),
            c,
            env.timeout,
            Duration::from_millis(4),
        );
        st.tool = tool.to_string();
        st
    };
    let statuses = vec![mk(&captured_ok, "answered"), mk(&captured_bad, "grype")];
    let entries = std::collections::BTreeMap::from([
        (
            "grype".to_string(),
            LockEntry {
                image: "anchore/grype:v1".into(),
                ..Default::default()
            },
        ),
        (
            "answered".to_string(),
            LockEntry {
                image: "a/b:v2".into(),
                ..Default::default()
            },
        ),
        (
            "ghost".to_string(),
            LockEntry {
                image: "a/b:v1".into(),
                ..Default::default()
            },
        ),
    ]);
    let out = readiness::annotate_lock_entries(entries, &statuses);
    assert_eq!(out["grype"].executable, Some(false));
    assert_eq!(out["grype"].tool.as_deref(), Some("grype"));
    assert!(
        out["grype"]
            .probe_reason
            .as_deref()
            .unwrap()
            .contains("exited 1")
    );
    assert_eq!(out["answered"].executable, Some(true));
    assert!(
        out["answered"]
            .probe_reason
            .as_deref()
            .unwrap()
            .starts_with("ran `"),
        "the annotation quotes the command"
    );
    // Untouched row: None, and the keys are not serialised at all.
    assert_eq!(out["ghost"].executable, None);
    assert_eq!(out["ghost"].probe_reason, None);
    let j = serde_json::to_string(&out["ghost"]).unwrap();
    assert!(
        !j.contains("executable") && !j.contains("probe_reason"),
        "{j}"
    );
    // A lock file written before these fields existed still parses: additive on read.
    let old: LockEntry =
        toml::from_str("image = \"a/b:v1\"\ndigest = \"sha256:a\"\nversion = \"v1\"\n").unwrap();
    assert_eq!(old.tool, None);
    assert_eq!(old.executable, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn probe_reasons_always_name_the_command_they_measured() {
    let dir = scratch("ready-wording");
    let name = uniq_tool("wording");
    fake_tool(&dir, &name, "echo v1.2.3");
    let env = iso_env_with(&dir, &[&name]);
    let ready = readiness::probe_spec(&name, &exec_spec(&name), &env);
    let r = ready.probe_reason.clone().unwrap();
    assert!(r.contains(&format!("ran `{name} --version`")), "{r}");
    assert!(
        r.contains("in ") && r.contains("ms:"),
        "a Ready reason quotes its timing: {r}"
    );
    let absent = readiness::probe_spec(&name, &exec_spec("no_such_tool_xyz"), &env);
    assert!(
        absent
            .probe_reason
            .as_deref()
            .is_some_and(|t| t.contains("no_such_tool_xyz --version` was never executed")),
        "the absent case names the command it could not run"
    );
    // doctor_lines marks a not-Ready tool with the `!` the rest of doctor uses.
    let lines = readiness::doctor_lines(std::slice::from_ref(&absent));
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with('!'), "{}", lines[0]);
    assert!(lines[0].contains("missing"), "{}", lines[0]);
    let ok_lines = readiness::doctor_lines(&[ready]);
    assert!(ok_lines[0].starts_with(' '), "{}", ok_lines[0]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn probe_env_constructors_read_what_they_claim() {
    // isolated() must not read process state, or the tests above would depend on the machine.
    let iso = ProbeEnv::isolated();
    assert!(iso.lock().tools.is_empty());
    assert!(iso.plugin_packs.is_empty());
    assert!(iso.path_dirs.is_empty() && !iso.process_path);
    assert!(!iso.timeout.is_zero());
    // from_process() is the production shape: a registry, real lock text, and the real PATH.
    let real = ProbeEnv::from_process();
    assert!(real.process_path && real.path_dirs.is_empty());
    assert!(!real.registry().is_empty());
    // A caller-registered tool shadow the built-in entry of the same name.
    let mut iso2 = ProbeEnv::isolated();
    iso2.extra_specs = vec![("git".into(), exec_spec("git"))];
    let git = iso2
        .registry()
        .into_iter()
        .filter(|(n, _)| n == "git")
        .collect::<Vec<_>>();
    assert_eq!(git.len(), 1, "a registered name is not duplicated");
}
