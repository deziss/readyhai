//! Toolbox integration tests: catalog integrity, install/uninstall against a local git
//! fixture (no network), the path-escape guard, pin drift, and state round-trips.
//!
//! Fixture clones go through `Installer::with_local_file_urls`, the `#[cfg(test)]`-only
//! constructor that relaxes `protocol.file.allow` for `file://` URLs. No production
//! code path can see that relaxation, and user-supplied sources are validated against
//! `valid_source_url` (https github/gitlab only) long before the installer runs.

use super::*;
use crate::toolbox::test_support::{git_fixture, temp_root};

fn fixture_url(repo: &std::path::Path) -> String {
    let canonical = std::fs::canonicalize(repo).expect("fixture canonical");
    format!("file://{}", canonical.display())
}

fn source(id: &str, url: String, pin: &str) -> ToolSource {
    ToolSource {
        id: id.into(),
        name: id.into(),
        description: "test fixture".into(),
        url,
        ref_or_commit: pin.into(),
        kind: SourceKind::Exploitation,
        license: "MIT".into(),
        tags: vec![],
        cmd: None,
    }
}

// ---------------------------------------------------------------- catalog

#[test]
fn catalog_ids_unique_urls_wellformed_pins_pinned() {
    let cat = state::all_sources(std::path::Path::new("/nonexistent-tb-test"))
        .expect("a missing root is simply an empty custom list");
    assert!(cat.len() >= 30, "curated catalog looks too small");
    let mut ids = std::collections::HashSet::new();
    for (s, origin) in &cat {
        assert_eq!(*origin, SourceOrigin::Builtin);
        assert!(registry::valid_tool_id(&s.id), "bad id {}", s.id);
        assert!(ids.insert(s.id.clone()), "duplicate catalog id {}", s.id);
        assert!(registry::valid_source_url(&s.url), "bad url {}", s.url);
        assert!(
            registry::valid_ref_name(&s.ref_or_commit),
            "{}: built-ins must carry a real pin",
            s.id
        );
        assert!(
            !s.license.is_empty(),
            "{}: license must never be blank",
            s.id
        );
        assert!(find_builtin(&s.id).is_some());
    }
}

// ---------------------------------------------------------------- install / uninstall

#[test]
fn install_is_idempotent_and_records_the_actual_commit() {
    let base = temp_root("tbinst");
    let fixture = git_fixture(&base.join("fixture"));
    let root = base.join("tb");
    let inst = installer::Installer::with_local_file_urls(root.clone(), 64);
    let src = source("demo", fixture_url(&fixture), "main");

    let mut lines = Vec::new();
    let out = inst.install(&src, &mut |l| lines.push(l)).expect("install");
    assert!(!out.already_installed);
    assert!(out.pinned_ok, "warnings: {:?}", out.warnings);
    assert_eq!(out.commit.len(), 40);
    assert!(out.size_bytes > 0);
    assert!(root.join("repos/demo/README.md").is_file());

    // second install: "already installed", no changes, no error
    let out2 = inst.install(&src, &mut |_| {}).expect("idempotent install");
    assert!(out2.already_installed);
    assert!(!root.join("repos/demo/.git").join("tmp-anything").exists());
    // nothing left in repos/ besides the checkout (the staging dir was renamed away)
    let entries: Vec<_> = std::fs::read_dir(root.join("repos"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries, ["demo"]);

    // the record a queue install would write round-trips through state
    let mut st = state::ToolboxState::load(&root).unwrap();
    st.installed.insert(
        "demo".into(),
        state::InstalledRecord {
            source_id: "demo".into(),
            commit: out.commit.clone(),
            installed_at: crate::engine::now(),
            path: out.path.display().to_string(),
            size_bytes: out.size_bytes,
            last_check: String::new(),
            remote_commit: None,
        },
    );
    st.save(&root).unwrap();

    // uninstall removes exactly the checkout
    inst.uninstall("demo").expect("uninstall");
    assert!(!root.join("repos/demo").exists());
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn crafted_ids_never_reach_the_filesystem() {
    let base = temp_root("tbescape");
    let root = base.join("tb");
    let inst = installer::Installer::with_local_file_urls(root.clone(), 64);
    for evil in ["../evil", "a/b", "..", ".hidden", "-x", "sub/../oops", ""] {
        assert!(
            inst.dest_for_test(evil).is_err(),
            "id {evil:?} must be rejected before any path is built"
        );
    }
    // uninstall of a traversal id fails the same way, whatever is on disk
    assert!(inst.uninstall("../evil").is_err());
    // and a symlinked checkout inside repos/ still cannot redirect the removal outside
    let repos = root.join("repos");
    std::fs::create_dir_all(&repos).unwrap();
    std::fs::write(base.join("victim"), b"must survive").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&base, repos.join("link")).unwrap();
        // canonicalise(repos/link) lands in base/, outside repos/ -> refused
        assert!(inst.uninstall("link").is_err());
        assert!(
            base.join("victim").exists(),
            "the removal guard must not have followed the symlink"
        );
    }
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn oversized_checkout_is_deleted_never_kept() {
    let base = temp_root("tbsize");
    let fixture = git_fixture(&base.join("fixture"));
    // a ~200 KiB blob in a second commit on the same branch
    std::fs::write(fixture.join("blob.bin"), vec![7u8; 200 * 1024]).unwrap();
    let out = std::process::Command::new("git")
        .current_dir(&fixture)
        .args(["-c", "user.email=t@e.com", "-c", "user.name=t", "add", "--"])
        .arg("blob.bin")
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = std::process::Command::new("git")
        .current_dir(&fixture)
        .args([
            "-c",
            "user.email=t@e.com",
            "-c",
            "user.name=t",
            "commit",
            "-m",
            "blob",
            "--",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let root = base.join("tb");
    // settings floor is 16 MiB; the byte-grain test constructor drives the cap path
    let inst = installer::Installer::with_max_bytes(root.clone(), 32 * 1024);
    let src = source("big", fixture_url(&fixture), "main");
    let e = inst.install(&src, &mut |_| {}).unwrap_err();
    assert!(matches!(e, error::ToolboxError::TooLarge(_)), "{e}");
    assert!(
        !root.join("repos/big").exists(),
        "oversize checkout must not be kept"
    );
    // the staging dir is deleted too: repos/ holds nothing at all
    assert_eq!(
        std::fs::read_dir(root.join("repos"))
            .map(|d| d.count())
            .unwrap_or(0),
        0
    );
    std::fs::remove_dir_all(&base).ok();
}

// ---------------------------------------------------------------- pin drift / updates

#[test]
fn pin_drift_warns_but_installs_stores_actual_commit() {
    let base = temp_root("tbdrift");
    let fixture = git_fixture(&base.join("fixture"));
    let url = fixture_url(&fixture);
    // move the remote (a second commit on main)
    std::fs::write(fixture.join("second.md"), b"moved\n").unwrap();
    let out = std::process::Command::new("git")
        .current_dir(&fixture)
        .args(["-c", "user.email=t@e.com", "-c", "user.name=t", "add", "--"])
        .arg("second.md")
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = std::process::Command::new("git")
        .current_dir(&fixture)
        .args([
            "-c",
            "user.email=t@e.com",
            "-c",
            "user.name=t",
            "commit",
            "-m",
            "second",
            "--",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let root = base.join("tb");
    // The branch tip moved past tag v1.0: a clone pinned to the branch tip matches the
    // remote tip of that pin (no drift), while the recorded old-tag commit drifts
    // against the branch — exactly what `update_available` must surface.
    let inst = installer::Installer::with_local_file_urls(root.clone(), 64);
    let moved_branch = source("drift", url.clone(), "main");
    let ok = inst.install(&moved_branch, &mut |_| {}).expect("install");
    assert!(
        ok.pinned_ok,
        "a clone of the current tip matches the pin: {:?}",
        ok.warnings
    );

    // Now compare the recorded tag against the moved branch: the stale pin surfaces
    // as an update, never as an install failure.
    let tip = inst.ls_remote(&url, "main").expect("ls-remote tip");
    let rec_v1 = inst.ls_remote(&url, "v1.0").expect("ls-remote tag");
    assert_ne!(tip, rec_v1, "fixture must have tag behind branch");

    let src_tag = source("drift2", url.clone(), "v1.0");
    let out2 = inst.install(&src_tag, &mut |_| {}).expect("tag installs");
    assert_eq!(out2.commit, rec_v1);
    // update check against the moved branch says "update available" style drift:
    let record = state::InstalledRecord {
        source_id: "drift2".into(),
        commit: out2.commit.clone(),
        installed_at: crate::engine::now(),
        path: out2.path.display().to_string(),
        size_bytes: out2.size_bytes,
        last_check: String::new(),
        remote_commit: None,
    };
    let src_branch = source("drift2", url, "main");
    let upd = inst.check_update(&src_branch, &record).expect("check");
    assert_eq!(
        upd.as_deref(),
        Some(tip.as_str()),
        "drift must surface as an update"
    );

    // and the pinned-tag check sees no drift (tag = recorded commit)
    let src_tag2 = source("drift2", fixture_url(&fixture), "v1.0");
    assert_eq!(inst.check_update(&src_tag2, &record).expect("check2"), None);

    // a floating source (no pin) installs the default branch but warns and is flagged
    let floating = source("float", fixture_url(&fixture), "");
    let out3 = inst
        .install(&floating, &mut |_| {})
        .expect("floating install");
    assert!(!out3.pinned_ok);
    assert!(
        out3.warnings.iter().any(|w| w.contains("no pin")),
        "{:?}",
        out3.warnings
    );
    std::fs::remove_dir_all(&base).ok();
}

// ---------------------------------------------------------------- state, sources, queue

#[test]
fn state_and_task_round_trip_through_disk() {
    let base = temp_root("tbdisk");
    let root = base.join("tb");
    let mut st = state::ToolboxState::default();
    let src = source("c1", "https://github.com/o/r".into(), "main");
    st.sources.push(src.clone());
    st.installed.insert(
        "c1".into(),
        state::InstalledRecord {
            source_id: "c1".into(),
            commit: "c".repeat(40),
            installed_at: "2026-01-01T00:00:00+00:00".into(),
            path: root.join("repos/c1").display().to_string(),
            size_bytes: 7,
            last_check: String::new(),
            remote_commit: Some("d".repeat(40)),
        },
    );
    st.save(&root).expect("save state");
    let back = state::ToolboxState::load(&root).expect("load state");
    assert_eq!(back, st);

    let q = queue::TaskQueue::new(root.clone());
    let task_id = q
        .enqueue(queue::TaskOp::Install, "c1", Some(src.clone()))
        .expect("enqueue");
    let t = q.get(&task_id).expect("task present");
    assert_eq!(t.status, queue::TaskStatus::Queued);
    assert_eq!(t.source.as_ref().unwrap().id, "c1");
    // persisted
    let reloaded: Vec<queue::Task> =
        serde_json::from_slice(&std::fs::read(root.join("tasks.json")).unwrap()).unwrap();
    assert_eq!(reloaded[0].id, task_id);
    // duplicate active task conflicts
    assert!(matches!(
        q.enqueue(queue::TaskOp::Install, "c1", Some(src)),
        Err(error::ToolboxError::Conflict(_))
    ));
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn custom_sources_add_and_remove_with_refusals() {
    let base = temp_root("tbsrc");
    let root = base.join("tb");
    let ok = source("mine", "https://github.com/acme/tool".into(), "main");
    let created = add_custom_source(&root, ok.clone()).expect("add");
    assert_eq!(created.id, "mine");

    // duplicate id (custom + custom)
    assert!(matches!(
        add_custom_source(&root, ok),
        Err(error::ToolboxError::Conflict(_))
    ));
    // duplicate id (custom vs builtin)
    let clash = source("pwntools", "https://github.com/other/thing".into(), "dev");
    assert!(matches!(
        add_custom_source(&root, clash),
        Err(error::ToolboxError::Conflict(_))
    ));
    // same repo under a different id
    let same_repo = source("mine2", "https://github.com/acme/tool.git".into(), "main");
    assert!(matches!(
        add_custom_source(&root, same_repo),
        Err(error::ToolboxError::Conflict(_))
    ));
    // bad url refused by validation
    let bad = source("nope", "https://evil.example/a/b".into(), "main");
    assert!(validate_custom_source(&bad, true).is_err());
    // policy off refuses a valid one
    assert!(matches!(
        validate_custom_source(&source("x2", "https://github.com/a/b".into(), "m"), false),
        Err(error::ToolboxError::Forbidden(_))
    ));

    // removing builtins is refused; removing customs works and persists
    assert!(matches!(
        remove_custom_source(&root, "pwntools"),
        Err(error::ToolboxError::Forbidden(_))
    ));
    remove_custom_source(&root, "mine").expect("remove");
    let sources = state::all_sources(&root).unwrap();
    assert!(!sources.iter().any(|(s, _)| s.id == "mine"));
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn agent_extension_files_are_discovered_but_never_run() {
    // extensions live in the agent module; drive its pure loader through a temp dir
    let dir = std::env::temp_dir().join(format!("rh-exts-{:08x}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("station.agent.md"), "# S\n\nStation text.\n").unwrap();
    let e = crate::agent::extensions::load(&dir.join("station.agent.md")).expect("load");
    assert_eq!(e.name, "station");
    assert_eq!(e.description, "Station text.");
    // discover() with no configured dirs must not fail, even with junk settings paths
    let _ = crate::agent::extensions::discover();
    std::fs::remove_dir_all(&dir).ok();
}
