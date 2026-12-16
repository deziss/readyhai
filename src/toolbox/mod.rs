//! The toolbox: a registry of third-party open-source pentest/exploitation tool
//! repositories plus a deliberately boring installer for them.
//!
//! Design rules (enforced in [`installer`], not by convention):
//! - the registry is inert data — adding a source never clones, builds or runs anything;
//! - installs are explicit per-tool user actions; nothing installs automatically and no
//!   setting changes that;
//! - clones are shallow, pinned, submodule-less, hook-less; oversized checkouts are
//!   deleted, never kept; uninstalls may only remove directories inside `repos/`;
//! - ReadyHai never executes an installed tool and never makes it executable.
//!
//! Layout, surfaces and examples live in `src/toolbox/README.md`.

pub mod catalog;
pub mod error;
pub mod installer;
pub mod queue;
pub mod registry;
pub mod state;

#[cfg(test)]
mod tests;

pub use catalog::find_builtin;
pub use error::{TbResult, ToolboxError};
pub use queue::{Task, TaskOp, TaskQueue, TaskStatus};
pub use registry::{SourceKind, SourceOrigin, ToolSource};
pub use state::{InstalledRecord, ToolboxState};

/// Whether the toolbox surface is available at all (CLI refuses, API answers 409 when off).
pub fn enabled() -> bool {
    state::settings().enabled
}

/// Reject a source the operator supplied, returning it validated. Shared by REST and CLI
/// so both speak exactly the same error text.
pub fn validate_custom_source(src: &ToolSource, allow_custom: bool) -> TbResult<()> {
    if !allow_custom {
        return Err(ToolboxError::Forbidden(
            "custom sources are disabled ([toolbox] allow_custom_sources = false)".into(),
        ));
    }
    if !registry::valid_tool_id(&src.id) {
        return Err(ToolboxError::BadInput(format!(
            "invalid id {:?}: use [a-z0-9._-], at most 64 chars, no '/' or '..'",
            src.id
        )));
    }
    if !registry::valid_source_url(&src.url) {
        return Err(ToolboxError::BadInput(format!(
            "invalid url {:?}: use https://github.com/<owner>/<repo> or https://gitlab.com/<owner>/<repo>",
            src.url
        )));
    }
    if !src.ref_or_commit.is_empty() && !registry::valid_ref_name(&src.ref_or_commit) {
        return Err(ToolboxError::BadInput(format!(
            "invalid ref {:?}",
            src.ref_or_commit
        )));
    }
    if src.name.trim().is_empty() || src.name.len() > 120 {
        return Err(ToolboxError::BadInput(
            "name is required and must be at most 120 characters".into(),
        ));
    }
    if src.description.len() > 500 {
        return Err(ToolboxError::BadInput(
            "description must be at most 500 characters".into(),
        ));
    }
    if src.license.len() > 60 {
        return Err(ToolboxError::BadInput(
            "license must be at most 60 characters".into(),
        ));
    }
    Ok(())
}

/// Add a validated custom source (duplicates refused across builtin + custom).
pub fn add_custom_source(root: &std::path::Path, src: ToolSource) -> TbResult<ToolSource> {
    let existing = state::all_sources(root)?;
    if let Some((_, origin)) = existing.iter().find(|(s, _)| s.id == src.id) {
        return Err(ToolboxError::Conflict(format!(
            "a source with id {:?} already exists ({} origin)",
            src.id,
            match origin {
                SourceOrigin::Builtin => "built-in",
                SourceOrigin::Custom => "custom",
            }
        )));
    }
    if existing
        .iter()
        .any(|(s, _)| same_repo_url(&s.url, &src.url))
    {
        return Err(ToolboxError::Conflict(format!(
            "{} is already in the catalog under another id",
            src.url
        )));
    }
    let mut st = ToolboxState::load(root)?;
    let mut src = src;
    if src.ref_or_commit.is_empty() {
        // A floating source is allowed but we store the empty pin explicitly: the
        // installer warns about it on every install.
        src.ref_or_commit = String::new();
    }
    st.sources.push(src.clone());
    st.save(root)?;
    state::audit(root, "source-add", &src.id, "ok", &src.url);
    Ok(src)
}

fn same_repo_url(a: &str, b: &str) -> bool {
    let norm = |u: &str| {
        u.trim_end_matches('/')
            .trim_end_matches(".git")
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

/// Remove a custom source (built-ins are refused). Refuses removal while the source is
/// installed to keep the record explainable: uninstall first.
pub fn remove_custom_source(root: &std::path::Path, id: &str) -> TbResult<()> {
    if find_builtin(id).is_some() {
        return Err(ToolboxError::Forbidden(format!(
            "{id} is a built-in catalog source and cannot be removed"
        )));
    }
    let mut st = ToolboxState::load(root)?;
    let idx = st
        .sources
        .iter()
        .position(|s| s.id == id)
        .ok_or_else(|| ToolboxError::NotFound(format!("no custom source with id {id:?}")))?;
    if st.installed.contains_key(id) {
        return Err(ToolboxError::Conflict(format!(
            "{id} is still installed; uninstall it before removing the source"
        )));
    }
    st.sources.remove(idx);
    st.save(root)?;
    state::audit(root, "source-remove", id, "ok", "");
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::{Path, PathBuf};

    /// Fresh temp toolbox root, following the suite's rand-suffix convention.
    pub fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rh-{tag}-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&p).expect("create temp toolbox root");
        p
    }

    /// `git init` a fixture repo with one commit on branch `main`, containing one file.
    /// Returns its path, ready to be cloned through a `file://` URL by the test-only
    /// installer constructor.
    pub fn git_fixture(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("fixture mkdir");
        std::fs::write(dir.join("README.md"), b"# fixture\n").unwrap();
        let run = |args: &[&std::ffi::OsStr]| {
            let mut c = std::process::Command::new("git");
            c.current_dir(dir)
                .args(["-c", "user.email=t@example.com", "-c", "user.name=tbtest"]);
            c.args(args);
            let out = c.output().expect("run git");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        use std::ffi::OsStr;
        run(&[
            OsStr::new("init"),
            OsStr::new("-b"),
            OsStr::new("main"),
            OsStr::new("--"),
        ]);
        run(&[OsStr::new("add"), OsStr::new("--"), OsStr::new("README.md")]);
        run(&[
            OsStr::new("commit"),
            OsStr::new("-m"),
            OsStr::new("init"),
            OsStr::new("--"),
        ]);
        run(&[
            OsStr::new("tag"),
            OsStr::new("v1.0"),
            OsStr::new("--"),
            OsStr::new("HEAD"),
        ]);
        dir.to_path_buf()
    }
}
