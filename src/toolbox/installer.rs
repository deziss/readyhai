//! The toolbox installer: the only code in the toolbox that touches `git` or the
//! filesystem outside its own state files.
//!
//! Safety contract, enforced here and nowhere else:
//! - clones are `--depth 1`, pinned `--branch <ref>`, `--no-recurse-submodules`,
//!   hooks disabled, symlinks off, no credential helper, no prompts
//!   (same hardening as [`crate::engine::git::git_clone_command`]);
//! - a checkout that exceeds the size cap is deleted and reported, never kept;
//! - installs refuse a non-empty destination (idempotent "already installed");
//! - uninstalls may only remove directories inside `repos/`, verified after
//!   canonicalisation;
//! - nothing is ever built, `chmod +x`'d, or executed. Installing a tool does not
//!   make ReadyHai able to run it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::error::{TbResult, ToolboxError};
use super::registry::{ToolSource, valid_clone_url, valid_tool_id};
use super::state::InstalledRecord;

/// Progress events an operation emits; the CLI prints them, the queue keeps them in the
/// task log. Kept as owned Strings because the queue stores them.
pub type Progress<'a> = &'a mut dyn FnMut(String);

/// What a successful (or already-done) install produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    /// Actual checked-out HEAD commit.
    pub commit: String,
    pub size_bytes: u64,
    pub path: PathBuf,
    /// False when the remote tip of the pin no longer matches the checkout (the
    /// warning is also in `warnings`). Never fails the install.
    pub pinned_ok: bool,
    pub warnings: Vec<String>,
    /// True when the destination was already installed: a no-op, not an error.
    pub already_installed: bool,
}

/// Runs installs/uninstalls/updates-checks against one toolbox root.
pub struct Installer {
    root: PathBuf,
    max_size_bytes: u64,
    /// Test-only: allow `file://` clone URLs (with `protocol.file.allow=always`).
    /// Production constructors can never set it, and user-supplied sources are
    /// validated against [`super::registry::valid_source_url`] long before this.
    allow_local: bool,
}

impl Installer {
    pub fn new(root: PathBuf, max_size_mb: u32) -> Self {
        // Absolute roots make every containment check below (and the audit/path
        // reporting) independent of the process working directory: a relative
        // `READYHAI_DATA` or `[toolbox] data_dir` still installs to one fixed place.
        let root = std::path::absolute(&root).unwrap_or(root);
        Installer {
            root,
            max_size_bytes: u64::from(max_size_mb) * 1024 * 1024,
            allow_local: false,
        }
    }

    /// Test-only constructor: accepts `file://` fixture URLs so install tests can run
    /// against a local git repo without network. Never used outside `cfg(test)`.
    #[cfg(test)]
    pub fn with_local_file_urls(root: PathBuf, max_size_mb: u32) -> Self {
        Installer {
            allow_local: true,
            ..Installer::new(root, max_size_mb)
        }
    }

    /// Test-only size cap in bytes (the settings floor of 16 MiB is far above what a
    /// fixture needs, so the cap path needs byte-grain).
    #[cfg(test)]
    pub fn with_max_bytes(root: PathBuf, max_size_bytes: u64) -> Self {
        Installer {
            allow_local: true,
            max_size_bytes,
            root: std::path::absolute(&root).unwrap_or(root),
        }
    }

    pub fn repos_root(&self) -> PathBuf {
        self.root.join("repos")
    }

    /// Destination for a source id, path-safe by construction: the id passed
    /// [`valid_tool_id`], so no separator, no `..`, no hidden/dash-prefixed name.
    fn dest_for(&self, id: &str) -> TbResult<PathBuf> {
        if !valid_tool_id(id) {
            return Err(ToolboxError::BadInput(format!(
                "invalid tool id {id:?}: use [a-z0-9._-], no '/' or '..'"
            )));
        }
        Ok(self.repos_root().join(id))
    }

    fn check_clone_url(&self, url: &str) -> TbResult<()> {
        if url.starts_with("file://") && self.allow_local {
            if valid_clone_url(url) {
                return Ok(());
            }
            return Err(ToolboxError::BadInput(format!(
                "invalid local clone URL {url:?}"
            )));
        }
        if super::registry::valid_source_url(url) {
            return Ok(());
        }
        Err(ToolboxError::BadInput(format!(
            "unsupported source URL {url:?}: use https://github.com/<owner>/<repo> or https://gitlab.com/<owner>/<repo>"
        )))
    }

    /// The clone command: shallow, pinned, no submodules, hooks off, symlinks off, no
    /// prompts, no credential helper. `protocol.file.allow` stays `never` except on the
    /// test-only `file://` path.
    fn clone_command(&self, url: &str, dest: &Path, ref_name: &str) -> Command {
        let file_url = url.starts_with("file://");
        let mut cmd = Command::new("git");
        cmd.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            if file_url && self.allow_local {
                "protocol.file.allow=always"
            } else {
                "protocol.file.allow=never"
            },
            "-c",
            "core.symlinks=false",
            "-c",
            "credential.helper=",
            "clone",
            "--depth",
            "1",
            "--no-recurse-submodules",
        ]);
        if !ref_name.is_empty() {
            cmd.arg("--branch").arg(ref_name);
        }
        cmd.arg("--").arg(url).arg(dest);
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
        cmd
    }

    fn git_stdout(&self, args: &[&str], cwd: &Path) -> TbResult<String> {
        let mut cmd = Command::new("git");
        cmd.args(args).current_dir(cwd);
        let out = crate::tools::run_capped(&mut cmd, Duration::from_secs(30), 8 * 1024, None)
            .map_err(|e| ToolboxError::Git(format!("running git: {e}")))?;
        if !out.success() {
            return Err(ToolboxError::Git(format!(
                "git {} failed: {}",
                args.first().copied().unwrap_or(""),
                crate::engine::redact_url_credentials(out.stderr_lossy().trim())
            )));
        }
        Ok(out.stdout_lossy())
    }

    /// Install one source. Idempotent: an existing non-empty checkout yields
    /// `already_installed: true` without touching it.
    pub fn install(&self, source: &ToolSource, progress: Progress) -> TbResult<InstallOutcome> {
        self.check_clone_url(&source.url)?;
        if !source.ref_or_commit.is_empty()
            && !super::registry::valid_ref_name(&source.ref_or_commit)
        {
            return Err(ToolboxError::BadInput(format!(
                "invalid ref {:?} for source {}",
                source.ref_or_commit, source.id
            )));
        }
        let dest = self.dest_for(&source.id)?;
        if !dest.is_absolute() {
            return Err(ToolboxError::Internal("install path not absolute".into()));
        }
        if dir_nonempty(&dest) {
            return Ok(InstallOutcome {
                commit: String::new(),
                size_bytes: 0,
                path: dest,
                pinned_ok: true,
                warnings: vec![],
                already_installed: true,
            });
        }
        std::fs::create_dir_all(self.repos_root())?;
        // Clone into a sibling staging dir so a failed/oversized clone can never leave
        // half a checkout in place under the final name.
        let staging =
            self.repos_root()
                .join(format!(".{}.tmp-{:08x}", source.id, rand::random::<u32>()));
        progress(format!(
            "cloning {} @ {} (depth 1)",
            source.url, source.ref_or_commit
        ));
        let mut cmd = self.clone_command(&source.url, &staging, &source.ref_or_commit);
        let out = crate::tools::run_capped(
            &mut cmd,
            crate::engine::git_timeout("toolbox"),
            16 * 1024,
            None,
        )
        .map_err(|e| ToolboxError::Git(format!("running git clone: {e}")))?;
        if out.timed_out {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(ToolboxError::Git("git clone timed out".into()));
        }
        if !out.success() {
            let _ = std::fs::remove_dir_all(&staging);
            let err = crate::engine::redact_url_credentials(&out.stderr_lossy());
            let tail: String = err
                .trim()
                .chars()
                .rev()
                .take(400)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            return Err(ToolboxError::Git(format!("git clone failed: {tail}")));
        }

        let head = self.git_stdout(&["rev-parse", "HEAD"], &staging)?;
        let head = head.trim().to_string();

        // Pin verification: compare the checkout against the remote tip of the pin.
        // Drift is a warning, never a failure; the actual commit is what gets stored.
        let mut warnings = vec![];
        let mut pinned_ok = true;
        if source.ref_or_commit.is_empty() {
            warnings.push("source has no pin: checked out the remote default branch".into());
            pinned_ok = false;
        } else {
            match self.ls_remote(&source.url, &source.ref_or_commit) {
                Ok(tip) => {
                    if tip != head {
                        warnings.push(format!(
                            "pin {} on the remote is {tip}, checkout is {head}",
                            source.ref_or_commit
                        ));
                        pinned_ok = false;
                    }
                }
                Err(e) => warnings.push(format!("could not verify pin: {}", e.message())),
            }
        }

        progress("checking checkout size".into());
        let size = dir_size(&staging)?;
        if size > self.max_size_bytes {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(ToolboxError::TooLarge(format!(
                "checkout is {} MiB, limit is {} MiB (raised by [toolbox] max_size_mb)",
                size / (1024 * 1024),
                self.max_size_bytes / (1024 * 1024)
            )));
        }
        // Final refusal of a race: something filled the destination while we cloned.
        if dir_nonempty(&dest) {
            let _ = std::fs::remove_dir_all(&staging);
            return Ok(InstallOutcome {
                commit: String::new(),
                size_bytes: 0,
                path: dest,
                pinned_ok: true,
                warnings: vec![],
                already_installed: true,
            });
        }
        std::fs::rename(&staging, &dest).map_err(|e| {
            let _ = std::fs::remove_dir_all(&staging);
            ToolboxError::Io(format!("moving checkout into place: {e}"))
        })?;
        for w in &warnings {
            progress(format!("warning: {w}"));
        }
        progress(format!("installed {head} ({size} bytes)"));
        Ok(InstallOutcome {
            commit: head,
            size_bytes: size,
            path: dest,
            pinned_ok,
            warnings,
            already_installed: false,
        })
    }

    /// Remove an installed checkout. The path is rebuilt from the validated id and
    /// re-verified against `repos/` after canonicalisation, so no id or pre-existing
    /// symlink can steer the removal outside the toolbox.
    pub fn uninstall(&self, id: &str) -> TbResult<PathBuf> {
        let dest = self.dest_for(id)?;
        let repos = self.repos_root();
        if !dest.exists() {
            return Err(ToolboxError::NotFound(format!("{id} is not installed")));
        }
        let repos_real = std::fs::canonicalize(&repos)
            .map_err(|_| ToolboxError::Internal("repos root missing".into()))?;
        let dest_real = std::fs::canonicalize(&dest)
            .map_err(|e| ToolboxError::Io(format!("cannot inspect {}: {e}", dest.display())))?;
        if !dest_inside(&repos_real, &dest_real) {
            return Err(ToolboxError::Forbidden(format!(
                "refusing to remove {} outside {}",
                dest_real.display(),
                repos_real.display()
            )));
        }
        std::fs::remove_dir_all(&dest_real)?;
        Ok(dest)
    }

    /// `git ls-remote <url> <ref>` — the single commit the ref currently points at.
    pub fn ls_remote(&self, url: &str, ref_name: &str) -> TbResult<String> {
        self.check_clone_url(url)?;
        if !super::registry::valid_ref_name(ref_name) {
            return Err(ToolboxError::BadInput(format!("invalid ref {ref_name:?}")));
        }
        let mut cmd = Command::new("git");
        cmd.arg("-c").arg("credential.helper=");
        if url.starts_with("file://") && self.allow_local {
            cmd.arg("-c").arg("protocol.file.allow=always");
        }
        cmd.args(["ls-remote", "--", url, ref_name]);
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
        let out = crate::tools::run_capped(&mut cmd, Duration::from_secs(30), 8 * 1024, None)
            .map_err(|e| ToolboxError::Git(format!("running git ls-remote: {e}")))?;
        if !out.success() {
            return Err(ToolboxError::Git(format!(
                "git ls-remote failed: {}",
                crate::engine::redact_url_credentials(out.stderr_lossy().trim())
            )));
        }
        let line = out
            .stdout_lossy()
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                ToolboxError::NotFound(format!("ref {ref_name:?} not found on {url}"))
            })?;
        line.split_whitespace()
            .next()
            .map(str::to_string)
            .ok_or_else(|| ToolboxError::Git("unexpected ls-remote output".into()))
    }

    /// Compare an install record against the remote. `Ok(Some(commit))` means an update
    /// is available; `Ok(None)` means the checkout matches the current remote tip.
    pub fn check_update(
        &self,
        source: &ToolSource,
        record: &InstalledRecord,
    ) -> TbResult<Option<String>> {
        if source.ref_or_commit.is_empty() {
            return Ok(None);
        }
        let tip = self.ls_remote(&source.url, &source.ref_or_commit)?;
        Ok(if tip == record.commit {
            None
        } else {
            Some(tip)
        })
    }
}

/// True when `dest` exists and holds at least one entry.
fn dir_nonempty(dest: &Path) -> bool {
    match std::fs::read_dir(dest) {
        Ok(mut rd) => rd.next().is_some(),
        Err(_) => false,
    }
}

/// Disk usage of a tree: regular file sizes, hard links and symlinks not followed.
fn dir_size(path: &Path) -> TbResult<u64> {
    let mut total: u64 = 0;
    // follow_links is off by default: a symlink inside a clone is counted as a size,
    // never crawled.
    for entry in walkdir::WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() {
            if let Ok(md) = entry.metadata() {
                total = total.saturating_add(md.len());
            }
            if total > u64::MAX / 2 {
                break;
            }
        }
    }
    Ok(total)
}

/// True when `dest` is strictly inside `root` (both canonical).
fn dest_inside(root: &Path, dest: &Path) -> bool {
    dest.starts_with(root) && dest != root
}

#[cfg(test)]
impl Installer {
    /// Exposed for the escape-guard test: id validation without touching disk.
    pub fn dest_for_test(&self, id: &str) -> TbResult<PathBuf> {
        self.dest_for(id)
    }
}
