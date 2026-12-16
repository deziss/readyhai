//! Toolbox on-disk state: what is installed, which custom sources the operator added,
//! and the append-only audit log.
//!
//! Layout under the toolbox root (`<data>/toolbox`, or `[toolbox] data_dir`):
//! - `state.json`   — installed records + custom sources, written atomically
//! - `repos/<id>/`  — the only place installs may ever write
//! - `audit.log`    — one line per mutating operation, oldest first
//! - `tasks.json`   — the queue's task log (see [`super::queue`])

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::error::{TbResult, ToolboxError};
use super::registry::ToolSource;

/// One completed install. `commit` is the actual checked-out HEAD (which may differ from
/// the source's pin — the installer warns, it does not fail on drift).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledRecord {
    pub source_id: String,
    pub commit: String,
    pub installed_at: String,
    /// Install directory, stored for display; installs are always `repos/<id>`.
    pub path: String,
    pub size_bytes: u64,
    /// Last `ls-remote` update check, empty when never checked.
    #[serde(default)]
    pub last_check: String,
    /// Remote commit seen at the last check, for `update_available`.
    #[serde(default)]
    pub remote_commit: Option<String>,
}

/// The whole persisted toolbox state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolboxState {
    #[serde(default)]
    pub installed: BTreeMap<String, InstalledRecord>,
    /// Operator-added sources (the built-in catalog is not stored here).
    #[serde(default)]
    pub sources: Vec<ToolSource>,
}

impl ToolboxState {
    /// Reads `state.json`; a missing file is an empty state (first run). A file that
    /// exists but cannot be parsed is an error, not a silent reset — silently wiping
    /// installed records would make uninstall views lie about what is on disk.
    pub fn load(root: &Path) -> TbResult<Self> {
        let p = root.join("state.json");
        match std::fs::read(&p) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| ToolboxError::Internal(format!("state.json is corrupt: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, root: &Path) -> TbResult<()> {
        std::fs::create_dir_all(root)?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| ToolboxError::Internal(format!("state serialisation: {e}")))?;
        crate::engine::write_atomic(&root.join("state.json"), &bytes)?;
        Ok(())
    }
}

/// Resolve the toolbox root: `[toolbox] data_dir` override wins (trimmed, non-blank),
/// else `<data>/toolbox`. Pure, like `vulndb::path_in`, so tests can drive it directly.
pub fn root_in(data: &Path, override_path: Option<&str>) -> PathBuf {
    match override_path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => data.join("toolbox"),
    }
}

/// The settings file the toolbox location comes from: `READYHAI_SETTINGS` wins, else the
/// `<data>/settings.toml` the Settings UI writes (the same rule `vulndb::path` uses).
/// A broken file falls back to defaults so the toolbox still answers, like `readyhai vulns`.
fn settings_of() -> crate::settings::Settings {
    let p = crate::settings::settings_path_from_env().or_else(|| {
        let d = crate::engine::data_dir().join("settings.toml");
        d.is_file().then_some(d)
    });
    crate::settings::Settings::load(p.as_deref()).unwrap_or_default()
}

/// The toolbox root for the current process settings.
pub fn root() -> PathBuf {
    root_in(
        &crate::engine::data_dir(),
        settings_of().toolbox.data_dir.as_deref(),
    )
}

/// The toolbox settings for the current process.
pub fn settings() -> crate::settings::Toolbox {
    settings_of().toolbox
}

/// All sources: built-in catalog first, then persisted custom ones. A custom source
/// that shadows a built-in id is skipped (add-time validation prevents new ones; this
/// keeps a hand-edited state file from aliasing the catalog).
pub fn all_sources(root: &Path) -> TbResult<Vec<(ToolSource, super::registry::SourceOrigin)>> {
    let mut out: Vec<(ToolSource, super::registry::SourceOrigin)> =
        super::catalog::builtin_catalog()
            .into_iter()
            .map(|s| (s, super::registry::SourceOrigin::Builtin))
            .collect();
    let builtin_ids: Vec<String> = out.iter().map(|(s, _)| s.id.clone()).collect();
    for s in ToolboxState::load(root)?.sources {
        if !builtin_ids.iter().any(|b| b == &s.id) {
            out.push((s, super::registry::SourceOrigin::Custom));
        }
    }
    Ok(out)
}

/// Append one audited operation. Timestamp, op, source id, outcome and a redacted
/// detail line. URLs pass through [`crate::engine::git::redact_url_credentials`] so a
/// credential-bearing URL (rejected by validation, but defence in depth) can never land
/// in the log with its token. Never fails the operation it audits: an unwritable audit
/// log downgrades to a warning on stderr.
pub fn audit(root: &Path, op: &str, source_id: &str, result: &str, detail: &str) {
    let line = format!(
        "{} op={op} id={source_id} result={result} detail={}\n",
        crate::engine::now(),
        crate::engine::redact_url_credentials(detail.trim())
            .lines()
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if let Err(e) = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(root)?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("audit.log"))?;
        f.write_all(line.as_bytes())
    })() {
        eprintln!("toolbox: audit log unavailable: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("rh-{tag}-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&p).expect("create temp root");
        p
    }

    #[test]
    fn state_round_trips() {
        let root = temp_root("tbstate");
        let mut st = ToolboxState::default();
        st.installed.insert(
            "demo".into(),
            InstalledRecord {
                source_id: "demo".into(),
                commit: "abc".into(),
                installed_at: "2025-01-01T00:00:00+00:00".into(),
                path: root.join("repos/demo").display().to_string(),
                size_bytes: 42,
                last_check: String::new(),
                remote_commit: None,
            },
        );
        st.sources.push(ToolSource {
            id: "mine".into(),
            name: "Mine".into(),
            description: "d".into(),
            url: "https://github.com/o/r".into(),
            ref_or_commit: "main".into(),
            kind: super::super::registry::SourceKind::Recon,
            license: "MIT".into(),
            tags: vec![],
            cmd: None,
        });
        st.save(&root).expect("save");
        assert_eq!(ToolboxState::load(&root).expect("load"), st);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn corrupt_state_is_an_error_not_a_reset() {
        let root = temp_root("tbcorrupt");
        std::fs::write(root.join("state.json"), b"{ not json").unwrap();
        assert!(matches!(
            ToolboxState::load(&root),
            Err(ToolboxError::Internal(_))
        ));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn root_override_wins_when_non_blank() {
        use std::path::Path;
        let data = Path::new("/data");
        assert_eq!(root_in(data, None), PathBuf::from("/data/toolbox"));
        assert_eq!(root_in(data, Some("  ")), PathBuf::from("/data/toolbox"));
        assert_eq!(root_in(data, Some("/opt/tb")), PathBuf::from("/opt/tb"));
    }

    #[test]
    fn audit_lines_are_single_and_redacted() {
        let root = temp_root("tbaudit");
        audit(
            &root,
            "install",
            "x",
            "ok",
            "cloning https://tok@github.com/a/b\nsecond line",
        );
        let log = std::fs::read_to_string(root.join("audit.log")).unwrap();
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("op=install id=x result=ok"));
        assert!(log.contains("***@github.com"), "{log}");
        assert!(!log.contains("tok@"));
        std::fs::remove_dir_all(&root).ok();
    }
}
