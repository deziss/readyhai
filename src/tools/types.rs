use crate::ctx::Ctx;
use crate::model::{CheckOutput, CheckStatus, Finding};
use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// How tool containers reach the run directory.
#[derive(Debug, Clone)]
pub enum MountMode {
    /// CLI on a host: bind-mount host paths.
    Bind,
    /// Server in a container: named volume + subpath (Docker >= 26).
    /// `data_root` is where the volume is mounted inside this container.
    Volume { name: String, data_root: PathBuf },
}

#[derive(Debug, Clone)]
pub struct ToolSpec {
    /// Key in tools.lock.toml, e.g. "grype".
    pub tool: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub network: bool,
    pub cache_rw: bool,
    pub timeout_secs: u64,
    pub memory: String,
    /// Override image (own-tests uses the target's image).
    pub image: Option<String>,
    pub entrypoint: Option<String>,
    /// Extra writable tmpfs mounts (rootfs is read-only), e.g. "/zap/wrk".
    pub tmpfs: Vec<String>,
    pub workdir: Option<String>,
    /// Map host.docker.internal to the host gateway (web targets on localhost).
    pub host_gateway: bool,
    /// Run as this uid:gid instead of 65534 (e.g. the owner of 0600 secret files).
    pub user: Option<String>,
}

impl ToolSpec {
    pub fn new(tool: &str, args: &[&str]) -> Self {
        ToolSpec {
            tool: tool.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: vec![],
            network: false,
            cache_rw: false,
            timeout_secs: 600,
            memory: "2g".into(),
            image: None,
            entrypoint: None,
            tmpfs: vec![],
            workdir: None,
            host_gateway: false,
            user: None,
        }
    }
}

/// Most stdout a tool container may return before the rest is discarded (see [`ToolRun::stdout_truncated`]).
pub const TOOL_STDOUT_CAP: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ToolRun {
    pub exit_code: i32,
    pub stdout: String,
    /// stdout exceeded [`TOOL_STDOUT_CAP`]: `stdout` holds only its head and is not valid to parse.
    pub stdout_truncated: bool,
    pub stderr_tail: String,
    #[allow(dead_code)]
    pub image: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockEntry {
    pub image: String,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub version: String,
    /// Local image ID (`sha256:...`), recorded for offline bundles where RepoDigests don't survive `docker load`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Tool id this row belongs to. Set when a row is reported outside the lock file (the
    /// annotated `lock_entries_with_readiness` map); absent in `tools.lock.toml` itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Did this tool's version command execute and print a parseable version?
    /// `None` = never probed (not the same as `Some(false)`, which means it was probed and
    /// did not run). Presence in the lock has never been evidence of this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<bool>,
    /// Exactly what the probe ran and what came back, e.g. "ran `grype --version` in 12ms:
    /// it executed and reported version v0.121.3". `None` when never probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_reason: Option<String>,
}

/// How completely a tool's presence was proven. Ordered weakest to strongest; the point of
/// the split is that the two middle states exist — a file can be found and still not start,
/// and a process can start and still have nothing useful to say.
///
/// See [`crate::tools::readiness`] for what each state does and does not entitle anyone to
/// claim. `Ready` means "executed and reported a parseable version": never "works".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    /// Nothing was found to run: no binary on the search path, no lock entry, no plugin pack,
    /// or an image that is not local (`--pull never` refuses to fetch it).
    Missing,
    /// Something was found, but asking the kernel to run it failed outright: no exec bit, an
    /// executable format this platform rejects, a missing interpreter or shared library.
    /// Proves the file exists and will not load, nothing more.
    FoundButCannotSpawn,
    /// The process started and then timed out, exited non-zero, or printed output with no
    /// parseable version in it.
    SpawnedButUnparsable,
    /// The command executed, exited 0 and reported a version we could parse.
    Ready,
}

impl Readiness {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::FoundButCannotSpawn => "found_but_cannot_spawn",
            Self::SpawnedButUnparsable => "spawned_but_unparsable",
            Self::Ready => "ready",
        }
    }

    /// The one state in which something actually ran and answered. Named for the question the
    /// old bool answered, so callers read as "is this executable enough to have told us its
    /// version" rather than "is it installed".
    pub fn executable(&self) -> bool {
        *self == Self::Ready
    }
}

impl std::fmt::Display for Readiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a readiness probe proved about one tool. This is the struct the `executable` answer
/// travels on; every field beyond `readiness`/`executable` explains the classification, and
/// each `probe_reason` names the command it refers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    pub tool: String,
    pub readiness: Readiness,
    /// `readiness == Ready`. Left as a plain bool because it is the field that replaces the
    /// old "found on PATH / present in the lock" shortcut; `readiness` carries the nuance.
    pub executable: bool,
    /// True when something was located (a binary, a lock image, a plugin pack). False means
    /// there was nothing to run, so no claim about running it is possible.
    pub found: bool,
    /// Host binary (`git`, `docker`, `adb`, …) rather than a container/plugin tool. Host
    /// binaries are reported by `readyhai doctor` and keep out of the run warnings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host: bool,
    /// The command that was run, or the one that would have been run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_reason: Option<String>,
    /// Version parsed from the probe's own output, never the lock's `version` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Wall-clock length of the probe; absent when nothing ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

impl ToolStatus {
    pub(crate) fn new(
        readiness: Readiness,
        probe_command: &str,
        probe_reason: Option<String>,
        version: Option<String>,
        elapsed_ms: Option<u64>,
    ) -> Self {
        ToolStatus {
            tool: String::new(),
            readiness,
            executable: readiness.executable(),
            found: readiness != Readiness::Missing,
            host: false,
            probe_command: Some(probe_command.to_string()),
            probe_reason,
            version,
            elapsed_ms,
        }
    }

    /// Something was located even though nothing ran (a plugin pack with no version command,
    /// or a lock image whose reference is known but not local).
    pub(crate) fn found_located(mut self) -> Self {
        self.found = true;
        self
    }

    /// The reason text, or the classification alone when a caller has nothing to add. Never
    /// longer than a table cell: `probe_reason` is the full text, this is the summary.
    pub fn short_reason(&self) -> String {
        self.probe_reason
            .clone()
            .unwrap_or_else(|| match self.readiness {
                Readiness::Ready => "executed and reported a version".into(),
                Readiness::SpawnedButUnparsable => "started, no version parsed".into(),
                Readiness::FoundButCannotSpawn => "found, could not be started".into(),
                Readiness::Missing => "nothing found to run".into(),
            })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct LockFile {
    #[serde(default)]
    pub(crate) tools: BTreeMap<String, LockEntry>,
}

/// Result of [`run_capped`].
#[derive(Debug)]
pub struct Captured {
    /// None when the process was killed on timeout.
    pub status: Option<std::process::ExitStatus>,
    /// First `cap` bytes of stdout.
    pub stdout: Vec<u8>,
    /// Last few KiB of stdout (what `stdout` lost when `truncated`; curl's `-w` trailer lives here).
    pub stdout_tail: Vec<u8>,
    /// First `cap` bytes of stderr.
    pub stderr: Vec<u8>,
    /// stdout or stderr exceeded `cap` (the rest was drained and discarded).
    pub truncated: bool,
    pub timed_out: bool,
}

impl Captured {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.is_some_and(|s| s.success())
    }
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

pub struct JunitCase {
    pub suite: String,
    pub name: String,
    pub failed: bool,
    pub errored: bool,
    pub skipped: bool,
    pub message: String,
}

/// Largest tool output file read into memory. Bigger outputs are not parsed: the check reports
/// `Partial` (see [`OutTooLarge`]) instead of exhausting memory or silently passing.
pub const MAX_OUT_BYTES: u64 = 50 * 1024 * 1024;

/// A tool output file over [`MAX_OUT_BYTES`]. Travels as an `anyhow` error; the engine turns it
/// into `CheckStatus::Partial` (never `Passed`, never a hard `Errored`).
#[derive(Debug)]
pub struct OutTooLarge {
    pub name: String,
    /// The cap that was exceeded, in bytes.
    pub cap: u64,
}

impl std::fmt::Display for OutTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} exceeds the {} MB read cap: not parsed, findings from it are missing",
            self.name,
            self.cap / (1024 * 1024)
        )
    }
}

impl std::error::Error for OutTooLarge {}

pub fn is_oversize(e: &anyhow::Error) -> bool {
    e.downcast_ref::<OutTooLarge>().is_some()
}

/// Keep an [`OutTooLarge`] error (the engine reports it as Partial); anything else becomes `other()`.
pub fn out_err(e: anyhow::Error, other: impl FnOnce() -> anyhow::Error) -> anyhow::Error {
    if is_oversize(&e) { e } else { other() }
}

pub(crate) fn gate(ctx: &Ctx) -> Option<CheckOutput> {
    if !ctx.docker.available {
        return Some(CheckOutput::status(CheckStatus::Skipped(
            "docker not available".into(),
        )));
    }
    None
}

pub fn tool_failed(name: &str, r: &ToolRun) -> anyhow::Error {
    anyhow!("{name} exited {}: {}", r.exit_code, r.stderr_tail.trim())
}

pub fn partial(notes: Vec<String>, findings: Vec<Finding>) -> CheckOutput {
    if notes.is_empty() {
        CheckOutput::findings(findings)
    } else {
        CheckOutput {
            status: Some(CheckStatus::Partial(notes.join("; "))),
            findings,
        }
    }
}
