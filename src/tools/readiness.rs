//! Proof that a tool actually runs, not merely that something was found for it.
//!
//! What "installed" meant before this module (audited 2026-12-16):
//!
//! * [`super::pinning::image_present`] / [`super::pinning::missing_image`] ask
//!   `docker image inspect` whether the lock's image is loaded. Proves the bytes are local;
//!   says nothing about the binary inside starting or working.
//! * `Docker::available`, set by [`super::docker::Docker::detect`] from
//!   `docker version --format {{.Server.Version}}`, is the one presence check that ran a
//!   command — but it only tests `success() && !stdout.is_empty()` and never parses it.
//! * `crate::android` runs `adb version` and reads only `is_err()`, so "installed" there
//!   means "execve returned".
//!
//! This module adds the missing rung and nothing more: run the version query the project
//! already associates with the tool, bounded by [`super::process::run_capped`], and parse a
//! version out of what comes back. The four states in [`Readiness`] claim exactly what
//! happened and never more — `Ready` means "executed and reported a parseable version", not
//! "works", "verified" or "functional". A tool that prints a version can still fail its real
//! job; the wording of every `probe_reason` here says which command ran and what it did.
//!
//! Probes never download, update or install. No `-update`, `-ut`, `-U`, `--auto-update`,
//! `pull` or `install` appears in any command assembled here; in-container probes add
//! `--pull never --network none`, so an image that is not already local is reported as
//! `Missing` rather than fetched, and no probe can reach the network.
//!
//! The surface here is wider than the call sites that are wired up today: `doctor`, the
//! orchestrator's refresh path and any status endpoint need `serve/*` and `bundle/*`, which
//! this module's owner does not edit. An unused accessor here is a wired-pending consumer,
//! not dead code — the same reasoning as `src/engine/governor.rs`.
#![allow(dead_code)]

use super::parsers::first_line;
use super::pinning::add_warning;
use super::process::run_capped;
use super::types::{Captured, Readiness, ToolStatus};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// stdout/stderr ceiling per probe: version banners are short, this only bounds a chatty tool.
const PROBE_CAP: usize = 64 * 1024;
/// A version query that needs longer than this is not a tool ready for a scan.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a probe answer is reused by the lazy paths before it is re-run.
pub const DEFAULT_TTL: Duration = Duration::from_secs(60);
/// Host binaries that must be runnable for ReadyHai itself to work. Their state is reported
/// by `readyhai doctor`; it is not pushed into the run warnings, which are about tool packs.
const HOST_TOOLS: [&str; 6] = ["docker", "git", "curl", "openssl", "adb", "sh"];

/// The command a probe would run, and the shape its version must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeSpec {
    /// Execute `argv` directly. `argv[0]` is resolved against [`ProbeEnv::path_dirs`] and
    /// then the process `PATH`, exactly as `exec` would; so is a path-shaped `argv[0]`.
    Exec {
        argv: Vec<String>,
        /// Expected word before the version (`"curl"` in `curl 8.5.0`). Empty accepts any
        /// parseable version anywhere in the output; a non-empty prefix that is absent
        /// makes the output unparsable, which is the honest answer for a wrong binary.
        prefix: String,
    },
    /// `docker run --pull never --network none … <reference> <args>` for a tool that only
    /// exists inside its pinned image. The reference is resolved at probe time from
    /// `tools.lock.toml`; nothing is ever pulled.
    Image {
        /// Key in the lock, also the display name of the probe.
        tool: String,
        /// Explicit `--entrypoint` (mirrors the `spec.entrypoint` overrides in checks.rs);
        /// `None` keeps the image's own entrypoint.
        entrypoint: Option<String>,
        args: Vec<String>,
        prefix: String,
    },
    /// A tool we know about but must not execute: no version command is known for its CLI,
    /// so guessing one would be a claim about a contract we never read. Presence only.
    PresenceOnly {
        /// What was found, e.g. "plugin pack <dir>".
        what: String,
    },
}

impl ProbeSpec {
    /// The command a probe would run, for display and for the never-updates test. A tool
    /// whose probe cannot run yet names the command it *would* run.
    pub fn command(&self) -> String {
        match self {
            Self::Exec { argv, .. } => argv.join(" "),
            // Reference unresolved (no probe has run yet): the image slot is named, not
            // invented, so the string never implies a pull or a reference we do not have.
            Self::Image {
                tool,
                entrypoint,
                args,
                ..
            } => format!(
                "docker run --rm --pull never --network none{} <image:{tool}> {args}",
                entrypoint
                    .as_deref()
                    .map(|e| format!(" --entrypoint {e}"))
                    .unwrap_or_default(),
                args = args.join(" "),
            ),
            Self::PresenceOnly { .. } => "nothing (presence only, never executed)".into(),
        }
    }

    fn prefix(&self) -> &str {
        match self {
            Self::Exec { prefix, .. } | Self::Image { prefix, .. } => prefix,
            Self::PresenceOnly { .. } => "",
        }
    }

    /// An `Exec` spec is a host binary; `Image`/`PresenceOnly` are pack tools.
    pub fn is_host(&self) -> bool {
        matches!(self, Self::Exec { .. })
    }
}

fn exec(argv: &[&str], prefix: &str) -> ProbeSpec {
    ProbeSpec::Exec {
        argv: argv.iter().map(|s| s.to_string()).collect(),
        prefix: prefix.into(),
    }
}

fn image(tool: &str, entrypoint: Option<&str>, args: &[&str], prefix: &str) -> ProbeSpec {
    ProbeSpec::Image {
        tool: tool.into(),
        entrypoint: entrypoint.map(str::to_string),
        args: args.iter().map(|s| s.to_string()).collect(),
        prefix: prefix.into(),
    }
}

/// Version commands already associated with the host binaries this crate shells out to:
/// `docker version --format {{.Server.Version}}` is `Docker::detect`'s own query, and
/// `git --version` / `curl --version` / `openssl version` / `adb version` are the ones used
/// to decide whether those paths run at all. `sh` is deliberately absent: it has no version
/// flag, so it is listed in HOST_TOOLS (for warning routing) but never probed.
fn host_specs() -> Vec<(&'static str, ProbeSpec)> {
    vec![
        (
            "docker",
            exec(
                &["docker", "version", "--format", "{{.Server.Version}}"],
                "",
            ),
        ),
        ("git", exec(&["git", "--version"], "git")),
        ("curl", exec(&["curl", "--version"], "curl")),
        ("openssl", exec(&["openssl", "version"], "")),
        ("adb", exec(&["adb", "version"], "")),
        // `sh` stays out of the registry on purpose: POSIX sh has no version flag (dash exits
        // 2 on `--version`), so no probe could ever prove READY, and "spawned_but_unparsable"
        // would read as "the shell is broken" when it is not. Its absence shows up honestly
        // where it matters — as an error from whichever command needed it.
    ]
}

/// Version commands for the locked container tools. Each matches how the image is really
/// run: the `entrypoint` values are the ones `src/tools/checks.rs` sets when it runs that
/// image (`/bin/hadolint`, `checkov`, `semgrep`, `dockle`), because otherwise the image's
/// own entrypoint swallows the version flag.
fn image_specs() -> Vec<(&'static str, ProbeSpec)> {
    vec![
        ("grype", image("grype", None, &["--version"], "grype")),
        ("syft", image("syft", None, &["version"], "syft")),
        (
            "gitleaks",
            image("gitleaks", None, &["version"], "gitleaks"),
        ),
        (
            "semgrep",
            image("semgrep", Some("semgrep"), &["--version"], "semgrep"),
        ),
        (
            "hadolint",
            image("hadolint", Some("/bin/hadolint"), &["--version"], ""),
        ),
        (
            "checkov",
            image("checkov", Some("checkov"), &["--version"], ""),
        ),
        (
            "dockle",
            image("dockle", Some("dockle"), &["--version"], ""),
        ),
        ("trivy", image("trivy", None, &["--version"], "Version")),
        (
            "osv-scanner",
            image("osv-scanner", None, &["--version"], "osv-s"),
        ),
        // `-version-only` is not a real flag (the engine exits 2 on it); `-version` prints
        // `[INF] Nuclei Engine Version: vX.Y.Z` — verified live against the pinned image.
        ("nuclei", image("nuclei", None, &["-version"], "")),
    ]
}

/// Every tool a probe can be run for: host binaries, then locked tools that have a version
/// command, then plugin packs as presence-only entries.
pub fn probe_registry(lock_tools: &[String], plugin_packs: &[String]) -> Vec<(String, ProbeSpec)> {
    let mut out: Vec<(String, ProbeSpec)> = Vec::new();
    for (name, spec) in host_specs() {
        out.push((name.to_string(), spec));
    }
    let specs = image_specs();
    for t in lock_tools {
        if let Some((_, spec)) = specs.iter().find(|(n, _)| *n == t.as_str())
            && !out.iter().any(|(n, _)| n == t)
        {
            out.push((t.clone(), spec.clone()));
        }
    }
    for p in plugin_packs {
        if !out.iter().any(|(n, _)| n == p) {
            out.push((
                p.clone(),
                ProbeSpec::PresenceOnly {
                    what: format!("plugin pack {p}"),
                },
            ));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Everything a probe may read from the world. Injectable so a test can drive a fake `PATH`,
/// fake lock text and a fake plugins dir without touching process-global state.
pub struct ProbeEnv {
    /// Searched before the process `PATH`, in order — the hook for fake tools.
    pub path_dirs: Vec<PathBuf>,
    /// `Some` overrides the lock text image probes resolve against (tests, and any caller
    /// that already decided which lock wins).
    pub lock_text: Option<String>,
    /// Plugin packs that join the registry as presence-only candidates.
    pub plugin_packs: Vec<String>,
    /// Resolve bare command names against the process `PATH` as well as `path_dirs`. True in
    /// production (that is what `exec` would do); `isolated()` sets it false so a test's
    /// answer cannot depend on what happens to be installed on the machine.
    pub process_path: bool,
    pub timeout: Duration,
    /// Tools a caller adds to the registry ahead of the built-in ones: how tests register a
    /// fixture, and how an operator-registered host tool would enter. Same names win over
    /// the built-in registry, so a test that registers `git` sees only its own fixture.
    pub extra_specs: Vec<(String, ProbeSpec)>,
    /// Reuse window for the memoised lazy path.
    pub ttl: Duration,
    /// Injectable clock so memo/TTL tests do not sleep.
    pub now: fn() -> Instant,
}

impl Default for ProbeEnv {
    fn default() -> Self {
        Self::from_process()
    }
}

impl ProbeEnv {
    /// The real environment: no extra search dirs, the lock `lock_text()` resolves, the
    /// plugins dir `plugins_dir()` resolves, default timeout and TTL.
    pub fn from_process() -> Self {
        Self {
            path_dirs: Vec::new(),
            lock_text: None,
            plugin_packs: super::plugins::plugin_image_refs(&super::plugins::plugins_dir())
                .into_iter()
                .map(|(id, _)| id)
                .collect(),
            process_path: true,
            extra_specs: Vec::new(),
            timeout: DEFAULT_PROBE_TIMEOUT,
            ttl: DEFAULT_TTL,
            now: Instant::now,
        }
    }

    /// Reads nothing from the process: empty lock, no plugin packs, no search dirs, and no
    /// `PATH` fallback — so an answer cannot depend on the machine running the test.
    pub fn isolated() -> Self {
        Self {
            path_dirs: Vec::new(),
            lock_text: Some(String::new()),
            plugin_packs: Vec::new(),
            process_path: false,
            extra_specs: Vec::new(),
            timeout: Duration::from_millis(2000),
            ttl: DEFAULT_TTL,
            now: Instant::now,
        }
    }

    pub(crate) fn lock(&self) -> super::types::LockFile {
        match &self.lock_text {
            Some(t) => toml::from_str(t).unwrap_or_default(),
            None => super::pinning::load_lock(),
        }
    }

    /// Registry for this environment: what `probe_all_in` walks. `extra_specs` come first and
    /// shadow a built-in entry of the same name; the rest is sorted for a stable order.
    pub fn registry(&self) -> Vec<(String, ProbeSpec)> {
        let lock: Vec<String> = self.lock().tools.keys().cloned().collect();
        let mut out = self.extra_specs.clone();
        let builtin = probe_registry(&lock, &self.plugin_packs);
        out.extend(
            builtin
                .into_iter()
                .filter(|(n, _)| !self.extra_specs.iter().any(|(m, _)| m == n)),
        );
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Spawn a resolved probe. Public so `readyhai doctor` and tests can drive one `ProbeSpec`
/// without the registry. `Err` from the spawn itself is the `FoundButCannotSpawn` signal.
fn spawn_resolved(
    path: &Path,
    argv: &[String],
    timeout: Duration,
) -> Result<Captured, std::io::Error> {
    let mut cmd = Command::new(path);
    cmd.args(&argv[1..]).env("HOME", "/tmp");
    run_capped(&mut cmd, timeout, PROBE_CAP, None)
}

/// `docker run` argv for an image probe. `--pull never` is the no-download guarantee;
/// `--network none` is the no-network guarantee; the resource caps mirror `docker::exec`.
/// `docker run` argv for an image probe, public so the no-update gate and tests can read the
/// exact argv instead of a display string.
pub fn docker_run_argv(reference: &str, entrypoint: Option<&str>, args: &[String]) -> Vec<String> {
    let mut argv: Vec<String> = [
        "docker",
        "run",
        "--rm",
        "--pull",
        "never",
        "--network",
        "none",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    argv.extend(
        [
            "--memory",
            "512m",
            "--pids-limit",
            "128",
            "--log-driver",
            "none",
            "-e",
            "HOME=/tmp",
            "--user",
            "65534:65534",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    if let Some(e) = entrypoint {
        argv.push("--entrypoint".into());
        argv.push(e.to_string());
    }
    argv.push(reference.to_string());
    argv.extend(args.iter().cloned());
    argv
}

/// Search rules of `exec` for `argv[0]`: a path-shaped name is used as given, a bare name
/// is looked up in `path_dirs` then the process `PATH`. Existence only — the exec bit is
/// deliberately *not* checked, because "found but cannot start" is a state we report, and a
/// file without the bit must reach `spawn` to prove it.
fn resolve(argv0: &str, env: &ProbeEnv) -> Option<PathBuf> {
    let p = Path::new(argv0);
    if p.is_absolute() || argv0.contains('/') {
        return p.is_file().then(|| p.to_path_buf());
    }
    let mut dirs: Vec<PathBuf> = env.path_dirs.to_vec();
    if env.process_path
        && let Some(path) = std::env::var_os("PATH")
    {
        dirs.extend(std::env::split_paths(&path));
    }
    dirs.into_iter()
        .map(|d| d.join(argv0))
        .find(|c| c.is_file())
}

/// errno for "that file is not an executable" on Linux; `ErrorKind::ExecFormatError` is
/// still unstable, so a garbage-bytes fixture lands in `Uncategorized` with this code.
#[cfg(unix)]
const ENOEXEC: i32 = 8;

/// True only for ETXTBSY ("Text file busy"): the kernel refused to `execve` the file because
/// another thread still holds it open for writing. It is the *one* refusal that lifts on its
/// own — the writer closes a few microseconds later — so it is worth a bounded retry. Every
/// other refusal (no exec bit, bad format) is stable and must not be retried.
fn is_busy_error(e: &std::io::Error) -> bool {
    // `ErrorKind::ExecutableFileBusy` is stable and maps from ETXTBSY(26) on unix.
    matches!(e.kind(), std::io::ErrorKind::ExecutableFileBusy)
}

/// Attempts for a busy (`ETXTBSY`) spawn before giving up, each spaced apart. A
/// same-process writer closes almost immediately; if the file is *still* busy after the whole
/// window (a watcher or a grandchild wedged on it), that is a real state and we report it
/// rather than spin. The window is 100ms, 1% of `DEFAULT_PROBE_TIMEOUT`, and is spent only on
/// a tool the kernel already refused — never on a healthy one.
const BUSY_RETRY_ATTEMPTS: usize = 10;
const BUSY_RETRY_GAP: Duration = Duration::from_millis(10);

/// True for the errors that mean "found, but the kernel refused to run it" — no exec bit,
/// a format this platform rejects, a directory instead of a program, or the file being held
/// open for writing (`ETXTBSY`). Everything else (an I/O failure while reading output, say)
/// is a probe that ran and told us nothing.
fn is_spawn_error(e: &std::io::Error) -> bool {
    if matches!(
        e.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::InvalidFilename
            | std::io::ErrorKind::IsADirectory
    ) || is_busy_error(e)
    {
        return true;
    }
    // `ErrorKind::ExecFormatError` is still unstable, so the bare errno carries the signal.
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(ENOEXEC)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// `v?MAJOR.MINOR[.PATCH]` (optionally with a `-suffix`/`+build`) appearing as a whole
/// token, after `prefix` when one is expected. Deliberately strict: a banner holding only a
/// build hash, a date or a single number is refused, and refusing is the truthful answer.
pub fn parse_version(out: &str, prefix: &str) -> Option<String> {
    for line in out.lines() {
        let rest = if prefix.is_empty() {
            line
        } else {
            let at = line
                .to_ascii_lowercase()
                .find(&prefix.to_ascii_lowercase())?;
            &line[at + prefix.len()..]
        };
        for word in
            rest.split(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | 'v' | '-' | '+' | '_')))
        {
            let w = word.trim_start_matches('v');
            if is_version(w) {
                return Some(w.to_string());
            }
        }
    }
    None
}

/// `1.2`, `1.2.3`, `1.2.3-rc1`, `1.2+b3` are versions; `1`, `1.`, `.2`, `1..2`, `1.2.3.` and
/// the empty string are not.
fn is_version(w: &str) -> bool {
    let w = w.trim_end_matches(['-', '+', '_']);
    let mut parts = w.split('.');
    let (Some(major), Some(minor)) = (parts.next(), parts.next()) else {
        return false;
    };
    if !numeric(major) || !numeric(minor) {
        return false;
    }
    let tail: Vec<&str> = parts.collect();
    // One numeric component, or two (`1.2.3`) with an optional suffix on the last one.
    !tail.iter().any(|p| p.is_empty())
        && tail.len() <= 2
        && tail.iter().all(|p| {
            let mut it = p.split(['-', '+']);
            numeric(it.next().unwrap_or(""))
                && it.next().is_none_or(|t| {
                    t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                })
        })
}

fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Classify what a probe that *did* run came back with. Pure, so every reason string is
/// testable without spawning a process.
pub(crate) fn classify(
    spec: &ProbeSpec,
    cmd: &str,
    c: &Captured,
    timeout: Duration,
    elapsed: Duration,
) -> ToolStatus {
    let ms = elapsed.as_millis() as u64;
    let timed_out = c.timed_out;
    let code = c.status.and_then(|s| s.code());
    let stderr = c.stderr_lossy();
    // A locked image that is not local fails `docker run --pull never`, and a dead daemon
    // fails every docker call: neither executed the tool, so calling it "unparsable output"
    // would be wrong in the flattering direction. It is reported as Missing.
    if timed_out {
        return ToolStatus::new(
            Readiness::SpawnedButUnparsable,
            cmd,
            Some(format!(
                "`{cmd}` was started and timed out after {} without reporting a version",
                humus(timeout)
            )),
            None,
            Some(ms),
        );
    }
    if let Some(t) = not_run_reason(&stderr) {
        return ToolStatus::new(
            Readiness::Missing,
            cmd,
            Some(format!("`{cmd}` did not run the tool: {t}")),
            None,
            Some(ms),
        );
    }
    if code != Some(0) {
        return ToolStatus::new(
            Readiness::SpawnedButUnparsable,
            cmd,
            Some(format!(
                "`{cmd}` was started and exited {}: no version parsed ({})",
                code.map(|c| c.to_string())
                    .unwrap_or_else(|| "on a signal".into()),
                first_line(stderr.trim(), 160)
            )),
            None,
            Some(ms),
        );
    }
    // Version banners live on stdout for most tools, but some print them on stderr (nuclei's
    // `[INF] Nuclei Engine Version: …` is one, verified live against the pinned image). Parse
    // stdout first, then stderr; a version on either stream means the binary works.
    let out = c.stdout_lossy();
    let sample = if out.trim().is_empty() {
        stderr.trim()
    } else {
        out.trim()
    };
    match parse_version(&out, spec.prefix()).or_else(|| parse_version(&stderr, spec.prefix())) {
        Some(v) => ToolStatus::new(
            Readiness::Ready,
            cmd,
            Some(format!(
                "ran `{cmd}` in {ms}ms: it executed and reported version {v}"
            )),
            Some(v),
            Some(ms),
        ),
        None => ToolStatus::new(
            Readiness::SpawnedButUnparsable,
            cmd,
            Some(format!(
                "ran `{cmd}` in {ms}ms, it exited 0, but its output carried no version to parse ({})",
                first_line(sample, 120)
            )),
            None,
            Some(ms),
        ),
    }
}

/// A duration spelled the way it was actually measured: `812ms` under a second, seconds
/// above it. Timeouts are reported in these units so a 300 ms cap never reads as "1 s".
fn humus(d: Duration) -> String {
    if d < Duration::from_secs(1) {
        format!("{}ms", d.as_millis())
    } else {
        format!("{}s", d.as_secs())
    }
}

/// Reasons a docker-mediated probe never reached the tool at all. Anything else is the
/// tool's own failure and stays `SpawnedButUnparsable`.
fn not_run_reason(stderr: &str) -> Option<&'static str> {
    let s = stderr.to_ascii_lowercase();
    for (needle, why) in [
        (
            "unable to find image",
            "the image is not present locally and pulling is refused",
        ),
        ("no such image", "the image is not present locally"),
        (
            "cannot connect to the docker daemon",
            "the docker daemon is not reachable",
        ),
        ("daemon not running", "the docker daemon is not running"),
    ] {
        if s.contains(needle) {
            return Some(why);
        }
    }
    None
}

/// Run one probe now, with no caching. `spawn` is the only side effect, injected so tests
/// can reach both non-deterministic branches (spawn error, daemon gone) with a fake.
pub fn probe_spec(name: &str, spec: &ProbeSpec, env: &ProbeEnv) -> ToolStatus {
    probe_spec_with(name, spec, env, &mut |path, argv, timeout| {
        spawn_resolved(path, argv, timeout)
    })
}

pub(crate) fn probe_spec_with(
    name: &str,
    spec: &ProbeSpec,
    env: &ProbeEnv,
    spawn: &mut dyn FnMut(&Path, &[String], Duration) -> Result<Captured, std::io::Error>,
) -> ToolStatus {
    let mut cmd = spec.command();
    let (argv, reference_note): (Vec<String>, Option<String>) = match spec {
        ProbeSpec::Exec { argv, .. } => (argv.clone(), None),
        ProbeSpec::Image {
            tool,
            entrypoint,
            args,
            ..
        } => {
            let lock = env.lock();
            let Some(entry) = lock.tools.get(tool) else {
                return ToolStatus::new(
                    Readiness::Missing,
                    &cmd,
                    Some(format!(
                        "{tool} is not in tools.lock.toml: no image reference to run it from, nothing executed"
                    )),
                    None,
                    None,
                );
            };
            // Resolution without the daemon: `execute` only, never `by_id`, because the
            // daemon's answer is what this probe exists to test.
            let (reference, _pinned, _by_id) = super::pinning::resolve_entry(entry, &|_| false);
            let argv = docker_run_argv(&reference, entrypoint.as_deref(), args);
            cmd = argv.join(" ");
            (argv, Some(reference))
        }
        // A pack we deliberately do not run: its presence is recorded (`found`), its
        // executability is not claimed.
        ProbeSpec::PresenceOnly { what } => {
            return ToolStatus::new(
                Readiness::Missing,
                &cmd,
                Some(format!(
                    "{what} was found; no version command is defined for it, so nothing was executed and nothing is proven about running it"
                )),
                None,
                None,
            )
            .found_located();
        }
    };
    let Some(path) = resolve(&argv[0], env) else {
        let target = match &reference_note {
            Some(r) => format!("{name} runs from image {r}"),
            None => format!("no `{}` was found on the search path", argv[0]),
        };
        return ToolStatus::new(
            Readiness::Missing,
            &cmd,
            Some(format!(
                "{target}: `{cmd}` was never executed, so nothing is proven about it"
            )),
            None,
            None,
        );
    };
    let t0 = (env.now)();
    let found = path.display().to_string();
    // `ETXTBSY` is the only refusal that lifts by itself, so it gets a short bounded retry;
    // every other error is acted on immediately.
    let mut attempt = 0usize;
    let mut spawned = spawn(&path, &argv, env.timeout);
    while attempt < BUSY_RETRY_ATTEMPTS && spawned.as_ref().err().is_some_and(is_busy_error) {
        std::thread::sleep(BUSY_RETRY_GAP);
        attempt += 1;
        spawned = spawn(&path, &argv, env.timeout);
    }
    match spawned {
        Err(e) if is_spawn_error(&e) => ToolStatus::new(
            Readiness::FoundButCannotSpawn,
            &cmd,
            Some(format!(
                "found {found}, but `{cmd}` could not be started: {e}"
            )),
            None,
            None,
        ),
        Err(e) => ToolStatus::new(
            Readiness::SpawnedButUnparsable,
            &cmd,
            Some(format!(
                "`{cmd}` was started and failed before reporting a version: {e}"
            )),
            None,
            Some(t0.elapsed().as_millis() as u64),
        ),
        Ok(c) => {
            let mut st = classify(spec, &cmd, &c, env.timeout, t0.elapsed());
            if st.readiness == Readiness::Missing {
                st.probe_reason = st.probe_reason.map(|r| format!("{r} (searched {found})"));
            }
            st
        }
    }
}

/// One tool's status, resolved through the registry, with no caching. A name the registry
/// does not know is answered honestly (`Missing`, nothing to run) rather than with an error:
/// every caller of the old "is X available" bool needs an answer, not a `Result`.
pub fn probe_tool(name: &str, env: &ProbeEnv) -> ToolStatus {
    match env.registry().into_iter().find(|(n, _)| n == name) {
        Some((_, spec)) => label(name, &spec, probe_spec(name, &spec, env)),
        None => {
            let st = ToolStatus::new(
                Readiness::Missing,
                name,
                Some(format!(
                    "{name} has no host binary on the search path, no entry in tools.lock.toml and no plugin pack: there is nothing to run"
                )),
                None,
                None,
            );
            label(
                name,
                &ProbeSpec::Exec {
                    argv: vec![name.into()],
                    prefix: String::new(),
                },
                st,
            )
        }
    }
}

/// Annotate a status with its tool name and host/pack side, so the JSON says which table it
/// belongs to without the caller re-deriving it from the registry.
fn label(name: &str, spec: &ProbeSpec, mut st: ToolStatus) -> ToolStatus {
    st.tool = name.to_string();
    st.host = spec.is_host();
    st
}

/// Probe every registered tool now: no memo, no TTL. Order is the sorted registry order.
pub fn probe_all_in(env: &ProbeEnv) -> Vec<ToolStatus> {
    env.registry()
        .into_iter()
        .map(|(name, spec)| label(&name, &spec, probe_spec(&name, &spec, env)))
        .collect()
}

/// Refresh entry point for whichever path already re-detects tools (start of a scan, a
/// `tools pull`, a daemon that came back). Probes everything, memoises the answers, and
/// adds one warning per non-Ready *pack* tool to the surface `pin_warnings` drains — the
/// same idiom as `pinning::warn_unpinned`, so the engine surfaces them next to pin warnings.
/// Host binaries (`git`, `curl`, …) are reported by `readyhai doctor` and not warned about:
/// a missing optional helper is not a tool-pack problem, and warning would bury the ones
/// that are.
pub fn refresh_all(env: &ProbeEnv) -> Vec<ToolStatus> {
    let statuses = probe_all_in(env);
    for st in &statuses {
        if !st.executable && !st.host {
            add_warning(format!(
                "tool {} is {}: {} — run `readyhai doctor`",
                st.tool,
                st.readiness,
                st.short_reason()
            ));
        }
    }
    remember(&statuses, env);
    statuses
}

/// Host/tool-pack split, kept on the status so the warning rule is auditable from JSON.
pub fn is_host_tool(name: &str) -> bool {
    HOST_TOOLS.contains(&name)
}

// ---------------------------------------------------------------- process-wide memo

struct Memo {
    at: Instant,
    status: ToolStatus,
}

static MEMO: Mutex<Vec<Memo>> = Mutex::new(Vec::new());

/// Everything the memo currently holds, oldest answer per tool first. Nothing is probed:
/// this is the honest "what we last measured" view for read-only surfaces (the API pairs it
/// with a background `spawn_refresh_all` so the next read sees fresher numbers).
pub fn snapshot_statuses() -> Vec<ToolStatus> {
    MEMO.lock()
        .map(|g| g.iter().map(|m| m.status.clone()).collect())
        .unwrap_or_default()
}

/// Re-probe everything on a background thread so an on-demand read never pays for the
/// toolset (tens of seconds with a live daemon). Answers land in the memo; pack failures
/// become pin warnings, exactly as `refresh_all` promises.
pub fn spawn_refresh_all() {
    std::thread::spawn(|| {
        let _ = refresh_all(&ProbeEnv::from_process());
    });
}

/// Status by tool name, memoised process-wide for `env.ttl`. This is the lazy path: a scan
/// with fifty checks consulting one tool pays for one probe, not fifty. Nothing is probed
/// more than once per TTL per tool through here.
pub fn tool_status(name: &str, env: &ProbeEnv) -> ToolStatus {
    let now = (env.now)();
    if let Ok(g) = MEMO.lock()
        && let Some(m) = g.iter().find(|m| m.status.tool == name)
        && now.saturating_duration_since(m.at) < env.ttl
    {
        return m.status.clone();
    }
    let st = probe_tool(name, env);
    if let Ok(mut g) = MEMO.lock() {
        g.retain(|m| m.status.tool != name);
        g.push(Memo {
            at: now,
            status: st.clone(),
        });
    }
    st
}

/// The last memoised answer for one tool, without probing: for a report that must answer
/// from what has already been proven rather than start a subprocess.
pub fn cached_tool_status(name: &str) -> Option<ToolStatus> {
    MEMO.lock().ok().and_then(|g| {
        g.iter()
            .find(|m| m.status.tool == name)
            .map(|m| m.status.clone())
    })
}

/// Memoise a set of statuses (what `refresh_all` does; exposed for callers that probe with
/// their own `ProbeEnv` and want the lazy path to see it).
pub fn remember(statuses: &[ToolStatus], env: &ProbeEnv) {
    if let Ok(mut g) = MEMO.lock() {
        let at = (env.now)();
        for st in statuses {
            g.retain(|m| m.status.tool != st.tool);
            g.push(Memo {
                at,
                status: st.clone(),
            });
        }
        g.sort_by(|a, b| a.status.tool.cmp(&b.status.tool));
    }
}

/// Forget one tool's cached answer: the next [`tool_status`] probes again. Also how a test
/// isolates itself from another test's memoised result.
pub fn invalidate(name: &str) {
    if let Ok(mut g) = MEMO.lock() {
        g.retain(|m| m.status.tool != name);
    }
}

/// Forget every cached answer without probing.
pub fn invalidate_all() {
    if let Ok(mut g) = MEMO.lock() {
        g.clear();
    }
}

// ---------------------------------------------------------------- surfaces

/// The same statuses as sorted JSON: `{"tools":[…],"count":n,"ready":n}`. Every extra field
/// is `Option` and skipped when absent, so a client that reads today's payload sees no new
/// required key (`status_json_is_additive_and_round_trips` and
/// `lock_annotation_leaves_unprobed_rows_alone` in tests.rs lock that).
pub fn status_json(statuses: &[ToolStatus]) -> serde_json::Value {
    let tools: Vec<serde_json::Value> = statuses
        .iter()
        .map(|s| serde_json::to_value(s).unwrap_or(serde_json::Value::Null))
        .collect();
    let ready = statuses.iter().filter(|s| s.executable).count();
    serde_json::json!({"tools": tools, "count": tools.len(), "ready": ready})
}

/// `lock_entries()` annotated with what each tool's probe proved, keyed by tool. Rows whose
/// tool was never probed keep `None` in both new fields: "not measured", never `false`.
pub fn lock_entries_with_readiness(env: &ProbeEnv) -> BTreeMap<String, super::types::LockEntry> {
    annotate_lock_entries(super::pinning::lock_entries(), &statuses_for_lock(env))
}

/// Probe (or reuse the memo for) every lock tool, in registry order.
fn statuses_for_lock(env: &ProbeEnv) -> Vec<ToolStatus> {
    super::pinning::lock_entries()
        .keys()
        .map(|name| match cached_tool_status(name) {
            Some(s) => s,
            None => probe_tool(name, env),
        })
        .collect()
}

/// Pure part of [`lock_entries_with_readiness`]: copy the proven fields across for rows the
/// probe knows about and leave the rest untouched. Split out so the annotation is testable
/// without executing a single subprocess.
pub fn annotate_lock_entries(
    mut entries: BTreeMap<String, super::types::LockEntry>,
    statuses: &[ToolStatus],
) -> BTreeMap<String, super::types::LockEntry> {
    for (name, entry) in entries.iter_mut() {
        if let Some(st) = statuses.iter().find(|s| &s.tool == name) {
            entry.tool = Some(name.clone());
            entry.executable = Some(st.executable);
            entry.probe_reason = Some(st.short_reason());
        }
    }
    entries
}

/// One line per tool for `readyhai doctor`, aligned like its existing `present=` rows.
pub fn doctor_lines(statuses: &[ToolStatus]) -> Vec<String> {
    statuses
        .iter()
        .map(|s| {
            format!(
                "{} {:<14} {:<24} {}",
                if s.executable { " " } else { "!" },
                s.tool,
                s.readiness,
                s.short_reason()
            )
        })
        .collect()
}
