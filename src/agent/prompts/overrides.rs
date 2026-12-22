//! Hot-loadable operator prompt overrides.
//!
//! ReadyHai's station prompts are compiled in (`build_*` in this module tree), which meant an
//! operator had to rebuild the binary to reword one sentence. This layer lets an operator drop
//! `<prompts-dir>/<id>.md` on disk and have a *running* `readyhai serve` pick it up on the next
//! agent turn, with no restart and no rebuild.
//!
//! # Directory convention
//! `prompts_dir()` is `READYHAI_PROMPTS_DIR` when set (trimmed, non-blank) else
//! `<data-dir>/prompts`, where `<data-dir>` is [`crate::engine::data_dir`] — the exact same rule
//! the toolbox (`<data>/toolbox`, `[toolbox] data_dir`), plugin dirs (`<data>/plugins`) and the
//! LLM cache (`<data>/llm-cache`) use. Nothing new was added to `settings.toml`: the data dir is
//! already the repo's "operator-editable files live here" location, and the env var is the
//! test/escape hatch, like `READYHAI_DATA` and `READYHAI_SETTINGS`.
//!
//! # What is overridable
//! Only *system* prompts. A user prompt is built from target-derived facts at call time and is
//! fenced/redacted by [`super::PromptBuilder`]; replacing one wholesale would bypass fencing, so
//! no id resolves to a user prompt.
//!
//! # Honesty
//! Every resolution reports provenance: which id, whether the text came from disk or the
//! compiled-in default, the file path, and the sha256 of the exact bytes sent (short form
//! included). The LLM response cache key already hashes the system prompt
//! ([`crate::llm::budget`]), so an override automatically busts cached replies instead of
//! silently reusing a reply generated from a different prompt. Provenance lets the run record say
//! the same thing.
//!
//! # Safety model
//! * Ids are an enum ([`PromptId`]) with a fixed set of file names. Path components are never
//!   built from user or target input, so there is no traversal surface: `from_name()` is an
//!   exact-match allowlist and unknown names resolve to `None`.
//! * An override that is missing, unreadable, non-UTF-8, NUL-bearing, oversize, or blank after
//!   trimming is NEVER sent. The compiled-in default is sent instead and a warning is recorded in
//!   [`override_warnings`] (deduplicated, surfaced like [`crate::tools::pinning::pin_warnings`]).
//!   An empty system prompt is never sent to a model.
//! * Caching is per file: one `stat` per prompt per resolution. The read is skipped only when the
//!   path's mtime AND length are unchanged since the last read, so a rewrite always wins — that
//!   is the hot reload.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use serde::Serialize;

/// Env var naming the override directory (same family as `READYHAI_DATA` / `READYHAI_SETTINGS`).
pub const PROMPTS_DIR_ENV: &str = "READYHAI_PROMPTS_DIR";

/// Sub-directory of the data dir holding overrides.
pub const PROMPTS_DIR_NAME: &str = "prompts";

/// Largest override file that will be used. Far past any real prompt, small enough that a
/// mistaken drop of a whole repo dump into the directory cannot enlarge every request.
pub const MAX_PROMPT_OVERRIDE_BYTES: u64 = 256 * 1024;

/// Number of hex characters used for the short provenance hash (same width as
/// [`crate::model`]'s run fingerprint).
pub const SHORT_HASH_LEN: usize = 12;

/// The stations whose system prompt an operator may override.
///
/// The set is closed on purpose: it is the id space, the file-name space and the only way to name
/// a file in the prompts directory. Nothing here ever accepts a name it did not already know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptId {
    /// Reconnaissance profiler (`recon_profiler.md`).
    ReconProfiler,
    /// Dynamic directives synthesizer (`directives.md`).
    Directives,
    /// Semantic shadow-endpoint discoverer (`semantic_discovery.md`).
    SemanticDiscovery,
    /// Attack DAG planner (`dag_planner.md`).
    DagPlanner,
    /// Adaptive mutator (`adaptive_mutator.md`).
    AdaptiveMutator,
    /// Taint-tracing juror (`taint_juror.md`).
    TaintJuror,
    /// Software-factory attestation officer (`factory_attestation.md`).
    FactoryAttestation,
    /// Readiness gate reviewer (`readiness_gate.md`).
    ReadinessGate,
    /// Vision UI/UX rater (`ui_ux_rater.md`).
    UiUxRater,
    /// Exploitation thinker (`exploit_thinker.md`): proposes falsifiable hypotheses in the
    /// controlled exploitation loop ([`crate::agent::exploit`]).
    ExploitThinker,
    /// Adversarial critic (`exploit_critic.md`): the rebuttal lane of the same loop.
    ExploitCritic,
}

impl PromptId {
    /// Every overridable station prompt, in id order.
    pub const ALL: [PromptId; 11] = [
        PromptId::AdaptiveMutator,
        PromptId::DagPlanner,
        PromptId::Directives,
        PromptId::ExploitCritic,
        PromptId::ExploitThinker,
        PromptId::FactoryAttestation,
        PromptId::ReadinessGate,
        PromptId::ReconProfiler,
        PromptId::SemanticDiscovery,
        PromptId::TaintJuror,
        PromptId::UiUxRater,
    ];

    /// Stable operator-facing id (also the provenance key).
    pub fn name(self) -> &'static str {
        match self {
            PromptId::AdaptiveMutator => "adaptive_mutator",
            PromptId::DagPlanner => "dag_planner",
            PromptId::Directives => "directives",
            PromptId::FactoryAttestation => "factory_attestation",
            PromptId::ReadinessGate => "readiness_gate",
            PromptId::ReconProfiler => "recon_profiler",
            PromptId::SemanticDiscovery => "semantic_discovery",
            PromptId::TaintJuror => "taint_juror",
            PromptId::UiUxRater => "ui_ux_rater",
            PromptId::ExploitThinker => "exploit_thinker",
            PromptId::ExploitCritic => "exploit_critic",
        }
    }

    /// The file an operator must write for this id. A constant string per id — no interpolation.
    pub fn file_name(self) -> &'static str {
        match self {
            PromptId::AdaptiveMutator => "adaptive_mutator.md",
            PromptId::DagPlanner => "dag_planner.md",
            PromptId::Directives => "directives.md",
            PromptId::FactoryAttestation => "factory_attestation.md",
            PromptId::ReadinessGate => "readiness_gate.md",
            PromptId::ReconProfiler => "recon_profiler.md",
            PromptId::SemanticDiscovery => "semantic_discovery.md",
            PromptId::TaintJuror => "taint_juror.md",
            PromptId::UiUxRater => "ui_ux_rater.md",
            PromptId::ExploitThinker => "exploit_thinker.md",
            PromptId::ExploitCritic => "exploit_critic.md",
        }
    }

    /// Exact-match allowlist lookup for string-keyed callers (CLI, API, settings UI). Anything
    /// that is not one of the known ids — a path, a traversal attempt, an empty or padded name —
    /// resolves to `None`, so no caller can name a file through it.
    pub fn from_name(raw: &str) -> Option<PromptId> {
        PromptId::ALL.into_iter().find(|id| id.name() == raw)
    }

    /// The file path this id maps to inside `dir`. `dir` is the operator's configured prompts
    /// directory; the joined component is always one of the constant names above.
    pub fn path_in(self, dir: &Path) -> PathBuf {
        dir.join(self.file_name())
    }

    /// The compiled-in prompt for this id. Built by the same `build_*` code as before this layer
    /// existed, so the default path is byte-identical to pre-override behaviour.
    pub fn builtin(self) -> String {
        match self {
            PromptId::AdaptiveMutator => super::react::default_adaptive_mutator_system_prompt(),
            PromptId::DagPlanner => super::plan::default_dag_planner_system_prompt(),
            PromptId::Directives => super::recon::default_directives_system_prompt(),
            PromptId::FactoryAttestation => {
                super::attestation::default_factory_attestation_system_prompt()
            }
            PromptId::ReadinessGate => super::attestation::default_readiness_gate_system_prompt(),
            PromptId::ReconProfiler => super::recon::default_recon_profiler_system_prompt(),
            PromptId::SemanticDiscovery => {
                super::discovery::default_semantic_discovery_system_prompt()
            }
            PromptId::TaintJuror => super::juror::default_taint_juror_system_prompt(),
            PromptId::UiUxRater => super::ui_ux::default_ui_ux_rater_system_prompt(),
            PromptId::ExploitThinker => super::exploit::default_exploit_thinker_system_prompt(),
            PromptId::ExploitCritic => super::exploit::default_exploit_critic_system_prompt(),
        }
    }
}

/// Where override files are read from: `READYHAI_PROMPTS_DIR` if set, else `<data-dir>/prompts`.
/// Pure in the sense that it reads nothing — a missing directory simply means no overrides.
pub fn prompts_dir() -> PathBuf {
    match std::env::var(PROMPTS_DIR_ENV)
        .ok()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
    {
        Some(d) => PathBuf::from(d),
        None => crate::engine::data_dir().join("prompts"),
    }
}

/// Resolve one station system prompt: the on-disk override when one exists and is usable,
/// otherwise `default_built` unchanged. Called per agent turn, so a file edit takes effect on the
/// next turn without restarting the process.
pub fn resolve_prompt(id: PromptId, default_built: &str) -> String {
    resolve_prompt_in(prompts_dir().as_path(), id, default_built)
}

/// [`resolve_prompt`] against an explicit directory, with no environment lookup. Everything else
/// in this module is a thin wrapper over this, so tests can drive any directory they like.
pub fn resolve_prompt_in(dir: &Path, id: PromptId, default_built: &str) -> String {
    match load_override(dir, id) {
        Some(text) => text,
        None => default_built.to_string(),
    }
}

/// Resolve with the built-in default computed by this module (for call sites that want the
/// resolved text without building the default first).
pub fn resolve_prompt_builtin(id: PromptId) -> String {
    resolve_prompt_in(&prompts_dir(), id, &id.builtin())
}

/// [`resolve_prompt_builtin`] against an explicit directory, with no environment lookup.
pub fn resolve_prompt_builtin_in(dir: &Path, id: PromptId) -> String {
    resolve_prompt_in(dir, id, &id.builtin())
}

/// Resolve and report exactly what was sent. Use this where the run record can carry provenance.
pub fn resolve_prompt_with_provenance(
    id: PromptId,
    default_built: &str,
) -> (String, PromptProvenance) {
    resolve_prompt_with_provenance_in(prompts_dir().as_path(), id, default_built)
}

/// [`resolve_prompt_with_provenance`] against an explicit directory, with no environment lookup.
pub fn resolve_prompt_with_provenance_in(
    dir: &Path,
    id: PromptId,
    default_built: &str,
) -> (String, PromptProvenance) {
    match load_override(dir, id) {
        Some(text) => {
            let prov = provenance_of(id, Some(id.path_in(dir)), &text);
            (text, prov)
        }
        None => {
            let prov = provenance_of(id, None, default_built);
            (default_built.to_string(), prov)
        }
    }
}

/// Provenance for the text this process would send for `id` right now.
pub fn provenance_for(id: PromptId) -> PromptProvenance {
    provenance_for_in(prompts_dir().as_path(), id)
}

/// [`provenance_for`] against an explicit directory, with no environment lookup.
pub fn provenance_for_in(dir: &Path, id: PromptId) -> PromptProvenance {
    match load_override(dir, id) {
        Some(text) => provenance_of(id, Some(id.path_in(dir)), &text),
        None => provenance_of(id, None, &id.builtin()),
    }
}

/// Provenance for every overridable station prompt under `dir`, sorted by id.
pub fn provenance_snapshot_in(dir: &Path) -> Vec<PromptProvenance> {
    let mut rows: Vec<PromptProvenance> = PromptId::ALL
        .iter()
        .map(|id| provenance_for_in(dir, *id))
        .collect();
    rows.sort_by(|a, b| a.id.cmp(b.id));
    rows
}

/// Provenance for every overridable station prompt, sorted by id. Cheap and read-only: this is the
/// status payload a `GET` route can serve so an operator (and a report) can see which prompts are
/// live overrides and which are compiled in.
pub fn provenance_snapshot() -> Vec<PromptProvenance> {
    let mut rows: Vec<PromptProvenance> =
        PromptId::ALL.iter().map(|id| provenance_for(*id)).collect();
    rows.sort_by(|a, b| a.id.cmp(b.id));
    rows
}

/// Where a prompt's text came from and the hash of the exact bytes handed to the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PromptProvenance {
    /// The [`PromptId`] name.
    pub id: &'static str,
    /// `"override"` (text came from disk) or `"builtin"` (compiled in).
    pub source: &'static str,
    /// Override file, display-only (provenance surfaces are authenticated/operator-facing).
    pub path: Option<String>,
    /// sha256 of the prompt text actually sent.
    pub sha256: String,
    /// First 12 hex characters of `sha256`, for one-line display and run records.
    pub sha256_short: String,
    /// Bytes of prompt text sent.
    pub bytes: usize,
    /// Whether the sent text still carries the `<target_untrusted_content>` fencing contract.
    /// False on an override does not block the call — it flags it, honestly.
    pub fencing_preamble: bool,
}

fn provenance_of(id: PromptId, path: Option<PathBuf>, text: &str) -> PromptProvenance {
    let sha = crate::model::sha256_hex(text.as_bytes());
    PromptProvenance {
        id: id.name(),
        source: if path.is_some() {
            "override"
        } else {
            "builtin"
        },
        path: path.map(|p| p.display().to_string()),
        sha256_short: sha.chars().take(SHORT_HASH_LEN).collect(),
        sha256: sha,
        bytes: text.len(),
        fencing_preamble: text.contains(super::TARGET_CONTENT_TAG_OPEN),
    }
}

/// Why an override file was not used (and any advisory about one that was), deduplicated per
/// distinct message so one broken file cannot flood a run with one warning per turn. Callers
/// surface these the way the engine surfaces [`crate::tools::pinning::pin_warnings`].
pub fn override_warnings() -> Vec<String> {
    match warnings().lock() {
        Ok(g) => g.iter().cloned().collect(),
        Err(e) => e.into_inner().iter().cloned().collect(),
    }
}

/// Forget every cached override. Ops/test hook: after editing a file whose mtime and size were
/// deliberately preserved, call this (or rewrite it normally, which is detected).
/// Tests should prefer [`clear_prompt_cache_in`]: this one is process-global and can wipe a
/// parallel test's legitimately cached entry.
pub fn clear_prompt_cache() {
    if let Ok(mut g) = cache().lock() {
        g.clear();
    }
}

/// Forget only the cached overrides read from `dir` below (cache keys are the override file
/// paths, so prefix-matching the directory bounds the wipe). Parallel-test-safe.
pub fn clear_prompt_cache_in(dir: &Path) {
    if let Ok(mut g) = cache().lock() {
        g.retain(|path, _| !path.starts_with(dir));
    }
}

fn warnings() -> &'static Mutex<BTreeSet<String>> {
    static WARNINGS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    &WARNINGS
}

fn cache() -> &'static Mutex<BTreeMap<PathBuf, CacheEntry>> {
    static CACHE: Mutex<BTreeMap<PathBuf, CacheEntry>> = Mutex::new(BTreeMap::new());
    &CACHE
}

#[derive(Debug, Clone)]
struct CacheEntry {
    mtime: Option<SystemTime>,
    len: u64,
    /// `None` = no usable override at this path (absent, unreadable, blank, too big).
    text: Option<String>,
}

/// Read one override file, serving the cached copy only while mtime and length are untouched.
/// Returns `None` for "use the compiled-in default", recording a warning when a file exists but
/// must not be used.
fn load_override(dir: &Path, id: PromptId) -> Option<String> {
    let path = id.path_in(dir);
    let meta = std::fs::metadata(&path).ok();
    let (mtime, len) = match &meta {
        Some(m) if m.is_file() => (m.modified().ok(), m.len()),
        // No file (or not a regular file): the default is the answer. Remember it so a later
        // create is seen as a change, and skip any further work.
        _ => {
            remember_absent(&path);
            return None;
        }
    };

    if let Some(hit) = cache_hit(&path, mtime, len) {
        return hit;
    }

    let text = read_usable(&path, len);
    if let Ok(mut g) = cache().lock() {
        g.insert(
            path,
            CacheEntry {
                mtime,
                len,
                text: text.clone(),
            },
        );
    }
    text
}

fn cache_hit(path: &Path, mtime: Option<SystemTime>, len: u64) -> Option<Option<String>> {
    let g = cache().lock().ok()?;
    let e = g.get(path)?;
    // Both must match: an in-place rewrite under the same mtime still changes the length in
    // practice, and `clear_prompt_cache` covers the pathological size-preserving touch.
    (e.mtime == mtime && e.len == len).then(|| e.text.clone())
}

fn remember_absent(path: &Path) {
    if let Ok(mut g) = cache().lock() {
        // Only downgrade an entry that pointed at a real file; a fresh map entry is fine too.
        if g.get(path)
            .is_some_and(|e| e.text.is_some() || e.mtime.is_some())
        {
            g.insert(
                path.to_path_buf(),
                CacheEntry {
                    mtime: None,
                    len: 0,
                    text: None,
                },
            );
        }
    }
}

fn read_usable(path: &Path, len: u64) -> Option<String> {
    // Full path in every warning: which directory a prompt came from is the first thing an
    // operator needs, and it keeps the message unambiguous when several setups share a host.
    let name = path.display().to_string();
    let name = name.as_str();
    if len > MAX_PROMPT_OVERRIDE_BYTES {
        warn(&format!(
            "prompt override {name} is {} bytes (> {MAX_PROMPT_OVERRIDE_BYTES} limit) and was ignored; the compiled-in prompt was sent",
            len
        ));
        return None;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            warn(&format!(
                "prompt override {name} could not be read ({e}); the compiled-in prompt was sent"
            ));
            return None;
        }
    };
    if bytes.len() as u64 > MAX_PROMPT_OVERRIDE_BYTES {
        warn(&format!(
            "prompt override {name} grew past the {MAX_PROMPT_OVERRIDE_BYTES} byte limit while being read and was ignored; the compiled-in prompt was sent"
        ));
        return None;
    }
    let raw = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => {
            warn(&format!(
                "prompt override {name} is not valid UTF-8 and was ignored; the compiled-in prompt was sent"
            ));
            return None;
        }
    };
    // Trailing newline only: an operator's formatting is theirs, a stray blank line is not a
    // reason to silently drop their prompt.
    let text = trim_one_trailing_newline(raw);
    if text.bytes().any(|b| b == 0) {
        warn(&format!(
            "prompt override {name} contains a NUL byte and was ignored; the compiled-in prompt was sent"
        ));
        return None;
    }
    if text.trim().is_empty() {
        warn(&format!(
            "prompt override {name} is empty (or whitespace only) and was ignored; the compiled-in prompt was sent — an empty system prompt is never sent to a model"
        ));
        return None;
    }
    if !text.contains(super::TARGET_CONTENT_TAG_OPEN) {
        warn(&format!(
            "prompt override {name} does not mention <target_untrusted_content>; the model is not told to treat fenced target output as inert data. The override is still used."
        ));
    }
    Some(text.to_string())
}

/// Strip at most one trailing line break (`\n` or `\r\n`); nothing else is trimmed.
fn trim_one_trailing_newline(s: &str) -> &str {
    let s = s.strip_suffix('\n').unwrap_or(s);
    s.strip_suffix('\r').unwrap_or(s)
}

fn warn(msg: &str) {
    if let Ok(mut g) = warnings().lock() {
        g.insert(msg.to_string());
    }
}
