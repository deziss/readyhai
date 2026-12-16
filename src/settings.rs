//! Operator settings layer: tri-state toggles for tool integrations (tools, plugins,
//! intrusive class), per-check enable/disable by id or glob, and the `[vulndb]`
//! vulnerability-database section.
//!
//! Layering (operator-owned only — a scanned target's own repo is NEVER consulted, and
//! server mode ignores anything the target could supply):
//!   `--settings <file>` > `READYHAI_SETTINGS` env > none (everything `auto`).
//!
//! Tri-state: `auto` = today's behaviour (kind/profile/intrusive gates only);
//! `on` = never skipped *by settings* (it does NOT bypass the profile, scope-nonprod,
//! `--no-tools` or docker gates); `off` = skipped with a visible reason.
//! Rule resolution per check id: exact `[[toggle]]` first, then the LAST matching glob
//! `[[toggle]]`, then the category kill-switch, then auto. `integrations.intrusive`
//! only accepts auto/off — settings can never force an intrusive check to run.
use anyhow::{Result, anyhow};
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Upper bound for `[toolbox] max_size_mb`. Larger than any curated catalog repo by a wide
/// margin, small enough that a typo cannot turn one install into a full-disk write.
pub const MAX_TOOLBOX_SIZE_MB: u32 = 32_768;

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub integrations: Integrations,
    /// Per-check toggles, evaluated in file order (last match wins).
    #[serde(default)]
    pub toggle: Vec<Toggle>,
    /// Global vulnerability database (`readyhai vulns`).
    #[serde(default)]
    pub vulndb: VulnDb,
    /// Exploitation verification (`readyhai exploits`, `POST /api/exploits/run`).
    #[serde(default)]
    pub exploits: Exploits,
    /// AI-agent attack surface (`readyhai ai-audit`, `POST /api/ai-audit/run`).
    #[serde(default)]
    pub ai_agent: AiAgent,
    /// Third-party tool toolbox (`readyhai toolbox`, `GET /api/toolbox/tools`).
    #[serde(default)]
    pub toolbox: Toolbox,
    /// Operator-supplied agent prompt extensions (`readyhai agents list-extensions`).
    #[serde(default)]
    pub agents: Agents,
    /// Concurrency governor: in-flight admission caps and load pressure gating
    /// ([`crate::engine::governor`]).
    #[serde(default)]
    pub runtime: Runtime,
}

/// The adaptive concurrency governor. `readyhai scan --batch` and `readyhai worker` admit
/// scans through these caps instead of starting everything at once, and every scan's check
/// loop admits through them; when the machine is already loaded past `pressure_threshold`,
/// admission of *new* work is delayed (the queue keeps the work — nothing is rejected or
/// dropped). The API's own queues (`/runs`, the section queues) keep their historic
/// serialisation and are not bounded by the scan cap — see
/// [`crate::engine::governor`]'s module docs.
///
/// A malformed value is a hard load error, exactly like every other section: a silently
/// ignored `[runtime]` section would silently restore the unlimited behaviour it exists to
/// prevent. Zero is refused for the two caps — a cap of 0 can never be admitted, which is
/// a deadlock, not a limit.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Runtime {
    /// Checks running concurrently inside one process. 1 = strictly serial (the historic
    /// behaviour). Larger values only parallelise a scan's own check loop.
    pub max_concurrent_checks: usize,
    /// Scan sections (single-target scans) admitted concurrently across the process.
    pub max_concurrent_scans: usize,
    /// Machine-load ratio (1-min load average / CPU count) above which NEW sections wait
    /// in the queue instead of being admitted. 0 disables pressure gating entirely.
    pub pressure_threshold: f64,
    /// Available-memory fraction (of total) below which the same gating applies.
    /// 0 disables the memory part of the check.
    pub min_available_mem_fraction: f64,
    /// How often the governor re-reads /proc while work is waiting for admission.
    pub pressure_poll_ms: u64,
    /// When false, the governor never gates anything: behaves exactly like before it
    /// existed. The kill switch for "the governor is making my scans wait".
    pub enabled: bool,
}

impl Default for Runtime {
    fn default() -> Self {
        Runtime {
            // Serial by default: the historic behaviour, so upgrading changes nothing
            // unless the operator asks for parallelism.
            max_concurrent_checks: 1,
            // One section at a time by default; the per-section queue already serialises
            // user work, and this is the knob to raise it deliberately.
            max_concurrent_scans: 1,
            pressure_threshold: 2.0,
            min_available_mem_fraction: 0.05,
            pressure_poll_ms: 1000,
            enabled: true,
        }
    }
}

/// Bounds enforced at load. Kept as named constants so the error text and the check
/// cannot drift apart.
pub const MAX_CONCURRENT_CHECKS_LIMIT: usize = 64;
pub const MAX_CONCURRENT_SCANS_LIMIT: usize = 64;
pub const PRESSURE_THRESHOLD_LIMIT: f64 = 1024.0;
pub const PRESSURE_POLL_MIN_MS: u64 = 100;
pub const PRESSURE_POLL_MAX_MS: u64 = 60_000;

/// The toolbox: a registry of third-party open-source pentest/exploitation repos with
/// safe, reviewed installs ([`crate::toolbox`]). On by default — the registry itself is
/// inert data (a catalog of pinned URLs). Nothing is ever cloned, built or executed
/// without an explicit per-tool user action: there is no setting that installs anything,
/// and ReadyHai never runs an installed tool. The gate here only decides whether the
/// registry/CLI/API surface exists at all.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Toolbox {
    /// When off, `readyhai toolbox` refuses and every `/api/toolbox/*` route answers 409.
    pub enabled: bool,
    /// Hard cap on one installed checkout (working tree, `.git` included). A clone that
    /// ends up past it is removed and reported as an error, never kept.
    pub max_size_mb: u32,
    /// When off, `POST /api/toolbox/sources/add` and `toolbox add-source` refuse: only
    /// the built-in curated catalog is installable.
    pub allow_custom_sources: bool,
    /// Directory for `toolbox/` state, repos and audit log instead of `<data>/toolbox/`.
    /// Relative paths are taken as they are, against the process working directory.
    pub data_dir: Option<String>,
}

impl Default for Toolbox {
    fn default() -> Self {
        Toolbox {
            enabled: true,
            max_size_mb: 2048,
            allow_custom_sources: true,
            data_dir: None,
        }
    }
}

/// Extra directories scanned at startup for `*.agent.md` station prompts
/// ([`crate::agent::extensions`]). The files are read as text and offered to the API;
/// they are never executed.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Agents {
    pub extra_dirs: Vec<String>,
}

/// GitLost-style AI-agent testing ([`crate::exploits::ai_agent`]). Off by default like
/// `[exploits]`: the injection canary sends requests at an endpoint the operator names,
/// so turning it on is an explicit operator decision. The static workflow analysis in a
/// normal `readyhai scan` sends nothing and is not gated here.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiAgent {
    /// When off, `ai-audit` against a URL refuses and only static analysis runs.
    pub enabled: bool,
    /// Hard cap on canary requests per `ai-audit` run (one GET per canary).
    pub max_probes: u32,
}

impl Default for AiAgent {
    fn default() -> Self {
        AiAgent {
            enabled: false,
            max_probes: 10,
        }
    }
}

/// Safe re-verification of recorded findings ([`crate::exploits`]). Off by default:
/// verification sends requests at the target, so it is an explicit operator decision,
/// exactly like `integrations.intrusive` being opt-in for scans.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Exploits {
    /// When off, `exploits run` refuses and the REST endpoint answers 409.
    pub enabled: bool,
    /// Hard cap on verification probes per run (template executions, each ≤ 2 requests).
    pub max_probes: u32,
}

impl Default for Exploits {
    fn default() -> Self {
        Exploits {
            enabled: false,
            max_probes: 25,
        }
    }
}

/// The cross-target vulnerability database (`src/vulndb.rs`, `readyhai vulns`).
/// On by default: recording a warn/fail in the local data dir is the useful behaviour,
/// and an operator who does not want it says so once here.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct VulnDb {
    /// When off, scans record nothing and `vulndb.path` is not used by the scan hook.
    pub enabled: bool,
    /// JSONL file to use instead of `<data>/vulns/vulns.jsonl` (e.g. a shared volume).
    /// Relative paths are taken as they are, against the process working directory.
    pub path: Option<String>,
}

impl Default for VulnDb {
    fn default() -> Self {
        VulnDb {
            enabled: true,
            path: None,
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Integrations {
    /// Checks backed by a pinned container tool (`tools.lock.toml` images).
    pub tools: TriState,
    /// Plugin checks (`plugin.*`) from the plugins dir.
    pub plugins: TriState,
    /// Kill switch for the intrusive class; `on` is rejected at load.
    pub intrusive: TriState,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase", try_from = "String")]
pub enum TriState {
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Toggle {
    /// Check id or glob, e.g. "tool.nuclei" or "plugin.*".
    pub id: String,
    pub enabled: TriState,
}

impl TryFrom<String> for TriState {
    type Error = String;
    fn try_from(s: String) -> std::result::Result<Self, Self::Error> {
        TriState::parse(&s).map_err(|e| e.to_string())
    }
}

impl TriState {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "1" => Ok(Self::On),
            "off" | "false" | "0" => Ok(Self::Off),
            _ => Err(anyhow!("expected auto|on|off, got {s:?}")),
        }
    }
}

impl Runtime {
    /// Rejects values that would deadlock the governor (a 0 cap can never be admitted) or
    /// make it meaningless (a NaN threshold compares false against everything, which would
    /// silently disable pressure gating). Everything else is passed through as written.
    pub fn validate(&self) -> Result<()> {
        if self.max_concurrent_checks == 0 {
            return Err(anyhow!(
                "runtime.max_concurrent_checks must be at least 1 (0 would admit nothing and hang every scan)"
            ));
        }
        if self.max_concurrent_checks > MAX_CONCURRENT_CHECKS_LIMIT {
            return Err(anyhow!(
                "runtime.max_concurrent_checks must be at most {MAX_CONCURRENT_CHECKS_LIMIT}, got {}",
                self.max_concurrent_checks
            ));
        }
        if self.max_concurrent_scans == 0 {
            return Err(anyhow!(
                "runtime.max_concurrent_scans must be at least 1 (0 would admit nothing and hang every scan)"
            ));
        }
        if self.max_concurrent_scans > MAX_CONCURRENT_SCANS_LIMIT {
            return Err(anyhow!(
                "runtime.max_concurrent_scans must be at most {MAX_CONCURRENT_SCANS_LIMIT}, got {}",
                self.max_concurrent_scans
            ));
        }
        for (name, v, limit) in [
            (
                "pressure_threshold",
                self.pressure_threshold,
                PRESSURE_THRESHOLD_LIMIT,
            ),
            (
                "min_available_mem_fraction",
                self.min_available_mem_fraction,
                1.0,
            ),
        ] {
            if !v.is_finite() {
                return Err(anyhow!("runtime.{name} must be a finite number"));
            }
            if v < 0.0 || v > limit {
                return Err(anyhow!(
                    "runtime.{name} must be between 0 and {limit}, got {v}"
                ));
            }
        }
        if !(PRESSURE_POLL_MIN_MS..=PRESSURE_POLL_MAX_MS).contains(&self.pressure_poll_ms) {
            return Err(anyhow!(
                "runtime.pressure_poll_ms must be between {PRESSURE_POLL_MIN_MS} and {PRESSURE_POLL_MAX_MS}, got {}",
                self.pressure_poll_ms
            ));
        }
        Ok(())
    }
}

/// What a disabled decision looks like to the run: a Skipped status with reason.
/// Surfaced in the report like every other skip, so a toggle never hides coverage.
impl Settings {
    /// Load + validate. `None` path or missing file = defaults (all auto). A file
    /// that fails to parse is a hard error — a silently-ignored settings file must
    /// never flip an integration the operator meant to keep off.
    pub fn load(path: Option<&Path>) -> Result<Settings> {
        let Some(p) = path else {
            return Ok(Settings::default());
        };
        if !p.is_file() {
            if p == Path::new("") {
                return Ok(Settings::default());
            }
            return Err(anyhow!("settings file {} not found", p.display()));
        }
        let text = std::fs::read_to_string(p)?;
        let s: Settings = toml::from_str(&text).map_err(|e| anyhow!("{}: {e}", p.display()))?;
        s.validate()?;
        Ok(s)
    }

    pub fn validate(&self) -> Result<()> {
        if self.integrations.intrusive == TriState::On {
            return Err(anyhow!(
                "integrations.intrusive cannot be 'on': intrusive checks require --profile deep and a nonprod host; allowed: auto|off"
            ));
        }
        if let Some(p) = &self.vulndb.path
            && p.trim().is_empty()
        {
            return Err(anyhow!(
                "vulndb.path must be a file path, not empty (leave it unset for <data>/vulns/vulns.jsonl)"
            ));
        }
        if !(1..=100).contains(&self.exploits.max_probes) {
            return Err(anyhow!(
                "exploits.max_probes must be between 1 and 100, got {}",
                self.exploits.max_probes
            ));
        }
        if !(1..=100).contains(&self.ai_agent.max_probes) {
            return Err(anyhow!(
                "ai_agent.max_probes must be between 1 and 100, got {}",
                self.ai_agent.max_probes
            ));
        }
        if !(16..=MAX_TOOLBOX_SIZE_MB).contains(&self.toolbox.max_size_mb) {
            return Err(anyhow!(
                "toolbox.max_size_mb must be between 16 and {MAX_TOOLBOX_SIZE_MB}, got {}",
                self.toolbox.max_size_mb
            ));
        }
        if let Some(d) = &self.toolbox.data_dir
            && d.trim().is_empty()
        {
            return Err(anyhow!(
                "toolbox.data_dir must be a directory path, not empty (leave it unset for <data>/toolbox)"
            ));
        }
        self.runtime.validate()?;
        for d in &self.agents.extra_dirs {
            if d.trim().is_empty() {
                return Err(anyhow!(
                    "agents.extra_dirs entries must be directory paths, not empty strings"
                ));
            }
        }
        for t in &self.toggle {
            if t.id.is_empty() {
                return Err(anyhow!("toggle entry with empty id"));
            }
            Glob::new(&t.id)
                .map_err(|e| anyhow!("toggle id {:?} is not a valid glob: {e}", t.id))?;
        }
        Ok(())
    }

    /// Skip reason for a check, if settings disable it. Exact id > last matching
    /// glob > category switch > auto (None).
    pub fn skip(
        &self,
        id: &str,
        is_tool: bool,
        is_plugin: bool,
        intrusive: bool,
    ) -> Option<String> {
        let mut decision = TriState::Auto;
        // Category first; toggles below can override it either way.
        if is_tool && self.integrations.tools != TriState::Auto {
            decision = self.integrations.tools;
        } else if is_plugin && self.integrations.plugins != TriState::Auto {
            decision = self.integrations.plugins;
        }
        // Exact id beats all globs; among globs the last defined wins. A glob
        // toggle only resets an explicit category decision when it is itself
        // explicit (an `auto` glob means "leave the category verdict alone").
        for t in &self.toggle {
            if t.id == id {
                decision = t.enabled;
                break;
            }
            if t.id.contains(['*', '?'])
                && Glob::new(&t.id)
                    .map(|g| g.compile_matcher().is_match(id))
                    .unwrap_or(false)
                && (t.enabled != TriState::Auto || decision == TriState::Auto)
            {
                decision = t.enabled;
            }
        }
        // The intrusive kill switch can only ADD a skip, never remove one.
        if self.integrations.intrusive == TriState::Off && intrusive {
            return Some("integrations.intrusive = off (operator kill switch)".into());
        }
        match decision {
            TriState::Off => Some(if is_plugin {
                format!("disabled by settings (plugin {id})")
            } else {
                format!("disabled by settings (check {id})")
            }),
            _ => None,
        }
    }

    /// Count of explicit toggles + non-auto switches, for doctor output.
    pub fn override_count(&self) -> usize {
        let cats = [
            self.integrations.tools,
            self.integrations.plugins,
            self.integrations.intrusive,
        ];
        self.toggle.len() + cats.iter().filter(|c| **c != TriState::Auto).count()
    }
}

/// Resolution used by CLI/serve: explicit `--settings` path, else `READYHAI_SETTINGS`.
pub fn settings_path_from_env() -> Option<std::path::PathBuf> {
    std::env::var("READYHAI_SETTINGS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: &str) -> Settings {
        toml::from_str(t).expect("valid test settings")
    }

    #[test]
    fn defaults_are_all_auto() {
        let st = Settings::default();
        assert_eq!(st.skip("tool.nuclei", true, false, false), None);
        assert_eq!(st.skip("plugin.trivy", false, true, false), None);
        assert_eq!(st.override_count(), 0);
        assert!(
            st.vulndb.enabled,
            "recording is on unless the operator says otherwise"
        );
        assert_eq!(st.vulndb.path, None);
        assert!(
            st.toolbox.enabled,
            "the registry is inert data, on by default"
        );
        assert_eq!(st.toolbox.max_size_mb, 2048);
        assert!(st.toolbox.allow_custom_sources);
        assert_eq!(st.toolbox.data_dir, None);
        assert!(st.agents.extra_dirs.is_empty());
    }

    #[test]
    fn toolbox_bounds_and_round_trip() {
        // default section absent
        s("").validate().expect("absent toolbox section is fine");
        // size cap bounds: below 16 MiB or above the hard ceiling is refused
        assert!(s("[toolbox]\nmax_size_mb = 8\n").validate().is_err());
        assert!(
            s(&format!(
                "[toolbox]\nmax_size_mb = {}\n",
                MAX_TOOLBOX_SIZE_MB + 1
            ))
            .validate()
            .is_err()
        );
        // blank data_dir is refused, a real path is the operator's machine
        assert!(s("[toolbox]\ndata_dir = \"  \"\n").validate().is_err());
        let st = s(
            "[toolbox]\nenabled = false\nmax_size_mb = 512\nallow_custom_sources = false\ndata_dir = \"/srv/tools\"\n",
        );
        st.validate().expect("valid toolbox section");
        assert!(!st.toolbox.enabled && !st.toolbox.allow_custom_sources);
        assert_eq!(st.toolbox.max_size_mb, 512);
        assert_eq!(st.toolbox.data_dir.as_deref(), Some("/srv/tools"));
        // API-written section must read back unchanged
        let back = toml::from_str::<Settings>(&toml::to_string(&st).unwrap()).unwrap();
        assert_eq!(back.toolbox.data_dir.as_deref(), Some("/srv/tools"));
        // unknown keys inside are rejected like every other section
        assert!(toml::from_str::<Settings>("[toolbox]\nnope = 1").is_err());
        // [agents] extra_dirs: blank entries refused, real paths round-trip
        assert!(s("[agents]\nextra_dirs = [\"\"]\n").validate().is_err());
        let st = s("[agents]\nextra_dirs = [\"/srv/prompts\", \"prompts\"]\n");
        st.validate().expect("valid agents section");
        assert_eq!(st.agents.extra_dirs.len(), 2);
        let back = toml::from_str::<Settings>(&toml::to_string(&st).unwrap()).unwrap();
        assert_eq!(back.agents.extra_dirs, st.agents.extra_dirs);
    }

    #[test]
    fn vulndb_defaults_and_paths() {
        assert!(VulnDb::default().enabled);
        // empty or whitespace-only paths are refused; any real path (absolute or
        // relative) is the operator's machine, so it is allowed through
        assert!(
            toml::from_str::<Settings>("[vulndb]\npath = \"\"\n")
                .unwrap()
                .validate()
                .is_err()
        );
        assert!(
            toml::from_str::<Settings>("[vulndb]\npath = \"   \"\n")
                .unwrap()
                .validate()
                .is_err()
        );
        for ok in [
            "/srv/readyhai/vulns.jsonl",
            "vulns.jsonl",
            "d:/readyhai/vulns.jsonl",
        ] {
            let st = s(&format!("[vulndb]\nenabled = false\npath = \"{ok}\"\n"));
            st.validate().unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert!(!st.vulndb.enabled);
            assert_eq!(st.vulndb.path.as_deref(), Some(ok));
        }
        // the section is optional and unknown keys inside it are still rejected
        s("").validate().expect("absent section");
        assert!(toml::from_str::<Settings>("[vulndb]\nenabled = \"auto\"").is_err());
        assert!(toml::from_str::<Settings>("[vulndb]\nnope = 1").is_err());
        // a section written by the API must read back unchanged
        let st = s("[vulndb]\nenabled = false\npath = \"/srv/v.jsonl\"\n");
        let text = toml::to_string(&st).expect("serializes");
        let back = toml::from_str::<Settings>(&text).expect("round-trips");
        assert!(!back.vulndb.enabled);
        assert_eq!(back.vulndb.path.as_deref(), Some("/srv/v.jsonl"));
    }

    #[test]
    fn kill_switch_disables_category() {
        let st = s("[integrations]\ntools = \"off\"\nplugins = \"off\"\n");
        assert!(st.skip("tool.nuclei", true, false, false).is_some());
        assert!(st.skip("plugin.httpx", false, true, false).is_some());
        assert_eq!(st.skip("web.headers", false, false, false), None);
    }

    #[test]
    fn exact_toggle_overrides_kill_switch() {
        let st = s(
            "[integrations]\ntools = \"off\"\n[[toggle]]\nid = \"tool.nuclei\"\nenabled = \"on\"\n",
        );
        assert!(st.skip("tool.nuclei", true, false, false).is_none());
        assert!(st.skip("tool.grype", true, false, false).is_some());
    }

    #[test]
    fn glob_toggle_last_match_wins() {
        let st = s(
            "[[toggle]]\nid = \"plugin.*\"\nenabled = \"off\"\n[[toggle]]\nid = \"plugin.kube*\"\nenabled = \"on\"\n",
        );
        assert!(st.skip("plugin.httpx", false, true, false).is_some());
        assert_eq!(st.skip("plugin.kube-linter", false, true, false), None);
    }

    #[test]
    fn intrusive_kill_switch_cannot_be_on() {
        let st = s("[integrations]\nintrusive = \"off\"\n");
        assert!(st.skip("tool.zap_active", true, false, true).is_some());
        assert_eq!(st.skip("tool.zap_baseline", true, false, false), None);
        let mut v = s("");
        v.integrations.intrusive = TriState::On;
        assert!(v.validate().is_err());
        s("[integrations]\nintrusive = \"off\"\n")
            .validate()
            .expect("off is allowed");
    }

    #[test]
    fn unknown_keys_and_bad_toggles_are_rejected() {
        assert!(toml::from_str::<Settings>("bogus = 1").is_err());
        assert!(toml::from_str::<Settings>("[integrations]\nnope = \"off\"").is_err());
        // an unparseable enabled value is a load error, not a silent auto
        assert!(toml::from_str::<Settings>("[[toggle]]\nid = \"x\"\nenabled = \"maybe\"").is_err());
        let bad = Settings {
            toggle: vec![Toggle {
                id: "".into(),
                enabled: TriState::Off,
            }],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad_glob = Settings {
            toggle: vec![Toggle {
                id: "tool.[[".into(),
                enabled: TriState::Off,
            }],
            ..Default::default()
        };
        assert!(bad_glob.validate().is_err());
    }

    #[test]
    fn tri_state_parses_aliases() {
        assert_eq!(TriState::parse("ON").unwrap(), TriState::On);
        assert_eq!(TriState::parse("false").unwrap(), TriState::Off);
        assert!(TriState::parse("yes").is_err());
    }
}
