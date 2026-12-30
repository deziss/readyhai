// Style lints only; correctness lints stay denied in CI (`cargo clippy -- -D warnings`).
#![allow(
    clippy::too_many_arguments,
    clippy::result_large_err,
    clippy::type_complexity,
    clippy::field_reassign_with_default,
    clippy::if_same_then_else,
    clippy::unnecessary_sort_by,
    clippy::some_filter
)]

// Declared first so the `regex_cached!` macro it exports is in scope for every module below.
#[macro_use]
mod regex_cache;

mod agent;
mod android;
mod attack;
mod baseline;
mod bundle;
mod checks;
mod code_audit;
mod config;
mod ctx;
mod dashboard;
mod engine;
mod eval;
mod eval_ai;
mod exploits;
mod facts;
mod fix;
mod host;
mod llm;
mod logs;
mod mcp;
mod model;
mod mutate;
pub mod network;
mod policy;
mod qa;
/// Test-only: wall-clock bounds that widen when the machine is contended.
#[cfg(test)]
mod timebound;

mod report;
mod rules;
mod scope;
mod serve;
mod settings;
mod snapshot;
mod supply;
mod toolbox;
mod tools;
mod vex;
mod vulndb;
mod web;
mod worker_cli;

use clap::{Parser, Subcommand};
use engine::ScanOpts;
use model::{CheckStatus, FindingStatus, Os, Profile, Run};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "readyhai",
    version,
    about = "Ready hai? Self-hosted security scanner, QA agent & production-readiness gate"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// `--labels env=staging,gpu=a100` -> (key, value) pairs; a pair without '=' is refused.
fn parse_worker_label(s: &str) -> Result<(String, String), String> {
    let (k, v) = s
        .split_once('=')
        .ok_or_else(|| format!("label {s:?} must be key=value"))?;
    let (k, v) = (k.trim(), v.trim());
    if k.is_empty() || v.is_empty() {
        return Err(format!("label {s:?} must be key=value"));
    }
    Ok((k.to_string(), v.to_string()))
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a target: ./repo | git:<url> | image:<ref> | https://app | ssh://user@host[:port] | android:app.apk
    /// Many targets at once with `--batch FILE` (TOML/JSON list of targets).
    Scan {
        /// Target to scan. Required unless `--batch` is given.
        target: Option<String>,
        /// Batch file: TOML (default) or JSON with `[[targets]]` entries
        /// `{target, scope?, profile?, config?, settings?}` plus optional
        /// batch-wide `scope` / `profile` / `settings`. Concurrency is bounded by
        /// `[runtime] max_concurrent_scans`; per-target reports land in
        /// `<out>/<batch-id>-<n>/report`, plus `readyhai-batch.json` / `.md`.
        /// The exit code is the worst per-target verdict.
        #[arg(long, conflicts_with = "target")]
        batch: Option<PathBuf>,
        /// Run batch targets one at a time instead of in parallel up to
        /// `[runtime] max_concurrent_scans`.
        #[arg(long)]
        serial: bool,
        #[arg(long, value_enum, default_value = "quick")]
        profile: Profile,
        /// OpenAPI spec URL (web targets)
        #[arg(long)]
        openapi: Option<String>,
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Rules of engagement for web targets
        #[arg(long, env = "READYHAI_SCOPE")]
        scope: Option<PathBuf>,
        /// readyhai.toml (default: <repo>/readyhai.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Baseline JSON (default: per-target file in the data dir)
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Report formats, comma separated: `html`, `json`, `sarif`, `junit`, `pr`, `cards`;
        /// unknown names are ignored
        #[arg(long, value_delimiter = ',', default_value = "html,json")]
        format: Vec<String>,
        #[arg(long, default_value = "readyhai-report")]
        out: PathBuf,
        /// Native checks only (no containers)
        #[arg(long)]
        no_tools: bool,
        /// Host OS for ssh:// targets
        #[arg(long, value_enum)]
        os: Option<Os>,
        /// SSH private key for ssh:// targets (default: ssh-agent / ~/.ssh/config)
        #[arg(long)]
        key: Option<PathBuf>,
        /// adb serial or host:port of an attached Android device/emulator
        #[arg(long)]
        device: Option<String>,
        /// External plugin directory (plugins/<name>/plugin.toml)
        #[arg(long, env = "READYHAI_PLUGINS")]
        plugins: Option<PathBuf>,
        /// Operator settings file: tool/plugin toggles ([integrations], [[toggle]])
        #[arg(long, env = "READYHAI_SETTINGS")]
        settings: Option<PathBuf>,
    },
    /// Senior-QA run against a running app (+ optional repo): functional API/UI tests,
    /// auth/role matrix, perf baseline, release quality → QA test summary report
    Qa {
        /// App base URL. Internal hosts must be listed in scope.toml; a host listed as env="prod" gets read-only tests
        url: String,
        /// Source repo of the app (adds repo/readiness/suite checks)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// OpenAPI spec: file path or URL (default: discovered from the app)
        #[arg(long)]
        spec: Option<String>,
        /// roles.toml with test accounts (keep outside the repo, chmod 600)
        #[arg(long, env = "READYHAI_ROLES")]
        roles: Option<PathBuf>,
        /// UI journeys file (YAML/JSON steps)
        #[arg(long)]
        journeys: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "quick")]
        profile: Profile,
        #[arg(long, env = "READYHAI_SCOPE")]
        scope: Option<PathBuf>,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Report formats, comma separated: `html`, `json`, `sarif`, `junit`, `pr`, `cards`;
        /// unknown names are ignored
        #[arg(long, value_delimiter = ',', default_value = "html,json")]
        format: Vec<String>,
        #[arg(long, default_value = "readyhai-report")]
        out: PathBuf,
        #[arg(long)]
        no_tools: bool,
        #[arg(long, env = "READYHAI_PLUGINS")]
        plugins: Option<PathBuf>,
        /// Operator settings file: tool/plugin toggles ([integrations], [[toggle]])
        #[arg(long, env = "READYHAI_SETTINGS")]
        settings: Option<PathBuf>,
        /// Browser engines to render UI pages with, comma separated: chromium, firefox, webkit.
        /// Wins over READYHAI_UI_BROWSERS, which is only consulted when this flag is absent. An
        /// unknown name is reported and dropped — it never replaces the engines that can run.
        #[arg(long = "browsers", value_name = "LIST", value_delimiter = ',')]
        browsers: Vec<String>,
        /// Score every UI page with Lighthouse. `--lighthouse` forces it on, `--lighthouse=off`
        /// forces it off; absent, READYHAI_LIGHTHOUSE decides, and absent that the profile decides
        /// (on for Standard and deeper, off for Quick — the scanner throttles the app).
        #[arg(
            long = "lighthouse",
            value_name = "on|off",
            num_args = 0..=1,
            default_missing_value = "on",
            require_equals = true,
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        lighthouse: Option<bool>,
        /// Rate the UI screenshots with the vision LLM (READYHAI_VL_URL / READYHAI_VL_MODEL,
        /// qwen3-vl-8b by default). Advisory only: the rating and its findings can never change a
        /// verdict. Without a VL endpoint the report says the rating was skipped, never score 0.
        #[arg(long = "vl-ui")]
        vl_ui: bool,
    },
    /// Test-account roles for `qa --roles`
    Roles {
        #[command(subcommand)]
        cmd: RolesCmd,
    },
    /// Offline bundle: export (connected machine) / import (air-gapped machine)
    Bundle {
        #[command(subcommand)]
        cmd: BundleCmd,
    },
    /// Show mode (offline / lan-llm), tools, DB age, LLM reachability, disk
    Doctor,
    /// Baseline management
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCmd,
    },
    /// Global vulnerability database: every warn/fail ReadyHai has seen on this machine.
    /// With no subcommand it lists; default view is what is still `open`.
    Vulns {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Show only this status (open|accepted|forgotten)
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
        /// Show only this target (URL as scanned, or a repo/image/host ref)
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
        /// Include accepted and forgotten findings
        #[arg(long)]
        all: bool,
        #[command(subcommand)]
        cmd: Option<VulnsCmd>,
    },
    /// Safe re-verification of recorded findings: run the reviewed probe templates
    /// against vulndb fingerprints. Blocked until `[exploits] enabled = true`.
    Exploits {
        #[command(subcommand)]
        cmd: Option<ExploitsCmd>,
    },
    /// Run the out-of-band callback collector as a standalone service, on an address the *target*
    /// can reach blind SSRF / XXE / RCE probes. Prints the URL and the poll secret; point a scan at
    /// them with READYHAI_OAST_URL / READYHAI_OAST_SECRET. Records hits for tokens it is shown and
    /// reports them only to a caller holding the secret.
    Oast {
        #[command(subcommand)]
        cmd: Option<OastCmd>,
    },
    /// Third-party tool toolbox: curated open-source pentest tool repositories with
    /// safe installs (clone only — ReadyHai never builds or runs an installed tool).
    /// Blocked until `[toolbox] enabled = true` (on by default).
    Toolbox {
        #[command(subcommand)]
        cmd: Option<ToolboxCmd>,
    },
    /// Operator-added agent prompt extensions (`*.agent.md` in `[agents] extra_dirs`).
    Agents {
        #[command(subcommand)]
        cmd: AgentsCmd,
    },
    /// GitLost-style AI-agent audit: static analysis of agentic CI workflows (a repo path),
    /// or the indirect prompt-injection canary against an endpoint you own (http(s) URL).
    /// The URL probe is blocked until `[ai_agent] enabled = true` and every request passes
    /// the scope egress guard with intrusive = true (a host tagged env = "prod" is refused).
    AiAudit {
        /// Repository directory, or the http(s) endpoint to probe with the canary corpus
        target: String,
        /// Operator settings file (the `[ai_agent]` section gates the URL probe)
        #[arg(long, env = "READYHAI_SETTINGS")]
        settings: Option<PathBuf>,
        /// Scope file (scope.toml). Required for an internal endpoint; a prod host is refused
        #[arg(long, env = "READYHAI_SCOPE")]
        scope: Option<PathBuf>,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// List checks
    Checks,
    /// Scanner images and databases
    Tools {
        #[command(subcommand)]
        cmd: ToolsCmd,
    },
    /// Autonomous Agentic AI QA run (Planner -> Explorer -> Triager -> Readiness Gate)
    Agent {
        target: String,
        /// Maximum autonomous exploration iterations
        #[arg(long, default_value_t = 5)]
        max_steps: usize,
        /// OpenAPI spec URL: plan cases from real operations instead of probing a few paths
        #[arg(long)]
        spec: Option<String>,
        /// Scope file (scope.toml). The agent sends writes and adversarial inputs: a host listed as env="prod" is refused; internal hosts must be listed
        #[arg(long, env = "READYHAI_SCOPE")]
        scope: Option<PathBuf>,
        /// Plan only: validate scope and print what would run, send no requests
        #[arg(long)]
        dry_run: bool,
        /// Local checkout of the service under test. With --diff-base the run plans around what the code changed: changed operations get the full case set, first
        #[arg(long, requires = "diff_base")]
        repo: Option<PathBuf>,
        /// Git ref the change is measured from (`git diff REF...HEAD` in --repo), e.g. origin/main
        #[arg(long, requires = "repo")]
        diff_base: Option<String>,
    },
    /// What the agent remembers about a target between runs: known defects, flaky cases, coverage
    AgentMemory {
        #[command(subcommand)]
        cmd: AgentMemoryCmd,
    },
    /// Score the QA engine and agent against seeded-defect fixtures (recall, false positives, pass^k)
    Eval {
        #[arg(long, value_delimiter = ',', default_value = "all")]
        suite: Vec<String>,
        #[arg(long, default_value_t = 2)]
        k: usize,
        #[arg(long, default_value = "eval-report")]
        out: PathBuf,
        #[arg(long, default_value = "tests/eval")]
        dir: PathBuf,
    },
    /// Universal GenAI & Agent Evaluator (RAG Triad, Multi-Model Consensus Jury, Tool-Call Schemas)
    EvalAi(eval_ai::EvalAiOpts),
    /// Agentic Fixer: AST-grounded patch synthesis, test verification sandbox, and automated PR authoring
    Fix(fix::FixOpts),
    /// Autonomous Mutation Testing: inject targeted semantic mutants, compute mutation score, and calibrate test assertions
    Mutate(mutate::MutateOpts),
    /// REST API + job worker
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
    },
    /// Pull-mode scan worker: claim jobs from a `readyhai serve` hub, scan
    /// them with THIS machine's own scope/settings, report the verdict back.
    /// The hub token (a `worker`-role key under RBAC) comes from
    /// READYHAI_WORKER_TOKEN (or READYHAI_TOKEN); it never appears in argv.
    Worker {
        /// Hub base URL, e.g. https://hub.internal:8787
        #[arg(long, env = "READYHAI_HUB")]
        hub: String,
        /// This worker's id on the hub (logs + lease ownership)
        #[arg(long, env = "READYHAI_WORKER", default_value = "worker-1")]
        name: String,
        /// Advertised capabilities, `k=v,k=v` (matched against a job's requires)
        #[arg(long, use_value_delimiter = true, value_parser = parse_worker_label, default_values = vec!["os=linux"])]
        labels: Vec<(String, String)>,
        /// Long-poll seconds per empty claim (0 = short sleep loop; 1-60)
        #[arg(long, default_value_t = 20)]
        wait: u64,
        /// Exit after N jobs (0 = run until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        max_jobs: u32,
        /// Jobs this worker may run at once (1..=16). Local governor still bounds actual scans.
        #[arg(long, default_value_t = 1)]
        concurrency: u32,
        /// Where per-job reports go (reports stay on the worker; the hub
        /// only receives the verdict summary)
        #[arg(long, default_value = "worker-reports")]
        out: PathBuf,
        /// Rules of engagement THIS worker enforces (never supplied by the hub)
        #[arg(long, env = "READYHAI_SCOPE")]
        scope: Option<PathBuf>,
        /// Local settings file (tool toggles, LLM keys: all worker-side)
        #[arg(long, env = "READYHAI_SETTINGS")]
        settings: Option<PathBuf>,
        /// Local plugin directory
        #[arg(long, env = "READYHAI_PLUGINS")]
        plugins: Option<PathBuf>,
    },
    /// Offline static dashboard of all runs (trend per target)
    Dashboard {
        #[arg(long, default_value = "readyhai-dashboard")]
        out: PathBuf,
    },
    /// MCP server (tools: scan, checks, run, findings, agent runs) for agents like Claude Code.
    /// Over stdio by default; `--http` serves POST /mcp instead, with READYHAI_MCP_TOKEN as bearer token.
    Mcp {
        /// Serve HTTP on this address (loopback by default when given without a value)
        #[arg(long, num_args = 0..=1, default_missing_value = mcp::http::DEFAULT_BIND, value_name = "BIND")]
        http: Option<String>,
    },
    /// Health probe for the container HEALTHCHECK
    Ping {
        #[arg(long, default_value = "http://127.0.0.1:8080/health")]
        url: String,
    },
}

#[derive(Subcommand)]
enum RolesCmd {
    /// Derive a roles.toml skeleton from an OpenAPI spec: roles from its security schemes, scopes and x-roles, env var names only (RH_<ROLE>_TOKEN), allow/deny globs inferred from scopes
    Init {
        /// OpenAPI 3.x file (JSON or YAML). A URL is refused: roles init makes no network requests
        #[arg(long)]
        spec: String,
        /// Where to write it (`-` = stdout). Default: ~/.config/readyhai/secrets/roles.toml ($XDG_CONFIG_HOME), mode 0600
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing file (refused without it)
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum BaselineCmd {
    /// Accept a run's findings as the baseline (only new findings gate afterwards)
    Accept {
        run: String,
        /// Write here instead of the per-target default (e.g. .readyhai/baseline.json to commit it)
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum VulnsCmd {
    /// Mark a finding accepted: `readyhai vulns` stops listing it, `--all` still shows it
    Accept {
        /// Fingerprint from the list (a unique prefix of 6+ characters is enough)
        fingerprint: String,
    },
    /// Mark a finding forgotten: it is no longer listed unless `--all`
    Forget {
        /// Fingerprint from the list (a unique prefix of 6+ characters is enough)
        fingerprint: String,
    },
    /// Write an OpenVEX document (v0.2.0) for the findings in the current filter. Statements say
    /// `affected` only where exploitation was demonstrated; everything else is honestly
    /// `under_investigation`, and no statement ever claims `not_affected`. Prints JSON; redirect
    /// to a file. Example: `readyhai vulns --target https://app.example.com vex > product.openvex.json`
    Vex,
}

#[derive(Subcommand)]
enum OastCmd {
    /// Serve the collector until Ctrl-C. The bind address is required and has no default: this
    /// process answers requests from the target under test, so opening an interface on its own is a
    /// decision the operator makes, not something guessed.
    Serve {
        /// Address:port to bind, e.g. 10.0.0.5:9999, or 0.0.0.0:9999 for every interface
        #[arg(long, value_name = "ADDR:PORT")]
        bind: String,
        /// Public URL to advertise in callback URLs when the collector sits behind a proxy or NAT
        /// (e.g. https://oob.internal). Defaults to the bound address.
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum ExploitsCmd {
    /// Show the verification catalogue (id, family, title, description). No requests are sent
    List,
    /// Re-check the named findings with their safe template and stamp the outcome.
    /// Requires `[exploits] enabled = true`; every URL passes the scope egress guard
    /// with intrusive = true, so a host tagged env = "prod" is refused
    Run {
        /// Fingerprint from `readyhai vulns` (a unique prefix of 6+ characters is enough)
        #[arg(value_name = "FINGERPRINT")]
        fingerprints: Vec<String>,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Which failure classes the agent can actually pursue in its exploitation loop, and which it
    /// only tests once or merely observes. Catalogue only: a static audit of the loaded skill pack
    /// and probe recipes, no requests sent and no settings read.
    Coverage {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ToolboxCmd {
    /// List the catalog with install state (id, kind, license, installed commit, updates).
    List {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Clone one catalog source into the toolbox (shallow, pinned, no submodules).
    /// Never builds or runs anything.
    Install {
        /// Source id from `readyhai toolbox list`
        id: String,
    },
    /// Remove an installed checkout (only inside the toolbox repos directory).
    Uninstall { id: String },
    /// Add a custom source (https://github.com/… or https://gitlab.com/… repository).
    AddSource {
        /// Repository URL (required)
        #[arg(long)]
        url: String,
        /// Branch or tag to pin. Without it the remote default branch is used and
        /// every install warns about the floating pin.
        #[arg(long = "ref", value_name = "REF")]
        ref_or_commit: Option<String>,
        /// One of exploitation|recon|payloads|kernel|mobile|appliance|reference|apple
        #[arg(long, default_value = "exploitation")]
        kind: String,
        /// Display name (default: the repository name)
        #[arg(long)]
        name: Option<String>,
        /// Source id (default: the repository name, lowercased)
        #[arg(long)]
        id: Option<String>,
        /// SPDX id when known; never guessed (default: "unknown")
        #[arg(long)]
        license: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Remove a custom source (built-in catalog sources cannot be removed).
    RemoveSource { id: String },
    /// Compare installed checkouts against the remote tip of their pins.
    UpdateCheck {
        /// Only this id (default: every installed source)
        id: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentsCmd {
    /// List `*.agent.md` files found in `[agents] extra_dirs` (name, path, first paragraph).
    ListExtensions {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AgentMemoryCmd {
    /// Show the known defects (with fingerprints), flaky cases, operations and baselines of a target
    Show {
        /// The target URL the agent runs against
        target: String,
        /// The raw memory file instead of the summary
        #[arg(long)]
        json: bool,
    },
    /// Accept a known open defect until a date: it stays listed in every report but stops blocking the gate
    Accept {
        target: String,
        /// Fingerprint from `show` or the report (a unique prefix of 6+ characters is enough)
        fingerprint: String,
        /// Why it is accepted (recorded in the report)
        #[arg(long)]
        reason: String,
        /// Last day the acceptance holds, YYYY-MM-DD (afterwards the defect blocks again)
        #[arg(long)]
        expires: String,
        /// Who accepts it (default: $USER)
        #[arg(long)]
        by: Option<String>,
    },
    /// Delete the memory of a target (the next run starts from the profile alone)
    Forget { target: String },
}

#[derive(Subcommand)]
enum BundleCmd {
    Export {
        #[arg(long, default_value = "readyhai-bundle.tar")]
        out: PathBuf,
        /// core (no zap/mobsf) | full
        #[arg(long, default_value = "core")]
        set: String,
        /// Optional GGUF model for fully air-gapped AI
        #[arg(long)]
        with_model: Option<PathBuf>,
    },
    Import {
        bundle: PathBuf,
    },
}

#[derive(Subcommand)]
enum ToolsCmd {
    /// Pull pinned scanner images (--lock writes resolved digests)
    Pull {
        #[arg(long)]
        lock: Option<PathBuf>,
        /// Plugin directory whose images are pulled on top of the lock (same as `scan --plugins`)
        #[arg(long, env = "READYHAI_PLUGINS")]
        plugins: Option<PathBuf>,
    },
    /// Refresh vulnerability DB + rule packs (the only networked step)
    Update,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("readyhai: error: {e:#}");
            ExitCode::from(3)
        }
    }
}

fn run() -> anyhow::Result<u8> {
    config::auto_load_env();
    match Cli::parse().cmd {
        Cmd::Scan {
            target,
            batch,
            serial,
            profile,
            openapi,
            policy,
            scope,
            config,
            baseline,
            format,
            out,
            no_tools,
            os,
            key,
            device,
            plugins,
            settings,
        } => {
            let base = ScanOpts {
                target: target.clone().unwrap_or_default(),
                profile: Some(profile),
                openapi,
                policy,
                scope,
                config,
                baseline,
                no_tools,
                os,
                key,
                device,
                plugins,
                settings,
                ..Default::default()
            };
            if let Some(file) = batch {
                return run_batch_scan(&file, base, out, format, !serial);
            }
            let target = match target {
                Some(t) => t,
                None => {
                    anyhow::bail!(
                        "scan needs a target, or --batch FILE (see `readyhai scan --help`)"
                    )
                }
            };
            let opts = ScanOpts { target, ..base };
            let id = engine::new_run_id();
            eprintln!(
                "readyhai {} · run {id} · {} · profile {:?}",
                engine::VERSION,
                opts.target,
                profile
            );
            let run = engine::scan(&opts, &id)?;
            let files = report::write(&run, &out, &format)?;
            print_summary(&run);
            for f in files {
                eprintln!("report: {}", f.display());
            }
            Ok(run.verdict.exit_code() as u8)
        }
        Cmd::Qa {
            url,
            repo,
            spec,
            roles,
            journeys,
            profile,
            scope,
            policy,
            config,
            baseline,
            format,
            out,
            no_tools,
            plugins,
            settings,
            browsers,
            lighthouse,
            vl_ui,
        } => {
            let opts = ScanOpts {
                target: url,
                profile: Some(profile),
                openapi: spec,
                policy,
                scope,
                config,
                baseline,
                no_tools,
                plugins,
                settings,
                repo,
                roles,
                journeys,
                qa: true,
                browsers,
                lighthouse,
                vl_ui,
                ..Default::default()
            };
            let id = engine::new_run_id();
            eprintln!(
                "readyhai {} · QA run {id} · {} · profile {:?}",
                engine::VERSION,
                opts.target,
                profile
            );
            let run = engine::scan(&opts, &id)?;
            let files = report::write(&run, &out, &format)?;
            print_summary(&run);
            if let Some(q) = &run.qa {
                eprintln!(
                    "  QA recommendation: {:?} — {} defect(s), {} case(s)",
                    q.recommendation,
                    q.defects.len(),
                    q.cases.len()
                );
            }
            for f in files {
                eprintln!("report: {}", f.display());
            }
            let qa_code = run.qa.as_ref().map_or(0, |q| q.recommendation.exit_code());
            Ok(run.verdict.exit_code().max(qa_code) as u8)
        }
        Cmd::Roles {
            cmd: RolesCmd::Init { spec, out, force },
        } => {
            qa::roles::init::run(&spec, out.as_deref(), force)?;
            Ok(0)
        }
        Cmd::Bundle {
            cmd:
                BundleCmd::Export {
                    out,
                    set,
                    with_model,
                },
        } => {
            bundle::export(&out, &set, with_model.as_deref())?;
            Ok(0)
        }
        Cmd::Bundle {
            cmd: BundleCmd::Import { bundle: b },
        } => {
            bundle::import(&b)?;
            Ok(0)
        }
        Cmd::Doctor => {
            bundle::doctor()?;
            Ok(0)
        }
        Cmd::Baseline {
            cmd: BaselineCmd::Accept { run, out },
        } => {
            let r = engine::load_run(&run)?;
            let path = out.unwrap_or_else(|| engine::default_baseline_path(&r.target));
            let b = baseline::Baseline::from_run(&r, engine::now());
            b.save(&path)?;
            eprintln!(
                "baseline: {} fingerprints → {}",
                b.fingerprints.len(),
                path.display()
            );
            if r.qa.is_some() {
                for line in qa::accept_baselines(&engine::target_key(&r.target), &r.id) {
                    eprintln!("baseline: {line}");
                }
            }
            Ok(0)
        }
        Cmd::Vulns {
            json,
            status,
            target,
            all,
            cmd,
        } => {
            let path = vulndb::path();
            if let Some(c) = cmd {
                // VEX needs the same filter the list uses, so branch before the status-writing
                // commands, which take a fingerprint instead.
                if let VulnsCmd::Vex = c {
                    let vstatus = match (status.clone(), all) {
                        (Some(s), _) if vulndb::valid_status(&s) => Some(s),
                        (Some(_), _) => {
                            anyhow::bail!("--status must be one of {}", vulndb::STATUSES.join("|"))
                        }
                        (None, true) => None,
                        (None, false) => Some("open".into()),
                    };
                    let doc = crate::vex::export(vulndb::Filter {
                        target,
                        status: vstatus,
                        severity: None,
                        verification: None,
                    })
                    .map_err(|e| anyhow::anyhow!("vex: {e}"))?;
                    println!("{doc}");
                    return Ok(0);
                }
                let (fp, to) = match c {
                    VulnsCmd::Accept { fingerprint } => (fingerprint, "accepted"),
                    VulnsCmd::Forget { fingerprint } => (fingerprint, "forgotten"),
                    VulnsCmd::Vex => unreachable!("handled above"),
                };
                if !vulndb::set_status(&fp, to)? {
                    anyhow::bail!(
                        "no vulnerability with fingerprint {fp} (unique prefixes of 6+ characters work; see `readyhai vulns`)"
                    );
                }
                println!("{to} {fp} · {path}", path = path.display());
                println!(
                    "{}",
                    match to {
                        "accepted" =>
                            "it is still recorded on every scan but no longer listed without --status accepted",
                        _ =>
                            "it is still counted on every scan but no longer listed without --status forgotten",
                    }
                );
                return Ok(0);
            }
            let status = match (status, all) {
                (Some(s), _) if vulndb::valid_status(&s) => Some(s),
                (Some(_), _) => {
                    anyhow::bail!("--status must be one of {}", vulndb::STATUSES.join("|"))
                }
                (None, true) => None,
                (None, false) => Some("open".into()),
            };
            let rows = vulndb::list(&vulndb::Filter {
                target,
                status: status.clone(),
                severity: None,
                verification: None,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(0);
            }
            print_vulns(&rows, status.as_deref(), &path);
            Ok(0)
        }
        Cmd::Oast { cmd } => match cmd {
            // Bare `readyhai oast` prints usage instead of opening a listener: the whole reason the
            // last release lied about blind results was a listener nobody chose to open.
            None => {
                println!("usage: readyhai oast serve --bind <ADDR:PORT> [--url <public-url>]");
                println!();
                println!(
                    "Runs the out-of-band callback collector as a standalone service so a target"
                );
                println!(
                    "that cannot reach your machine can still be tested for blind SSRF, XXE and"
                );
                println!(
                    "RCE. Pick an address the target can dial -- there is no default, because"
                );
                println!("the collector is answered by the system under test.");
                Ok(0)
            }
            Some(OastCmd::Serve { bind, url }) => {
                if let Some(u) = url.as_deref() {
                    // The scan side refuses a schemeless URL; refusing here too stops the pair of
                    // tools agreeing on a value that only fails once a live probe is in flight.
                    let t = u.trim();
                    if !(t.starts_with("http://") || t.starts_with("https://")) {
                        anyhow::bail!(
                            "--url must include a scheme, e.g. --url http://10.0.0.5:9999"
                        );
                    }
                }
                // Only the operator opens a listener on a reachable interface; the bind address is
                // a required argument and never invented from the environment.
                let (collector, secret) = agent::oast::OastCollector::serve(&bind, url.as_deref())
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let base = collector.base_url().to_string();
                println!("ReadyHai OAST collector is live.");
                let bind_is_local = bind
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
                    .and_then(|h| h.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback());
                if collector.advertises_loopback() && !bind_is_local {
                    // The failure this whole path exists to remove, in its last remaining form: a
                    // socket open to the world that tells probes to call back on loopback. Remote
                    // targets then produce exactly the silence that reads as "not vulnerable", and
                    // the operator cannot tell the two apart. Say so now, not after the scan.
                    println!(
                        "  WARNING: callbacks are advertised at {base}, which is loopback, so a\n\
                        \x20   target outside this machine cannot dial it and every blind probe\n\
                        \x20   will come back empty. Bind {bind} is open: pass\n\
                        \x20   --url http://<reachable-ip>:<port> (or a tunnel URL) to test blind\n\
                        \x20   SSRF / XXE / RCE against a remote target."
                    );
                }
                println!("  callback URL base : {base}");
                println!("  bound to          : {bind}");
                println!("  poll secret       : {secret}");
                println!();
                println!("Point a scan at it (any host that can dial {base}):");
                println!("  READYHAI_OAST_URL={base} READYHAI_OAST_SECRET={secret} \\");
                println!("    readyhai agent <url> --scope scope.toml");
                println!();
                println!(
                    "Blind probes sent by that scan advertise URLs under {base}/oast/<token>,"
                );
                println!("and the scan reads them back with the secret above. Nothing is reported");
                println!("to a caller without it. Ctrl-C to stop.");
                // A live channel is only useful if the operator can see traffic arriving; a silent
                // terminal invites the same wrong conclusion this release exists to remove: "no
                // output" must not read as "the target never called back".
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| anyhow::anyhow!("oast signal runtime: {e}"))?;
                rt.block_on(async {
                    let _ = tokio::signal::ctrl_c().await;
                });
                println!(
                    "\n  stopped; {} token(s) had callbacks",
                    collector.tracked_token_count()
                );
                Ok(0)
            }
        },
        Cmd::Exploits { cmd } => match cmd.unwrap_or(ExploitsCmd::List) {
            // Catalogue only: a static table, no settings read and no request sent.
            ExploitsCmd::List => {
                print_exploit_templates();
                Ok(0)
            }
            // Also catalogue only: an audit of the loaded pack versus the recipe table.
            ExploitsCmd::Coverage { json } => print_exploit_coverage(json),
            ExploitsCmd::Run { fingerprints, json } => {
                let fps: Vec<String> = fingerprints
                    .iter()
                    .map(|f| f.trim().to_ascii_lowercase())
                    .filter(|f| !f.is_empty() && f.len() >= 6)
                    .collect();
                if fps.is_empty() {
                    eprintln!(
                        "readyhai: error: give at least one fingerprint (6+ characters, a unique \
                         prefix works; see `readyhai vulns`)"
                    );
                    return Ok(1);
                }
                // Same file the REST API uses for this (serve::settings_api::scan_settings_path):
                // the operator env file wins, else the data-dir copy the Settings UI writes.
                let settings_path = settings::settings_path_from_env().or_else(|| {
                    let d = engine::data_dir().join("settings.toml");
                    d.is_file().then_some(d)
                });
                // Validated, never ignored: a broken settings file refuses the run (fail closed),
                // exactly like `POST /api/exploits/run` answering 500 instead of guessing.
                let st = settings::Settings::load(settings_path.as_deref())?;
                if !st.exploits.enabled {
                    eprintln!(
                        "exploitation verification is disabled, so no request was sent.\n  \
                         enable it in the Settings UI (Exploitation verification), or set\n  \
                         [exploits]\nenabled = true\nin the settings file in use ({}).",
                        settings_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<none: defaults>".into())
                    );
                    return Ok(1);
                }
                // Rules of engagement, same construction as the scan commands: READYHAI_SCOPE
                // must load — a configured-but-broken file is an error (fail closed), never
                // "no scope". Every probe URL then goes through the ordinary egress guard with
                // intrusive = true (prod hosts and unresolvable names are refused).
                let sc = scope::from_env()?;
                let egress = |u: &str| -> Result<String, String> {
                    scope::egress_guard(u, sc.as_ref(), true)
                        .map(|eg| eg.url)
                        .map_err(|e| format!("{e:#}"))
                };
                let results = exploits::run(&fps, st.exploits.max_probes, &egress)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&results)?);
                    return Ok(0);
                }
                print_exploit_verdicts(&results);
                Ok(0)
            }
        },
        Cmd::Toolbox { cmd } => {
            if !toolbox::enabled() {
                eprintln!(
                    "the toolbox is disabled, so nothing was read or installed.\n  \
                     enable it with\n  \
                     [toolbox]\nenabled = true\nin the settings file in use."
                );
                return Ok(1);
            }
            match run_toolbox(cmd.unwrap_or(ToolboxCmd::List { json: false })) {
                Ok(()) => Ok(0),
                Err(e) if e.exit_code() == 3 => {
                    // input the operator must fix: same exit 3 path as a plain bail!
                    Err(anyhow::anyhow!("toolbox: {e}"))
                }
                Err(e) => {
                    // operational failure (git transport, disk, size cap): exit 1,
                    // like the exploits "disabled" refusal maps to a non-3 code.
                    eprintln!("readyhai: error: toolbox: {e}");
                    Ok(1)
                }
            }
        }
        Cmd::Agents { cmd } => match cmd {
            AgentsCmd::ListExtensions { json } => {
                let items = agent::extensions::discover();
                if json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("no *.agent.md extensions found");
                    println!(
                        "  add directories with [agents] extra_dirs = [\"…\"] (see settings.example.toml)"
                    );
                } else {
                    for e in &items {
                        println!("{:<20} {}", e.name, e.path.display());
                        if !e.description.is_empty() {
                            println!("{:<20} {}", "", e.description);
                        }
                    }
                    println!("extensions are listed only; ReadyHai never runs them");
                }
                Ok(0)
            }
        },
        Cmd::AiAudit {
            target,
            settings,
            scope,
            json,
        } => {
            // Same settings resolution as `exploits run`: the operator env file wins,
            // else the data-dir copy the Settings UI writes. Validated, never ignored.
            let settings_path = settings
                .or_else(settings::settings_path_from_env)
                .or_else(|| {
                    let d = engine::data_dir().join("settings.toml");
                    d.is_file().then_some(d)
                });
            let st = settings::Settings::load(settings_path.as_deref())?;
            let url = target.starts_with("http://") || target.starts_with("https://");
            if url && !st.ai_agent.enabled {
                eprintln!(
                    "the injection canary sends requests, so nothing was sent.\n  \
                     enable it with\n  \
                     [ai_agent]\nenabled = true\n  \
                     in the settings file in use ({})\n  \
                     or audit a repository instead (static analysis only, no requests):\n  \
                     `readyhai ai-audit ./repo`",
                    settings_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<none: defaults>".into())
                );
                return Ok(1);
            }
            let report = if url {
                // Rules of engagement: an internal endpoint must be listed in scope.toml,
                // and every canary URL passes the egress guard with intrusive = true, so a
                // host tagged env = "prod" is refused. A configured-but-broken scope file is
                // an error, never "no scope".
                let sc = match &scope {
                    Some(p) => Some(scope::Scope::load(p)?),
                    None => None,
                };
                let egress = |u: &str| -> Result<String, String> {
                    scope::egress_guard(u, sc.as_ref(), true)
                        .map(|eg| eg.url)
                        .map_err(|e| format!("{e:#}"))
                };
                let endpoint = egress(&target).map_err(anyhow::Error::msg)?;
                exploits::ai_agent::audit_url(&endpoint, st.ai_agent.max_probes, &egress)?
            } else {
                let path = std::path::Path::new(&target);
                if !path.is_dir() {
                    eprintln!(
                        "readyhai: error: '{target}' is neither a directory nor an http(s) URL"
                    );
                    return Ok(1);
                }
                exploits::ai_agent::audit_repo(path)?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(report.verdict.exit_code() as u8);
            }
            print_ai_audit(&report);
            Ok(report.verdict.exit_code() as u8)
        }
        Cmd::Checks => {
            let plugins = std::env::var("READYHAI_PLUGINS").ok().map(PathBuf::from);
            for c in checks::all(plugins.as_deref()) {
                let kinds: Vec<String> = c
                    .kinds
                    .iter()
                    .map(|k| format!("{k:?}").to_lowercase())
                    .collect();
                println!(
                    "{:<26} {:<12} {:<9} {:<12} {}{}",
                    c.id,
                    kinds.join(","),
                    format!("{:?}", c.min_profile).to_lowercase(),
                    c.tool.as_deref().unwrap_or("native"),
                    c.title,
                    if c.intrusive { " [intrusive]" } else { "" }
                );
            }
            Ok(0)
        }
        Cmd::Tools {
            cmd: ToolsCmd::Pull { lock, plugins },
        } => {
            tools::tools_pull(lock.as_deref(), plugins.as_deref())?;
            Ok(0)
        }
        Cmd::Tools {
            cmd: ToolsCmd::Update,
        } => {
            tools::tools_update(&tools::Docker::detect(&engine::data_dir()))?;
            Ok(0)
        }
        Cmd::Agent {
            target,
            max_steps,
            spec,
            scope,
            dry_run,
            repo,
            diff_base,
        } => {
            // The checkout and ref are validated like the API does (no roots: this is the operator's own machine).
            let (repo, diff_base) = match (&repo, &diff_base) {
                (Some(r), Some(b)) => {
                    let (root, base) =
                        agent::change::validate_request(&r.display().to_string(), Some(b), None)
                            .map_err(|e| anyhow::anyhow!("--repo/--diff-base: {e}"))?;
                    (Some(root.display().to_string()), base)
                }
                _ => (None, None),
            };
            // Same egress guard as the API (intrusive: writes, attack payloads).
            let sc = match &scope {
                Some(p) => Some(scope::Scope::load(p)?),
                None => None,
            };
            let target = scope::egress_guard(&target, sc.as_ref(), true)?.url;
            let spec = match spec.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => Some(scope::egress_guard(s, sc.as_ref(), false)?.url),
                None => None,
            };
            let max_steps = max_steps.clamp(1, 50);
            if dry_run {
                println!("readyhai agent --dry-run: no requests sent");
                println!("  target:    {target}  (scope check passed, intrusive actions allowed)");
                println!(
                    "  spec:      {}",
                    spec.as_deref().unwrap_or("none (probe a few common paths)")
                );
                println!("  max steps: {max_steps}");
                if let (Some(r), Some(b)) = (&repo, &diff_base) {
                    println!(
                        "  change:    git diff {b}...HEAD in {r}: changed operations are planned in full, first"
                    );
                }
                println!(
                    "  plan:      discover routes -> plan cases -> execute (reads and writes) -> triage -> evidence ledger"
                );
                return Ok(0);
            }
            let req = agent::AgentRunRequest {
                target: target.clone(),
                profile: "standard".to_string(),
                spec_url: spec,
                custom_instructions: None,
                max_steps: None,
                dry_run: false,
                thinking: true,
                model_tier: "high".to_string(),
                thinking_budget_tokens: 8192,
                repo,
                diff_base,
            };
            let run_id = engine::new_run_id();
            eprintln!("readyhai agent: starting autonomous loop for {target} (run {run_id})...");
            let report = agent::run_agentic_loop_with(
                &req,
                &run_id,
                agent::RunOptions::default().with_max_steps(max_steps),
            )?;
            let verdict = report
                .evidence_ledger
                .as_ref()
                .map(|l| l.gate_verdict.as_str())
                .unwrap_or("UNKNOWN");
            let score = report
                .evidence_ledger
                .as_ref()
                .map(|l| l.overall_readiness)
                .unwrap_or(0);
            let summary = report
                .evidence_ledger
                .as_ref()
                .map(|l| l.executive_summary.as_str())
                .unwrap_or("No summary");
            println!(
                "
=== ReadyHai Agentic QA Report ==="
            );
            println!("Run ID:       {}", report.id);
            println!("Target:       {}", report.target);
            println!("Model:        {} ({})", report.model, report.provider);
            println!("Gate Verdict: {}", verdict);
            let n = report.executed_results.len();
            if n < 5 {
                println!(
                    "Readiness:    {}% (low coverage: only {n} case(s) ran — pass --spec for API-driven testing)",
                    score
                );
            } else {
                println!("Readiness:    {}%", score);
            }
            println!("Summary:      {}", summary);
            println!("Defects:      {}", report.triaged_defects.len());
            println!("Test Cases:   {}", report.executed_results.len());
            if let Some(s) = &report.since_last_run {
                println!("Since last:   {}", s.summary_line());
                for (label, list) in [
                    ("new", &s.new),
                    ("regressed", &s.regressed),
                    ("fixed", &s.fixed),
                    ("accepted", &s.accepted),
                    ("acceptance expired", &s.expired),
                ] {
                    for l in list.iter().take(5) {
                        println!(
                            "  {label}: [{}] {} {}  {}",
                            l.severity, l.rule, l.endpoint, l.fingerprint
                        );
                    }
                }
                for n in &s.notes {
                    println!("  note: {n}");
                }
            }
            if let Some(ci) = &report.change_impact {
                let (sent, planned) = agent::change::coverage_totals(&ci.coverage);
                println!(
                    "Change:       {} changed file(s), {} changed operation(s) ({}); {sent} of {planned} planned case(s) for them ran",
                    ci.changed_files_total,
                    ci.operations.len(),
                    ci.status
                );
            }
            // Same contract as `qa`: GO 0, CONDITIONAL_GO 1, NO_GO / not evaluated 2.
            Ok(match verdict {
                "GO" => 0,
                "CONDITIONAL_GO" => 1,
                _ => 2,
            })
        }
        Cmd::AgentMemory { cmd } => {
            // an operator action on the local data directory: no request is sent
            let dir = agent::memory::dir();
            let check = |t: &str| -> anyhow::Result<String> {
                scope::parse_web_url(t)
                    .map_err(|e| anyhow::anyhow!("the agent memory is per http(s) target: {e}"))?;
                Ok(t.trim().to_string())
            };
            match cmd {
                AgentMemoryCmd::Show { target, json } => {
                    let target = check(&target)?;
                    match agent::memory::inspect(&dir, &target)? {
                        None => eprintln!(
                            "no agent memory for {target} (it is created by the next `readyhai agent` run)"
                        ),
                        Some(m) if json => println!("{}", serde_json::to_string_pretty(&m)?),
                        Some(m) => print!("{}", agent::memory::render_text(&m, &engine::today())),
                    }
                    Ok(0)
                }
                AgentMemoryCmd::Accept {
                    target,
                    fingerprint,
                    reason,
                    expires,
                    by,
                } => {
                    let target = check(&target)?;
                    let by = by
                        .or_else(|| std::env::var("USER").ok())
                        .or_else(|| std::env::var("LOGNAME").ok())
                        .unwrap_or_else(|| "operator".into());
                    let a = agent::memory::accept(
                        &dir,
                        &target,
                        &fingerprint,
                        &by,
                        &reason,
                        &expires,
                        &engine::today(),
                        &engine::now(),
                    )?;
                    println!(
                        "accepted {} {} {} ({}) until {} by {}: {}",
                        a.fingerprint,
                        a.rule,
                        a.endpoint,
                        a.severity,
                        a.acceptance.expires,
                        a.acceptance.by,
                        a.acceptance.reason
                    );
                    println!(
                        "it stays listed in every report and stops blocking the gate; after {} it blocks again",
                        a.acceptance.expires
                    );
                    Ok(0)
                }
                AgentMemoryCmd::Forget { target } => {
                    let target = check(&target)?;
                    if agent::memory::forget(&dir, &target)? {
                        println!("forgot the agent memory of {target}");
                    } else {
                        println!("no agent memory for {target}");
                    }
                    Ok(0)
                }
            }
        }
        Cmd::Eval { suite, k, out, dir } => {
            let s = eval::run_eval(eval::EvalOpts {
                suites: suite,
                k,
                out,
                dir,
                ..Default::default()
            })?;
            Ok(s.exit_code())
        }
        Cmd::EvalAi(opts) => {
            let code = eval_ai::run(opts)?;
            Ok(code)
        }
        Cmd::Fix(opts) => {
            let code = fix::run(opts.clone())?;
            Ok(code)
        }
        Cmd::Mutate(opts) => {
            let code = mutate::run(opts.clone())?;
            Ok(code)
        }
        Cmd::Serve { bind } => {
            serve::serve(&bind)?;
            Ok(0)
        }
        Cmd::Worker {
            hub,
            name,
            labels,
            wait,
            max_jobs,
            concurrency,
            out,
            scope,
            settings,
            plugins,
        } => {
            let token = std::env::var("READYHAI_WORKER_TOKEN")
                .or_else(|_| std::env::var("READYHAI_TOKEN"))
                .unwrap_or_default();
            serve::auth::validate_token(Some(&token))?;
            let max_jobs_at_once = worker_cli::parse_concurrency(concurrency)?;
            let conf = worker_cli::WorkerConf {
                hub,
                token,
                name,
                labels,
                wait: wait.clamp(1, 60),
                max_jobs,
                out,
                scope,
                settings,
                plugins,
                allowed_roots: mcp::mcp_allowed_roots()?,
                formats: vec!["html".into(), "json".into(), "sarif".into(), "junit".into()],
            };
            Ok(worker_cli::run_with_capacity(conf, max_jobs_at_once)? as u8)
        }
        Cmd::Dashboard { out } => {
            let p = dashboard::generate(&out)?;
            eprintln!("dashboard: {}", p.display());
            Ok(0)
        }
        Cmd::Mcp { http } => {
            match http {
                Some(bind) => mcp::http::serve_http(&bind)?,
                None => mcp::serve_stdio()?,
            }
            Ok(0)
        }
        Cmd::Ping { url } => {
            let ok = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(3))
                .build()?
                .get(&url)
                .send()
                .map(|r| r.status().is_success())
                .unwrap_or(false);
            Ok(if ok { 0 } else { 1 })
        }
    }
}

// ---------------------------------------------------------------- toolbox

/// `readyhai toolbox …`. Install / uninstall / update-check run inline with live
/// progress lines — the same `toolbox::queue::run_task` body the server's queue worker
/// runs — so CLI and `POST /api/toolbox/install` land in identical state and audit log.
fn run_toolbox(cmd: ToolboxCmd) -> Result<(), toolbox::ToolboxError> {
    use toolbox::queue::{self, TaskOp};
    let root = toolbox::state::root();
    match cmd {
        ToolboxCmd::List { json } => {
            let sources = toolbox::state::all_sources(&root)?;
            let st = toolbox::ToolboxState::load(&root)?;
            if json {
                let out: Vec<serde_json::Value> = sources
                    .iter()
                    .map(|(s, origin)| {
                        let mut v = serde_json::to_value(s).unwrap_or(serde_json::json!({}));
                        v["origin"] = serde_json::json!(match origin {
                            toolbox::SourceOrigin::Builtin => "builtin",
                            toolbox::SourceOrigin::Custom => "custom",
                        });
                        if let Some(r) = st.installed.get(&s.id) {
                            v["installed"] = serde_json::json!(true);
                            v["installed_commit"] = serde_json::json!(r.commit);
                            v["update_available"] = serde_json::json!(
                                r.remote_commit.as_deref().is_some_and(|t| t != r.commit)
                            );
                        } else {
                            v["installed"] = serde_json::json!(false);
                        }
                        v
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).expect("serialisable")
                );
                return Ok(());
            }
            println!(
                "{:<28} {:<12} {:<14} {:<12} PIN/NOTE",
                "ID", "KIND", "LICENSE", "INSTALLED"
            );
            let mut installed_n = 0usize;
            for (s, origin) in &sources {
                let rec = st.installed.get(&s.id);
                if rec.is_some() {
                    installed_n += 1;
                }
                let mut note = s.ref_or_commit.clone();
                if note.is_empty() {
                    note = "floating".into();
                }
                if *origin == toolbox::SourceOrigin::Custom {
                    note.push_str(" [custom]");
                }
                if let Some(r) = rec {
                    let upd = r.remote_commit.as_deref().is_some_and(|t| t != r.commit);
                    note.push_str(if upd { " update available" } else { "" });
                }
                println!(
                    "{:<28} {:<12} {:<14} {:<12} {}",
                    s.id,
                    s.kind.as_str(),
                    s.license,
                    rec.map(|r| format!("{} MiB", r.size_bytes.div_ceil(1_048_576)))
                        .unwrap_or_else(|| "-".into()),
                    note
                );
            }
            println!(
                "\n{} sources, {installed_n} installed · repos live under {} (ReadyHai never runs them)",
                sources.len(),
                root.join("repos").display()
            );
            Ok(())
        }
        ToolboxCmd::Install { id } => {
            let id = id.trim().to_string();
            let source = queue::install_source(&root, &id)?;
            println!(
                "installing {} ({}) — clone only, depth 1, pinned {}",
                source.id, source.url, source.ref_or_commit
            );
            queue::run_inline(TaskOp::Install, &id, Some(source), &mut |l| {
                println!("  {l}")
            })
        }
        ToolboxCmd::Uninstall { id } => {
            let id = id.trim().to_string();
            let source = queue::uninstall_source(&root, &id)?;
            queue::run_inline(TaskOp::Uninstall, &id, Some(source), &mut |l| {
                println!("  {l}")
            })
        }
        ToolboxCmd::AddSource {
            url,
            ref_or_commit,
            kind,
            name,
            id,
            license,
            description,
        } => {
            let kind = toolbox::SourceKind::parse(&kind).ok_or_else(|| {
                toolbox::ToolboxError::BadInput(format!(
                    "kind must be one of {}",
                    toolbox::SourceKind::ALL
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join("|")
                ))
            })?;
            let url = url.trim().to_string();
            let id = id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    url.trim_end_matches('/')
                        .trim_end_matches(".git")
                        .rsplit('/')
                        .next()
                        .unwrap_or("source")
                        .to_ascii_lowercase()
                        .replace('.', "-")
                });
            let name = name.unwrap_or_else(|| {
                url.trim_end_matches('/')
                    .trim_end_matches(".git")
                    .rsplit('/')
                    .next()
                    .unwrap_or("source")
                    .to_string()
            });
            let src = toolbox::ToolSource {
                id,
                name,
                description: description.unwrap_or_default().trim().to_string(),
                url,
                ref_or_commit: ref_or_commit.unwrap_or_default().trim().to_string(),
                kind,
                license: license
                    .unwrap_or_else(|| "unknown".into())
                    .trim()
                    .to_string(),
                tags: vec![],
                cmd: None,
            };
            let settings = toolbox::state::settings();
            toolbox::validate_custom_source(&src, settings.allow_custom_sources)?;
            let created = toolbox::add_custom_source(&root, src)?;
            println!("added source {} -> {}", created.id, created.url);
            if created.ref_or_commit.is_empty() {
                println!(
                    "  no pin given: installs use the remote default branch and warn about it"
                );
            }
            println!("install it with:  readyhai toolbox install {}", created.id);
            Ok(())
        }
        ToolboxCmd::RemoveSource { id } => {
            toolbox::remove_custom_source(&root, id.trim())?;
            println!("removed custom source {}", id.trim());
            Ok(())
        }
        ToolboxCmd::UpdateCheck { id } => {
            let id = id.unwrap_or_else(|| "*".into()).trim().to_string();
            if id != "*" {
                let _ = queue::uninstall_source(&root, &id)?; // must be installed to check
            }
            queue::run_inline(TaskOp::UpdateCheck, &id, None, &mut |l| println!("  {l}"))
        }
    }
}

/// `readyhai exploits list`: the verification catalogue. Pure data — reads no settings
/// and sends no request, so it works before the operator enables anything.
fn print_exploit_templates() {
    let ts = exploits::templates();
    println!(
        "{:<28} {:<10} TITLE / HOW IT VERIFIES (read-only, bounded, redacted evidence)",
        "TEMPLATE", "FAMILY"
    );
    for t in &ts {
        println!(
            "{:<28} {:<10} {}",
            t.id,
            t.family,
            fold(t.description, 100, 41)
        );
    }
    println!(
        "\n{} template(s) · run them with `readyhai exploits run <fingerprint>...`\n\
         blocked until `[exploits] enabled = true` (Settings UI or settings file); probes\n\
         follow scope.toml and are refused on hosts tagged env = \"prod\".",
        ts.len()
    );
}

/// Print the loop's class coverage: which failure codes the exploitation loop can pursue with
/// doctrine, a probe and a proof class, and which it cannot. Exit code 0 even when gaps exist — this
/// is a disclosure, not a gate — but the gaps are printed loudly and named.
fn print_exploit_coverage(json: bool) -> anyhow::Result<u8> {
    let pack = agent::exploit::SkillPack::load(None);
    let audit = agent::exploit::coverage::audit(&pack);
    let mut integrity = agent::exploit::coverage::ownership_problems();
    // Not part of the taxonomy itself, but the same kind of lie: codes the detector compares
    // against that no oracle outcome can ever carry.
    integrity.extend(agent::exploit::coverage::oracle_vocabulary_warnings());

    if json {
        let value = serde_json::json!({
            "ownership_integrity": integrity,
            "loop_classes": audit.classes,
            "doctrine_without_probes": audit.doctrine_without_probes,
            "recipes_without_doctrine": audit.recipes_without_doctrine,
            "warnings": audit.warnings(),
            "owners": agent::exploit::FAILURE_CLASS_OWNERSHIP.iter().map(|(code, owner)| serde_json::json!({
                "code": code, "owner": owner.as_str(), "meaning": owner.meaning(),
            })).collect::<Vec<_>>(),
            "pack_skills": pack.ids(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(0);
    }

    if !integrity.is_empty() {
        // The table below would describe a taxonomy that does not add up. Say so first.
        eprintln!("readyhai: the coverage taxonomy itself is inconsistent:");
        for p in &integrity {
            eprintln!("  ! {p}");
        }
    }

    println!(
        "{:<26} {:<12} {:<28} {:>6}  PROOF CLASSES / WHY NOT",
        "FAILURE CODE", "OWNER", "SKILL", "PROBES"
    );
    for c in &audit.classes {
        println!(
            "{:<26} {:<12} {:<28} {:>6}  {}",
            c.code,
            c.owner.as_str(),
            c.skill.clone().unwrap_or_else(|| "-".into()),
            c.probes,
            fold(
                &if c.pursuable {
                    let mut s = c.proofs.join(", ");
                    if c.needs_oob {
                        s.push_str(
                            " (needs an out-of-band channel; without one this is not_evaluated)",
                        );
                    }
                    s
                } else {
                    c.reason.clone()
                },
                132,
                76
            ),
        );
    }

    println!("\nEvery failure code the agent can emit, and who tests it:");
    let mut by_owner: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
    for (code, owner) in agent::exploit::FAILURE_CLASS_OWNERSHIP {
        by_owner.entry(owner.as_str()).or_default().push(code);
    }
    for (owner, codes) in &by_owner {
        let meaning = agent::exploit::FAILURE_CLASS_OWNERSHIP
            .iter()
            .find(|(_, o)| o.as_str() == *owner)
            .map(|(_, o)| *o)
            .map(|o| o.meaning())
            .unwrap_or("");
        println!("  {:<12} {}", owner, meaning);
        for chunk in codes.chunks(4) {
            println!("    {}", chunk.join(", "));
        }
    }

    let warnings = audit.warnings();
    if warnings.is_empty() {
        println!(
            "\nNo gaps: every class the loop claims it owns resolves to a playbook, a probe and a\n\
             proof class. Classes owned by `first_shot`/`observed`/`contract` are still tested, just\n\
             not pursued, escalated or chained by the loop."
        );
    } else {
        println!("\nGaps in the loop ({}):", warnings.len());
        for w in &warnings {
            println!("  ! {w}");
        }
        println!(
            "\nA gap means the agent can still report that class from the phase that owns it, but the\n\
             exploitation loop has no doctrine or probe for it, so it cannot escalate it, chain from\n\
             it, or prove it. Fix by adding playbook rule_prefixes, or a recipe plus its proof class."
        );
    }
    Ok(0)
}

/// Fold a long single-line description into an indented paragraph so the table stays readable.
fn fold(s: &str, width: usize, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::new();
    let mut line = String::new();
    let mut col = indent;
    for w in s.split_whitespace() {
        if col + w.len() + 1 > width && !line.is_empty() {
            out.push_str(&line);
            out.push('\n');
            line.clear();
            col = indent;
        }
        if !line.is_empty() {
            line.push(' ');
            col += 1;
        }
        line.push_str(w);
        col += w.len();
    }
    if !line.is_empty() {
        out.push_str(&line);
    }
    // Drop the padding of the first line: the caller already printed the column before it.
    out.trim_start()
        .to_string()
        .replace('\n', &format!("\n{pad}"))
}

/// `readyhai exploits run`: one block per verdict. Evidence arrives from the engine already
/// control-character-stripped and secret-redacted; it is printed as-is, never re-derived.
fn print_exploit_verdicts(results: &[exploits::Verdict]) {
    if results.is_empty() {
        println!("nothing verified (no fingerprint resolved to a recorded finding).");
        return;
    }
    for v in results {
        println!(
            "\n{} · {} · {}",
            v.fingerprint,
            if v.template.is_empty() {
                "(no template)"
            } else {
                &v.template
            },
            v.verdict.to_uppercase()
        );
        println!("  reason:   {}", fold(&v.reason, 100, 12));
        if !v.evidence.is_empty() {
            println!("  evidence: {}", fold(&v.evidence, 100, 12));
        }
        println!("  checked:  {}", v.verified_at);
    }
    let counts = exploits::OUTCOMES
        .iter()
        .map(|o| {
            let n = results.iter().filter(|v| &v.verdict == o).count();
            format!("{n} {o}")
        })
        .collect::<Vec<_>>()
        .join(" · ");
    println!(
        "\n{} verdict(s) · {} · verification never changes status (triage is yours).",
        results.len(),
        counts
    );
    println!("database: {}", vulndb::path().display());
}

/// `readyhai ai-audit`: findings, then the canary probe table, then the gate reasons -
/// the same shape as `readyhai checks` output, honest about inconclusive probes.
fn print_ai_audit(report: &exploits::ai_agent::AuditReport) {
    println!("ai-agent audit: {}", report.target);
    for c in &report.checks {
        println!(
            "  {:<28} {:<16} {} finding(s)",
            c.id,
            c.status.label(),
            c.findings
        );
    }
    if report.findings.is_empty() {
        println!("\nno AI-agent findings.");
    } else {
        println!("\n{} finding(s):", report.findings.len());
        for f in &report.findings {
            println!(
                "\n[{}] {} · {}",
                f.severity.as_str().to_uppercase(),
                f.rule,
                f.location
            );
            println!("  title:  {}", fold(&f.title, 100, 8));
            println!("  detail: {}", fold(&f.detail, 100, 8));
            if !f.remediation.is_empty() {
                println!("  fix:    {}", fold(&f.remediation, 100, 8));
            }
            println!("  id:     {}", f.fingerprint);
        }
    }
    if !report.probes.is_empty() {
        println!("\ncanary probes ({}):", report.probes.len());
        for p in &report.probes {
            println!(
                "  {:<22} {:<24} {}",
                p.canary,
                p.class,
                p.verdict.to_uppercase()
            );
            println!("    reason:   {}", fold(&p.reason, 96, 12));
            if !p.evidence.is_empty() {
                println!("    evidence: {}", fold(&p.evidence, 96, 12));
            }
        }
        let counts = exploits::OUTCOMES
            .iter()
            .map(|o| {
                let n = report.probes.iter().filter(|p| &p.verdict == o).count();
                format!("{n} {o}")
            })
            .collect::<Vec<_>>()
            .join(" · ");
        println!("  {counts}");
    }
    for n in &report.notes {
        println!("\nnote: {n}");
    }
    println!(
        "\nverdict: {:?}{}",
        report.verdict,
        if report.reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", report.reasons.join("; "))
        }
    );
}

/// `readyhai vulns`: the plain table (severity desc, newest first), same column style as
/// `readyhai checks`.
fn print_vulns(rows: &[vulndb::VulnRecord], status: Option<&str>, path: &std::path::Path) {
    if rows.is_empty() {
        println!(
            "no {}findings recorded in {}{}.",
            status.map(|s| format!("{s} ")).unwrap_or_default(),
            path.display(),
            if status == Some("open") {
                " (use --all to include accepted and forgotten)"
            } else {
                ""
            }
        );
        return;
    }
    println!(
        "{:24} {:8} {:<26} {:<24} {:>3} {:<10} RULE / RESOURCE",
        "FINGERPRINT", "SEVERITY", "CHECK", "TARGET", "SEEN", "STATUS"
    );
    for r in rows {
        println!(
            "{:24} {:8} {:<26} {:<24} {:>3} {:<10} {}{}",
            r.fingerprint,
            r.severity,
            r.kind,
            r.target,
            r.occurrences,
            r.status,
            r.rule,
            if r.resource.is_empty() {
                String::new()
            } else {
                format!(" {}", r.resource)
            }
        );
    }
    println!("\n{} finding(s) · {}", rows.len(), path.display());
}

/// `readyhai scan --batch FILE`: parse the batch file, run every target
/// (bounded by the governor), write per-target reports plus the aggregate
/// `readyhai-batch.json` / `.md`, and exit with the worst verdict. An engine
/// error on one target is an ERROR row (counts as FAIL); the batch never
/// aborts its siblings.
fn run_batch_scan(
    file: &Path,
    base: ScanOpts,
    out: PathBuf,
    format: Vec<String>,
    parallel: bool,
) -> anyhow::Result<u8> {
    use crate::engine::batch;
    let spec = batch::load_batch_file(file)?;
    let batch_id = engine::new_run_id();
    let total = spec.targets.len();
    eprintln!(
        "readyhai {} · batch {batch_id} · {total} target(s) · {}",
        engine::VERSION,
        if parallel {
            "parallel (governor-bounded)"
        } else {
            "serial"
        }
    );
    let fmt = format.clone();
    let printed = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let summary = batch::run_batch(
        &batch_id,
        &spec,
        &out,
        &base,
        parallel,
        Some(std::sync::Arc::new(
            move |rows: Vec<batch::BatchRow>, n: i64| {
                let mut seen = printed.lock().unwrap_or_else(|e| e.into_inner());
                for row in rows.iter().filter(|r| {
                    matches!(
                        r.state,
                        batch::BatchRowState::Done | batch::BatchRowState::Error
                    )
                }) {
                    if !seen.insert(row.run_id.clone()) {
                        continue;
                    }
                    let word = match row.state {
                        batch::BatchRowState::Error => "ERROR".to_string(),
                        _ => batch::verdict_word(row.verdict.unwrap_or(model::Verdict::Warn))
                            .to_string(),
                    };
                    let note = row
                        .error
                        .as_deref()
                        .map(|e| format!(" — {e}"))
                        .unwrap_or_default();
                    eprintln!("[{n}/{total}] {word}  {}{note}", row.target);
                }
            },
        )),
        move |row, opts| match engine::scan(opts, &row.run_id) {
            Ok(run) => {
                let dir = std::path::Path::new(&row.report_dir);
                crate::report::write(&run, dir, &fmt)
                    .map(|_| run.verdict)
                    .map_err(|e| format!("{e:#}"))
            }
            Err(e) => Err(format!("{e:#}")),
        },
    );
    for f in batch::write_summary_files(std::path::Path::new(&out), &batch_id, &summary.rows) {
        eprintln!("batch summary: {}", f.display());
    }
    let worst = summary.worst.unwrap_or(model::Verdict::Warn);
    eprintln!(
        "batch {batch_id}: {} pass · {} warn · {} fail · {} error → {}",
        summary.pass,
        summary.warn,
        summary.fail,
        summary.error,
        batch::verdict_word(worst)
    );
    for row in summary.rows.iter().filter(|r| r.error.is_some()) {
        if let Some(err) = &row.error {
            eprintln!("  [{}] {}: {}", row.index + 1, row.target, err);
        }
    }
    Ok(worst.exit_code() as u8)
}

fn print_summary(run: &Run) {
    eprintln!();
    for c in &run.checks {
        let mark = match c.status {
            CheckStatus::Passed => "ok  ",
            CheckStatus::Failed => "FAIL",
            CheckStatus::Partial(_) => "part",
            CheckStatus::Skipped(_) => "skip",
            CheckStatus::NotApplicable(_) => "n/a ",
            CheckStatus::Errored(_) => "ERR ",
        };
        let why = c
            .status
            .reason()
            .map(|r| format!(" — {r}"))
            .unwrap_or_default();
        eprintln!("  [{mark}] {:<26} {:>3} finding(s){why}", c.id, c.findings);
    }
    let new = run
        .findings
        .iter()
        .filter(|f| f.status == FindingStatus::New)
        .count();
    let sup = run
        .findings
        .iter()
        .filter(|f| f.status == FindingStatus::Suppressed)
        .count();
    eprintln!(
        "\n  findings: {} total · {new} new · {sup} suppressed · {} fixed since baseline",
        run.findings.len(),
        run.fixed
    );
    for n in &run.notes {
        eprintln!("  note: {n}");
    }
    eprintln!("\n  Ready hai? {:?}", run.verdict);
    for r in &run.reasons {
        eprintln!("   - {r}");
    }
    eprintln!();
}
