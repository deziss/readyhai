//! Sandboxed container tools, parsers, plugins (owned by the tools agent).

pub mod checks;
pub mod docker;
pub mod parsers;
pub mod pinning;
pub mod plugins;
pub mod policy;
pub mod process;
pub mod readiness;
pub mod sarif_junit;
pub mod types;

#[cfg(test)]
mod tests;

// Re-export public and crate-visible items for backward compatibility
#[allow(unused_imports)]
pub use checks::{checks, db_age_days, junit_output};
#[allow(unused_imports)]
pub use docker::{Docker, reap_dead_runs, reap_run, reap_run_within};
#[allow(unused_imports)]
pub(crate) use docker::{read_out, read_text_capped};
#[allow(unused_imports)]
pub use parsers::{
    parse_checkov, parse_dockle, parse_gitleaks, parse_grype, parse_hadolint, parse_image_inspect,
    scrub_checkov, scrub_gitleaks, scrub_semgrep,
};
#[cfg(test)]
#[allow(unused_imports)]
pub use parsers::{parse_opengrep, parse_semgrep};
#[allow(unused_imports)]
pub(crate) use pinning::missing_image;
#[allow(unused_imports)]
pub use pinning::{
    add_warning, image_for, image_present, local_image_id, lock_entries, pin_warnings, tools_pull,
    tools_pull_filtered, tools_update,
};
#[allow(unused_imports)]
pub use plugins::{
    PluginDiag, PluginLoad, ensure_packs, plugin_checks, plugin_diags, plugin_image_refs,
    plugins_dir, setup_pull, setup_seed_cache,
};
#[allow(unused_imports)]
pub use policy::validate_create_policy;
#[allow(unused_imports)]
pub use process::run_capped;
#[allow(unused_imports)]
pub use readiness::{
    DEFAULT_PROBE_TIMEOUT, DEFAULT_TTL, ProbeEnv, ProbeSpec, cached_tool_status, doctor_lines,
    invalidate, invalidate_all, lock_entries_with_readiness, parse_version, probe_all_in,
    probe_registry, probe_tool, refresh_all, remember, status_json, tool_status,
};
#[allow(unused_imports)]
pub use sarif_junit::{parse_junit, parse_sarif_report};
#[allow(unused_imports)]
pub use types::{
    Captured, JunitCase, LockEntry, MountMode, OutTooLarge, Readiness, TOOL_STDOUT_CAP, ToolRun,
    ToolSpec, ToolStatus, is_oversize, out_err, tool_failed,
};
#[allow(unused_imports)]
pub(crate) use types::{MAX_OUT_BYTES, gate, partial};
