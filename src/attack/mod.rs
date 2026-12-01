//! MITRE ATT&CK mapping for readyhai findings.
//!
//! Two complementary sources of technique ids:
//!
//! 1. **Harvested**: third-party SARIF tools (Trivy, Checkov, CodeQL, ...)
//!    tag their rules with `attack.tNNNN` property tags. The SARIF parser
//!    validates and copies those onto findings (`src/tools/sarif_junit.rs`).
//! 2. **Mapped**: readyhai's own check rules get techniques lazily at report
//!    time via [`attack_for`], without mutating findings.
//!
//! Both feed the same shape: `Finding::attack`, a `Vec<String>` of validated
//! technique ids. `tactics_of` answers the reverse question (which tactics a
//! technique serves) for display and grouping.
//!
//! See `docs/attack-mapping.md` for the policy write-up and the table of
//! currently mapped rule families.

pub mod mapping;
pub mod tactics;

pub use mapping::attack_for;
// Re-exported for report/UI consumers that group findings by tactic; the CLI
// reporters in tree today show technique ids only.
#[allow(unused_imports)]
pub use tactics::tactics_of;
